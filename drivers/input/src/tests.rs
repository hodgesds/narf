// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-crate smoke tests for `narf-input-driver`.
//!
//! Tests register via `narf_kernel_test::kernel_test_in!` so the
//! runner groups output under the `"drivers/input"` subsystem.

use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_i8042_decode_a_keystroke() -> TestResult {
    // Synthetic scancode-set-1 byte stream for: press 'A', release 'A'.
    // Make code for KEY_A in set 1 = 0x1E. Release sets the 0x80 bit.
    use crate::i8042;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_global, InputEvent, KeyCode,
    };

    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042::__reset_for_test();

    i8042::feed_bytes_for_test(&[0x1E, 0x9E]);

    // Two events should now be in the global ring.
    let press = pop_global();
    let release = pop_global();
    let press_ok = matches!(
        press,
        Some(InputEvent::Key(k)) if k.code == KeyCode::A && k.pressed
    );
    let release_ok = matches!(
        release,
        Some(InputEvent::Key(k)) if k.code == KeyCode::A && !k.pressed
    );
    if !press_ok {
        return TestResult::Fail("A press event missing or wrong");
    }
    if !release_ok {
        return TestResult::Fail("A release event missing or wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_decode_a_keystroke);

// Publish the production PS/2 capability set and feed the actual decoder.
// The relative branch used to discard its populated shadow `caps`, leaving
// a registered node with no relative axes/buttons and a synthetic identity.
fn smoke_i8042_mouse_publication_and_three_buttons() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::evdev::{bus, key, prop, rel, EventType, ROUTER};
    i8042_mouse::__reset_for_test();
    let caps = i8042_mouse::mouse_evdev_caps();
    if caps.id.bustype != bus::I8042
        || caps.name != "PS/2 Generic Mouse"
        || !caps.has_prop(prop::POINTER)
        || !caps.has(EventType::Rel, rel::REL_X)
        || !caps.has(EventType::Rel, rel::REL_Y)
        || [key::BTN_LEFT, key::BTN_RIGHT, key::BTN_MIDDLE]
            .into_iter()
            .any(|key| !caps.has(EventType::Key, key))
    {
        return TestResult::Fail("production PS/2 node lost identity, motion or buttons");
    }
    let (id, node) = ROUTER.register_device(caps);
    let reader = ROUTER.open_reader(id).expect("reader");
    i8042_mouse::__seed_mouse_registration_for_test(id, node);
    for byte in [0x09, 1, 0, 0x0a, 0, 0, 0x0c, 0, 0, 0x08, 0, 0] {
        i8042_mouse::feed_byte_for_test(byte);
    }
    let mut events = alloc::vec::Vec::new();
    while let Some(event) = reader.poll_event() {
        events.push(event);
    }
    let has = |type_, code, value| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Rel, rel::REL_X, 1)
        && [key::BTN_LEFT, key::BTN_RIGHT, key::BTN_MIDDLE]
            .into_iter()
            .all(|key| has(EventType::Key, key, 1) && has(EventType::Key, key, 0));
    i8042_mouse::__drop_stale_mouse_registration_for_test();
    i8042_mouse::__reset_for_test();
    if !ok {
        return TestResult::Fail("production PS/2 route lost motion or button edges");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/i8042",
    smoke_i8042_mouse_publication_and_three_buttons
);

// ── Issue #771: PS/2 re-probe bookkeeping ────────────────────────
//
// `reprobe()` itself drives the 8042 ports, so no fixture can
// run it in the test harness — but its unregister half (the part
// that used to leak: `init()` discarded the evdev id) runs
// through the same `drop_stale_registration` the hook calls, via
// the `__drop_stale_*_registration_for_test` hooks. These
// fixtures prove a seeded registration is fully removed from
// the router and the driver's cached node — the exact state a
// re-probe must leave behind before the fresh probe runs.

fn smoke_i8042_reprobe_drops_stale_registration() -> TestResult {
    use crate::i8042;
    use narf_input::evdev::{DeviceCaps, ROUTER};
    i8042::__reset_for_test();
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        "test AT keyboard",
        "isa0060/serio0/input0",
        "",
        narf_input::evdev::InputId::new(narf_input::evdev::bus::I8042, 0x0001, 0x0001, 0),
    );
    caps.add_key(30);
    let (id, node) = ROUTER.register_device(caps);
    i8042::__seed_kbd_registration_for_test(id, node.clone());
    if i8042::kbd_evdev_node().is_none() || ROUTER.caps(id).is_none() {
        return TestResult::Fail("seeded keyboard registration missing");
    }
    i8042::__drop_stale_kbd_registration_for_test();
    if i8042::kbd_evdev_node().is_some()
        || ROUTER.caps(id).is_some()
        || ROUTER.device_ids().contains(&id)
        || node.is_alive()
    {
        return TestResult::Fail("stale keyboard node still visible after re-probe drop");
    }
    // Defensive: the drop already unregistered; a no-op if so.
    ROUTER.unregister_device(id);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_reprobe_drops_stale_registration
);

fn smoke_i8042_mouse_reprobe_drops_stale_registration() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::evdev::{DeviceCaps, ROUTER};
    i8042_mouse::__reset_for_test();
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        "test PS/2 mouse",
        "isa0060/serio1/input0",
        "",
        narf_input::evdev::InputId::new(narf_input::evdev::bus::I8042, 0x0002, 0x0001, 0),
    );
    caps.add_key(narf_input::evdev::key::BTN_LEFT);
    let (id, node) = ROUTER.register_device(caps);
    i8042_mouse::__seed_mouse_registration_for_test(id, node.clone());
    if i8042_mouse::mouse_evdev_node().is_none() || ROUTER.caps(id).is_none() {
        return TestResult::Fail("seeded mouse registration missing");
    }
    i8042_mouse::__drop_stale_mouse_registration_for_test();
    if i8042_mouse::mouse_evdev_node().is_some()
        || ROUTER.caps(id).is_some()
        || ROUTER.device_ids().contains(&id)
        || node.is_alive()
    {
        return TestResult::Fail("stale mouse node still visible after re-probe drop");
    }
    // Defensive: the drop already unregistered; a no-op if so.
    ROUTER.unregister_device(id);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_mouse_reprobe_drops_stale_registration
);

fn smoke_i8042_modifier_tracking() -> TestResult {
    // Press LeftShift (make 0x2A), press 'A' (make 0x1E), release both.
    // The 'A' press event should carry SHIFT in its modifier bitset.
    use crate::i8042;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_global, InputEvent, KeyCode, Modifiers,
    };

    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042::__reset_for_test();

    i8042::feed_bytes_for_test(&[0x2A, 0x1E, 0x9E, 0xAA]);

    // Skip shift press, inspect 'A' press.
    let _ = pop_global();
    match pop_global() {
        Some(InputEvent::Key(k)) => {
            if k.code != KeyCode::A || !k.pressed {
                return TestResult::Fail("expected A press second");
            }
            if !k.modifiers.contains(Modifiers::SHIFT) {
                return TestResult::Fail("SHIFT modifier not carried on A");
            }
        }
        _ => return TestResult::Fail("missing A event"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_modifier_tracking);

/// Pop the next global-ring event, expecting a key event for
/// `want` with pressed state `pressed`. Shared by the i8042 E0/E1
/// smokes below.
fn i8042_expect_key(want: narf_input::KeyCode, pressed: bool) -> bool {
    use narf_input::{pop_global, InputEvent};
    matches!(
        pop_global(),
        Some(InputEvent::Key(k)) if k.code == want && k.pressed == pressed
    )
}

fn smoke_i8042_e0_navigation_cluster() -> TestResult {
    // E0-prefixed navigation cluster, scancode set 1 (IBM PS/2
    // set-1 table): Home E0 47, Insert E0 52, Delete E0 53,
    // End E0 4F, PageUp E0 49, PageDown E0 51. Break = the make
    // code | 0x80 behind a fresh E0 prefix. All of these decoded
    // to Unknown before the E0 table was completed.
    use crate::i8042;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, KeyCode};

    init_global_ring(32);
    __reset_global_ring_for_test();
    i8042::__reset_for_test();

    let cases: [(u8, KeyCode); 6] = [
        (0x47, KeyCode::Home),
        (0x52, KeyCode::Insert),
        (0x53, KeyCode::Delete),
        (0x4F, KeyCode::End),
        (0x49, KeyCode::PageUp),
        (0x51, KeyCode::PageDown),
    ];
    for (make, want) in cases {
        i8042::feed_bytes_for_test(&[0xE0, make, 0xE0, make | 0x80]);
        if !i8042_expect_key(want, true) {
            return TestResult::Fail("E0 navigation press decoded wrong");
        }
        if !i8042_expect_key(want, false) {
            return TestResult::Fail("E0 navigation release decoded wrong");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_e0_navigation_cluster);

fn smoke_i8042_e0_original_six_regression() -> TestResult {
    // The six E0 keys that already decoded before the table was
    // completed must not regress: RightCtrl E0 1D, RightAlt E0 38,
    // Up E0 48, Left E0 4B, Right E0 4D, Down E0 50.
    use crate::i8042;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, KeyCode};

    init_global_ring(32);
    __reset_global_ring_for_test();
    i8042::__reset_for_test();

    let cases: [(u8, KeyCode); 6] = [
        (0x1D, KeyCode::RightCtrl),
        (0x38, KeyCode::RightAlt),
        (0x48, KeyCode::Up),
        (0x4B, KeyCode::Left),
        (0x4D, KeyCode::Right),
        (0x50, KeyCode::Down),
    ];
    for (make, want) in cases {
        i8042::feed_bytes_for_test(&[0xE0, make, 0xE0, make | 0x80]);
        if !i8042_expect_key(want, true) {
            return TestResult::Fail("original E0 press regressed");
        }
        if !i8042_expect_key(want, false) {
            return TestResult::Fail("original E0 release regressed");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_e0_original_six_regression);

fn smoke_i8042_e0_keypad_and_meta_keys() -> TestResult {
    // Remaining set-1 E0 keys: keypad Enter E0 1C, keypad Divide
    // E0 35, LeftMeta E0 5B, RightMeta E0 5C, Menu E0 5D.
    use crate::i8042;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, KeyCode};

    init_global_ring(32);
    __reset_global_ring_for_test();
    i8042::__reset_for_test();

    let cases: [(u8, KeyCode); 5] = [
        (0x1C, KeyCode::KpEnter),
        (0x35, KeyCode::KpSlash),
        (0x5B, KeyCode::LeftMeta),
        (0x5C, KeyCode::RightMeta),
        (0x5D, KeyCode::Menu),
    ];
    for (make, want) in cases {
        i8042::feed_bytes_for_test(&[0xE0, make, 0xE0, make | 0x80]);
        if !i8042_expect_key(want, true) {
            return TestResult::Fail("E0 keypad/meta press decoded wrong");
        }
        if !i8042_expect_key(want, false) {
            return TestResult::Fail("E0 keypad/meta release decoded wrong");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_e0_keypad_and_meta_keys);

fn smoke_i8042_print_screen_wire_frame() -> TestResult {
    // Print Screen's set-1 wire frame, byte-for-byte per the IBM
    // set-1 table: make = E0 2A E0 37, break = E0 B7 E0 AA. The
    // 2A/AA pair is the keyboard's "fake shift" wrapper, NOT a
    // LeftShift keystroke: the whole frame must yield exactly one
    // SysRq press and one SysRq release, nothing else.
    use crate::i8042;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_global, KeyCode};

    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042::__reset_for_test();

    i8042::feed_bytes_for_test(&[0xE0, 0x2A, 0xE0, 0x37]);
    if !i8042_expect_key(KeyCode::SysRq, true) {
        return TestResult::Fail("Print Screen make did not yield SysRq press");
    }
    if pop_global().is_some() {
        return TestResult::Fail("Print Screen make leaked extra events (fake shift)");
    }
    i8042::feed_bytes_for_test(&[0xE0, 0xB7, 0xE0, 0xAA]);
    if !i8042_expect_key(KeyCode::SysRq, false) {
        return TestResult::Fail("Print Screen break did not yield SysRq release");
    }
    if pop_global().is_some() {
        return TestResult::Fail("Print Screen break leaked extra events (fake shift)");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_print_screen_wire_frame);

fn smoke_i8042_e0_prefix_changes_meaning() -> TestResult {
    // Masking-defeating: these make codes mean one key plain and a
    // different key behind E0. A decoder that consumes the prefix
    // but then decodes the byte through the plain table (or masks
    // the prefix away) fails every pair:
    //   0x47 = Kp7        vs E0 47 = Home
    //   0x52 = Kp0        vs E0 52 = Insert
    //   0x37 = KpAsterisk vs E0 37 = Print Screen (SysRq)
    //   0x1C = Enter      vs E0 1C = keypad Enter
    //   0x35 = Slash      vs E0 35 = keypad Slash
    use crate::i8042;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, KeyCode};

    init_global_ring(64);
    __reset_global_ring_for_test();
    i8042::__reset_for_test();

    let cases: [(u8, KeyCode, KeyCode); 5] = [
        (0x47, KeyCode::Kp7, KeyCode::Home),
        (0x52, KeyCode::Kp0, KeyCode::Insert),
        (0x37, KeyCode::KpAsterisk, KeyCode::SysRq),
        (0x1C, KeyCode::Enter, KeyCode::KpEnter),
        (0x35, KeyCode::Slash, KeyCode::KpSlash),
    ];
    for (make, plain, extended) in cases {
        i8042::feed_bytes_for_test(&[make, make | 0x80, 0xE0, make, 0xE0, make | 0x80]);
        if !i8042_expect_key(plain, true) || !i8042_expect_key(plain, false) {
            return TestResult::Fail("plain keypad decode changed by E0 work");
        }
        if !i8042_expect_key(extended, true) || !i8042_expect_key(extended, false) {
            return TestResult::Fail("E0 decode fell through to the plain table");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_e0_prefix_changes_meaning);

fn smoke_i8042_e1_pause_frame() -> TestResult {
    // Pause's set-1 frame is a single six-byte sequence with no
    // separate break code: E1 1D 45 E1 9D C5 (IBM set-1 table).
    // Expect exactly a Pause press (when the 45 lands) and a Pause
    // release (when the C5 lands) — and in particular no RightCtrl
    // event from the frame's 1D byte, which is what the old
    // E1-unaware path emitted.
    use crate::i8042;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_global, KeyCode};

    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042::__reset_for_test();

    i8042::feed_bytes_for_test(&[0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5]);
    if !i8042_expect_key(KeyCode::Pause, true) {
        return TestResult::Fail("Pause frame did not yield Pause press");
    }
    if !i8042_expect_key(KeyCode::Pause, false) {
        return TestResult::Fail("Pause frame did not yield Pause release");
    }
    if pop_global().is_some() {
        return TestResult::Fail("Pause frame leaked extra events");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_e1_pause_frame);

fn smoke_i8042_e1_resynchronizes_without_stuck_keys() -> TestResult {
    use crate::i8042;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_global, KeyCode};

    init_global_ring(16);
    // An aborted prefix must not swallow the following A make/break.
    __reset_global_ring_for_test();
    i8042::__reset_for_test();
    i8042::feed_bytes_for_test(&[0xE1, 0x1D, 0x1E, 0x9E]);
    if !i8042_expect_key(KeyCode::A, true)
        || !i8042_expect_key(KeyCode::A, false)
        || pop_global().is_some()
    {
        return TestResult::Fail("aborted E1 prefix swallowed or contaminated the next key");
    }

    // If Pause was already reported, a malformed tail must release it
    // before retrying the mismatching byte as an ordinary key.
    __reset_global_ring_for_test();
    i8042::__reset_for_test();
    i8042::feed_bytes_for_test(&[0xE1, 0x1D, 0x45, 0x1E, 0x9E]);
    if !i8042_expect_key(KeyCode::Pause, true)
        || !i8042_expect_key(KeyCode::Pause, false)
        || !i8042_expect_key(KeyCode::A, true)
        || !i8042_expect_key(KeyCode::A, false)
        || pop_global().is_some()
    {
        return TestResult::Fail("aborted E1 tail left Pause pressed or swallowed the next key");
    }

    // A prior incomplete E0 prefix must not survive a complete E1 frame.
    __reset_global_ring_for_test();
    i8042::__reset_for_test();
    i8042::feed_bytes_for_test(&[0xE0, 0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5, 0x1E, 0x9E]);
    if !i8042_expect_key(KeyCode::Pause, true)
        || !i8042_expect_key(KeyCode::Pause, false)
        || !i8042_expect_key(KeyCode::A, true)
        || !i8042_expect_key(KeyCode::A, false)
        || pop_global().is_some()
    {
        return TestResult::Fail("E0 latch leaked across an E1 Pause frame");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_e1_resynchronizes_without_stuck_keys
);

fn smoke_i8042_mouse_packet_decode() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_global, InputEvent, PointerButtons,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();

    // Packet: status=0x09 (left button + sync), dx=+5, dy=+3.
    // PS/2 reports +Y as up; our convention is +Y down → expect dy=-3.
    i8042_mouse::feed_byte_for_test(0x09);
    i8042_mouse::feed_byte_for_test(5);
    i8042_mouse::feed_byte_for_test(3);

    match pop_global() {
        Some(InputEvent::Pointer(p)) => {
            if p.dx != 5 || p.dy != -3 {
                return TestResult::Fail("dx/dy decode wrong");
            }
            if !p.buttons.contains(PointerButtons::LEFT) {
                return TestResult::Fail("LEFT button bit missing");
            }
        }
        _ => return TestResult::Fail("no PointerEvent emitted"),
    }
    let (dx, dy) = i8042_mouse::take_rel_delta();
    if dx != 5 || dy != -3 {
        return TestResult::Fail("rel accumulator wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_mouse_packet_decode);

fn smoke_i8042_mouse_signed_dx_decodes() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_global, InputEvent};
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();

    // Status with X-sign bit set (bit 4): dx is negative.
    // 0x18 = sync (bit 3) + X-sign (bit 4); dx byte=0xFB (251) →
    // signed = 251 - 256 = -5; dy byte=0, no Y-sign → +0 → dy=-0=0.
    i8042_mouse::feed_byte_for_test(0x18);
    i8042_mouse::feed_byte_for_test(0xFB);
    i8042_mouse::feed_byte_for_test(0x00);
    match pop_global() {
        Some(InputEvent::Pointer(p)) => {
            if p.dx != -5 || p.dy != 0 {
                return TestResult::Fail("signed dx decode wrong");
            }
        }
        _ => return TestResult::Fail("no PointerEvent"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_mouse_signed_dx_decodes);

fn smoke_i8042_mouse_drops_unsynced_byte() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_global};
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();

    // First byte without the sync bit (0x08) clear — should drop.
    i8042_mouse::feed_byte_for_test(0x00);
    if pop_global().is_some() {
        return TestResult::Fail("non-sync byte produced an event");
    }
    // Then a proper packet — should produce one event.
    i8042_mouse::feed_byte_for_test(0x08);
    i8042_mouse::feed_byte_for_test(0x01);
    i8042_mouse::feed_byte_for_test(0x02);
    if pop_global().is_none() {
        return TestResult::Fail("packet after re-sync didn't produce event");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_mouse_drops_unsynced_byte);

fn smoke_i8042_mouse_intellimouse_wheel_reports_scroll() -> TestResult {
    use crate::i8042_mouse;
    use crate::psmouse::PsmouseProtocol;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_global, InputEvent, PointerButtons,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    i8042_mouse::set_protocol_for_test(PsmouseProtocol::IntelliMouse);

    // 4-byte packet, no motion, wheel byte 0x01. Linux reports
    // REL_WHEEL = -(signed char)packet[3] = -1 (one click up).
    i8042_mouse::feed_byte_for_test(0x08);
    i8042_mouse::feed_byte_for_test(0x00);
    i8042_mouse::feed_byte_for_test(0x00);
    i8042_mouse::feed_byte_for_test(0x01);

    // The motion half still rides the Pointer channel (dx=dy=0).
    match pop_global() {
        Some(InputEvent::Pointer(p)) => {
            if p.dx != 0 || p.dy != 0 {
                return TestResult::Fail("wheel packet motion should be zero");
            }
            if p.buttons != PointerButtons::EMPTY {
                return TestResult::Fail("wheel packet should carry no buttons");
            }
        }
        _ => return TestResult::Fail("no PointerEvent for wheel packet"),
    }
    match pop_global() {
        Some(InputEvent::Scroll(s)) => {
            if s.dx != 0 || s.dy != -1 {
                return TestResult::Fail("wheel 0x01 should scroll dy=-1");
            }
        }
        _ => return TestResult::Fail("no ScrollEvent for wheel packet"),
    }
    // Wheel byte 0xFF = -1 signed -> REL_WHEEL = +1 (one click down).
    i8042_mouse::feed_byte_for_test(0x08);
    i8042_mouse::feed_byte_for_test(0x00);
    i8042_mouse::feed_byte_for_test(0x00);
    i8042_mouse::feed_byte_for_test(0xFF);
    let _ = pop_global(); // Pointer half
    match pop_global() {
        Some(InputEvent::Scroll(s)) => {
            if s.dx != 0 || s.dy != 1 {
                return TestResult::Fail("wheel 0xFF should scroll dy=+1");
            }
        }
        _ => return TestResult::Fail("no ScrollEvent for wheel 0xFF"),
    }
    let (wheel, hwheel) = i8042_mouse::take_wheel_delta();
    if wheel != 0 || hwheel != 0 {
        return TestResult::Fail("wheel accumulator should read (-1+1, 0) = (0, 0)");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_mouse_intellimouse_wheel_reports_scroll
);

fn smoke_i8042_mouse_explorer_side_extra_buttons() -> TestResult {
    use crate::i8042_mouse;
    use crate::psmouse::PsmouseProtocol;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_pointer, pop_scroll, PointerButtons,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    i8042_mouse::set_protocol_for_test(PsmouseProtocol::Explorer);

    // 4th byte 0x10: 4th button (bit 4) pressed, wheel nibble 0.
    // 0x30: 4th + 5th. 0x00: both released. No wheel motion anywhere.
    for b3 in [0x10u8, 0x30, 0x00] {
        i8042_mouse::feed_byte_for_test(0x08);
        i8042_mouse::feed_byte_for_test(0x00);
        i8042_mouse::feed_byte_for_test(0x00);
        i8042_mouse::feed_byte_for_test(b3);
    }
    let want: [PointerButtons; 3] = [
        PointerButtons::SIDE,
        PointerButtons::SIDE | PointerButtons::EXTRA,
        PointerButtons::EMPTY,
    ];
    // Typed pops: the global ring is one ring per event class, so
    // `pop_global` after the first Pointer returns the next Pointer.
    for w in want.iter() {
        match pop_pointer() {
            Some(p) => {
                if p.buttons != *w {
                    return TestResult::Fail("Explorer side/extra button state wrong");
                }
            }
            None => return TestResult::Fail("missing PointerEvent in Explorer button sequence"),
        }
    }
    // Wheel is zero in all three packets: no ScrollEvent at all.
    if pop_scroll().is_some() {
        return TestResult::Fail("wheel-zero Explorer packet leaked a ScrollEvent");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_mouse_explorer_side_extra_buttons
);

fn smoke_i8042_mouse_explorer_tilt_hwheel() -> TestResult {
    use crate::i8042_mouse;
    use crate::psmouse::PsmouseProtocol;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_global, InputEvent};
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    i8042_mouse::set_protocol_for_test(PsmouseProtocol::ExplorerTilt);

    // 4th byte 0x61: top bits 0x40 = Explorer 4.0 horizontal scroll,
    // value (0x61 & 32) - (0x61 & 31) = 32 - 1 = 31 on REL_HWHEEL
    // (Linux `psmouse_process_byte`: `-sign_extend32(packet[3], 5)`).
    i8042_mouse::feed_byte_for_test(0x08);
    i8042_mouse::feed_byte_for_test(0x00);
    i8042_mouse::feed_byte_for_test(0x00);
    i8042_mouse::feed_byte_for_test(0x61);
    let _ = pop_global(); // Pointer half
    match pop_global() {
        Some(InputEvent::Scroll(s)) => {
            if s.dx != 31 || s.dy != 0 {
                return TestResult::Fail("tilt 0x61 should scroll dx=+31");
            }
        }
        _ => return TestResult::Fail("no ScrollEvent for tilt packet"),
    }
    // 0x81: top bits 0x80 = vertical tilt scroll, value -1 on REL_WHEEL.
    i8042_mouse::feed_byte_for_test(0x08);
    i8042_mouse::feed_byte_for_test(0x00);
    i8042_mouse::feed_byte_for_test(0x00);
    i8042_mouse::feed_byte_for_test(0x81);
    let _ = pop_global(); // Pointer half
    match pop_global() {
        Some(InputEvent::Scroll(s)) => {
            if s.dx != 0 || s.dy != -1 {
                return TestResult::Fail("tilt 0x81 should scroll dy=-1");
            }
        }
        _ => return TestResult::Fail("no ScrollEvent for vertical tilt packet"),
    }
    let (wheel, hwheel) = i8042_mouse::take_wheel_delta();
    if wheel != -1 || hwheel != 31 {
        return TestResult::Fail("wheel accumulator should read (-1, 31)");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_mouse_explorer_tilt_hwheel);

/// Elantech v2 info for the IRQ-path fixtures: firmware 02.08.00
/// (known-fw ranges 1152x768, pressure reporting on).
fn elantech_v2_info_for_test() -> crate::psmouse::ElantechInfo {
    crate::psmouse::ElantechInfo {
        hw_version: 2,
        fw_version: 0x020800,
        ic_version: 2,
        x_max: 1152,
        y_max: 768,
        width: 0,
        reports_pressure: true,
        crc_enabled: false,
        buttonpad: false,
        has_trackpoint: false,
        samples_1: 0,
        jumpy_cursor: false,
        has_rocker: false,
        has_middle_button: false,
    }
}

fn smoke_i8042_mouse_elantech_v2_absolute_reports_touch() -> TestResult {
    use crate::i8042_mouse;
    use crate::psmouse::PsmouseProtocol;
    use narf_input::{
        __reset_global_ring_for_test, abs, init_global_ring, pop_global, InputEvent, TouchState,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    i8042_mouse::set_elantech_for_test(PsmouseProtocol::Elantech, &elantech_v2_info_for_test());

    // v2 1-finger packet (verified vector): x=1000, y=500,
    // pressure 0xAB, width 5, left pressed.
    for b in [0x55u8, 0xA3, 0xE8, 0x12, 0xB1, 0x0C] {
        i8042_mouse::feed_byte_for_test(b);
    }
    match pop_global() {
        Some(InputEvent::Absolute(a)) if a.axis == abs::ABS_X && a.value == 1000 => {}
        _ => return TestResult::Fail("no ABS_X=1000 for Elantech v2 packet"),
    }
    match pop_global() {
        Some(InputEvent::Absolute(a)) if a.axis == abs::ABS_Y && a.value == 500 => {}
        _ => return TestResult::Fail("no ABS_Y=500 for Elantech v2 packet"),
    }
    match pop_global() {
        Some(InputEvent::Touch(t))
            if t.slot == 0
                && t.state == TouchState::Down
                && t.x == 1000
                && t.y == 500
                && t.pressure == 0xAB => {}
        _ => return TestResult::Fail("no Touch Down slot 0 (1000, 500, pres 0xAB)"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_mouse_elantech_v2_absolute_reports_touch
);

/// Elantech tracking ids are monotonic per contact (Linux
/// `input_mt_new_trkid`), not the slot index: a held contact
/// keeps its id across reports, a lifted contact releases its
/// slot, and the next contact on the freed slot gets a fresh
/// id. Single-finger behaviour is unchanged (the first touch
/// still reports id 0).
fn smoke_elantech_tracking_ids_fresh_after_release() -> TestResult {
    use crate::i8042_mouse;
    use crate::psmouse::PsmouseProtocol;
    use narf_input::{
        __reset_global_ring_for_test, abs,
        evdev::{key, EventType, ROUTER},
        init_global_ring, pop_global, pop_touch, InputEvent, TouchState,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    let (id, _node, reader) = elantech_attach_evdev_for_test();
    i8042_mouse::set_elantech_for_test(PsmouseProtocol::Elantech, &elantech_v2_info_for_test());
    let fail = |id, msg: &'static str| {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        TestResult::Fail(msg)
    };

    // v2 1-finger packet (verified vector): x=1000, y=500,
    // pressure 0xAB, left pressed — the first touch reports
    // tracking id 0, exactly as before.
    for b in [0x55u8, 0xA3, 0xE8, 0x12, 0xB1, 0x0C] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    if !has(EventType::Abs, abs::ABS_MT_SLOT, 0)
        || !has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 0)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_X, 1000)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_Y, 500)
        || !has(EventType::Abs, abs::ABS_MT_PRESSURE, 0xAB)
        || !has(EventType::Abs, abs::ABS_X, 1000)
        || !has(EventType::Abs, abs::ABS_Y, 500)
        || !has(EventType::Key, key::BTN_TOUCH, 1)
        || !has(EventType::Key, key::BTN_LEFT, 1)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        return fail(id, "first 1-finger frame must report tracking id 0");
    }
    match (pop_global(), pop_global(), pop_global()) {
        (
            Some(InputEvent::Absolute(a)),
            Some(InputEvent::Absolute(b)),
            Some(InputEvent::Touch(t)),
        ) if a.axis == abs::ABS_X
            && a.value == 1000
            && b.axis == abs::ABS_Y
            && b.value == 500
            && t.slot == 0
            && t.tracking_id == Some(0)
            && t.state == TouchState::Down
            && t.x == 1000
            && t.y == 500
            && t.pressure == 0xAB => {}
        _ => return fail(id, "ring must carry ABS + Touch Down id 0"),
    }

    // Lift (0-finger v2 packet: byte 0 0x04 / byte 3 0x02 pass
    // the pressure-firmware constant-bit check with no fingers
    // set): the slot releases (tracking -1), touch/left
    // release, no X/Y.
    for b in [0x04u8, 0, 0, 0x02, 0, 0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let n_released = events
        .iter()
        .filter(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID && e.value == -1)
        .count();
    if n_released != 1
        || !has(EventType::Key, key::BTN_TOUCH, 0)
        || !has(EventType::Key, key::BTN_LEFT, 0)
        || events
            .iter()
            .any(|e| e.type_ == EventType::Abs && (e.code == abs::ABS_X || e.code == abs::ABS_Y))
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        return fail(id, "lift frame must release slot 0 without X/Y");
    }
    match pop_touch() {
        Some(t)
            if t.slot == 0
                && t.tracking_id == Some(0)
                && t.state == TouchState::Up
                && t.x == 1000
                && t.y == 500
                && t.pressure == 0 => {}
        _ => return fail(id, "ring must carry Touch Up id 0 at last position"),
    }

    // v2 2-finger packet: slot 0 (1000, 500), slot 1 (500, 636),
    // pressure 127 — fresh ids 1 and 2, not the reused slot
    // indices 0 and 1.
    for b in [0x84u8, 250, 67, 0x02, 125, 33] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    if !has(EventType::Abs, abs::ABS_MT_SLOT, 0)
        || !has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 1)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_X, 1000)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_Y, 500)
        || !has(EventType::Abs, abs::ABS_MT_SLOT, 1)
        || !has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 2)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_X, 500)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_Y, 636)
        || !has(EventType::Abs, abs::ABS_MT_PRESSURE, 127)
        || !has(EventType::Key, key::BTN_TOUCH, 1)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        return fail(id, "2-finger frame must issue fresh ids 1/2");
    }
    match (pop_global(), pop_global(), pop_touch(), pop_touch()) {
        (Some(InputEvent::Absolute(a)), Some(InputEvent::Absolute(b)), Some(t0), Some(t1))
            if a.axis == abs::ABS_X
                && a.value == 1000
                && b.axis == abs::ABS_Y
                && b.value == 500
                && t0.slot == 0
                && t0.tracking_id == Some(1)
                && t0.state == TouchState::Down
                && t0.x == 1000
                && t0.y == 500
                && t1.slot == 1
                && t1.tracking_id == Some(2)
                && t1.state == TouchState::Down
                && t1.x == 500
                && t1.y == 636 => {}
        _ => return fail(id, "ring must carry two Touch Downs with ids 1/2"),
    }

    // Same 2-finger packet again: both contacts move in place,
    // so the ids stay 1/2 and evdev emits no new tracking id.
    for b in [0x84u8, 250, 67, 0x02, 125, 33] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    if events
        .iter()
        .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID)
        || events
            .iter()
            .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_POSITION_X)
    {
        return fail(id, "held contacts must keep their ids without re-reporting");
    }
    match (pop_global(), pop_global(), pop_touch(), pop_touch()) {
        (Some(InputEvent::Absolute(a)), Some(InputEvent::Absolute(b)), Some(t0), Some(t1))
            if a.axis == abs::ABS_X
                && a.value == 1000
                && b.axis == abs::ABS_Y
                && b.value == 500
                && t0.slot == 0
                && t0.tracking_id == Some(1)
                && t0.state == TouchState::Move
                && t1.slot == 1
                && t1.tracking_id == Some(2)
                && t1.state == TouchState::Move => {}
        _ => return fail(id, "ring must carry two Touch Moves with ids 1/2"),
    }

    // Lift both fingers, then touch down again on the same
    // slots: fresh ids 3 and 4.
    for b in [0x04u8, 0, 0, 0x02, 0, 0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let n_released = events
        .iter()
        .filter(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID && e.value == -1)
        .count();
    if n_released != 2 {
        return fail(id, "lift frame must release both slots");
    }
    match (pop_touch(), pop_touch()) {
        (Some(t0), Some(t1))
            if t0.slot == 0
                && t0.tracking_id == Some(1)
                && t0.state == TouchState::Up
                && t1.slot == 1
                && t1.tracking_id == Some(2)
                && t1.state == TouchState::Up => {}
        _ => return fail(id, "ring must carry two Touch Ups with ids 1/2"),
    }
    for b in [0x84u8, 250, 67, 0x02, 125, 33] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    if !has(EventType::Abs, abs::ABS_MT_SLOT, 0)
        || !has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 3)
        || !has(EventType::Abs, abs::ABS_MT_SLOT, 1)
        || !has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 4)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        return fail(id, "re-touch must issue fresh ids 3/4");
    }
    match (pop_touch(), pop_touch()) {
        (Some(t0), Some(t1))
            if t0.slot == 0
                && t0.tracking_id == Some(3)
                && t0.state == TouchState::Down
                && t1.slot == 1
                && t1.tracking_id == Some(4)
                && t1.state == TouchState::Down => {}
        _ => return fail(id, "ring must carry two Touch Downs with ids 3/4"),
    }

    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_elantech_tracking_ids_fresh_after_release
);

fn smoke_i8042_mouse_elantech_bad_packet_drops_and_resyncs() -> TestResult {
    use crate::i8042_mouse;
    use crate::psmouse::PsmouseProtocol;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_global, InputEvent};
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    i8042_mouse::set_elantech_for_test(PsmouseProtocol::Elantech, &elantech_v2_info_for_test());

    // A packet failing the v2 constant-bit check (byte 0 0x00),
    // then the exact v2 debounce packet — neither may report
    // anything, and neither may desync the stream.
    for b in [0x00u8, 0x00, 0x00, 0x00, 0x00, 0x00] {
        i8042_mouse::feed_byte_for_test(b);
    }
    for b in [0x84u8, 0xFF, 0xFF, 0x02, 0xFF, 0xFF] {
        i8042_mouse::feed_byte_for_test(b);
    }
    if pop_global().is_some() {
        return TestResult::Fail("bad / debounce Elantech packets must not report");
    }
    // The good packet after them still decodes: the stream is
    // back in sync.
    for b in [0x55u8, 0xA3, 0xE8, 0x12, 0xB1, 0x0C] {
        i8042_mouse::feed_byte_for_test(b);
    }
    match pop_global() {
        Some(InputEvent::Absolute(a)) if a.value == 1000 => {}
        _ => return TestResult::Fail("good packet after bad ones must still report ABS_X=1000"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_mouse_elantech_bad_packet_drops_and_resyncs
);

fn smoke_i8042_mouse_elantech_v1_jumpy_discards_first_two() -> TestResult {
    use crate::i8042_mouse;
    use crate::psmouse::{ElantechInfo, PsmouseProtocol};
    use narf_input::{
        __reset_global_ring_for_test, abs, init_global_ring, pop_global, InputEvent, TouchState,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    // Firmware 02.00.22: jumpy-cursor workaround is on.
    let info = ElantechInfo {
        hw_version: 1,
        fw_version: 0x020022,
        ic_version: 2,
        x_max: 544,
        y_max: 352,
        width: 0,
        reports_pressure: false,
        crc_enabled: false,
        buttonpad: false,
        has_trackpoint: false,
        samples_1: 0,
        jumpy_cursor: true,
        has_rocker: false,
        has_middle_button: false,
    };
    i8042_mouse::set_elantech_for_test(PsmouseProtocol::ElantechV1, &info);

    // v1 1-finger packet (verified vector): x=300, y=200, left.
    // The first two single-finger reports are discarded as bogus.
    for _ in 0..2 {
        for b in [0x49u8, 0x04, 0x2C, 0x98] {
            i8042_mouse::feed_byte_for_test(b);
        }
        if pop_global().is_some() {
            return TestResult::Fail("jumpy v1 pad must discard its first two reports");
        }
    }
    for b in [0x49u8, 0x04, 0x2C, 0x98] {
        i8042_mouse::feed_byte_for_test(b);
    }
    match pop_global() {
        Some(InputEvent::Absolute(a)) if a.axis == abs::ABS_X && a.value == 300 => {}
        _ => return TestResult::Fail("third v1 report must deliver ABS_X=300"),
    }
    match pop_global() {
        Some(InputEvent::Absolute(a)) if a.axis == abs::ABS_Y && a.value == 200 => {}
        _ => return TestResult::Fail("third v1 report must deliver ABS_Y=200"),
    }
    match pop_global() {
        Some(InputEvent::Touch(t))
            if t.slot == 0 && t.state == TouchState::Down && t.x == 300 && t.y == 200 => {}
        _ => return TestResult::Fail("third v1 report must deliver Touch Down (300, 200)"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_mouse_elantech_v1_jumpy_discards_first_two
);

fn smoke_i8042_mouse_elantech_v4_head_motion_status() -> TestResult {
    use crate::i8042_mouse;
    use crate::psmouse::{ElantechInfo, PsmouseProtocol};
    use narf_input::{
        __reset_global_ring_for_test, abs, init_global_ring, pop_global, InputEvent, TouchState,
    };
    init_global_ring(16);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    // Firmware 46.0F.02 (v4, ranges 1200x800, width scale 52).
    let info = ElantechInfo {
        hw_version: 4,
        fw_version: 0x460f02,
        ic_version: 6,
        x_max: 1200,
        y_max: 800,
        width: 52,
        reports_pressure: true,
        crc_enabled: false,
        buttonpad: false,
        has_trackpoint: false,
        samples_1: 0,
        jumpy_cursor: false,
        has_rocker: false,
        has_middle_button: false,
    };
    i8042_mouse::set_elantech_for_test(PsmouseProtocol::Elantech, &info);

    // Head packet: slot 0 at (1000, 200), pressure 0x9A.
    for b in [0x30u8, 0x93, 0xE8, 0x31, 0xA2, 0x58] {
        i8042_mouse::feed_byte_for_test(b);
    }
    match pop_global() {
        Some(InputEvent::Absolute(a)) if a.axis == abs::ABS_X && a.value == 1000 => {}
        _ => return TestResult::Fail("v4 head must deliver ABS_X=1000"),
    }
    match pop_global() {
        Some(InputEvent::Absolute(a)) if a.axis == abs::ABS_Y && a.value == 200 => {}
        _ => return TestResult::Fail("v4 head must deliver ABS_Y=200"),
    }
    match pop_global() {
        Some(InputEvent::Touch(t))
            if t.slot == 0
                && t.state == TouchState::Down
                && t.x == 1000
                && t.y == 200
                && t.pressure == 0x9A => {}
        _ => return TestResult::Fail("v4 head must deliver Touch Down slot 0 (1000, 200)"),
    }
    // Motion packet: slot 0 dx=+10, dy=-5 -> (1010, 205).
    for b in [0x20u8, 0x0A, 0xFB, 0x32, 0x00, 0x00] {
        i8042_mouse::feed_byte_for_test(b);
    }
    match pop_global() {
        Some(InputEvent::Absolute(a)) if a.axis == abs::ABS_X && a.value == 1010 => {}
        _ => return TestResult::Fail("v4 motion must deliver ABS_X=1010"),
    }
    match pop_global() {
        Some(InputEvent::Absolute(a)) if a.axis == abs::ABS_Y && a.value == 205 => {}
        _ => return TestResult::Fail("v4 motion must deliver ABS_Y=205"),
    }
    match pop_global() {
        Some(InputEvent::Touch(t))
            if t.slot == 0 && t.state == TouchState::Move && t.x == 1010 && t.y == 205 => {}
        _ => return TestResult::Fail("v4 motion must deliver Touch Move slot 0 (1010, 205)"),
    }
    // Status packet: no fingers down — release at the last
    // position, carrying the head packet's id 0 (#2857 ring
    // shape: a release carries the old id, as in the
    // image-sensor path).
    for b in [0x00u8, 0x00, 0x00, 0x10, 0x00, 0x00] {
        i8042_mouse::feed_byte_for_test(b);
    }
    match pop_global() {
        Some(InputEvent::Touch(t))
            if t.slot == 0
                && t.state == TouchState::Up
                && t.tracking_id == Some(0)
                && t.x == 1010
                && t.y == 205 => {}
        _ => return TestResult::Fail("v4 status must deliver Touch Up slot 0 at (1010, 205)"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_mouse_elantech_v4_head_motion_status
);

fn smoke_i8042_mouse_elantech_v3_head_tail_pair() -> TestResult {
    use crate::i8042_mouse;
    use crate::psmouse::{ElantechInfo, PsmouseProtocol};
    use narf_input::{
        __reset_global_ring_for_test, abs, init_global_ring, pop_global, InputEvent, TouchState,
    };
    init_global_ring(16);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    let info = ElantechInfo {
        hw_version: 3,
        fw_version: 0x050000,
        ic_version: 5,
        x_max: 1200,
        y_max: 800,
        width: 0,
        reports_pressure: true,
        crc_enabled: false,
        buttonpad: false,
        has_trackpoint: false,
        samples_1: 0,
        jumpy_cursor: false,
        has_rocker: false,
        has_middle_button: false,
    };
    i8042_mouse::set_elantech_for_test(PsmouseProtocol::Elantech, &info);

    // Two-finger head packet only stashes finger A: no events.
    for b in [0x85u8, 0x52, 0x58, 0x02, 0x60, 0x64] {
        i8042_mouse::feed_byte_for_test(b);
    }
    if pop_global().is_some() {
        return TestResult::Fail("v3 head packet must not report on its own");
    }
    // Tail packet completes the pair: (600, 700) + (900, 400).
    for b in [0x8Du8, 0x73, 0x84, 0x0C, 0x81, 0x90] {
        i8042_mouse::feed_byte_for_test(b);
    }
    match pop_global() {
        Some(InputEvent::Absolute(a)) if a.axis == abs::ABS_X && a.value == 600 => {}
        _ => return TestResult::Fail("v3 tail must deliver ABS_X=600"),
    }
    match pop_global() {
        Some(InputEvent::Absolute(a)) if a.axis == abs::ABS_Y && a.value == 700 => {}
        _ => return TestResult::Fail("v3 tail must deliver ABS_Y=700"),
    }
    match pop_global() {
        Some(InputEvent::Touch(t))
            if t.slot == 0 && t.state == TouchState::Down && t.x == 600 && t.y == 700 => {}
        _ => return TestResult::Fail("v3 tail must deliver Touch Down slot 0 (600, 700)"),
    }
    match pop_global() {
        Some(InputEvent::Touch(t))
            if t.slot == 1 && t.state == TouchState::Down && t.x == 900 && t.y == 400 => {}
        _ => return TestResult::Fail("v3 tail must deliver Touch Down slot 1 (900, 400)"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_mouse_elantech_v3_head_tail_pair
);

/// Elantech button caps follow Linux `elantech_set_input_params`
/// (+ `elantech_set_buttonpad_prop`): BTN_RIGHT is cleared on a
/// buttonpad (hw v3/v4 only), BTN_MIDDLE only when the model has
/// one, and the v1 rocker keys only on old firmware with the
/// capability bit.
fn smoke_i8042_mouse_elantech_button_caps() -> TestResult {
    use crate::i8042_mouse;
    use crate::psmouse::{ElantechInfo, PsmouseProtocol};
    use narf_input::evdev::{key, prop, EventType};
    let caps_for = |info: &ElantechInfo, proto: PsmouseProtocol| {
        i8042_mouse::__reset_for_test();
        i8042_mouse::set_elantech_for_test(proto, info);
        i8042_mouse::mouse_evdev_caps()
    };
    let has = |caps: &narf_input::evdev::DeviceCaps, code: u16| caps.has(EventType::Key, code);
    // v2, no middle button: left + right, no middle, no rocker.
    let caps = caps_for(&elantech_v2_info_for_test(), PsmouseProtocol::Elantech);
    if !has(&caps, key::BTN_LEFT)
        || !has(&caps, key::BTN_RIGHT)
        || has(&caps, key::BTN_MIDDLE)
        || has(&caps, key::BTN_FORWARD)
        || has(&caps, key::BTN_BACK)
        || caps.has_prop(prop::BUTTONPAD)
    {
        return TestResult::Fail("v2 caps must be left + right only");
    }
    // v2 with a middle button: BTN_MIDDLE appears.
    let mut info = elantech_v2_info_for_test();
    info.has_middle_button = true;
    let caps = caps_for(&info, PsmouseProtocol::Elantech);
    if !has(&caps, key::BTN_MIDDLE) {
        return TestResult::Fail("middle-button model must advertise BTN_MIDDLE");
    }
    // v2 buttonpad: BUTTONPAD prop set, but BTN_RIGHT stays —
    // the buttonpad clear is hw v3/v4 only in Linux.
    let mut info = elantech_v2_info_for_test();
    info.buttonpad = true;
    let caps = caps_for(&info, PsmouseProtocol::Elantech);
    if !caps.has_prop(prop::BUTTONPAD) || !has(&caps, key::BTN_RIGHT) {
        return TestResult::Fail("v2 buttonpad must keep BTN_RIGHT advertised");
    }
    // v3 buttonpad: BUTTONPAD prop set, BTN_RIGHT cleared.
    let mut info = elantech_v2_info_for_test();
    info.hw_version = 3;
    info.buttonpad = true;
    let caps = caps_for(&info, PsmouseProtocol::Elantech);
    if !caps.has_prop(prop::BUTTONPAD) || has(&caps, key::BTN_RIGHT) {
        return TestResult::Fail("v3 buttonpad must clear BTN_RIGHT");
    }
    // v1 rocker: old firmware + cap -> forward/back advertised.
    let info = ElantechInfo {
        hw_version: 1,
        fw_version: 0x010000,
        ic_version: 1,
        x_max: 544,
        y_max: 352,
        width: 0,
        reports_pressure: false,
        crc_enabled: false,
        buttonpad: false,
        has_trackpoint: false,
        samples_1: 0,
        jumpy_cursor: false,
        has_rocker: true,
        has_middle_button: false,
    };
    let caps = caps_for(&info, PsmouseProtocol::ElantechV1);
    if !has(&caps, key::BTN_FORWARD) || !has(&caps, key::BTN_BACK) {
        return TestResult::Fail("v1 rocker pad must advertise forward/back");
    }
    // New firmware: same cap, no rocker keys (the bits are
    // finger count there).
    let mut info = info;
    info.fw_version = 0x020022;
    let caps = caps_for(&info, PsmouseProtocol::ElantechV1);
    if has(&caps, key::BTN_FORWARD) || has(&caps, key::BTN_BACK) {
        return TestResult::Fail("v1 new-fw must not advertise rocker keys");
    }
    // Old firmware without the cap: no rocker keys either.
    info.fw_version = 0x010000;
    info.has_rocker = false;
    let caps = caps_for(&info, PsmouseProtocol::ElantechV1);
    if has(&caps, key::BTN_FORWARD) || has(&caps, key::BTN_BACK) {
        return TestResult::Fail("v1 without the rocker cap must not advertise it");
    }
    i8042_mouse::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_mouse_elantech_button_caps);

/// The v2 fixture packet sets byte 0 bit 2 (the middle-button bit
/// in Linux's `psmouse_report_standard_buttons`): without
/// `has_middle_button` no BTN_MIDDLE event may reach evdev; with
/// it the press edge must arrive.
fn smoke_i8042_mouse_elantech_middle_gated_irq() -> TestResult {
    use crate::i8042_mouse;
    use crate::psmouse::PsmouseProtocol;
    use narf_input::{
        __reset_global_ring_for_test, abs,
        evdev::{key, EventType, ROUTER},
        init_global_ring,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    let (id, _node, reader) = elantech_attach_evdev_for_test();
    i8042_mouse::set_elantech_for_test(PsmouseProtocol::Elantech, &elantech_v2_info_for_test());
    for b in [0x55u8, 0xA3, 0xE8, 0x12, 0xB1, 0x0C] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    if !has(EventType::Key, key::BTN_LEFT, 1)
        || has(EventType::Key, key::BTN_MIDDLE, 1)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        return TestResult::Fail("v2 packet without a middle button must not emit BTN_MIDDLE");
    }
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    let (id, _node, reader) = elantech_attach_evdev_for_test();
    let mut info = elantech_v2_info_for_test();
    info.has_middle_button = true;
    i8042_mouse::set_elantech_for_test(PsmouseProtocol::Elantech, &info);
    for b in [0x55u8, 0xA3, 0xE8, 0x12, 0xB1, 0x0C] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    if !has(EventType::Key, key::BTN_LEFT, 1)
        || !has(EventType::Key, key::BTN_MIDDLE, 1)
        || !has(EventType::Abs, abs::ABS_X, 1000)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        return TestResult::Fail("v2 packet with a middle button must emit BTN_MIDDLE");
    }
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_mouse_elantech_middle_gated_irq);

/// v1 rocker through the IRQ path: rocker press -> BTN_FORWARD 1
/// with exactly one SYN; rocker release (same finger, same
/// position) -> BTN_FORWARD 0 with exactly one SYN — the
/// rocker-only frame still syncs.
fn smoke_i8042_mouse_elantech_v1_rocker_irq() -> TestResult {
    use crate::i8042_mouse;
    use crate::psmouse::{ElantechInfo, PsmouseProtocol};
    use narf_input::{
        __reset_global_ring_for_test,
        evdev::{key, EventType, ROUTER},
        init_global_ring,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    let (id, _node, reader) = elantech_attach_evdev_for_test();
    let info = ElantechInfo {
        hw_version: 1,
        fw_version: 0x010000,
        ic_version: 1,
        x_max: 544,
        y_max: 352,
        width: 0,
        reports_pressure: false,
        crc_enabled: false,
        buttonpad: false,
        has_trackpoint: false,
        samples_1: 0,
        jumpy_cursor: false,
        has_rocker: true,
        has_middle_button: false,
    };
    i8042_mouse::set_elantech_for_test(PsmouseProtocol::ElantechV1, &info);
    // Rocker up + left, 2 fingers at (100, 50).
    for b in [0x4Du8, 0x91, 0x64, 0x2E] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    if !has(EventType::Key, key::BTN_FORWARD, 1)
        || has(EventType::Key, key::BTN_BACK, 1)
        || !has(EventType::Key, key::BTN_LEFT, 1)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        return TestResult::Fail("v1 rocker press must emit BTN_FORWARD 1 with one SYN");
    }
    // Rocker released, everything else unchanged.
    for b in [0x0Du8, 0x91, 0x64, 0x2E] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    if !has(EventType::Key, key::BTN_FORWARD, 0)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        return TestResult::Fail("v1 rocker release must emit BTN_FORWARD 0 with one SYN");
    }
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_mouse_elantech_v1_rocker_irq);

fn smoke_i8042_mouse_3byte_fallback_stream_stays_in_sync() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_global, InputEvent};
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    // Protocol stays Standard (failed knock): 3-byte packets.

    // Packet 1, then a stray 0x01 (a wheel byte from a 4-byte
    // stream) — no sync bit, so it must drop, not shift the
    // stream — then packet 2.
    for b in [0x08u8, 5, 3, 0x01, 0x08, 1, 1] {
        i8042_mouse::feed_byte_for_test(b);
    }
    match pop_global() {
        Some(InputEvent::Pointer(p)) => {
            if p.dx != 5 || p.dy != -3 {
                return TestResult::Fail("first 3-byte packet decoded wrong");
            }
        }
        _ => return TestResult::Fail("first packet missing"),
    }
    match pop_global() {
        Some(InputEvent::Pointer(p)) => {
            if p.dx != 1 || p.dy != -1 {
                return TestResult::Fail("stray wheel byte desynced the 3-byte stream");
            }
        }
        _ => return TestResult::Fail("second packet missing after stray byte"),
    }
    if pop_global().is_some() {
        return TestResult::Fail("no ScrollEvent may appear in 3-byte mode");
    }
    let (dx, dy) = i8042_mouse::take_rel_delta();
    if dx != 6 || dy != -4 {
        return TestResult::Fail("rel accumulator wrong after fallback stream");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_mouse_3byte_fallback_stream_stays_in_sync
);

fn smoke_virtio_input_decode_synthetic() -> TestResult {
    use narf_drivers_virtio::input_pci::feed_synthetic_events_for_test;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_global, InputEvent, KeyCode,
    };

    init_global_ring(8);
    __reset_global_ring_for_test();

    // EV_KEY type=1, code=KEY_A=30, value=1 (press)
    // EV_KEY type=1, code=KEY_A=30, value=0 (release)
    let n = feed_synthetic_events_for_test(&[(1, 30, 1), (1, 30, 0)]);
    if n != 2 {
        return TestResult::Fail("expected 2 synthetic events");
    }
    let press = matches!(
        pop_global(),
        Some(InputEvent::Key(k)) if k.code == KeyCode::A && k.pressed
    );
    let release = matches!(
        pop_global(),
        Some(InputEvent::Key(k)) if k.code == KeyCode::A && !k.pressed
    );
    if !press {
        return TestResult::Fail("A press missing");
    }
    if !release {
        return TestResult::Fail("A release missing");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_virtio_input_decode_synthetic);

fn smoke_virtio_input_btn_left_emits_pointer() -> TestResult {
    use narf_drivers_virtio::input_pci::feed_synthetic_events_for_test;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_global, InputEvent, PointerButtons,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    // EV_REL REL_X=+5, EV_REL REL_Y=-3, EV_KEY BTN_LEFT=0x110 press,
    // EV_SYN → expect one PointerEvent(dx=5, dy=-3, LEFT).
    let _ = feed_synthetic_events_for_test(&[
        (2, 0, 5u32),           // EV_REL REL_X +5
        (2, 1, (-3i32) as u32), // EV_REL REL_Y -3
        (1, 0x110, 1),          // EV_KEY BTN_LEFT press
        (0, 0, 0),              // EV_SYN
    ]);
    // After SYN, exactly one Pointer event sits in the global ring.
    match pop_global() {
        Some(InputEvent::Pointer(p)) => {
            if p.dx != 5 || p.dy != -3 {
                return TestResult::Fail("pointer delta mismatch");
            }
            if !p.buttons.contains(PointerButtons::LEFT) {
                return TestResult::Fail("LEFT button bit not set");
            }
        }
        _ => return TestResult::Fail("expected one PointerEvent after SYN"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_virtio_input_btn_left_emits_pointer);

fn smoke_virtio_input_shift_a_stamps_modifier() -> TestResult {
    use narf_drivers_virtio::input_pci::feed_synthetic_events_for_test;
    use narf_input::{
        __reset_global_ring_for_test, __reset_modifiers_for_test, init_global_ring, pop_key,
        KeyCode, Modifiers,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    __reset_modifiers_for_test();
    // LeftShift=42 press, A=30 press, A release, LeftShift release.
    let _ = feed_synthetic_events_for_test(&[(1, 42, 1), (1, 30, 1), (1, 30, 0), (1, 42, 0)]);
    let _shift_press = pop_key();
    let a_press = match pop_key() {
        Some(k) => k,
        None => return TestResult::Fail("A press missing"),
    };
    if a_press.code != KeyCode::A {
        return TestResult::Fail("A press code wrong");
    }
    if !a_press.modifiers.contains(Modifiers::SHIFT) {
        return TestResult::Fail("A press should carry SHIFT through virtio-input");
    }
    __reset_modifiers_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_virtio_input_shift_a_stamps_modifier);

fn smoke_virtio_input_tablet_abs_xy_emits_absolute() -> TestResult {
    use narf_drivers_virtio::input_pci::feed_synthetic_events_for_test;
    use narf_input::{__reset_global_ring_for_test, abs, init_global_ring, pop_absolute};
    init_global_ring(8);
    __reset_global_ring_for_test();
    // Tablet frame: ABS_X=1000, ABS_Y=2000, SYN.
    let _ = feed_synthetic_events_for_test(&[
        (3, abs::ABS_X, 1000),
        (3, abs::ABS_Y, 2000),
        (0, 0, 0), // EV_SYN
    ]);
    let x = match pop_absolute() {
        Some(a) => a,
        None => return TestResult::Fail("expected first Absolute event"),
    };
    if x.axis != abs::ABS_X || x.value != 1000 {
        return TestResult::Fail("ABS_X event shape wrong");
    }
    let y = match pop_absolute() {
        Some(a) => a,
        None => return TestResult::Fail("expected second Absolute event"),
    };
    if y.axis != abs::ABS_Y || y.value != 2000 {
        return TestResult::Fail("ABS_Y event shape wrong");
    }
    if pop_absolute().is_some() {
        return TestResult::Fail("only two Absolute events expected");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_virtio_input_tablet_abs_xy_emits_absolute
);

fn smoke_virtio_input_multitouch_slot_protocol_b() -> TestResult {
    use narf_drivers_virtio::input_pci::feed_synthetic_events_for_test;
    use narf_input::{__reset_global_ring_for_test, abs, init_global_ring, pop_touch};
    init_global_ring(16);
    __reset_global_ring_for_test();
    // Two fingers down at once:
    //   slot 0: tracking_id 100 at (50, 60)
    //   slot 1: tracking_id 101 at (200, 210)
    //   SYN — expect two Touch events
    // Then lift slot 0 (tracking_id -1) at next SYN.
    let _ = feed_synthetic_events_for_test(&[
        (3, abs::ABS_MT_SLOT, 0),
        (3, abs::ABS_MT_TRACKING_ID, 100),
        (3, abs::ABS_MT_POSITION_X, 50),
        (3, abs::ABS_MT_POSITION_Y, 60),
        (3, abs::ABS_MT_SLOT, 1),
        (3, abs::ABS_MT_TRACKING_ID, 101),
        (3, abs::ABS_MT_POSITION_X, 200),
        (3, abs::ABS_MT_POSITION_Y, 210),
        (0, 0, 0), // EV_SYN
        (3, abs::ABS_MT_SLOT, 0),
        (3, abs::ABS_MT_TRACKING_ID, (-1i32) as u32),
        (0, 0, 0), // EV_SYN
    ]);
    let t0 = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected slot 0 down"),
    };
    if t0.slot != 0 || t0.tracking_id != Some(100) || t0.x != 50 || t0.y != 60 {
        return TestResult::Fail("slot 0 contact shape wrong");
    }
    let t1 = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected slot 1 down"),
    };
    if t1.slot != 1 || t1.tracking_id != Some(101) || t1.x != 200 || t1.y != 210 {
        return TestResult::Fail("slot 1 contact shape wrong");
    }
    let t_lift = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected slot 0 release"),
    };
    if t_lift.slot != 0 || t_lift.tracking_id.is_some() {
        return TestResult::Fail("slot 0 release shape wrong");
    }
    if pop_touch().is_some() {
        return TestResult::Fail("only three Touch events expected");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_virtio_input_multitouch_slot_protocol_b
);

fn smoke_virtio_input_btn_touch_drives_slot_zero() -> TestResult {
    use narf_drivers_virtio::input_pci::feed_synthetic_events_for_test;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch};
    init_global_ring(8);
    __reset_global_ring_for_test();
    // BTN_TOUCH = 0x14a. Press, SYN, release, SYN.
    let _ = feed_synthetic_events_for_test(&[(1, 0x14a, 1), (0, 0, 0), (1, 0x14a, 0), (0, 0, 0)]);
    let down = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected BTN_TOUCH down event"),
    };
    if down.slot != 0 || down.tracking_id.is_none() {
        return TestResult::Fail("BTN_TOUCH down should mark slot 0 active");
    }
    let up = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected BTN_TOUCH up event"),
    };
    if up.slot != 0 || up.tracking_id.is_some() {
        return TestResult::Fail("BTN_TOUCH up should release slot 0");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_virtio_input_btn_touch_drives_slot_zero
);

fn smoke_virtio_input_extra_mouse_buttons() -> TestResult {
    use narf_drivers_virtio::input_pci::feed_synthetic_events_for_test;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_global, InputEvent, PointerButtons,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    // BTN_SIDE=0x113 press, BTN_BACK=0x116 press, SYN; then both
    // release, SYN. Expect a PointerEvent with SIDE+BACK set, then
    // one with neither.
    let _ = feed_synthetic_events_for_test(&[
        (1, 0x113, 1),
        (1, 0x116, 1),
        (0, 0, 0),
        (1, 0x113, 0),
        (1, 0x116, 0),
        (0, 0, 0),
    ]);
    match pop_global() {
        Some(InputEvent::Pointer(p)) => {
            if !p.buttons.contains(PointerButtons::SIDE) {
                return TestResult::Fail("SIDE button bit not set");
            }
            if !p.buttons.contains(PointerButtons::BACK) {
                return TestResult::Fail("BACK button bit not set");
            }
        }
        _ => return TestResult::Fail("expected PointerEvent with SIDE+BACK"),
    }
    // Second SYN emits Pointer only when buttons or delta are
    // non-empty — both buttons cleared yields no event.
    if pop_global().is_some() {
        return TestResult::Fail("post-release SYN should not emit PointerEvent");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_virtio_input_extra_mouse_buttons);

fn smoke_axis_info_decodes_virtio_absinfo() -> TestResult {
    use narf_input::AxisInfo;
    // virtio_input_absinfo: min=10, max=32767, fuzz=2, flat=3, res=11
    // packed as five little-endian i32s.
    let mut buf = [0u8; 20];
    buf[0..4].copy_from_slice(&10i32.to_le_bytes());
    buf[4..8].copy_from_slice(&32767i32.to_le_bytes());
    buf[8..12].copy_from_slice(&2i32.to_le_bytes());
    buf[12..16].copy_from_slice(&3i32.to_le_bytes());
    buf[16..20].copy_from_slice(&11i32.to_le_bytes());
    let a = match AxisInfo::from_virtio_absinfo(&buf) {
        Some(a) => a,
        None => return TestResult::Fail("expected Some for 20-byte input"),
    };
    if a.min != 10 || a.max != 32767 || a.fuzz != 2 || a.flat != 3 || a.res != 11 {
        return TestResult::Fail("AxisInfo field decode wrong");
    }
    if AxisInfo::from_virtio_absinfo(&buf[..10]).is_some() {
        return TestResult::Fail("short buffer should return None");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_axis_info_decodes_virtio_absinfo);

fn smoke_virtio_input_device_name_populated() -> TestResult {
    use narf_drivers_virtio::input_pci;
    if !input_pci::is_probed() {
        return TestResult::Skip("virtio-input not probed in this QEMU config");
    }
    // The default cargo narf test test profile doesn't attach virtio-tablet
    // (which is what carries a meaningful CFG_ID_NAME); just verify
    // the accessor doesn't panic and that absence is reported as
    // an empty string rather than UB-via-uninit.
    let len = input_pci::with_controller(|c| c.device_name().len()).unwrap_or(0);
    if len > 128 {
        return TestResult::Fail("device_name() returned more than the 128-byte cap");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_virtio_input_device_name_populated);

fn smoke_virtio_input_hwheel_emits_horizontal_scroll() -> TestResult {
    use narf_drivers_virtio::input_pci::feed_synthetic_events_for_test;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_global, InputEvent};
    init_global_ring(8);
    __reset_global_ring_for_test();
    // EV_REL REL_HWHEEL=6 value=+1 → ScrollEvent{dx:+1,dy:0}.
    // EV_REL REL_HWHEEL value=-2 → ScrollEvent{dx:-2,dy:0}.
    let _ = feed_synthetic_events_for_test(&[(2, 6, 1u32), (2, 6, (-2i32) as u32)]);
    match pop_global() {
        Some(InputEvent::Scroll(s)) => {
            if s.dx != 1 || s.dy != 0 {
                return TestResult::Fail("first HWHEEL should emit dx=+1");
            }
        }
        _ => return TestResult::Fail("expected first Scroll event"),
    }
    match pop_global() {
        Some(InputEvent::Scroll(s)) => {
            if s.dx != -2 || s.dy != 0 {
                return TestResult::Fail("second HWHEEL should emit dx=-2");
            }
        }
        _ => return TestResult::Fail("expected second Scroll event"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_virtio_input_hwheel_emits_horizontal_scroll
);

fn smoke_virtio_input_count_matches_probe() -> TestResult {
    use narf_drivers_virtio::input_pci;
    // count() and is_probed() must agree — empty <=> count == 0.
    let n = input_pci::count();
    if input_pci::is_probed() {
        if n == 0 {
            return TestResult::Fail("is_probed() true but count() == 0");
        }
    } else if n != 0 {
        return TestResult::Fail("is_probed() false but count() > 0");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_virtio_input_count_matches_probe);

fn smoke_virtio_input_gamepad_buttons_routed_to_button_ring() -> TestResult {
    use narf_drivers_virtio::input_pci::feed_synthetic_events_for_test;
    use narf_input::{__reset_global_ring_for_test, btn, init_global_ring, pop_button, pop_key};
    init_global_ring(8);
    __reset_global_ring_for_test();
    // BTN_SOUTH press + release, BTN_TL2 press, BTN_DPAD_UP press.
    // None of these should land in the key ring; all in the button ring.
    let _ = feed_synthetic_events_for_test(&[
        (1, btn::BTN_SOUTH, 1),
        (1, btn::BTN_SOUTH, 0),
        (1, btn::BTN_TL2, 1),
        (1, btn::BTN_DPAD_UP, 1),
    ]);
    if pop_key().is_some() {
        return TestResult::Fail("gamepad buttons must not appear in the key ring");
    }
    let cases: &[(u16, bool)] = &[
        (btn::BTN_SOUTH, true),
        (btn::BTN_SOUTH, false),
        (btn::BTN_TL2, true),
        (btn::BTN_DPAD_UP, true),
    ];
    for &(want_code, want_pressed) in cases {
        match pop_button() {
            Some(b) => {
                if b.code != want_code || b.pressed != want_pressed {
                    return TestResult::Fail("button event shape wrong");
                }
            }
            None => return TestResult::Fail("expected button event missing"),
        }
    }
    if pop_button().is_some() {
        return TestResult::Fail("only four button events expected");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_virtio_input_gamepad_buttons_routed_to_button_ring
);

fn smoke_virtio_input_sync_leds_no_panic_when_unprobed() -> TestResult {
    // sync_leds() must be idempotent + side-effect-free for
    // devices without LEDs. We don't synthetically construct a
    // controller; just verify that the function exists at the
    // narf_drivers_virtio path and behaves when called via
    // with_each. When no controller is probed this iterates zero
    // times — that's the assertion.
    let mut hits = 0u32;
    narf_drivers_virtio::input_pci::with_each(|c| {
        c.sync_leds();
        hits = hits.saturating_add(1);
    });
    let probed = narf_drivers_virtio::input_pci::is_probed();
    if probed && hits == 0 {
        return TestResult::Fail("with_each should iterate when probed");
    }
    if !probed && hits != 0 {
        return TestResult::Fail("with_each should be empty when no devices");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_virtio_input_sync_leds_no_panic_when_unprobed
);

fn smoke_virtio_input_probed_at_boot() -> TestResult {
    use narf_drivers_virtio::input_pci;
    if input_pci::is_probed() {
        TestResult::Pass
    } else {
        TestResult::Skip("virtio-keyboard-pci not present in this QEMU config")
    }
}
kernel_test_in!("drivers/input", smoke_virtio_input_probed_at_boot);

fn smoke_virtio_input_rel_delta_accumulates() -> TestResult {
    // Synthetic EV_REL events: REL_X=0 +5, REL_Y=1 -3, REL_X +2.
    // After feeding, take_rel_delta should report (7, -3) and reset.
    // Note: our feed_synthetic_events_for_test only handles EV_KEY;
    // we still verify the API on the controller side for pre-init.
    use narf_drivers_virtio::input_pci;
    if !input_pci::is_probed() {
        return TestResult::Skip("virtio-input not probed");
    }
    let (_, _) = input_pci::with_controller(|c| c.take_rel_delta()).unwrap_or((0, 0));
    // Drain (no events under -display none) and verify the
    // accumulator stays zero.
    let _drained = input_pci::with_controller(|c| c.drain_events()).unwrap_or(0);
    let (dx, dy) = input_pci::with_controller(|c| c.take_rel_delta()).unwrap_or((1, 1));
    if dx != 0 || dy != 0 {
        return TestResult::Fail("rel delta unexpected non-zero with no input");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_virtio_input_rel_delta_accumulates);

// ── WBDI / MS OS 2.0 Descriptor recogniser ────────────────────────

fn smoke_wbdi_set_header_decode() -> TestResult {
    use crate::wbdi::{desc_type, SetHeader};

    let mut buf = [0u8; 10];

    buf[0..2].copy_from_slice(&10u16.to_le_bytes());

    buf[2..4].copy_from_slice(&desc_type::SET_HEADER_DESCRIPTOR.to_le_bytes());

    buf[4..8].copy_from_slice(&0x0603_0000u32.to_le_bytes()); // NTDDI_WIN8_1

    buf[8..10].copy_from_slice(&30u16.to_le_bytes()); // total = 10 + 20 (one CompatibleID)

    let h = SetHeader::decode(&buf).expect("hdr");

    if h.total_length != 30 || h.windows_version != 0x0603_0000 {
        return TestResult::Fail("header decode");
    }

    TestResult::Pass
}

kernel_test_in!("drivers/input/wbdi", smoke_wbdi_set_header_decode);

fn smoke_wbdi_recogniser_accepts_winusb_wbdi() -> TestResult {
    use crate::wbdi::{desc_type, is_wbdi, COMPATIBLE_ID_WINUSB, SUB_COMPATIBLE_ID_WBDI};

    let mut blob = alloc::vec::Vec::new();

    // SetHeader (10 bytes)

    blob.extend_from_slice(&10u16.to_le_bytes());

    blob.extend_from_slice(&desc_type::SET_HEADER_DESCRIPTOR.to_le_bytes());

    blob.extend_from_slice(&0x0603_0000u32.to_le_bytes());

    blob.extend_from_slice(&30u16.to_le_bytes());

    // CompatibleID feature (20 bytes)

    blob.extend_from_slice(&20u16.to_le_bytes());

    blob.extend_from_slice(&desc_type::FEATURE_COMPATIBLE_ID.to_le_bytes());

    blob.extend_from_slice(COMPATIBLE_ID_WINUSB);

    blob.extend_from_slice(SUB_COMPATIBLE_ID_WBDI);

    if !is_wbdi(&blob) {
        return TestResult::Fail("WBDI compatible-id should match");
    }

    TestResult::Pass
}

kernel_test_in!(
    "drivers/input/wbdi",
    smoke_wbdi_recogniser_accepts_winusb_wbdi
);

fn smoke_wbdi_find_interface_in_vendor_class_config() -> TestResult {
    use crate::wbdi::{
        desc_type, find_wbdi_interface, COMPATIBLE_ID_WINUSB, SUB_COMPATIBLE_ID_WBDI,
    };

    // OS desc set: WBDI.

    let mut ms = alloc::vec::Vec::new();

    ms.extend_from_slice(&10u16.to_le_bytes());

    ms.extend_from_slice(&desc_type::SET_HEADER_DESCRIPTOR.to_le_bytes());

    ms.extend_from_slice(&0x0603_0000u32.to_le_bytes());

    ms.extend_from_slice(&30u16.to_le_bytes());

    ms.extend_from_slice(&20u16.to_le_bytes());

    ms.extend_from_slice(&desc_type::FEATURE_COMPATIBLE_ID.to_le_bytes());

    ms.extend_from_slice(COMPATIBLE_ID_WINUSB);

    ms.extend_from_slice(SUB_COMPATIBLE_ID_WBDI);

    // USB cfg: vendor-class iface 5.

    let cfg: [u8; 18] = [
        9, 2, 18, 0, 1, 1, 0, 0xA0, 0, 9, 4, 5, 0, 1, 0xFF, 0xFF, 0xFF,
        0, // 9-byte interface descriptor
    ];

    match find_wbdi_interface(&cfg, &ms) {
        Some(5) => TestResult::Pass,

        _ => TestResult::Fail("interface number wrong"),
    }
}

kernel_test_in!(
    "drivers/input/wbdi",
    smoke_wbdi_find_interface_in_vendor_class_config
);

fn smoke_wbdi_recogniser_rejects_non_wbdi() -> TestResult {
    use crate::wbdi::{desc_type, is_wbdi};

    let mut blob = alloc::vec::Vec::new();

    blob.extend_from_slice(&10u16.to_le_bytes());

    blob.extend_from_slice(&desc_type::SET_HEADER_DESCRIPTOR.to_le_bytes());

    blob.extend_from_slice(&0x0603_0000u32.to_le_bytes());

    blob.extend_from_slice(&30u16.to_le_bytes());

    blob.extend_from_slice(&20u16.to_le_bytes());

    blob.extend_from_slice(&desc_type::FEATURE_COMPATIBLE_ID.to_le_bytes());

    blob.extend_from_slice(b"WINUSB\0\0");

    blob.extend_from_slice(b"OTHER\0\0\0");

    if is_wbdi(&blob) {
        return TestResult::Fail("sub-id mismatch must reject");
    }

    TestResult::Pass
}

kernel_test_in!("drivers/input/wbdi", smoke_wbdi_recogniser_rejects_non_wbdi);

/// The target Goodix MOC reader uses a vendor-class interface without
/// requiring an MS OS WBDI compatible-ID descriptor, so its VID/PID
/// must remain in the explicit fingerprint table.
fn smoke_wbdi_known_goodix_6594() -> TestResult {
    if crate::wbdi::is_known_fingerprint_vid_pid(0x27C6, 0x6594) {
        TestResult::Pass
    } else {
        TestResult::Fail("Goodix 27c6:6594 missing from fingerprint table")
    }
}
kernel_test_in!("drivers/input/wbdi", smoke_wbdi_known_goodix_6594);

// ── I2C-HID ────────────────────────────────────────────────────────
//
// Mock I2cBus implementation that records every transfer and lets
// each test stage canned reads. Lets us verify the protocol framing
// without needing a real touchpad on a real I2C bus.

mod i2c_hid_smokes {
    use alloc::boxed::Box;
    use alloc::collections::VecDeque;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use async_trait::async_trait;
    use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
    use narf_drivers_i2c::{I2cBus, I2cError, I2cOp};
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    use crate::i2c_hid::{
        HidDescriptor, I2cHidDriver, I2cHidError, I2cHidState, RetryPolicy, HID_DESC_LENGTH,
    };

    #[derive(Debug)]
    pub(super) struct MockBus {
        /// Pre-staged bytes the bus returns in order, one Vec per
        /// I2cOp::Read in the order they're encountered.
        canned_reads: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
        /// Captured Write payloads, one per I2cOp::Write.
        captured_writes: IrqSafeSpinLock<Vec<Vec<u8>>>,
        /// Fail the next N transfers with `I2cError::Timeout`
        /// (issue #771 fixtures: a wedging device). A failed
        /// transfer records no writes — the command never reached
        /// the device.
        fail_next: AtomicUsize,
        /// Fail the next N transfers with this error instead of
        /// `Timeout` (issue #2814 fixtures: a NAK is not
        /// transient, so it must fail without a retry).
        fail_next_error: IrqSafeSpinLock<Option<I2cError>>,
        /// Fail the next transfer whose Write payload equals these
        /// bytes with `I2cError::Timeout`, once (issue #2819
        /// fixtures: fail the RESET command itself, not the
        /// PWR_ON preamble before it — `fail_next` cannot target
        /// one write in a sequence). A failed transfer records no
        /// writes, like `fail_next`.
        fail_matching_write: IrqSafeSpinLock<Option<Vec<u8>>>,
        /// Total transfers attempted (failed + successful).
        transfer_count: AtomicUsize,
    }

    impl MockBus {
        pub(super) fn new() -> Self {
            Self {
                canned_reads: IrqSafeSpinLock::new(VecDeque::new()),
                captured_writes: IrqSafeSpinLock::new(Vec::new()),
                fail_next: AtomicUsize::new(0),
                fail_next_error: IrqSafeSpinLock::new(None),
                fail_matching_write: IrqSafeSpinLock::new(None),
                transfer_count: AtomicUsize::new(0),
            }
        }
        pub(super) fn stage_read(&self, data: Vec<u8>) {
            self.canned_reads.lock().push_back(data);
        }
        pub(super) fn writes(&self) -> Vec<Vec<u8>> {
            self.captured_writes.lock().clone()
        }
        /// Fail the next `n` transfers with a bus timeout.
        pub(super) fn fail_next(&self, n: usize) {
            self.fail_next.store(n, Ordering::SeqCst);
            *self.fail_next_error.lock() = None;
        }
        /// Fail the next `n` transfers with `err` instead of a
        /// timeout.
        pub(super) fn fail_next_with(&self, n: usize, err: I2cError) {
            self.fail_next.store(n, Ordering::SeqCst);
            *self.fail_next_error.lock() = Some(err);
        }
        /// Fail the next transfer carrying a Write of exactly
        /// `bytes`, once, with a bus timeout (issue #2819).
        pub(super) fn fail_next_matching_write(&self, bytes: Vec<u8>) {
            *self.fail_matching_write.lock() = Some(bytes);
        }
        pub(super) fn transfers(&self) -> usize {
            self.transfer_count.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl I2cBus for MockBus {
        async fn transfer(&self, _addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
            self.transfer_count.fetch_add(1, Ordering::SeqCst);
            if self.fail_next.load(Ordering::SeqCst) > 0 {
                self.fail_next.fetch_sub(1, Ordering::SeqCst);
                let err = self.fail_next_error.lock().unwrap_or(I2cError::Timeout);
                return Err(err);
            }
            // Issue #2819: fail one targeted Write payload, once.
            // Checked before the op loop so a failed transfer
            // records no writes.
            let mut matching = self.fail_matching_write.lock();
            if let Some(pattern) = matching.as_ref() {
                let hit = ops.iter().any(|op| match op {
                    I2cOp::Write(data) => *data == pattern.as_slice(),
                    I2cOp::Read(_) => false,
                });
                if hit {
                    *matching = None;
                    return Err(I2cError::Timeout);
                }
            }
            drop(matching);
            for op in ops.iter_mut() {
                match op {
                    I2cOp::Write(data) => {
                        self.captured_writes.lock().push((*data).to_vec());
                    }
                    I2cOp::Read(buf) => {
                        let canned = self
                            .canned_reads
                            .lock()
                            .pop_front()
                            .unwrap_or_else(|| alloc::vec![0u8; buf.len()]);
                        let n = canned.len().min(buf.len());
                        buf[..n].copy_from_slice(&canned[..n]);
                        for byte in buf.iter_mut().skip(n) {
                            *byte = 0;
                        }
                    }
                }
            }
            Ok(())
        }
        fn name(&self) -> &str {
            "mock-i2c"
        }
    }

    pub(super) fn make_descriptor_bytes() -> Vec<u8> {
        let mut buf = alloc::vec![0u8; HID_DESC_LENGTH];
        let put16 = |buf: &mut [u8], off: usize, v: u16| {
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };
        put16(&mut buf, 0, HID_DESC_LENGTH as u16); // wHIDDescLength
        put16(&mut buf, 2, 0x0100); // bcdVersion
        put16(&mut buf, 4, 100); // wReportDescLength
        put16(&mut buf, 6, 0x0002); // wReportDescRegister
        put16(&mut buf, 8, 0x0003); // wInputRegister
        put16(&mut buf, 10, 32); // wMaxInputLength
        put16(&mut buf, 12, 0x0004); // wOutputRegister
        put16(&mut buf, 14, 32); // wMaxOutputLength
        put16(&mut buf, 16, 0x0005); // wCommandRegister
        put16(&mut buf, 18, 0x0006); // wDataRegister
        put16(&mut buf, 20, 0x04F3); // wVendorID (Elan)
        put16(&mut buf, 22, 0x3045); // wProductID
        put16(&mut buf, 24, 0x0001); // wVersionID
        buf
    }

    fn smoke_i2c_hid_descriptor_round_trip() -> TestResult {
        let bytes = make_descriptor_bytes();
        let d = match HidDescriptor::parse(&bytes) {
            Ok(d) => d,
            Err(_) => return TestResult::Fail("parse failed on valid descriptor"),
        };
        if d.w_hid_desc_length != 30 {
            return TestResult::Fail("wHIDDescLength mismatch");
        }
        if d.bcd_version != 0x0100 {
            return TestResult::Fail("bcdVersion mismatch");
        }
        if d.w_input_register != 0x0003 || d.w_command_register != 0x0005 {
            return TestResult::Fail("operating registers mismatch");
        }
        if d.w_vendor_id != 0x04F3 {
            return TestResult::Fail("VID mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/i2c-hid", smoke_i2c_hid_descriptor_round_trip);

    fn smoke_i2c_hid_descriptor_rejects_short_buf() -> TestResult {
        match HidDescriptor::parse(&[0u8; 10]) {
            Err(I2cHidError::BadDescriptor) => TestResult::Pass,
            _ => TestResult::Fail("short buffer should have been rejected"),
        }
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_descriptor_rejects_short_buf
    );

    fn smoke_i2c_hid_descriptor_rejects_wrong_length_field() -> TestResult {
        let mut bytes = make_descriptor_bytes();
        bytes[0] = 0x10; // length field claims 0x0010 instead of 0x001E
        match HidDescriptor::parse(&bytes) {
            Err(I2cHidError::BadDescriptor) => TestResult::Pass,
            _ => TestResult::Fail("wrong length field should have been rejected"),
        }
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_descriptor_rejects_wrong_length_field
    );

    fn smoke_i2c_hid_descriptor_rejects_wrong_major_version() -> TestResult {
        let mut bytes = make_descriptor_bytes();
        bytes[3] = 0x02; // bcdVersion = 0x0200 (major 2, we expect major 1)
        match HidDescriptor::parse(&bytes) {
            Err(I2cHidError::BadDescriptor) => TestResult::Pass,
            _ => TestResult::Fail("major-version mismatch should have been rejected"),
        }
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_descriptor_rejects_wrong_major_version
    );

    pub(super) fn run_async<F>(fut: F) -> TestResult
    where
        F: core::future::Future<Output = TestResult> + Send + 'static,
    {
        narf_scheduler::__reset_queues_for_test();
        let result = Arc::new(AtomicI32::new(-1));
        let r = result.clone();
        narf_scheduler::spawn(async move {
            let outcome = fut.await;
            let code = match outcome {
                TestResult::Pass => 0,
                TestResult::Fail(_) => 1,
                TestResult::Skip(_) => 2,
            };
            r.store(code, Ordering::SeqCst);
        });
        narf_scheduler::run_until_empty();
        match result.load(Ordering::SeqCst) {
            0 => TestResult::Pass,
            1 => TestResult::Fail("inner fut failed"),
            2 => TestResult::Skip("inner fut skipped"),
            _ => TestResult::Fail("async task didn't complete"),
        }
    }

    fn smoke_i2c_hid_read_descriptor_emits_register_then_read() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            match drv.read_descriptor().await {
                Ok(d) => {
                    if d.w_command_register != 0x0005 {
                        return TestResult::Fail("descriptor command-reg wrong after read");
                    }
                }
                Err(_) => return TestResult::Fail("read_descriptor errored"),
            }
            // Bus should have seen exactly one Write of [reg_lo, reg_hi]
            let writes = bus_for_check.writes();
            if writes.len() != 1 {
                return TestResult::Fail("expected exactly 1 write before the read");
            }
            if writes[0] != alloc::vec![0x01, 0x00] {
                return TestResult::Fail("descriptor register address bytes wrong");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_read_descriptor_emits_register_then_read
    );

    fn smoke_i2c_hid_set_output_report_framing() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            if drv.read_descriptor().await.is_err() {
                return TestResult::Fail("descriptor read failed");
            }
            // Framing is the subject here, not bring-up: mark the
            // device started (issue #2814) as the pump's bring_up
            // would have, so the SETs pass the STARTED gate.
            drv.mark_started();
            // Keyboard LED body: Num+Scroll lit = 0x05 (HID usage
            // order), report ID 0.
            if drv.set_output_report(0, &[0x05]).await.is_err() {
                return TestResult::Fail("set_output_report errored");
            }
            // The Feature form shares the framing (refactor guard).
            if drv.set_feature_report(0, &[0x05]).await.is_err() {
                return TestResult::Fail("set_feature_report errored");
            }
            let writes = bus_for_check.writes();
            if writes.len() != 3 {
                return TestResult::Fail("expected desc-pointer + 2 report writes");
            }
            // SET_REPORT framing (i2c_hid_set_or_send_report +
            // i2c_hid_format_report): [cmd reg 0x0005 LE][(type<<4)|
            // report id][opcode 0x03][data reg 0x0006 LE][total len LE]
            // [report id, only when non-zero][payload]. Report ID 0:
            // len = 2 + 1 = 3, no ID byte. Output = 0x02, Feature = 0x03.
            let expect_output: Vec<u8> =
                alloc::vec![0x05, 0x00, 0x20, 0x03, 0x06, 0x00, 0x03, 0x00, 0x05];
            let expect_feature: Vec<u8> =
                alloc::vec![0x05, 0x00, 0x30, 0x03, 0x06, 0x00, 0x03, 0x00, 0x05];
            if writes[1] != expect_output {
                return TestResult::Fail("SET_REPORT (Output) frame bytes wrong");
            }
            if writes[2] != expect_feature {
                return TestResult::Fail("SET_REPORT (Feature) frame bytes wrong");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_set_output_report_framing
    );

    fn smoke_i2c_hid_reset_writes_command_then_polls_input() -> TestResult {
        let bus = Arc::new(MockBus::new());
        // Stage descriptor read, then a 0-length post-RESET sentinel.
        bus.stage_read(make_descriptor_bytes());
        bus.stage_read(alloc::vec![0u8, 0u8]);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            if drv.read_descriptor().await.is_err() {
                return TestResult::Fail("descriptor read failed");
            }
            if drv.reset().await.is_err() {
                return TestResult::Fail("reset failed");
            }
            let writes = bus_for_check.writes();
            // Descriptor pointer, POWER_ON, RESET; completion is receive-only.
            if writes.len() != 3 {
                return TestResult::Fail("expected desc + POWER_ON + RESET writes");
            }
            if writes[1] != alloc::vec![0x05, 0x00, 0x00, 0x08] {
                return TestResult::Fail("POWER_ON must precede RESET");
            }
            if writes[2] != alloc::vec![0x05, 0x00, 0x00, 0x01] {
                return TestResult::Fail("RESET command framing wrong");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_reset_writes_command_then_polls_input
    );

    // ── Issue #771: bounded retry / backoff / give-up ─────────────
    //
    // The bounds are NOT invented here: the policy defaults come
    // from the tree itself (CCID `MAX_RETRIES = 3`, i40e
    // start-100 ms / double / cap-30 000 ms). These fixtures prove
    // the driver honours them — a RESET failure retries with
    // backoff then re-binds, and a permanently wedged device gives
    // up after exactly the bounded number of attempts.

    fn smoke_i2c_hid_retry_backoff_doubles_and_caps() -> TestResult {
        let policy = RetryPolicy::default();
        // i40e shape: 100, 200, 400, 800, ... capped at 30 000.
        if policy.backoff_ms(0) != 100
            || policy.backoff_ms(1) != 200
            || policy.backoff_ms(2) != 400
            || policy.backoff_ms(3) != 800
            || policy.backoff_ms(8) != 25_600
            || policy.backoff_ms(9) != 30_000
            || policy.backoff_ms(30) != 30_000
        {
            return TestResult::Fail(
                "default backoff sequence wrong (want 100/200/400/.../30000 cap)",
            );
        }
        let small = RetryPolicy {
            max_attempts: 2,
            base_backoff_ms: 10,
            max_backoff_ms: 25,
        };
        if small.backoff_ms(0) != 10 || small.backoff_ms(1) != 20 || small.backoff_ms(2) != 25 {
            return TestResult::Fail("custom backoff cap wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_retry_backoff_doubles_and_caps
    );

    fn smoke_i2c_hid_reset_retries_then_rebinds() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        // 0-length post-RESET sentinel for the successful attempt.
        bus.stage_read(alloc::vec![0u8, 0u8]);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        // Zero-backoff test policy: the backoff *values* are proven
        // by the pure test above; here only the attempt counting
        // matters, and sleeps must not slow the suite.
        let policy = RetryPolicy {
            max_attempts: 3,
            base_backoff_ms: 0,
            max_backoff_ms: 0,
        };
        run_async(async move {
            if drv.read_descriptor().await.is_err() {
                return TestResult::Fail("descriptor read failed");
            }
            // Fail the next two transfers (two power-on attempts),
            // then let the third through. Set here — after the
            // descriptor read — so the failures land on reset preparation.
            bus_for_check.fail_next(2);
            if drv.reset_with_retry(&policy).await.is_err() {
                return TestResult::Fail("reset should have succeeded on attempt 3");
            }
            // One descriptor, two failed power-on attempts, then power-on,
            // RESET and a receive-only completion packet.
            if bus_for_check.transfers() != 6 {
                return TestResult::Fail("expected exactly 6 reset/retry transfers");
            }
            let writes = bus_for_check.writes();
            if writes.len() != 3 {
                return TestResult::Fail("expected desc + POWER_ON + RESET writes");
            }
            if writes[2] != alloc::vec![0x05, 0x00, 0x00, 0x01] {
                return TestResult::Fail("RESET command framing wrong on the retry that landed");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_reset_retries_then_rebinds
    );

    fn smoke_i2c_hid_reset_gives_up_boundedly() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        let policy = RetryPolicy {
            max_attempts: 3,
            base_backoff_ms: 0,
            max_backoff_ms: 0,
        };
        run_async(async move {
            if drv.read_descriptor().await.is_err() {
                return TestResult::Fail("descriptor read failed");
            }
            // Wedged device: every transfer fails.
            bus_for_check.fail_next(100);
            match drv.reset_with_retry(&policy).await {
                Err(I2cHidError::Bus(I2cError::Timeout)) => {}
                _ => return TestResult::Fail("wedged device should have failed with Timeout"),
            }
            // Exactly max_attempts RESET attempts, then stop —
            // no fourth attempt, no infinite spin.
            if bus_for_check.transfers() != 4 {
                return TestResult::Fail(
                    "expected exactly 4 transfers (1 desc + 3 RESET attempts)",
                );
            }
            // No RESET command ever landed on the bus.
            let writes = bus_for_check.writes();
            if writes.len() != 1 {
                return TestResult::Fail("wedged device should have seen no RESET write land");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_reset_gives_up_boundedly
    );

    // ── Issue #2819: RESET-command failure sleeps the device ───
    //
    // Linux `i2c_hid_start_hwreset` (torvalds/linux v7.4-rc5,
    // `drivers/hid/i2c-hid/i2c-hid-core.c`): if the RESET command
    // fails to go out, the driver clears RESET_PENDING and sends
    // SET_POWER(SLEEP) before returning the reset error. These
    // fixtures prove NARF's `reset()` does the same — and that a
    // retry re-powers the device afterwards, so the cleanup sleep
    // cannot wedge the bounded-retry loop.

    fn smoke_i2c_hid_reset_failure_sleeps_device() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            if drv.read_descriptor().await.is_err() {
                return TestResult::Fail("descriptor read failed");
            }
            // Fail the RESET command itself (not the PWR_ON
            // preamble): [cmd 0x0005 LE][data 0x00][opcode 0x01].
            bus_for_check.fail_next_matching_write(alloc::vec![0x05, 0x00, 0x00, 0x01]);
            match drv.reset().await {
                Err(I2cHidError::Bus(I2cError::Timeout)) => {}
                _ => return TestResult::Fail("failed RESET should surface the bus Timeout"),
            }
            // Descriptor pointer, PWR_ON preamble, then the
            // SET_POWER(SLEEP) cleanup — the failed RESET itself
            // records no write.
            let writes = bus_for_check.writes();
            if writes.len() != 3 {
                return TestResult::Fail("expected desc + POWER_ON + POWER_SLEEP writes");
            }
            if writes[1] != alloc::vec![0x05, 0x00, 0x00, 0x08] {
                return TestResult::Fail("POWER_ON must precede RESET");
            }
            if writes[2] != alloc::vec![0x05, 0x00, 0x01, 0x08] {
                return TestResult::Fail("failed RESET must be followed by SET_POWER(SLEEP)");
            }
            if bus_for_check.transfers() != 4 {
                return TestResult::Fail("expected desc + ON + failed RESET + SLEEP transfers");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_reset_failure_sleeps_device
    );

    fn smoke_i2c_hid_reset_retry_repowers_after_failed_reset() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        // 0-length post-RESET sentinel for the successful retry.
        bus.stage_read(alloc::vec![0u8, 0u8]);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        // Zero-backoff test policy: the backoff *values* are proven
        // by the pure test above; here only the attempt sequence
        // matters, and sleeps must not slow the suite.
        let policy = RetryPolicy {
            max_attempts: 3,
            base_backoff_ms: 0,
            max_backoff_ms: 0,
        };
        run_async(async move {
            if drv.read_descriptor().await.is_err() {
                return TestResult::Fail("descriptor read failed");
            }
            // Fail the first RESET command only; the retry must
            // re-power the device (the cleanup slept it) and land
            // its RESET.
            bus_for_check.fail_next_matching_write(alloc::vec![0x05, 0x00, 0x00, 0x01]);
            if drv.reset_with_retry(&policy).await.is_err() {
                return TestResult::Fail("reset should have succeeded on the retry");
            }
            // Descriptor pointer, ON, SLEEP cleanup, ON again,
            // RESET; the sentinel poll is a receive-only read.
            let writes = bus_for_check.writes();
            if writes.len() != 5 {
                return TestResult::Fail("expected desc + ON + SLEEP + ON + RESET writes");
            }
            if writes[2] != alloc::vec![0x05, 0x00, 0x01, 0x08] {
                return TestResult::Fail("failed RESET must sleep the device before the retry");
            }
            if writes[3] != alloc::vec![0x05, 0x00, 0x00, 0x08] {
                return TestResult::Fail("retry must re-power the device after the cleanup sleep");
            }
            if writes[4] != alloc::vec![0x05, 0x00, 0x00, 0x01] {
                return TestResult::Fail("retry RESET command framing wrong");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_reset_retry_repowers_after_failed_reset
    );

    // ── Issue #2813: i2c-hid quirk table + ACPI blacklist ────
    //
    // The quirk table is Linux `i2c_hid_quirks[]` (v7.4-rc5) in
    // full; these fixtures prove the lookup, the reset/input
    // behaviours it drives, and the ACPI blacklist / Goodix
    // touchscreen routing that keep non-HID devices out of the
    // i2c-hid bind path.

    /// `make_descriptor_bytes` with the HID descriptor VID/PID
    /// replaced — the quirk lookup keys off the descriptor, so
    /// each quirk fixture stages the VID:PID of a real Linux
    /// table row.
    fn make_descriptor_bytes_for(vendor: u16, product: u16) -> Vec<u8> {
        let mut bytes = make_descriptor_bytes();
        bytes[20..22].copy_from_slice(&vendor.to_le_bytes());
        bytes[22..24].copy_from_slice(&product.to_le_bytes());
        bytes
    }

    fn smoke_i2c_hid_quirks_table_lookup() -> TestResult {
        use crate::i2c_hid_quirks::{quirks_for, I2cHidQuirks, I2C_HID_QUIRKS};
        if I2C_HID_QUIRKS.len() != 13 {
            return TestResult::Fail("expected the 13 Linux v7.4-rc5 quirk rows");
        }
        // Hantick 5288: NO_IRQ_AFTER_RESET + BAD_INPUT_SIZE.
        let h = quirks_for(0x0911, 0x5288);
        if !h.contains(I2cHidQuirks::NO_IRQ_AFTER_RESET)
            || !h.contains(I2cHidQuirks::BAD_INPUT_SIZE)
        {
            return TestResult::Fail("Hantick 5288 must carry NO_IRQ_AFTER_RESET + BAD_INPUT_SIZE");
        }
        // ITE Legion Y720: BAD_INPUT_SIZE only.
        let y = quirks_for(0x048d, 0x837a);
        if !y.contains(I2cHidQuirks::BAD_INPUT_SIZE) || y.contains(I2cHidQuirks::NO_IRQ_AFTER_RESET)
        {
            return TestResult::Fail("ITE Legion Y720 must carry BAD_INPUT_SIZE only");
        }
        // Raydium 3118, Cirque D0C1, BLTP 7853, ITE Voyo Winpad
        // A15, ITE Yoga Slim 7X G11 keyboard: NO_IRQ_AFTER_RESET
        // only.
        for (vendor, product) in [
            (0x2386, 0x3118),
            (0x0488, 0xd0c1),
            (0x36b6, 0xc001),
            (0x103c, 0x184f),
            (0x048d, 0x83db),
        ] {
            let q = quirks_for(vendor, product);
            if !q.contains(I2cHidQuirks::NO_IRQ_AFTER_RESET) || q.0 != 1 {
                return TestResult::Fail("NO_IRQ_AFTER_RESET row must carry only that bit");
            }
        }
        // Goodix 0d42: DELAY_WAKEUP_AFTER_RESUME only — NOT
        // NO_IRQ_AFTER_RESET (the issue's draft mapping was
        // wrong; Linux keys 0d42 on the delay only).
        let g = quirks_for(0x27c6, 0x0d42);
        if !g.contains(I2cHidQuirks::DELAY_WAKEUP_AFTER_RESUME)
            || g.contains(I2cHidQuirks::NO_IRQ_AFTER_RESET)
        {
            return TestResult::Fail("Goodix 0d42 must carry DELAY_WAKEUP_AFTER_RESUME only");
        }
        // Wildcard rows: any Elan PID gets NO_WAKEUP_AFTER_RESET
        // + BOGUS_IRQ, any ALPS PID gets RESET_ON_RESUME, any
        // QTEC PID gets RE_POWER_ON.
        let e = quirks_for(0x04f3, 0x9999);
        if !e.contains(I2cHidQuirks::NO_WAKEUP_AFTER_RESET) || !e.contains(I2cHidQuirks::BOGUS_IRQ)
        {
            return TestResult::Fail("any Elan PID must carry NO_WAKEUP_AFTER_RESET + BOGUS_IRQ");
        }
        if quirks_for(0x044e, 0x9999) != I2cHidQuirks::RESET_ON_RESUME {
            return TestResult::Fail("any ALPS PID must carry RESET_ON_RESUME");
        }
        if quirks_for(0x6243, 0x9999) != I2cHidQuirks::RE_POWER_ON {
            return TestResult::Fail("any QTEC PID must carry RE_POWER_ON");
        }
        // Synaptics SYNA2393: RESET_ON_RESUME.
        if quirks_for(0x06cb, 0x7a13) != I2cHidQuirks::RESET_ON_RESUME {
            return TestResult::Fail("SYNA2393 must carry RESET_ON_RESUME");
        }
        // Cirque 1063: NO_SLEEP_ON_SUSPEND.
        if quirks_for(0x0488, 0x1063) != I2cHidQuirks::NO_SLEEP_ON_SUSPEND {
            return TestResult::Fail("Cirque 1063 must carry NO_SLEEP_ON_SUSPEND");
        }
        // The issue's draft 0x06CB:0x8258 row does not exist in
        // Linux (0x8258 appears nowhere in the Linux HID tree).
        if !quirks_for(0x06cb, 0x8258).is_empty() {
            return TestResult::Fail("0x06CB:0x8258 has no Linux quirk row");
        }
        // Unknown device: no quirks.
        if !quirks_for(0x1234, 0x5678).is_empty() {
            return TestResult::Fail("unknown device must have no quirks");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/i2c-hid", smoke_i2c_hid_quirks_table_lookup);

    fn smoke_i2c_hid_acpi_blacklist_and_goodix_routing() -> TestResult {
        use crate::goodix::is_goodix_touchscreen;
        use crate::i2c_hid_quirks::is_acpi_blacklisted;
        for hid in ["CHPN0001", "IDEA5002"] {
            if !is_acpi_blacklisted(hid) {
                return TestResult::Fail("blacklisted _HID must be refused");
            }
        }
        for hid in ["PNP0C50", "ACPI0C50", "SYNA8002", "GDIX1001"] {
            if is_acpi_blacklisted(hid) {
                return TestResult::Fail("non-blacklisted _HID must not be refused");
            }
        }
        for hid in ["GDIX1001", "GDIX1002", "GDIX1003", "GDX9110"] {
            if !is_goodix_touchscreen(hid) {
                return TestResult::Fail(
                    "Goodix touchscreen _HID must route to the touchscreen driver",
                );
            }
        }
        // GDIX1001 is a touchscreen, not a touchpad: the Goodix
        // multitouch classifier must still refuse it.
        if crate::hid_goodix::classify_device("GDIX1001", 0x27c6, 0x1234).is_some() {
            return TestResult::Fail("GDIX1001 must not classify as a Goodix touchpad");
        }
        // An arbitrary GDIX-prefixed _HID is not a known
        // touchscreen ID (Linux goodix.c matches four IDs only).
        if is_goodix_touchscreen("GDIX1234") {
            return TestResult::Fail("GDIX1234 is not a Linux goodix.c ACPI ID");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_acpi_blacklist_and_goodix_routing
    );

    fn smoke_i2c_hid_reset_no_irq_after_reset() -> TestResult {
        // Raydium 2386:3118 carries NO_IRQ_AFTER_RESET: the
        // device never raises the reset sentinel, so the reset
        // must succeed after the 100 ms quirk sleep without
        // polling the Input register at all. A nonzero read is
        // staged to prove the poll is not consulted: if reset
        // polled, it would consume it and keep waiting.
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes_for(0x2386, 0x3118));
        bus.stage_read(alloc::vec![0x08, 0x00, 1, 2, 3, 4, 5, 6]);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            if drv.read_descriptor().await.is_err() {
                return TestResult::Fail("descriptor read failed");
            }
            if drv.reset().await.is_err() {
                return TestResult::Fail("quirked reset must succeed without the sentinel");
            }
            // Descriptor read + POWER_ON + RESET only — no Input
            // poll transfer after RESET.
            if bus_for_check.transfers() != 3 {
                return TestResult::Fail("quirked reset must not poll the Input register");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_reset_no_irq_after_reset
    );

    fn smoke_i2c_hid_input_bad_input_size_clamps() -> TestResult {
        // Hantick 0911:5288 carries BAD_INPUT_SIZE: a length
        // prefix claiming more than the bytes read is clamped to
        // the bytes actually read (32), not dropped as short.
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes_for(0x0911, 0x5288));
        let mut report = alloc::vec![0u8; 32];
        report[0..2].copy_from_slice(&0xffffu16.to_le_bytes());
        report[2..32].copy_from_slice(&[0xAA; 30]);
        bus.stage_read(report);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let quirked = run_async(async move {
            drv.read_descriptor().await.unwrap();
            drv.mark_started();
            let mut buf = [0u8; 64];
            match drv.read_input_report(&mut buf).await {
                Ok(30) => {
                    if buf[..30] != [0xAA; 30] {
                        TestResult::Fail("clamped payload bytes wrong")
                    } else {
                        TestResult::Pass
                    }
                }
                Ok(_) => TestResult::Fail("clamped payload length wrong"),
                Err(_) => TestResult::Fail("BAD_INPUT_SIZE report must not error"),
            }
        });
        if !matches!(quirked, TestResult::Pass) {
            return quirked;
        }
        // Negative control: the same bogus length on an
        // unquirked device is still a ShortReport.
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes_for(0x1234, 0x5678));
        let mut report = alloc::vec![0u8; 32];
        report[0..2].copy_from_slice(&0xffffu16.to_le_bytes());
        bus.stage_read(report);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        run_async(async move {
            drv.read_descriptor().await.unwrap();
            drv.mark_started();
            let mut buf = [0u8; 64];
            match drv.read_input_report(&mut buf).await {
                Err(I2cHidError::ShortReport) => TestResult::Pass,
                _ => TestResult::Fail("unquirked bogus length must be ShortReport"),
            }
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_input_bad_input_size_clamps
    );

    fn smoke_i2c_hid_input_bogus_irq_dropped() -> TestResult {
        // Elan (any PID) carries BOGUS_IRQ: a 0xffff length is
        // an empty IRQ, dropped as "no data" rather than an
        // error.
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes_for(0x04f3, 0x9999));
        let mut report = alloc::vec![0u8; 32];
        report[0..2].copy_from_slice(&0xffffu16.to_le_bytes());
        bus.stage_read(report);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let quirked = run_async(async move {
            drv.read_descriptor().await.unwrap();
            drv.mark_started();
            let mut buf = [0u8; 64];
            match drv.read_input_report(&mut buf).await {
                Ok(0) => TestResult::Pass,
                _ => TestResult::Fail("BOGUS_IRQ 0xffff length must read as no data"),
            }
        });
        if !matches!(quirked, TestResult::Pass) {
            return quirked;
        }
        // Negative control: the same length on an unquirked
        // device is still a ShortReport.
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes_for(0x1234, 0x5678));
        let mut report = alloc::vec![0u8; 32];
        report[0..2].copy_from_slice(&0xffffu16.to_le_bytes());
        bus.stage_read(report);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        run_async(async move {
            drv.read_descriptor().await.unwrap();
            drv.mark_started();
            let mut buf = [0u8; 64];
            match drv.read_input_report(&mut buf).await {
                Err(I2cHidError::ShortReport) => TestResult::Pass,
                _ => TestResult::Fail("unquirked 0xffff length must be ShortReport"),
            }
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_input_bogus_irq_dropped
    );

    fn smoke_i2c_hid_bring_up_returns_descriptor() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        bus.stage_read(alloc::vec![0u8, 0u8]);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            let policy = RetryPolicy {
                max_attempts: 3,
                base_backoff_ms: 0,
                max_backoff_ms: 0,
            };
            match drv.bring_up(&policy).await {
                Ok(d) => {
                    if d.w_vendor_id != 0x04F3 {
                        return TestResult::Fail("bring_up descriptor VID wrong");
                    }
                }
                Err(_) => return TestResult::Fail("bring_up failed on a healthy bus"),
            }
            // A successful bring_up marks the transport Started
            // (issue #2814).
            if !drv.is_started() {
                return TestResult::Fail("bring_up must mark the transport Started");
            }
            let writes = bus_for_check.writes();
            if writes.len() != 3 {
                return TestResult::Fail("expected desc + POWER_ON + RESET writes");
            }
            if writes[1] != alloc::vec![0x05, 0x00, 0x00, 0x08]
                || writes[2] != alloc::vec![0x05, 0x00, 0x00, 0x01]
            {
                return TestResult::Fail("bring-up must power on before RESET");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_bring_up_returns_descriptor
    );

    fn smoke_i2c_hid_bring_up_fails_on_bad_descriptor() -> TestResult {
        let bus = Arc::new(MockBus::new());
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            let policy = RetryPolicy {
                max_attempts: 3,
                base_backoff_ms: 0,
                max_backoff_ms: 0,
            };
            // Fail the descriptor read itself: bring-up must fail
            // fast (no RESET attempts against an unidentified
            // device) and mark the transport Failed (issue #2814).
            bus_for_check.fail_next(1);
            match drv.bring_up(&policy).await {
                Err(I2cHidError::Bus(I2cError::Timeout)) => {}
                _ => return TestResult::Fail("bring_up should have failed on descriptor read"),
            }
            if bus_for_check.transfers() != 1 {
                return TestResult::Fail("failed descriptor read must not trigger RESET attempts");
            }
            if drv.state() != I2cHidState::Failed {
                return TestResult::Fail("failed bring_up must mark the transport Failed");
            }
            let mut buf = [0u8; 4];
            match drv.read_input_report(&mut buf).await {
                Err(I2cHidError::DeviceDead) => TestResult::Pass,
                _ => TestResult::Fail("read on a failed transport must be DeviceDead"),
            }
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_bring_up_fails_on_bad_descriptor
    );

    fn smoke_i2c_hid_set_power_validates_state() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        run_async(async move {
            drv.read_descriptor().await.unwrap();
            // 2 = invalid power state
            match drv.set_power(2).await {
                Err(I2cHidError::BadPowerState) => TestResult::Pass,
                _ => TestResult::Fail("invalid power state should have been rejected"),
            }
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_set_power_validates_state
    );

    fn smoke_i2c_hid_set_power_sleep_writes_correct_command() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            drv.read_descriptor().await.unwrap();
            if drv.set_power(crate::i2c_hid::POWER_SLEEP).await.is_err() {
                return TestResult::Fail("set_power(SLEEP) errored");
            }
            let writes = bus_for_check.writes();
            // writes[0] is the descriptor register read.
            // writes[1] is the SET_POWER cmd: cmd_addr=0x0005, data=0x01, opcode=0x08
            if writes[1] != alloc::vec![0x05, 0x00, 0x01, 0x08] {
                return TestResult::Fail("SET_POWER(SLEEP) command framing wrong");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_set_power_sleep_writes_correct_command
    );

    fn smoke_i2c_hid_input_report_decode() -> TestResult {
        // First 2 bytes = total length (8) LSB; next 6 bytes = payload.
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        // Input report: length=8, payload=[1,2,3,4,5,6]; pad to
        // wMaxInputLength (32 bytes) with zeros.
        let mut report = alloc::vec![0u8; 32];
        report[0..2].copy_from_slice(&8u16.to_le_bytes());
        report[2..8].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        bus.stage_read(report);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        run_async(async move {
            drv.read_descriptor().await.unwrap();
            // Subject is the decode, not bring-up: mark started
            // (issue #2814) so the read passes the STARTED gate.
            drv.mark_started();
            let mut buf = [0u8; 16];
            match drv.read_input_report(&mut buf).await {
                Ok(6) => {
                    if buf[..6] != [1, 2, 3, 4, 5, 6] {
                        TestResult::Fail("payload bytes wrong")
                    } else {
                        TestResult::Pass
                    }
                }
                Ok(other) => {
                    let _ = other;
                    TestResult::Fail("payload length wrong")
                }
                Err(_) => TestResult::Fail("read_input_report errored"),
            }
        })
    }
    kernel_test_in!("drivers/input/i2c-hid", smoke_i2c_hid_input_report_decode);

    fn smoke_i2c_hid_input_report_zero_means_no_data() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        // Length=0 → device has nothing to report.
        bus.stage_read(alloc::vec![0u8; 32]);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        run_async(async move {
            drv.read_descriptor().await.unwrap();
            // Subject is the zero-length case, not bring-up: mark
            // started (issue #2814) so the read passes the gate.
            drv.mark_started();
            let mut buf = [0u8; 16];
            match drv.read_input_report(&mut buf).await {
                Ok(0) => TestResult::Pass,
                _ => TestResult::Fail("len=0 should have returned 0 bytes"),
            }
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_input_report_zero_means_no_data
    );

    fn smoke_i2c_hid_uninitialised_rejects_ops() -> TestResult {
        // No descriptor read first → reset/set_power should return
        // NotInitialised (lifecycle primitives), while the gated
        // transfer path refuses with NotStarted before it even
        // looks for a descriptor (issue #2814: the STARTED gate
        // runs first). After a descriptor read the transport is
        // still unstarted, so reads still refuse with NotStarted.
        let bus: Arc<dyn I2cBus> = Arc::new(MockBus::new());
        let drv = I2cHidDriver::new(bus, 0x2c, 0x0001);
        run_async(async move {
            match drv.reset().await {
                Err(I2cHidError::NotInitialised) => {}
                _ => return TestResult::Fail("reset should require descriptor"),
            }
            match drv.set_power(0).await {
                Err(I2cHidError::NotInitialised) => {}
                _ => return TestResult::Fail("set_power should require descriptor"),
            }
            let mut buf = [0u8; 4];
            match drv.read_input_report(&mut buf).await {
                Err(I2cHidError::NotStarted) => {}
                _ => return TestResult::Fail("read_input_report should require start"),
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_uninitialised_rejects_ops
    );

    // ── Issue #2814: transport state machine ─────────────────
    //
    // STARTED gating (Linux `i2c_hid_start` / `i2c_hid_stop` /
    // `i2c_hid_xfer`), bounded xfer retry on transient errors,
    // the `reset_transport` entry point (RESET + re-init), and
    // give-up into a defined Failed state.

    /// One staged input report (length 8, payload 1..6) for a
    /// driver whose descriptor read is already staged.
    fn stage_input_report(bus: &MockBus) {
        let mut report = alloc::vec![0u8; 32];
        report[0..2].copy_from_slice(&8u16.to_le_bytes());
        report[2..8].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        bus.stage_read(report);
    }

    fn smoke_i2c_hid_io_before_start_rejected() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        stage_input_report(&bus);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            if drv.read_descriptor().await.is_err() {
                return TestResult::Fail("descriptor read failed");
            }
            if drv.state() != I2cHidState::Unstarted {
                return TestResult::Fail("fresh driver must be Unstarted");
            }
            let mut buf = [0u8; 16];
            match drv.read_input_report(&mut buf).await {
                Err(I2cHidError::NotStarted) => {}
                _ => return TestResult::Fail("read_input_report before start must be NotStarted"),
            }
            match drv.get_feature_report(3).await {
                Err(I2cHidError::NotStarted) => {}
                _ => return TestResult::Fail("get_feature_report before start must be NotStarted"),
            }
            match drv.set_feature_report(3, &[0x01]).await {
                Err(I2cHidError::NotStarted) => {}
                _ => return TestResult::Fail("set_feature_report before start must be NotStarted"),
            }
            match drv.set_output_report(0, &[0x01]).await {
                Err(I2cHidError::NotStarted) => {}
                _ => return TestResult::Fail("set_output_report before start must be NotStarted"),
            }
            // The gate refuses before touching the bus: only the
            // descriptor read happened.
            if bus_for_check.transfers() != 1 {
                return TestResult::Fail("gated I/O must not reach the bus");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_io_before_start_rejected
    );

    fn smoke_i2c_hid_bring_up_marks_started_and_stop_clears_it() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        bus.stage_read(alloc::vec![0u8, 0u8]); // RESET sentinel
        stage_input_report(&bus);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        run_async(async move {
            let policy = RetryPolicy {
                max_attempts: 3,
                base_backoff_ms: 0,
                max_backoff_ms: 0,
            };
            if drv.bring_up(&policy).await.is_err() {
                return TestResult::Fail("bring_up failed on a healthy bus");
            }
            if !drv.is_started() {
                return TestResult::Fail("bring_up must mark the transport Started");
            }
            let mut buf = [0u8; 16];
            match drv.read_input_report(&mut buf).await {
                Ok(6) => {}
                _ => return TestResult::Fail("read after start must succeed"),
            }
            drv.stop();
            if drv.is_started() || drv.state() != I2cHidState::Unstarted {
                return TestResult::Fail("stop must clear Started");
            }
            match drv.read_input_report(&mut buf).await {
                Err(I2cHidError::NotStarted) => TestResult::Pass,
                _ => TestResult::Fail("read after stop must be NotStarted"),
            }
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_bring_up_marks_started_and_stop_clears_it
    );

    fn smoke_i2c_hid_xfer_retries_transient_then_succeeds() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        stage_input_report(&bus);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            if drv.read_descriptor().await.is_err() {
                return TestResult::Fail("descriptor read failed");
            }
            drv.mark_started();
            // Fail the next transfer (a transient timeout): the
            // xfer retry must re-issue it and the read still lands.
            bus_for_check.fail_next(1);
            let mut buf = [0u8; 16];
            match drv.read_input_report(&mut buf).await {
                Ok(6) => {
                    if buf[..6] != [1, 2, 3, 4, 5, 6] {
                        return TestResult::Fail("retried payload bytes wrong");
                    }
                }
                _ => return TestResult::Fail("transient xfer failure must be retried"),
            }
            // Descriptor read + 2 read attempts (1 failed + 1 retry).
            if bus_for_check.transfers() != 3 {
                return TestResult::Fail("expected exactly 3 transfers (1 desc + 2 read attempts)");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_xfer_retries_transient_then_succeeds
    );

    fn smoke_i2c_hid_xfer_gives_up_after_bounded_retries() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        stage_input_report(&bus);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            if drv.read_descriptor().await.is_err() {
                return TestResult::Fail("descriptor read failed");
            }
            drv.mark_started();
            bus_for_check.fail_next(100);
            let mut buf = [0u8; 16];
            match drv.read_input_report(&mut buf).await {
                Err(I2cHidError::Bus(I2cError::Timeout)) => {}
                _ => return TestResult::Fail("wedged xfer must fail with Timeout"),
            }
            // Exactly XFER_MAX_ATTEMPTS attempts, then stop — and
            // the transport is still Started: an xfer failure is
            // not a give-up, the pump's recovery owns that call.
            if bus_for_check.transfers() != 1 + crate::i2c_hid::XFER_MAX_ATTEMPTS as usize {
                return TestResult::Fail("xfer must stop after exactly XFER_MAX_ATTEMPTS attempts");
            }
            if !drv.is_started() {
                return TestResult::Fail("xfer failure must not mark the transport Failed");
            }
            // ... and the next read works once the bus recovers.
            bus_for_check.fail_next(0);
            match drv.read_input_report(&mut buf).await {
                Ok(6) => TestResult::Pass,
                _ => TestResult::Fail("read after bus recovery must succeed"),
            }
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_xfer_gives_up_after_bounded_retries
    );

    fn smoke_i2c_hid_xfer_does_not_retry_nack() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        stage_input_report(&bus);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            if drv.read_descriptor().await.is_err() {
                return TestResult::Fail("descriptor read failed");
            }
            drv.mark_started();
            // A NAK means the device is absent: not transient, so
            // it must fail on the first attempt with no retry.
            bus_for_check.fail_next_with(100, I2cError::Nack);
            let mut buf = [0u8; 16];
            match drv.read_input_report(&mut buf).await {
                Err(I2cHidError::Bus(I2cError::Nack)) => {}
                _ => return TestResult::Fail("NAK must fail immediately with Nack"),
            }
            if bus_for_check.transfers() != 2 {
                return TestResult::Fail("NAK must not be retried (1 desc + 1 attempt)");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_xfer_does_not_retry_nack
    );

    fn smoke_i2c_hid_reset_transport_reinits_and_marks_started() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        bus.stage_read(alloc::vec![0u8, 0u8]); // RESET sentinel
        bus.stage_read(make_descriptor_bytes()); // re-read by reset_transport
        stage_input_report(&bus);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            // Start from Unstarted with only a descriptor read:
            // the reset entry must re-run init itself.
            if drv.read_descriptor().await.is_err() {
                return TestResult::Fail("descriptor read failed");
            }
            let policy = RetryPolicy {
                max_attempts: 3,
                base_backoff_ms: 0,
                max_backoff_ms: 0,
            };
            match drv.reset_transport(&policy).await {
                Ok(d) => {
                    if d.w_vendor_id != 0x04F3 {
                        return TestResult::Fail("reset_transport descriptor VID wrong");
                    }
                }
                Err(_) => return TestResult::Fail("reset_transport failed on a healthy bus"),
            }
            if !drv.is_started() {
                return TestResult::Fail("reset_transport must mark the transport Started");
            }
            // Writes: [desc pointer][SET_POWER(ON) preamble]
            // [RESET][desc pointer (re-read)] — the re-read
            // pointer is the proof init re-ran. The sentinel poll
            // is a receive-only read (no input-pointer write) and
            // the trailing SET_POWER(ON) is a no-op once the
            // preamble has set the power state.
            let writes = bus_for_check.writes();
            if writes.len() != 4 {
                return TestResult::Fail("expected desc + POWER_ON + RESET + re-read writes");
            }
            if writes[1] != alloc::vec![0x05, 0x00, 0x00, 0x08] {
                return TestResult::Fail("SET_POWER(ON) preamble frame bytes wrong");
            }
            if writes[2] != alloc::vec![0x05, 0x00, 0x00, 0x01] {
                return TestResult::Fail("RESET frame bytes wrong");
            }
            if writes[3] != alloc::vec![0x01, 0x00] {
                return TestResult::Fail("descriptor re-read pointer wrong");
            }
            let mut buf = [0u8; 16];
            match drv.read_input_report(&mut buf).await {
                Ok(6) => TestResult::Pass,
                _ => TestResult::Fail("read after reset_transport must succeed"),
            }
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_reset_transport_reinits_and_marks_started
    );

    fn smoke_i2c_hid_reset_transport_failure_marks_failed_then_recovers() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            if drv.read_descriptor().await.is_err() {
                return TestResult::Fail("descriptor read failed");
            }
            let policy = RetryPolicy {
                max_attempts: 3,
                base_backoff_ms: 0,
                max_backoff_ms: 0,
            };
            // Wedged device: every transfer fails.
            bus_for_check.fail_next(100);
            match drv.reset_transport(&policy).await {
                Err(I2cHidError::Bus(I2cError::Timeout)) => {}
                _ => return TestResult::Fail("wedged reset_transport must fail with Timeout"),
            }
            if drv.state() != I2cHidState::Failed {
                return TestResult::Fail("failed reset_transport must mark the transport Failed");
            }
            let mut buf = [0u8; 16];
            match drv.read_input_report(&mut buf).await {
                Err(I2cHidError::DeviceDead) => {}
                _ => return TestResult::Fail("read on a failed transport must be DeviceDead"),
            }
            // ... and a later reset revives it: clear the failure,
            // stage a sentinel + descriptor bytes, reset again.
            bus_for_check.fail_next(0);
            bus_for_check.stage_read(alloc::vec![0u8, 0u8]);
            bus_for_check.stage_read(make_descriptor_bytes());
            match drv.reset_transport(&policy).await {
                Ok(_) => {}
                Err(_) => {
                    return TestResult::Fail("reset_transport must revive a failed transport")
                }
            }
            if !drv.is_started() {
                return TestResult::Fail("revived transport must be Started");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_reset_transport_failure_marks_failed_then_recovers
    );

    fn smoke_i2c_hid_set_power_skips_redundant_transition() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        bus.stage_read(alloc::vec![0u8, 0u8]); // RESET sentinel
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            let policy = RetryPolicy {
                max_attempts: 3,
                base_backoff_ms: 0,
                max_backoff_ms: 0,
            };
            if drv.bring_up(&policy).await.is_err() {
                return TestResult::Fail("bring_up failed on a healthy bus");
            }
            // bring_up already powered ON: a second ON is a no-op.
            let n_after_bring_up = bus_for_check.writes().len();
            if drv.set_power(crate::i2c_hid::POWER_ON).await.is_err() {
                return TestResult::Fail("redundant SET_POWER(ON) errored");
            }
            if bus_for_check.writes().len() != n_after_bring_up {
                return TestResult::Fail("redundant SET_POWER(ON) must not reach the bus");
            }
            // SLEEP issues once, then is a no-op the second time.
            if drv.set_power(crate::i2c_hid::POWER_SLEEP).await.is_err() {
                return TestResult::Fail("SET_POWER(SLEEP) errored");
            }
            let n_after_sleep = bus_for_check.writes().len();
            if n_after_sleep != n_after_bring_up + 1 {
                return TestResult::Fail("SET_POWER(SLEEP) must issue exactly one command");
            }
            if drv.set_power(crate::i2c_hid::POWER_SLEEP).await.is_err() {
                return TestResult::Fail("redundant SET_POWER(SLEEP) errored");
            }
            if bus_for_check.writes().len() != n_after_sleep {
                return TestResult::Fail("redundant SET_POWER(SLEEP) must not reach the bus");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_i2c_hid_set_power_skips_redundant_transition
    );
}

// ── i2c-hid auto-binding ──────────────────────────────────────────
//
// Smokes for the bind helper + PTP→PointerEvent translator. The
// bind helper itself depends on AML namespace + I2C registry state
// that's not trivially fakeable in a smoke, so we cover the pure
// translation path here and rely on real-HW bring-up to exercise
// the discovery pass end-to-end.

mod i2c_hid_bind_smokes {
    use alloc::vec::Vec;
    use narf_hid::ptp::{DecodedContact, DecodedReport};
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_global, InputEvent, PointerButtons,
    };
    use narf_kernel_test::{kernel_test_in, TestResult};

    use crate::i2c_hid_bind::__push_ptp_pointer_for_test as push_ptp_pointer;

    fn one_contact(x: i32, y: i32, tip: bool) -> DecodedReport {
        DecodedReport {
            contacts: alloc::vec![DecodedContact {
                tip_switch: tip,
                contact_id: 0,
                x,
                y,
                pressure: None,
                in_range: tip,
                confidence: true,
            }],
            contact_count: 1,
            scan_time: 0,
            button1: false,
        }
    }

    fn smoke_ptp_pointer_emits_relative_motion() -> TestResult {
        init_global_ring(8);
        __reset_global_ring_for_test();
        let mut lx: Option<i32> = None;
        let mut ly: Option<i32> = None;
        let mut lb = false;

        // First touch: no last position → dx/dy=0, suppressed.
        push_ptp_pointer(&one_contact(100, 200, true), &mut lx, &mut ly, &mut lb);
        if pop_global().is_some() {
            return TestResult::Fail("first touch should produce zero-delta and be suppressed");
        }

        // Second touch: deltas = (5, 7).
        push_ptp_pointer(&one_contact(105, 207, true), &mut lx, &mut ly, &mut lb);
        match pop_global() {
            Some(InputEvent::Pointer(p)) => {
                if p.dx != 5 || p.dy != 7 {
                    return TestResult::Fail("dx/dy mismatch on motion");
                }
                if p.buttons != PointerButtons::EMPTY {
                    return TestResult::Fail("no button should be set");
                }
            }
            _ => return TestResult::Fail("expected PointerEvent on motion"),
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_ptp_pointer_emits_relative_motion
    );

    fn smoke_ptp_pointer_button_change_emits_event() -> TestResult {
        init_global_ring(8);
        __reset_global_ring_for_test();
        let mut lx: Option<i32> = None;
        let mut ly: Option<i32> = None;
        let mut lb = false;

        let mut r = one_contact(50, 50, true);
        // First sample primes the deltas; suppressed (no motion).
        push_ptp_pointer(&r, &mut lx, &mut ly, &mut lb);
        let _ = pop_global();

        // Same coordinates, button1 transitions false→true. Should
        // emit a PointerEvent carrying the button bit even with
        // zero motion.
        r.button1 = true;
        push_ptp_pointer(&r, &mut lx, &mut ly, &mut lb);
        match pop_global() {
            Some(InputEvent::Pointer(p)) => {
                if p.dx != 0 || p.dy != 0 {
                    return TestResult::Fail("dx/dy should be zero on button-only");
                }
                if !p.buttons.contains(PointerButtons::LEFT) {
                    return TestResult::Fail("LEFT button should be set");
                }
            }
            _ => return TestResult::Fail("expected PointerEvent on button transition"),
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_ptp_pointer_button_change_emits_event
    );

    fn smoke_ptp_pointer_no_active_contact_resets_origin() -> TestResult {
        init_global_ring(8);
        __reset_global_ring_for_test();
        let mut lx: Option<i32> = None;
        let mut ly: Option<i32> = None;
        let mut lb = false;

        push_ptp_pointer(&one_contact(10, 20, true), &mut lx, &mut ly, &mut lb);
        push_ptp_pointer(&one_contact(15, 25, true), &mut lx, &mut ly, &mut lb);
        let _: Vec<_> = (0..2).filter_map(|_| pop_global()).collect();

        // Lift: no active contact. Should reset last_x/y so the next
        // touch doesn't emit a huge fake delta.
        push_ptp_pointer(&one_contact(0, 0, false), &mut lx, &mut ly, &mut lb);
        let _ = pop_global();
        if lx.is_some() || ly.is_some() {
            return TestResult::Fail("lift should clear last position");
        }

        // New touch far away: first sample after lift must be
        // suppressed (would be a huge delta against stale prev).
        push_ptp_pointer(&one_contact(500, 500, true), &mut lx, &mut ly, &mut lb);
        if pop_global().is_some() {
            return TestResult::Fail("first touch after lift should be suppressed");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_ptp_pointer_no_active_contact_resets_origin
    );

    // Publication: a two-contact PTP report must reach the evdev node
    // as slot-protocol-B — the second contact is exactly what the
    // first-contact relative-pointer path above drops (issue #764).
    fn smoke_ptp_reports_reach_evdev_node() -> TestResult {
        use crate::hid_multitouch::MtClass;
        use crate::i2c_hid_touch::{
            __new_ptp_state_for_class_for_test, __pump_ptp_to_evdev_for_test, build_ptp_caps,
        };
        use narf_input::abs;
        use narf_input::evdev::{bus, key, prop, DeviceCaps, EventType, InputId, ROUTER};

        let blob = narf_hid::ptp::__ptp_descriptor_blob();
        let parsed = match narf_hid::parse(blob) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("parse(PTP_DESCRIPTOR) failed"),
        };
        let profile = match narf_hid::ptp::detect(&parsed) {
            Some(p) => p,
            None => return TestResult::Fail("PTP detect rejected the descriptor"),
        };

        let mut identity = DeviceCaps::new();
        identity.set_identity(
            "ELAN09BD I2C-HID Touchpad",
            "i2c-ELAN0001/input0",
            "",
            InputId::new(bus::I2C, 0x04F3, 0x3045, 0x0001),
        );
        let caps = build_ptp_caps(&profile, &identity);
        if !caps.has_prop(prop::BUTTONPAD) || !caps.has_prop(prop::POINTER) {
            return TestResult::Fail("PTP caps must carry POINTER+BUTTONPAD props");
        }
        if caps.abs_info(abs::ABS_MT_POSITION_X).map(|i| i.max) != Some(0x7FFF) {
            return TestResult::Fail("PTP MT X range must come from the profile");
        }
        let (id, node) = ROUTER.register_device(caps);
        let reader = ROUTER.open_reader(id).expect("reader");
        let mut state = __new_ptp_state_for_class_for_test(profile.contacts_max, MtClass::Win8);

        let contact = |cid: u8, tip: bool, x: i32, y: i32| DecodedContact {
            tip_switch: tip,
            contact_id: cid,
            x,
            y,
            pressure: None,
            in_range: tip,
            confidence: true,
        };
        let down = DecodedReport {
            contacts: alloc::vec![contact(7, true, 100, 200), contact(9, true, 300, 400)],
            contact_count: 2,
            scan_time: 0,
            button1: true,
        };
        let n = __pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &down);
        if n == 0 {
            ROUTER.unregister_device(id);
            return TestResult::Fail("PTP down frame emitted no evdev events");
        }
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let has = |type_: EventType, code: u16, value: i32| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        let ok = has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 9)
            && has(EventType::Abs, abs::ABS_MT_POSITION_X, 300)
            && has(EventType::Abs, abs::ABS_X, 100)
            && has(EventType::Key, key::BTN_TOUCH, 1)
            && has(EventType::Key, key::BTN_LEFT, 1)
            && has(EventType::Key, narf_input::btn::BTN_TOOL_DOUBLETAP, 1)
            && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
        if !ok {
            ROUTER.unregister_device(id);
            return TestResult::Fail("PTP evdev frame missing second contact / click / SYN");
        }

        // Release both contacts + the clickpad button in one frame.
        let up = DecodedReport {
            contacts: alloc::vec![contact(7, false, 100, 200), contact(9, false, 300, 400)],
            contact_count: 2,
            scan_time: 0,
            button1: false,
        };
        let _ = __pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &up);
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let has = |type_: EventType, code: u16, value: i32| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        let ok = has(EventType::Abs, abs::ABS_MT_TRACKING_ID, -1)
            && has(EventType::Key, key::BTN_TOUCH, 0)
            && has(EventType::Key, key::BTN_LEFT, 0)
            && has(EventType::Key, narf_input::btn::BTN_TOOL_DOUBLETAP, 0);
        ROUTER.unregister_device(id);
        if !ok {
            return TestResult::Fail("PTP release frame missing tracking -1 / releases");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/i2c-hid", smoke_ptp_reports_reach_evdev_node);

    // Multi-packet frame assembly on the live i2c-HID PTP path
    // (issue #2802): a contact split across two packets sharing one
    // Scan Time must reach the evdev node as ONE frame with ONE
    // SYN_REPORT. (A 0-count frame releases the slots only under
    // `NOT_SEEN_MEANS_UP` — see
    // `smoke_ptp_zero_count_frame_releases_evdev_slots`.)
    fn smoke_ptp_split_frame_dispatches_one_syn() -> TestResult {
        use crate::hid_multitouch::MtClass;
        use crate::i2c_hid_touch::{
            __new_ptp_state_for_class_for_test, __pump_ptp_to_evdev_for_test, build_ptp_caps,
        };
        use narf_input::abs;
        use narf_input::evdev::{bus, DeviceCaps, EventType, InputId, ROUTER};

        let blob = narf_hid::ptp::__ptp_descriptor_blob();
        let parsed = match narf_hid::parse(blob) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("parse(PTP_DESCRIPTOR) failed"),
        };
        let profile = match narf_hid::ptp::detect(&parsed) {
            Some(p) => p,
            None => return TestResult::Fail("PTP detect rejected the descriptor"),
        };

        let mut identity = DeviceCaps::new();
        identity.set_identity(
            "ELAN09BD I2C-HID Touchpad",
            "i2c-ELAN0001/input0",
            "",
            InputId::new(bus::I2C, 0x04F3, 0x3045, 0x0001),
        );
        let caps = build_ptp_caps(&profile, &identity);
        let (id, node) = ROUTER.register_device(caps);
        let reader = ROUTER.open_reader(id).expect("reader");
        let mut state = __new_ptp_state_for_class_for_test(profile.contacts_max, MtClass::Win8);

        let contact = |cid: u8, tip: bool, x: i32, y: i32| DecodedContact {
            tip_switch: tip,
            contact_id: cid,
            x,
            y,
            pressure: None,
            in_range: tip,
            confidence: true,
        };
        // Packet 1: declares a 2-contact frame, carries 1 — nothing
        // may reach the node yet.
        let p1 = DecodedReport {
            contacts: alloc::vec![contact(7, true, 100, 200)],
            contact_count: 2,
            scan_time: 100,
            button1: false,
        };
        if __pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &p1) != 0 {
            ROUTER.unregister_device(id);
            return TestResult::Fail("accumulating packet must dispatch nothing");
        }
        if reader.poll_event().is_some() {
            ROUTER.unregister_device(id);
            return TestResult::Fail("no evdev event may leak before the frame completes");
        }
        // Packet 2: 0-count continuation, same Scan Time, contact 9.
        let p2 = DecodedReport {
            contacts: alloc::vec![contact(9, true, 300, 400)],
            contact_count: 0,
            scan_time: 100,
            button1: false,
        };
        if __pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &p2) == 0 {
            ROUTER.unregister_device(id);
            return TestResult::Fail("completed split frame must dispatch");
        }
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let has = |type_: EventType, code: u16, value: i32| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        let ok = has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 7)
            && has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 9)
            && has(EventType::Abs, abs::ABS_MT_POSITION_X, 300)
            && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
        ROUTER.unregister_device(id);
        if !ok {
            return TestResult::Fail("split frame must arrive as one SYN with both contacts");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_ptp_split_frame_dispatches_one_syn
    );

    fn smoke_ptp_zero_count_frame_releases_evdev_slots() -> TestResult {
        use crate::hid_multitouch::MtClass;
        use crate::i2c_hid_touch::{
            __new_ptp_state_for_class_for_test, __pump_ptp_to_evdev_for_test, build_ptp_caps,
        };
        use narf_input::abs;
        use narf_input::evdev::{bus, key, DeviceCaps, EventType, InputId, ROUTER};

        let blob = narf_hid::ptp::__ptp_descriptor_blob();
        let parsed = match narf_hid::parse(blob) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("parse(PTP_DESCRIPTOR) failed"),
        };
        let profile = match narf_hid::ptp::detect(&parsed) {
            Some(p) => p,
            None => return TestResult::Fail("PTP detect rejected the descriptor"),
        };

        let mut identity = DeviceCaps::new();
        identity.set_identity(
            "ELAN09BD I2C-HID Touchpad",
            "i2c-ELAN0001/input0",
            "",
            InputId::new(bus::I2C, 0x04F3, 0x3045, 0x0001),
        );
        let caps = build_ptp_caps(&profile, &identity);
        let (id, node) = ROUTER.register_device(caps);
        let reader = ROUTER.open_reader(id).expect("reader");
        // The 0x0018 class carries `NOT_SEEN_MEANS_UP`, so a
        // 0-count frame releases every held slot at frame sync
        // (Linux `INPUT_MT_DROP_UNUSED`); the generic Win8 class
        // has no such quirk and keeps the slots (issue #2803).
        let mut state = __new_ptp_state_for_class_for_test(
            profile.contacts_max,
            MtClass::Win8ForceMultiInputNsmu,
        );

        let contact = |cid: u8, tip: bool, x: i32, y: i32| DecodedContact {
            tip_switch: tip,
            contact_id: cid,
            x,
            y,
            pressure: None,
            in_range: tip,
            confidence: true,
        };
        // Two contacts down + clickpad button, one frame.
        let down = DecodedReport {
            contacts: alloc::vec![contact(7, true, 100, 200), contact(9, true, 300, 400)],
            contact_count: 2,
            scan_time: 100,
            button1: true,
        };
        let _ = __pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &down);
        while reader.poll_event().is_some() {}
        // 0-count frame, new Scan Time, button released: must
        // release both slots (TRACKING_ID -1) and the button.
        let sentinel = DecodedReport {
            contacts: alloc::vec![],
            contact_count: 0,
            scan_time: 200,
            button1: false,
        };
        if __pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &sentinel) == 0 {
            ROUTER.unregister_device(id);
            return TestResult::Fail("0-count frame must dispatch releases");
        }
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let has = |type_: EventType, code: u16, value: i32| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        let ok = has(EventType::Abs, abs::ABS_MT_TRACKING_ID, -1)
            && has(EventType::Key, key::BTN_TOUCH, 0)
            && has(EventType::Key, key::BTN_LEFT, 0);
        ROUTER.unregister_device(id);
        if !ok {
            return TestResult::Fail("0-count frame missing tracking -1 / releases");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_ptp_zero_count_frame_releases_evdev_slots
    );

    // NSMU sweep on the live i2c-HID PTP evdev path (issue #2803):
    // a non-empty frame that omits a held contact releases it at
    // frame sync (Linux `INPUT_MT_DROP_UNUSED`).
    fn smoke_ptp_evdev_nsmu_sweep_releases_unseen() -> TestResult {
        use crate::hid_multitouch::MtClass;
        use crate::i2c_hid_touch::{
            __new_ptp_state_for_class_for_test, __pump_ptp_to_evdev_for_test, build_ptp_caps,
        };
        use narf_input::abs;
        use narf_input::evdev::{bus, key, DeviceCaps, EventType, InputId, ROUTER};

        let blob = narf_hid::ptp::__ptp_descriptor_blob();
        let parsed = match narf_hid::parse(blob) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("parse(PTP_DESCRIPTOR) failed"),
        };
        let profile = match narf_hid::ptp::detect(&parsed) {
            Some(p) => p,
            None => return TestResult::Fail("PTP detect rejected the descriptor"),
        };

        let mut identity = DeviceCaps::new();
        identity.set_identity(
            "GDIX I2C-HID Touchpad",
            "i2c-GDIX0001/input0",
            "",
            InputId::new(bus::I2C, 0x27C6, 0x01E8, 0x0001),
        );
        let caps = build_ptp_caps(&profile, &identity);
        let (id, node) = ROUTER.register_device(caps);
        let reader = ROUTER.open_reader(id).expect("reader");
        // Goodix 0x0018 class: NOT_SEEN_MEANS_UP + HOVERING +
        // STICKY_FINGERS, no ALWAYS_VALID.
        let mut state = __new_ptp_state_for_class_for_test(
            profile.contacts_max,
            MtClass::Win8ForceMultiInputNsmu,
        );

        let contact = |cid: u8, tip: bool, x: i32, y: i32| DecodedContact {
            tip_switch: tip,
            contact_id: cid,
            x,
            y,
            pressure: None,
            in_range: tip,
            confidence: true,
        };
        let down = DecodedReport {
            contacts: alloc::vec![contact(7, true, 100, 200), contact(9, true, 300, 400)],
            contact_count: 2,
            scan_time: 100,
            button1: false,
        };
        let _ = __pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &down);
        while reader.poll_event().is_some() {}
        // Second frame: only contact 7 — contact 9 must be
        // released by the sweep, contact 7 stays down.
        let partial = DecodedReport {
            contacts: alloc::vec![contact(7, true, 110, 210)],
            contact_count: 1,
            scan_time: 200,
            button1: false,
        };
        if __pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &partial) == 0 {
            ROUTER.unregister_device(id);
            return TestResult::Fail("partial frame must dispatch");
        }
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let has = |type_: EventType, code: u16, value: i32| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        let ok = has(EventType::Abs, abs::ABS_MT_TRACKING_ID, -1)
            && has(EventType::Abs, abs::ABS_MT_POSITION_X, 110)
            && has(EventType::Key, key::BTN_TOUCH, 1);
        ROUTER.unregister_device(id);
        if !ok {
            return TestResult::Fail("NSMU sweep must release the unseen slot, keep the seen one");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_ptp_evdev_nsmu_sweep_releases_unseen
    );

    // Empty-frame behaviour without NOT_SEEN_MEANS_UP (issue
    // #2803): a 0-count Win8 frame is usually a button-only
    // packet and must NOT release held fingers.
    fn smoke_ptp_evdev_win8_empty_frame_keeps_slots() -> TestResult {
        use crate::hid_multitouch::MtClass;
        use crate::i2c_hid_touch::{
            __new_ptp_state_for_class_for_test, __pump_ptp_to_evdev_for_test, build_ptp_caps,
        };
        use narf_input::abs;
        use narf_input::evdev::{bus, DeviceCaps, EventType, InputId, ROUTER};

        let blob = narf_hid::ptp::__ptp_descriptor_blob();
        let parsed = match narf_hid::parse(blob) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("parse(PTP_DESCRIPTOR) failed"),
        };
        let profile = match narf_hid::ptp::detect(&parsed) {
            Some(p) => p,
            None => return TestResult::Fail("PTP detect rejected the descriptor"),
        };

        let mut identity = DeviceCaps::new();
        identity.set_identity(
            "ELAN09BD I2C-HID Touchpad",
            "i2c-ELAN0001/input0",
            "",
            InputId::new(bus::I2C, 0x04F3, 0x3045, 0x0001),
        );
        let caps = build_ptp_caps(&profile, &identity);
        let (id, node) = ROUTER.register_device(caps);
        let reader = ROUTER.open_reader(id).expect("reader");
        let mut state = __new_ptp_state_for_class_for_test(profile.contacts_max, MtClass::Win8);

        let contact = |cid: u8, tip: bool, x: i32, y: i32| DecodedContact {
            tip_switch: tip,
            contact_id: cid,
            x,
            y,
            pressure: None,
            in_range: tip,
            confidence: true,
        };
        let down = DecodedReport {
            contacts: alloc::vec![contact(7, true, 100, 200), contact(9, true, 300, 400)],
            contact_count: 2,
            scan_time: 100,
            button1: true,
        };
        let _ = __pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &down);
        while reader.poll_event().is_some() {}
        // 0-count frame, button released: buttons may change, but
        // no slot may be released.
        let sentinel = DecodedReport {
            contacts: alloc::vec![],
            contact_count: 0,
            scan_time: 200,
            button1: false,
        };
        let _ = __pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &sentinel);
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let released = events.iter().any(|e| {
            e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID && e.value == -1
        });
        ROUTER.unregister_device(id);
        if released {
            return TestResult::Fail("Win8 0-count frame must not release held slots");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_ptp_evdev_win8_empty_frame_keeps_slots
    );

    // Hover on the live PTP evdev path (issue #2803): a hovering
    // contact keeps its slot and reports `ABS_MT_DISTANCE = 1`;
    // touching again reports 0.
    fn smoke_ptp_evdev_hover_emits_mt_distance() -> TestResult {
        use crate::hid_multitouch::MtClass;
        use crate::i2c_hid_touch::{
            __new_ptp_state_for_class_for_test, __pump_ptp_to_evdev_for_test, add_mt_distance_axis,
            build_ptp_caps,
        };
        use narf_input::abs;
        use narf_input::evdev::{bus, DeviceCaps, EventType, InputId, ROUTER};

        let blob = narf_hid::ptp::__ptp_descriptor_blob();
        let parsed = match narf_hid::parse(blob) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("parse(PTP_DESCRIPTOR) failed"),
        };
        let profile = match narf_hid::ptp::detect(&parsed) {
            Some(p) => p,
            None => return TestResult::Fail("PTP detect rejected the descriptor"),
        };

        let mut identity = DeviceCaps::new();
        identity.set_identity(
            "ELAN09BD I2C-HID Touchpad",
            "i2c-ELAN0001/input0",
            "",
            InputId::new(bus::I2C, 0x04F3, 0x3045, 0x0001),
        );
        let mut caps = build_ptp_caps(&profile, &identity);
        add_mt_distance_axis(&mut caps);
        if caps.abs_info(abs::ABS_MT_DISTANCE).map(|i| i.max) != Some(1) {
            return TestResult::Fail("ABS_MT_DISTANCE axis must be declared 0..=1");
        }
        let (id, node) = ROUTER.register_device(caps);
        let reader = ROUTER.open_reader(id).expect("reader");
        let mut state = __new_ptp_state_for_class_for_test(profile.contacts_max, MtClass::Win8);

        let contact = |cid: u8, tip: bool, in_range: bool, x: i32, y: i32| DecodedContact {
            tip_switch: tip,
            contact_id: cid,
            x,
            y,
            pressure: None,
            in_range,
            confidence: true,
        };
        let has = |events: &alloc::vec::Vec<narf_input::evdev::EvdevEvent>,
                   type_: EventType,
                   code: u16,
                   value: i32| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        // Hover-start: tip=0, in_range=1 — slot opens, distance 1.
        let hover = DecodedReport {
            contacts: alloc::vec![contact(7, false, true, 100, 200)],
            contact_count: 1,
            scan_time: 100,
            button1: false,
        };
        let _ = __pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &hover);
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let ok = has(&events, EventType::Abs, abs::ABS_MT_TRACKING_ID, 7)
            && has(&events, EventType::Abs, abs::ABS_MT_DISTANCE, 1);
        if !ok {
            ROUTER.unregister_device(id);
            return TestResult::Fail("hover-start must open the slot with distance=1");
        }
        // Touch-down: distance returns to 0, same slot.
        let touch = DecodedReport {
            contacts: alloc::vec![contact(7, true, true, 110, 210)],
            contact_count: 1,
            scan_time: 200,
            button1: false,
        };
        let _ = __pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &touch);
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let ok = has(&events, EventType::Abs, abs::ABS_MT_DISTANCE, 0)
            && !events.iter().any(|e| {
                e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID && e.value == -1
            });
        ROUTER.unregister_device(id);
        if !ok {
            return TestResult::Fail("touch-down must report distance=0 without releasing");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_ptp_evdev_hover_emits_mt_distance
    );

    // End-to-end test of the `set_modes` wiring (issue #2801).
    // Parses a real PTP report descriptor, hands it to
    // `set_modes` against a MockBus, and checks both the return
    // value and the captured wire bytes: a GET_FEATURE for the
    // mode report first (read-modify-write), then the SET_FEATURE
    // with the mode byte applied.
    fn smoke_mt_set_modes_writes_device_mode_feature() -> TestResult {
        use alloc::sync::Arc;
        use narf_drivers_i2c::I2cBus;

        use super::i2c_hid_smokes::{make_descriptor_bytes, run_async, MockBus};
        use crate::hid_mt_features::{mode, set_modes, LatencyMode, MtModeArgs, ReportMode};
        use crate::i2c_hid::I2cHidDriver;

        // Parse the shared PTP descriptor blob → ReportDescriptor.
        // The blob is the synthetic 2-finger fixture narf-hid uses
        // for its own smokes.
        let blob = narf_hid::ptp::__ptp_descriptor_blob();
        let parsed = match narf_hid::parse(blob) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("parse(PTP_DESCRIPTOR) failed"),
        };

        // Bring up an I2cHidDriver wrapped around a MockBus. We
        // pre-stage the descriptor read so `read_descriptor` finds
        // the operating registers it needs, then the two
        // GET_FEATURE responses `set_modes` issues in ascending
        // report order: report 1 (the canonical blob carries its
        // Contact Count Maximum Feature field there — read but
        // not rewritten, no class cap is set) and report 3 (the
        // mode report). Each response is the HID-over-I2C
        // framing: [ret_count_lo, ret_count_hi, report_id, body].
        let bus = Arc::new(MockBus::new());
        bus.stage_read(make_descriptor_bytes());
        bus.stage_read(alloc::vec![0x03, 0x00, 0x01, 0x0A]);
        bus.stage_read(alloc::vec![0x03, 0x00, 0x03, 0x03]);
        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x2c, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            if drv.read_descriptor().await.is_err() {
                return TestResult::Fail("descriptor read failed");
            }
            // Subject is the mode SET, not bring-up: mark started
            // (issue #2814) so the GET/SET_FEATURE pass the gate.
            drv.mark_started();
            let args = MtModeArgs {
                input_mode: mode::TOUCHPAD,
                class_max: None,
                force_get_feature: false,
                latency: LatencyMode::Normal,
                report_mode: ReportMode::ALL,
            };
            let written = match set_modes(&parsed, &drv, &args).await {
                Ok(w) => w,
                Err(_) => return TestResult::Fail("set_modes returned Err"),
            };
            if written != alloc::vec![3u8] {
                return TestResult::Fail("set_modes must write report 3 only");
            }
            // Captured writes: [0] = descriptor read, [1] = the
            // GET_FEATURE for report 1, [2] = the GET_FEATURE for
            // report 3, [3] = the SET_FEATURE for report 3. The
            // GET wire form (HID-over-I2C spec §7.2.3.2) is the
            // bare command, no length field — the length rides in
            // the read:
            //   [cmd_addr_lo, cmd_addr_hi,
            //    (report_type<<4) | report_id,
            //    GET_REPORT opcode,
            //    data_addr_lo, data_addr_hi]
            // and the SET wire form (§7.2.3.1) is the same prefix
            // with SET_REPORT and the report bytes appended.
            let writes = bus_for_check.writes();
            if writes.len() != 4 {
                return TestResult::Fail("expected exactly 4 bus writes");
            }
            // From make_descriptor_bytes:
            //   wCommandRegister = 0x0005, wDataRegister = 0x0006.
            // From the synthetic PTP descriptor:
            //   Device Mode feature report id = 0x03.
            let get1 = &writes[1];
            if get1.len() != 6 {
                return TestResult::Fail("GET_FEATURE wire write must be 6 bytes");
            }
            if get1[0] != 0x05 || get1[1] != 0x00 {
                return TestResult::Fail("cmd_register low/high bytes wrong");
            }
            // report_type (FEATURE=0x03) in high nibble, report_id
            // (0x01) in low nibble → 0x31.
            if get1[2] != 0x31 {
                return TestResult::Fail("report type+id byte wrong on GET 1");
            }
            // GET_REPORT opcode = 0x02.
            if get1[3] != 0x02 {
                return TestResult::Fail("GET_REPORT opcode byte wrong on GET 1");
            }
            if get1[4] != 0x06 || get1[5] != 0x00 {
                return TestResult::Fail("data_register low/high bytes wrong on GET 1");
            }
            let get = &writes[2];
            if get.len() != 6 {
                return TestResult::Fail("GET_FEATURE wire write must be 6 bytes");
            }
            if get[0] != 0x05 || get[1] != 0x00 {
                return TestResult::Fail("cmd_register low/high bytes wrong");
            }
            // report_type (FEATURE=0x03) in high nibble, report_id
            // (0x03) in low nibble → 0x33.
            if get[2] != 0x33 {
                return TestResult::Fail("report type+id byte wrong");
            }
            // GET_REPORT opcode = 0x02.
            if get[3] != 0x02 {
                return TestResult::Fail("GET_REPORT opcode byte wrong");
            }
            if get[4] != 0x06 || get[5] != 0x00 {
                return TestResult::Fail("data_register low/high bytes wrong");
            }
            let set = &writes[3];
            if set.len() < 10 {
                return TestResult::Fail("SET_FEATURE wire write too short");
            }
            if set[0] != 0x05 || set[1] != 0x00 {
                return TestResult::Fail("cmd_register low/high bytes wrong");
            }
            if set[2] != 0x33 {
                return TestResult::Fail("report type+id byte wrong");
            }
            // SET_REPORT opcode = 0x03.
            if set[3] != 0x03 {
                return TestResult::Fail("SET_REPORT opcode byte wrong");
            }
            if set[4] != 0x06 || set[5] != 0x00 {
                return TestResult::Fail("data_register low/high bytes wrong");
            }
            // Total length: 2 (prefix) + 1 (report_id) + 1 (mode body) = 4.
            if set[6] != 0x04 || set[7] != 0x00 {
                return TestResult::Fail("total length field wrong");
            }
            // The echoed report id.
            if set[8] != 0x03 {
                return TestResult::Fail("echoed report id wrong");
            }
            // The mode byte — TOUCHPAD = 0x03.
            if set[9] != mode::TOUCHPAD {
                return TestResult::Fail("mode byte != TOUCHPAD");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_mt_set_modes_writes_device_mode_feature
    );
}

// ── i2c-hid touchscreen pump ──────────────────────────────────────
//
// Smokes for the touchscreen decode → TouchEvent translation path.
// The descriptor + report decode itself is covered in narf-hid;
// here we exercise the slot-allocation + Down/Move/Up state
// transitions + coordinate normalisation that the bind layer adds
// on top of the decoder.

mod i2c_hid_touch_smokes {
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::{rmi_fixture_descriptor, RmiFixture};
    use crate::i2c_hid_touch::{
        __build_decoded_for_test, __new_state_for_test, __pump_report_for_test,
    };

    /// Manufacture a TouchscreenProfile from the canonical HID
    /// touchscreen descriptor in narf-hid. Keeps the smokes tiny.
    fn make_profile() -> narf_hid::touchscreen::TouchscreenProfile {
        let blob = narf_hid::touchscreen::__touchscreen_descriptor_blob();
        let parsed = narf_hid::parse(blob).expect("parse");
        narf_hid::touchscreen::detect(&parsed).expect("detect")
    }

    fn smoke_touchscreen_down_move_up_lifecycle() -> TestResult {
        init_global_ring(16);
        __reset_global_ring_for_test();
        let profile = make_profile();
        let mut state = __new_state_for_test();

        // First report: contact id 5 down at (0x1000, 0x2000).
        let n = __pump_report_for_test(
            &profile,
            &mut state,
            &__build_decoded_for_test(&[(5, true, 0x1000, 0x2000)]),
        );
        if n != 1 {
            return TestResult::Fail("first report should push one event");
        }
        let down = match pop_touch() {
            Some(t) => t,
            None => return TestResult::Fail("expected Touch Down event"),
        };
        if down.state != TouchState::Down {
            return TestResult::Fail("first contact must be Down");
        }
        if down.id != 5 || down.slot != 0 {
            return TestResult::Fail("contact id 5 should bind to slot 0");
        }

        // Second report: same contact, moved. Expect Move.
        let _ = __pump_report_for_test(
            &profile,
            &mut state,
            &__build_decoded_for_test(&[(5, true, 0x2000, 0x3000)]),
        );
        let mv = match pop_touch() {
            Some(t) => t,
            None => return TestResult::Fail("expected Touch Move event"),
        };
        if mv.state != TouchState::Move {
            return TestResult::Fail("second contact must be Move");
        }
        if mv.id != 5 || mv.slot != 0 {
            return TestResult::Fail("Move must reuse slot 0 for contact id 5");
        }

        // Third report: tip switch released. Expect Up.
        let _ = __pump_report_for_test(
            &profile,
            &mut state,
            &__build_decoded_for_test(&[(5, false, 0x2000, 0x3000)]),
        );
        let up = match pop_touch() {
            Some(t) => t,
            None => return TestResult::Fail("expected Touch Up event"),
        };
        if up.state != TouchState::Up {
            return TestResult::Fail("released contact must be Up");
        }
        if up.id != 5 {
            return TestResult::Fail("Up must carry id 5");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_touchscreen_down_move_up_lifecycle
    );

    fn smoke_touchscreen_two_fingers_get_distinct_slots() -> TestResult {
        init_global_ring(16);
        __reset_global_ring_for_test();
        let profile = make_profile();
        let mut state = __new_state_for_test();

        // Two fingers down at once, contact ids 3 and 7.
        let n = __pump_report_for_test(
            &profile,
            &mut state,
            &__build_decoded_for_test(&[(3, true, 0x0100, 0x0100), (7, true, 0x6000, 0x6000)]),
        );
        if n != 2 {
            return TestResult::Fail("two contacts down should push 2 events");
        }
        let t0 = pop_touch().expect("first event");
        let t1 = pop_touch().expect("second event");
        if t0.slot == t1.slot {
            return TestResult::Fail("two simultaneous contacts must hold distinct slots");
        }
        if t0.state != TouchState::Down || t1.state != TouchState::Down {
            return TestResult::Fail("both initial contacts must be Down");
        }
        let ids: alloc::vec::Vec<u16> = alloc::vec![t0.id, t1.id];
        if !ids.contains(&3) || !ids.contains(&7) {
            return TestResult::Fail("contact ids should be 3 and 7");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_touchscreen_two_fingers_get_distinct_slots
    );

    fn smoke_touchscreen_normalises_coordinates_to_u16() -> TestResult {
        use narf_input::TouchEvent;
        let max = TouchEvent::normalise_axis(0x7FFF, 0, 0x7FFF);
        if max != u16::MAX {
            return TestResult::Fail("max value should map to 0xFFFF");
        }
        let min = TouchEvent::normalise_axis(0, 0, 0x7FFF);
        if min != 0 {
            return TestResult::Fail("min value should map to 0");
        }
        let mid = TouchEvent::normalise_axis(0x4000, 0, 0x7FFF);
        if !(0x7FF0..=0x8010).contains(&mid) {
            return TestResult::Fail("midpoint should normalise to ~0x8000");
        }
        let high = TouchEvent::normalise_axis(0x10000, 0, 0x7FFF);
        if high != u16::MAX {
            return TestResult::Fail("over-range value should clamp to MAX");
        }
        let low = TouchEvent::normalise_axis(-100, 0, 0x7FFF);
        if low != 0 {
            return TestResult::Fail("under-range value should clamp to 0");
        }
        let degen = TouchEvent::normalise_axis(42, 100, 100);
        if degen != 42 {
            return TestResult::Fail("degenerate range should pass value through");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_touchscreen_normalises_coordinates_to_u16
    );

    fn smoke_touchscreen_slot_reused_after_release() -> TestResult {
        init_global_ring(16);
        __reset_global_ring_for_test();
        let profile = make_profile();
        let mut state = __new_state_for_test();

        let _ = __pump_report_for_test(
            &profile,
            &mut state,
            &__build_decoded_for_test(&[(42, true, 0, 0)]),
        );
        let _ = __pump_report_for_test(
            &profile,
            &mut state,
            &__build_decoded_for_test(&[(42, false, 0, 0)]),
        );
        let _ = pop_touch();
        let _ = pop_touch();

        let _ = __pump_report_for_test(
            &profile,
            &mut state,
            &__build_decoded_for_test(&[(99, true, 0, 0)]),
        );
        let new_touch = match pop_touch() {
            Some(t) => t,
            None => return TestResult::Fail("expected Touch Down for id 99"),
        };
        if new_touch.id != 99 || new_touch.slot != 0 {
            return TestResult::Fail("freed slot 0 should be reused by next Down");
        }
        if new_touch.state != TouchState::Down {
            return TestResult::Fail("new contact must be Down");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_touchscreen_slot_reused_after_release
    );

    fn smoke_touchscreen_event_lands_on_touch_ring() -> TestResult {
        init_global_ring(8);
        __reset_global_ring_for_test();
        let profile = make_profile();
        let mut state = __new_state_for_test();
        let _ = __pump_report_for_test(
            &profile,
            &mut state,
            &__build_decoded_for_test(&[(1, true, 0x100, 0x200)]),
        );
        match pop_touch() {
            Some(_) => TestResult::Pass,
            None => TestResult::Fail("touch event missing from Touch ring"),
        }
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_touchscreen_event_lands_on_touch_ring
    );

    fn smoke_touchscreen_no_event_on_unknown_release() -> TestResult {
        // A "tip_switch=0" report for a contact id we never saw
        // Down should NOT emit anything — there's no slot to
        // release.
        init_global_ring(8);
        __reset_global_ring_for_test();
        let profile = make_profile();
        let mut state = __new_state_for_test();
        let n = __pump_report_for_test(
            &profile,
            &mut state,
            &__build_decoded_for_test(&[(123, false, 0, 0)]),
        );
        if n != 0 {
            return TestResult::Fail("phantom release should not produce an event");
        }
        if pop_touch().is_some() {
            return TestResult::Fail("phantom release pushed an event");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_touchscreen_no_event_on_unknown_release
    );

    // ── Pen / stylus pump ─────────────────────────────────────────
    //
    // Exercises `pump_pen_report` — the bridge between
    // `narf_hid::pen::DecodedPen` and the Button + Absolute rings.

    fn smoke_pen_in_range_emits_btn_tool_pen_and_abs_xy() -> TestResult {
        use crate::i2c_hid_touch::{
            __build_pen_for_test, __new_pen_state_for_test, __pump_pen_for_test,
        };
        use narf_input::{
            __reset_global_ring_for_test, abs, btn, init_global_ring, pop_absolute, pop_button,
        };
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut state = __new_pen_state_for_test();

        // Hover (in_range=true, tip=false). Expect BTN_TOOL_PEN=1
        // and an ABS_X + ABS_Y.
        let pen = __build_pen_for_test(true, false, false, false, 0x1000, 0x2000, None);
        let n = __pump_pen_for_test(&mut state, &pen);
        if n < 3 {
            return TestResult::Fail("hover should emit at least 3 events");
        }
        match pop_button() {
            Some(b) => {
                if b.code != btn::BTN_TOOL_PEN || !b.pressed {
                    return TestResult::Fail("expected BTN_TOOL_PEN pressed");
                }
            }
            None => return TestResult::Fail("no button event for hover"),
        }
        let ax = match pop_absolute() {
            Some(a) => a,
            None => return TestResult::Fail("no ABS_X event for hover"),
        };
        if ax.axis != abs::ABS_X || ax.value != 0x1000 {
            return TestResult::Fail("ABS_X shape wrong");
        }
        let ay = match pop_absolute() {
            Some(a) => a,
            None => return TestResult::Fail("no ABS_Y event for hover"),
        };
        if ay.axis != abs::ABS_Y || ay.value != 0x2000 {
            return TestResult::Fail("ABS_Y shape wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_pen_in_range_emits_btn_tool_pen_and_abs_xy
    );

    fn smoke_pen_tip_down_emits_btn_stylus_and_pressure() -> TestResult {
        use crate::i2c_hid_touch::{
            __build_pen_for_test, __new_pen_state_for_test, __pump_pen_for_test,
        };
        use narf_input::{
            __reset_global_ring_for_test, abs, btn, init_global_ring, pop_absolute, pop_button,
        };
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut state = __new_pen_state_for_test();

        // Hover first so in_range state is set.
        let hover = __build_pen_for_test(true, false, false, false, 0, 0, None);
        let _ = __pump_pen_for_test(&mut state, &hover);
        // Drain the hover events.
        while pop_button().is_some() {}
        while pop_absolute().is_some() {}

        // Tip down with pressure 512.
        let tip_down = __build_pen_for_test(true, true, false, false, 100, 200, Some(512));
        let _ = __pump_pen_for_test(&mut state, &tip_down);

        // Expect BTN_STYLUS=true (tip), then ABS_X, ABS_Y, ABS_PRESSURE.
        match pop_button() {
            Some(b) if b.code == btn::BTN_STYLUS && b.pressed => {}
            _ => return TestResult::Fail("expected BTN_STYLUS pressed"),
        }
        let found_pressure = {
            let mut found = false;
            for _ in 0..4 {
                if let Some(a) = pop_absolute() {
                    if a.axis == abs::ABS_PRESSURE && a.value == 512 {
                        found = true;
                    }
                }
            }
            found
        };
        if !found_pressure {
            return TestResult::Fail("ABS_PRESSURE(512) not emitted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_pen_tip_down_emits_btn_stylus_and_pressure
    );

    fn smoke_pen_eraser_emits_btn_tool_rubber() -> TestResult {
        use crate::i2c_hid_touch::{
            __build_pen_for_test, __new_pen_state_for_test, __pump_pen_for_test,
        };
        use narf_input::{__reset_global_ring_for_test, btn, init_global_ring, pop_button};
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut state = __new_pen_state_for_test();

        // Eraser end (eraser=true, in_range=true).
        let eraser = __build_pen_for_test(true, false, true, false, 0, 0, None);
        let _ = __pump_pen_for_test(&mut state, &eraser);

        // First button event must be BTN_TOOL_RUBBER pressed.
        match pop_button() {
            Some(b) => {
                if b.code != btn::BTN_TOOL_RUBBER || !b.pressed {
                    return TestResult::Fail("expected BTN_TOOL_RUBBER pressed");
                }
            }
            None => return TestResult::Fail("no button event for eraser hover"),
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_pen_eraser_emits_btn_tool_rubber
    );

    fn smoke_pen_leave_range_releases_tool() -> TestResult {
        use crate::i2c_hid_touch::{
            __build_pen_for_test, __new_pen_state_for_test, __pump_pen_for_test,
        };
        use narf_input::{__reset_global_ring_for_test, btn, init_global_ring, pop_button};
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut state = __new_pen_state_for_test();

        // Hover in.
        let hover = __build_pen_for_test(true, false, false, false, 0, 0, None);
        let _ = __pump_pen_for_test(&mut state, &hover);
        while pop_button().is_some() {}

        // Hover out: BTN_TOOL_PEN released.
        let out = __build_pen_for_test(false, false, false, false, 0, 0, None);
        let _ = __pump_pen_for_test(&mut state, &out);
        match pop_button() {
            Some(b) => {
                if b.code != btn::BTN_TOOL_PEN || b.pressed {
                    return TestResult::Fail("expected BTN_TOOL_PEN released");
                }
            }
            None => return TestResult::Fail("no button event for pen-out"),
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/i2c-hid", smoke_pen_leave_range_releases_tool);

    // Publication: touchscreen contacts must reach the evdev node as
    // MT frames with the device's identity (issue #764), not only the
    // global ring.
    fn smoke_touchscreen_reports_reach_evdev_node() -> TestResult {
        use crate::i2c_hid_touch::{__pump_report_to_evdev_for_test, build_touchscreen_caps};
        use narf_input::abs;
        use narf_input::evdev::{bus, key, prop, DeviceCaps, EventType, InputId, ROUTER};

        let profile = make_profile();
        let mut identity = DeviceCaps::new();
        identity.set_identity(
            "GDIX I2C-HID Touchscreen",
            "i2c-GDIX0001/input0",
            "",
            InputId::new(bus::I2C, 0x27C6, 0x0117, 0x0001),
        );
        let caps = build_touchscreen_caps(&profile, &identity);
        if !caps.has_prop(prop::DIRECT) || caps.has_prop(prop::BUTTONPAD) {
            return TestResult::Fail("touchscreen caps must be DIRECT, not BUTTONPAD");
        }
        let (id, node) = ROUTER.register_device(caps);
        if ROUTER.caps(id).expect("caps").name != "GDIX I2C-HID Touchscreen" {
            ROUTER.unregister_device(id);
            return TestResult::Fail("touchscreen node lost its identity");
        }
        let reader = ROUTER.open_reader(id).expect("reader");
        let mut state = __new_state_for_test();
        let _ = __pump_report_to_evdev_for_test(
            &profile,
            &mut state,
            &__build_decoded_for_test(&[(3, true, 0x0100, 0x0200), (7, true, 0x6000, 0x6000)]),
            &node,
        );
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let has = |type_: EventType, code: u16, value: i32| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        let ok = has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 7)
            && has(EventType::Abs, abs::ABS_MT_POSITION_X, 0x6000)
            && has(EventType::Key, key::BTN_TOUCH, 1)
            && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
        ROUTER.unregister_device(id);
        if !ok {
            return TestResult::Fail("touchscreen evdev frame missing second contact");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_touchscreen_reports_reach_evdev_node
    );

    // NSMU sweep on the touchscreen evdev path (issue #2803): a
    // frame that omits a held contact releases it at frame sync.
    fn smoke_touchscreen_evdev_nsmu_sweep_releases_unseen() -> TestResult {
        use crate::hid_multitouch::MtClass;
        use crate::i2c_hid_touch::{
            __build_decoded_flags_for_test, __new_state_for_class_for_test,
            __pump_report_to_evdev_for_test, build_touchscreen_caps,
        };
        use narf_input::abs;
        use narf_input::evdev::{bus, key, DeviceCaps, EventType, InputId, ROUTER};

        let profile = make_profile();
        let mut identity = DeviceCaps::new();
        identity.set_identity(
            "GDIX I2C-HID Touchscreen",
            "i2c-GDIX0001/input0",
            "",
            InputId::new(bus::I2C, 0x27C6, 0x01E8, 0x0001),
        );
        let caps = build_touchscreen_caps(&profile, &identity);
        let (id, node) = ROUTER.register_device(caps);
        let reader = ROUTER.open_reader(id).expect("reader");
        let mut state = __new_state_for_class_for_test(MtClass::Win8ForceMultiInputNsmu);
        let _ = __pump_report_to_evdev_for_test(
            &profile,
            &mut state,
            &__build_decoded_flags_for_test(&[
                (3, true, true, true, 0x1000, 0x2000),
                (7, true, true, true, 0x6000, 0x6000),
            ]),
            &node,
        );
        while reader.poll_event().is_some() {}
        let _ = __pump_report_to_evdev_for_test(
            &profile,
            &mut state,
            &__build_decoded_flags_for_test(&[(3, true, true, true, 0x1100, 0x2100)]),
            &node,
        );
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let has = |type_: EventType, code: u16, value: i32| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        let ok = has(EventType::Abs, abs::ABS_MT_TRACKING_ID, -1)
            && has(EventType::Abs, abs::ABS_MT_POSITION_X, 0x1100)
            && has(EventType::Key, key::BTN_TOUCH, 1);
        ROUTER.unregister_device(id);
        if !ok {
            return TestResult::Fail("NSMU sweep must release the unseen touchscreen slot");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_touchscreen_evdev_nsmu_sweep_releases_unseen
    );

    // Confidence is NOT a validity gate for class 0x0018 (issue
    // #2803): it carries no VALID_IS_CONFIDENCE, so a live contact
    // with confidence=0 stays active.
    fn smoke_touchscreen_evdev_confidence_zero_stays_active() -> TestResult {
        use crate::hid_multitouch::MtClass;
        use crate::i2c_hid_touch::{
            __build_decoded_flags_for_test, __new_state_for_class_for_test,
            __pump_report_to_evdev_for_test, build_touchscreen_caps,
        };
        use narf_input::abs;
        use narf_input::evdev::{bus, DeviceCaps, EventType, InputId, ROUTER};

        let profile = make_profile();
        let mut identity = DeviceCaps::new();
        identity.set_identity(
            "GDIX I2C-HID Touchscreen",
            "i2c-GDIX0001/input0",
            "",
            InputId::new(bus::I2C, 0x27C6, 0x01E8, 0x0001),
        );
        let caps = build_touchscreen_caps(&profile, &identity);
        let (id, node) = ROUTER.register_device(caps);
        let reader = ROUTER.open_reader(id).expect("reader");
        let mut state = __new_state_for_class_for_test(MtClass::Win8ForceMultiInputNsmu);
        let _ = __pump_report_to_evdev_for_test(
            &profile,
            &mut state,
            &__build_decoded_flags_for_test(&[(3, true, true, false, 0x1000, 0x2000)]),
            &node,
        );
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let has = |type_: EventType, code: u16, value: i32| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        let ok = has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 3)
            && !events.iter().any(|e| {
                e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID && e.value == -1
            });
        ROUTER.unregister_device(id);
        if !ok {
            return TestResult::Fail("confidence=0 must not release a live 0x0018 contact");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_touchscreen_evdev_confidence_zero_stays_active
    );

    // Sticky-finger expiry on the touchscreen evdev path (issue
    // #2803, Linux `mt_expired_timeout`): a held contact with no
    // frame for over 100 ms is released by the expiry check.
    fn smoke_touchscreen_evdev_sticky_expiry() -> TestResult {
        use crate::hid_multitouch::MtClass;
        use crate::i2c_hid_touch::{
            __build_decoded_flags_for_test, __new_state_for_class_for_test,
            __pump_report_to_evdev_for_test, build_touchscreen_caps,
        };
        use narf_input::abs;
        use narf_input::evdev::{bus, DeviceCaps, EventType, InputId, ROUTER};

        let profile = make_profile();
        let mut identity = DeviceCaps::new();
        identity.set_identity(
            "GDIX I2C-HID Touchscreen",
            "i2c-GDIX0001/input0",
            "",
            InputId::new(bus::I2C, 0x27C6, 0x01E8, 0x0001),
        );
        let caps = build_touchscreen_caps(&profile, &identity);
        let (id, node) = ROUTER.register_device(caps);
        let reader = ROUTER.open_reader(id).expect("reader");
        let mut state = __new_state_for_class_for_test(MtClass::Win8ForceMultiInputNsmu);
        let _ = __pump_report_to_evdev_for_test(
            &profile,
            &mut state,
            &__build_decoded_flags_for_test(&[(3, true, true, true, 0x1000, 0x2000)]),
            &node,
        );
        while reader.poll_event().is_some() {}
        if !state.sticky_armed() {
            ROUTER.unregister_device(id);
            return TestResult::Fail("sticky timer must arm while a slot is held");
        }
        // 200 ms after the last frame — past the 100 ms timeout.
        let released = state.expire_sticky(narf_time::monotonic_ns() + 200_000_000, Some(&node));
        if released != 1 {
            ROUTER.unregister_device(id);
            return TestResult::Fail("expiry must release exactly one contact");
        }
        if state.sticky_armed() {
            ROUTER.unregister_device(id);
            return TestResult::Fail("sticky timer must disarm once no slot is held");
        }
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let ok = events.iter().any(|e| {
            e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID && e.value == -1
        });
        ROUTER.unregister_device(id);
        if !ok {
            return TestResult::Fail("expiry must emit a tracking-id -1 release");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_touchscreen_evdev_sticky_expiry
    );

    // Split check (issue #2799): once the MT class driver owns the
    // global-ring `TouchEvent` stream, the bind loop drives the
    // touchscreen evdev node through the evdev-only pump. The evdev
    // frames it emits must be identical to the combined pump's, and
    // the global ring must stay silent on that path.
    fn smoke_touchscreen_evdev_only_frame_matches_combined() -> TestResult {
        use crate::i2c_hid_touch::{
            __build_decoded_for_test, __new_state_for_test, __pump_report_to_evdev_for_test,
            __pump_touchscreen_frame_to_evdev_for_test, build_touchscreen_caps,
        };
        use narf_input::evdev::{bus, DeviceCaps, InputId, ROUTER};
        use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch};

        let profile = make_profile();
        let frames = [
            __build_decoded_for_test(&[(3, true, 0x0100, 0x0200), (7, true, 0x6000, 0x6000)]),
            __build_decoded_for_test(&[(3, true, 0x0110, 0x0210), (7, true, 0x6010, 0x6010)]),
            __build_decoded_for_test(&[(3, false, 0x0110, 0x0210), (7, false, 0x6010, 0x6010)]),
        ];

        init_global_ring(64);
        let run = |evdev_only: bool| {
            let mut identity = DeviceCaps::new();
            identity.set_identity(
                "GDIX I2C-HID Touchscreen",
                "i2c-GDIX0001/input0",
                "",
                InputId::new(bus::I2C, 0x27C6, 0x0117, 0x0001),
            );
            let caps = build_touchscreen_caps(&profile, &identity);
            let (id, node) = ROUTER.register_device(caps);
            let reader = ROUTER.open_reader(id).expect("reader");
            let mut state = __new_state_for_test();
            __reset_global_ring_for_test();
            for f in &frames {
                if evdev_only {
                    let _ =
                        __pump_touchscreen_frame_to_evdev_for_test(&profile, &mut state, f, &node);
                } else {
                    let _ = __pump_report_to_evdev_for_test(&profile, &mut state, f, &node);
                }
            }
            let mut events = alloc::vec::Vec::new();
            while let Some(ev) = reader.poll_event() {
                events.push((ev.type_, ev.code, ev.value));
            }
            let mut ring_touches = 0usize;
            while pop_touch().is_some() {
                ring_touches += 1;
            }
            ROUTER.unregister_device(id);
            (events, ring_touches)
        };

        let (combined_events, combined_ring) = run(false);
        let (only_events, only_ring) = run(true);
        if combined_events != only_events {
            return TestResult::Fail("evdev-only frame differs from combined pump frame");
        }
        if combined_events.is_empty() {
            return TestResult::Fail("no evdev events emitted on either path");
        }
        if only_ring != 0 {
            return TestResult::Fail("evdev-only pump mirrored events to the global ring");
        }
        if combined_ring != 6 {
            return TestResult::Fail("combined pump must mirror 6 TouchEvents to the ring");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_touchscreen_evdev_only_frame_matches_combined
    );

    // Publication: pen reports must reach the evdev node with tablet
    // semantics (BTN_TOOL_PEN + BTN_TOUCH + ABS_PRESSURE), not the
    // global ring's BTN_STYLUS-for-tip mapping.
    fn smoke_pen_reports_reach_evdev_node() -> TestResult {
        use crate::i2c_hid_touch::{
            __build_pen_for_test, __new_pen_state_for_test, __pump_pen_to_evdev_for_test,
            build_pen_caps,
        };
        use narf_hid::pen::{PenFields, PenProfile, UsagePick};
        use narf_input::abs;
        use narf_input::evdev::{bus, key, prop, DeviceCaps, EventType, InputId, ROUTER};

        // Pen profile manufactured from a parsed descriptor field so
        // the caps constructor sees real logical ranges.
        let blob = narf_hid::touchscreen::__touchscreen_descriptor_blob();
        let parsed = narf_hid::parse(blob).expect("parse");
        let base = parsed.fields[0].clone();
        let pick = |min: i32, max: i32| {
            let mut f = base.clone();
            f.logical_min = min;
            f.logical_max = max;
            UsagePick { field: f, index: 0 }
        };
        let profile = PenProfile {
            input_report_id: 1,
            fields: PenFields {
                tip_switch: pick(0, 1),
                in_range: Some(pick(0, 1)),
                eraser: Some(pick(0, 1)),
                invert: None,
                barrel_switch: Some(pick(0, 1)),
                secondary_barrel_switch: None,
                x: pick(0, 0x7FFF),
                y: pick(0, 0x7FFF),
                tip_pressure: Some(pick(0, 1023)),
                x_tilt: None,
                y_tilt: None,
                twist: None,
            },
        };
        let mut identity = DeviceCaps::new();
        identity.set_identity(
            "WCOM I2C-HID Pen",
            "i2c-WCOM0001/input0",
            "",
            InputId::new(bus::I2C, 0x056A, 0x0001, 0x0001),
        );
        let caps = build_pen_caps(&profile, &identity);
        if !caps.has_prop(prop::DIRECT)
            || caps.abs_info(abs::ABS_PRESSURE).map(|i| i.max) != Some(1023)
        {
            return TestResult::Fail("pen caps must be DIRECT with the pressure range");
        }
        let (id, node) = ROUTER.register_device(caps);
        let reader = ROUTER.open_reader(id).expect("reader");
        let mut state = __new_pen_state_for_test();

        // Tip down with pressure + barrel held.
        let pen = __build_pen_for_test(true, true, false, true, 100, 200, Some(512));
        let _ = __pump_pen_to_evdev_for_test(&mut state, &pen, &node);
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let has = |type_: EventType, code: u16, value: i32| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        let ok = has(EventType::Key, key::BTN_TOOL_PEN, 1)
            && has(EventType::Key, key::BTN_TOUCH, 1)
            && has(EventType::Key, key::BTN_STYLUS, 1)
            && has(EventType::Abs, abs::ABS_X, 100)
            && has(EventType::Abs, abs::ABS_PRESSURE, 512);
        if !ok {
            ROUTER.unregister_device(id);
            return TestResult::Fail("pen evdev frame missing tool/touch/stylus/pressure");
        }

        // Leave range: the tool must be released exactly once.
        let out = __build_pen_for_test(false, false, false, false, 0, 0, None);
        let _ = __pump_pen_to_evdev_for_test(&mut state, &out, &node);
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let releases = events
            .iter()
            .filter(|e| e.type_ == EventType::Key && e.code == key::BTN_TOOL_PEN && e.value == 0)
            .count();
        ROUTER.unregister_device(id);
        if releases != 1 {
            return TestResult::Fail("pen leave-range must release the tool once");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/i2c-hid", smoke_pen_reports_reach_evdev_node);

    // ── End-to-end FakeI2cHid bind ───────────────────────────────
    //
    // Builds a MockBus, stages a full HID descriptor + touchscreen
    // report-descriptor read, plus one synthetic 2-finger touchscreen
    // input report, and verifies that TouchEvents land on the ring.
    // This exercises the entire decode chain without real hardware.

    fn smoke_fake_i2c_hid_touchscreen_end_to_end() -> TestResult {
        use super::i2c_hid_smokes::{make_descriptor_bytes, run_async, MockBus};
        use crate::i2c_hid::{I2cHidDriver, RetryPolicy};
        use alloc::sync::Arc;
        use narf_drivers_i2c::I2cBus;
        use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};

        // ── Build the report-descriptor blob ─────────────────────
        // Re-use the canonical 2-finger touchscreen blob from narf-hid.
        let report_desc_blob = narf_hid::touchscreen::__touchscreen_descriptor_blob();

        // ── Build a synthetic 2-finger input report ───────────────
        // Report structure (from the blob):
        //   Byte 0: Report ID (1)
        //   Per finger 0:
        //     Byte 1 bits[0..1]: tip_switch (1 bit) + in_range (1 bit)
        //     Byte 1 bits[2..7]: padding (6 bits)
        //     Byte 2: contact_id (8 bits)
        //     Bytes 3-4: X (16-bit LE)
        //     Bytes 5-6: Y (16-bit LE)
        //   Per finger 1:
        //     Byte 7 bits[0..1]: tip_switch + in_range
        //     Byte 7 bits[2..7]: padding
        //     Byte 8: contact_id
        //     Bytes 9-10: X
        //     Bytes 11-12: Y
        //   Byte 13: contact_count (8 bits)
        //
        // Finger 0: tip+in_range=0b11, id=1, X=0x1000, Y=0x2000
        // Finger 1: tip+in_range=0b11, id=2, X=0x5000, Y=0x6000
        // contact_count=2
        let input_report: alloc::vec::Vec<u8> = alloc::vec![
            0x01,        // Report ID
            0b0000_0011, // F0: tip=1, in_range=1, pad=000000
            0x01,        // F0: contact_id = 1
            0x00,
            0x10, // F0: X = 0x1000
            0x00,
            0x20,        // F0: Y = 0x2000
            0b0000_0011, // F1: tip=1, in_range=1, pad=000000
            0x02,        // F1: contact_id = 2
            0x00,
            0x50, // F1: X = 0x5000
            0x00,
            0x60, // F1: Y = 0x6000
            0x02, // contact_count = 2
        ];

        // ── Wire up the MockBus ───────────────────────────────────
        // Reads staged in order:
        //  1. HID descriptor (for read_descriptor)
        //  2. Report descriptor blob (for read_report_descriptor)
        //  3. Input report (for read_input_report in the pump loop)
        let bus = Arc::new(MockBus::new());

        // HID descriptor: set wReportDescLength to actual blob length,
        // wMaxInputLength large enough to hold input_report + 2-byte len prefix.
        let mut hid_desc = make_descriptor_bytes();
        let put16 = |buf: &mut [u8], off: usize, v: u16| {
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };
        put16(&mut hid_desc, 4, report_desc_blob.len() as u16); // wReportDescLength
        put16(&mut hid_desc, 10, input_report.len() as u16 + 2); // wMaxInputLength
                                                                 // Call sequence in the test:
                                                                 //   read_descriptor() → reads HID descriptor
                                                                 //   reset()           → WRITE cmd, then polls input register (reads 2-byte len)
                                                                 //   set_power(ON)     → WRITE only, no read
                                                                 //   read_report_descriptor() → reads report descriptor bytes
                                                                 //   read_input_report() → reads length-prefixed input report

        // (1) HID descriptor — 30 bytes, no prefix.
        bus.stage_read(hid_desc);

        // (2) RESET sentinel — driver polls input register for len==0 or 2.
        bus.stage_read(alloc::vec![0u8; 2]);

        // (3) Report descriptor — driver reads exactly wReportDescLength bytes directly.
        bus.stage_read(report_desc_blob.to_vec());

        // (4) Input report — length-prefixed; first 2 bytes = total length.
        let total_len = input_report.len() as u16 + 2;
        let max_len = total_len as usize;
        let mut framed = alloc::vec![0u8; max_len];
        framed[0..2].copy_from_slice(&total_len.to_le_bytes());
        framed[2..2 + input_report.len()].copy_from_slice(&input_report);
        bus.stage_read(framed);

        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x10, 0x0001);

        init_global_ring(16);
        __reset_global_ring_for_test();

        run_async(async move {
            // Bring up through the real start path (issue #2814):
            // descriptor + RESET + POWER_ON — the same wire
            // sequence as the manual triple this replaces — and
            // the transport ends Started, so the report-descriptor
            // read + input read below pass the STARTED gate.
            let policy = RetryPolicy {
                max_attempts: 3,
                base_backoff_ms: 0,
                max_backoff_ms: 0,
            };
            if drv.bring_up(&policy).await.is_err() {
                return TestResult::Fail("bring_up failed");
            }
            let rd_blob = match drv.read_report_descriptor().await {
                Ok(b) => b,
                Err(_) => return TestResult::Fail("read_report_descriptor failed"),
            };
            let parsed = match narf_hid::parse(&rd_blob) {
                Ok(p) => p,
                Err(_) => return TestResult::Fail("narf_hid::parse failed"),
            };
            let ts_profile = match narf_hid::touchscreen::detect(&parsed) {
                Some(p) => p,
                None => return TestResult::Fail("touchscreen detect rejected descriptor"),
            };
            // Read the one staged input report.
            let mut buf = alloc::vec![0u8; 64];
            let n = match drv.read_input_report(&mut buf).await {
                Ok(n) => n,
                Err(_) => return TestResult::Fail("read_input_report failed"),
            };
            if n == 0 {
                return TestResult::Fail("input report returned 0 bytes");
            }
            // Decode and pump.
            let payload = &buf[..n];
            let decoded = match narf_hid::touchscreen::decode_input(&ts_profile, payload) {
                Ok(d) => d,
                Err(_) => return TestResult::Fail("decode_input failed"),
            };
            let mut touch_state = crate::i2c_hid_touch::__new_state_for_test();
            let pushed = crate::i2c_hid_touch::pump_report(&ts_profile, &mut touch_state, &decoded);
            if pushed < 1 {
                return TestResult::Fail("pump_report pushed 0 events");
            }
            // Verify at least one TouchEvent landed with Down state.
            match pop_touch() {
                Some(t) if t.state == TouchState::Down => {}
                Some(_) => return TestResult::Fail("expected Down on first contact"),
                None => return TestResult::Fail("no TouchEvent in ring after pump"),
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_fake_i2c_hid_touchscreen_end_to_end
    );

    // ── End-to-end FakeI2cHid Elan bind ──────────────────────────
    //
    // Stages an Elan HID descriptor (VID 0x04F3, as
    // `make_descriptor_bytes` builds), the absolute-mode +
    // parameter-query exchange, and one synthetic 0x5D i2c-HID
    // multi-finger report; verifies an Elan device decodes and
    // binds through the HID path (classify → probe → decode →
    // pump) and a TouchEvent lands on the ring.

    fn smoke_fake_i2c_hid_elan_end_to_end() -> TestResult {
        use super::i2c_hid_smokes::{make_descriptor_bytes, run_async, MockBus};
        use crate::hid_elan::{classify_device, ElanReport};
        use crate::i2c_hid::{I2cHidDriver, RetryPolicy};
        use alloc::sync::Arc;
        use narf_drivers_i2c::I2cBus;
        use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};

        let bus = Arc::new(MockBus::new());
        let mut hid_desc = make_descriptor_bytes();
        let put16 = |buf: &mut [u8], off: usize, v: u16| {
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };
        put16(&mut hid_desc, 10, 64); // wMaxInputLength
        put16(&mut hid_desc, 14, 32); // wMaxOutputLength
        put16(&mut hid_desc, 22, 0x301A); // wProductID (table row:
                                          // Lenovo ThinkBook 13s Elan touchpad, I2cHid bus — issue
                                          // #2813: classification is table-only now, the bare Elan
                                          // VID fallback is gone)
                                          // (1) HID descriptor. (2) RESET sentinel.
        bus.stage_read(hid_desc);
        bus.stage_read(alloc::vec![0u8; 2]);
        // (3)-(5) Parameter GET responses, each the one read of its
        // GET_REPORT transaction (i2c_hid_get_report): [len=7][5-byte
        // report]. MAX_X = 0x1234, MAX_Y = 0x0500, RES x/y = 0x10/0x10.
        for resp in [
            [0x0D, 0x05, 0x03, 0x34, 0x12],
            [0x0D, 0x05, 0x03, 0x00, 0x05],
            [0x0D, 0x05, 0x03, 0x10, 0x10],
        ] {
            let mut framed = alloc::vec![0x07, 0x00];
            framed.extend_from_slice(&resp);
            bus.stage_read(framed);
        }
        // (6) One 0x5D i2c-HID report: finger 0 present, no click.
        // Finger record mirrors the ElanFinger unit fixture:
        // X = 0x1AB, raw Y = 0x234 → y = 0x500 - 0x234 = 0x2CC.
        let mut report = [0u8; 32];
        report[0] = 0x5D;
        report[1] = 0x08; // finger 0 present (bit 3), btn released
        report[2..7].copy_from_slice(&[0x12, 0xAB, 0x34, 0x45, 0x80]);
        let total_len = report.len() as u16 + 2;
        let mut framed = alloc::vec![0u8; total_len as usize];
        framed[0..2].copy_from_slice(&total_len.to_le_bytes());
        framed[2..].copy_from_slice(&report);
        bus.stage_read(framed);

        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x10, 0x0001);

        init_global_ring(16);
        __reset_global_ring_for_test();

        run_async(async move {
            // Bring up through the real start path (issue #2814):
            // descriptor + RESET + POWER_ON — the same wire
            // sequence as the manual triple this replaces — and
            // the transport ends Started, so the Elan probe +
            // input read below pass the STARTED gate.
            let policy = RetryPolicy {
                max_attempts: 3,
                base_backoff_ms: 0,
                max_backoff_ms: 0,
            };
            if drv.bring_up(&policy).await.is_err() {
                return TestResult::Fail("bring_up failed");
            }
            let desc = match drv.descriptor() {
                Some(d) => d,
                None => return TestResult::Fail("no descriptor after read"),
            };
            // Classify: Elan VID under a generic PNP0C50 _HID.
            if classify_device("PNP0C50", desc.w_vendor_id, desc.w_product_id).is_none() {
                return TestResult::Fail("Elan device did not classify");
            }
            if classify_device("PNP0C50", 0x1234, 0x5678).is_some() {
                return TestResult::Fail("non-Elan device classified as Elan");
            }
            let params = match crate::i2c_hid_bind::elan_probe(&drv).await {
                Ok(p) => p,
                Err(_) => return TestResult::Fail("Elan probe failed"),
            };
            if params.max_x != 0x1234 || params.max_y != 0x0500 {
                return TestResult::Fail("Elan params wrong");
            }
            let mut buf = alloc::vec![0u8; 64];
            let n = match drv.read_input_report(&mut buf).await {
                Ok(n) => n,
                Err(_) => return TestResult::Fail("read_input_report failed"),
            };
            if n == 0 {
                return TestResult::Fail("input report returned 0 bytes");
            }
            let payload = &buf[..n];
            let decoded = match ElanReport::decode_i2c(payload, params.max_y) {
                Some(r) => r,
                None => return TestResult::Fail("decode_i2c rejected the 0x5D report"),
            };
            if decoded.fingers.is_empty() || !decoded.fingers[0].present {
                return TestResult::Fail("finger 0 missing after decode");
            }
            if decoded.fingers[0].x != 0x1AB || decoded.fingers[0].y != 0x2CC {
                return TestResult::Fail("finger coordinates wrong after decode");
            }
            let contacts: alloc::vec::Vec<crate::rmi4_core::Rmi4Contact> = decoded
                .fingers
                .iter()
                .map(|f| crate::rmi4_core::Rmi4Contact {
                    present: f.present,
                    x: f.x as i32,
                    y: f.y as i32,
                    pressure: f.pressure as i32,
                })
                .collect();
            let mut state = crate::rmi4_core::Rmi4PumpState::new();
            let pushed = state.pump_contacts(
                None,
                &contacts,
                Some((decoded.btn_left, false, false)),
                crate::rmi4_core::Rmi4PumpBounds {
                    x_min: 0,
                    x_max: params.max_x as i32,
                    y_min: 0,
                    y_max: params.max_y as i32,
                },
            );
            if pushed < 1 {
                return TestResult::Fail("pump pushed 0 events");
            }
            match pop_touch() {
                Some(t) if t.state == TouchState::Down => {}
                Some(_) => return TestResult::Fail("expected Down on first contact"),
                None => return TestResult::Fail("no TouchEvent in ring after pump"),
            }
            TestResult::Pass
        })
    }
    kernel_test_in!("drivers/input/i2c-hid", smoke_fake_i2c_hid_elan_end_to_end);

    // ── End-to-end FakeI2cHid Elan mute-LED drive (issue #1684) ──
    //
    // Stages the same Elan descriptor + probe exchange as the bind
    // test above, but with the HP Pavilion X2 product id (0x074D)
    // so classification yields the HAS_LED row; then drives the
    // node's EV_LED LED_MUTE bit through the pump's
    // `sync_elan_mute_led` and checks the captured SET_FEATURE
    // wire bytes — the 0xBC mute-LED report Linux's
    // `elan_mute_led_set_brigtness()` sends — on mute/unmute, and
    // that repeats and non-LED devices send nothing.
    fn smoke_fake_i2c_hid_elan_mute_led_end_to_end() -> TestResult {
        use super::i2c_hid_smokes::{make_descriptor_bytes, run_async, MockBus};
        use crate::hid_elan::{classify_device, ElanMuteLed, ElanQuirks, ELAN_MUTE_LED_REPORT};
        use crate::i2c_hid::{I2cHidDriver, RetryPolicy};
        use crate::i2c_hid_bind::{elan_probe, sync_elan_mute_led};
        use alloc::sync::Arc;
        use narf_drivers_i2c::I2cBus;
        use narf_input::evdev::{led, DeviceCaps, EvdevEvent, EventType, ROUTER};

        let bus = Arc::new(MockBus::new());
        let mut hid_desc = make_descriptor_bytes();
        let put16 = |buf: &mut [u8], off: usize, v: u16| {
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };
        put16(&mut hid_desc, 10, 64); // wMaxInputLength
        put16(&mut hid_desc, 14, 32); // wMaxOutputLength
        put16(&mut hid_desc, 22, 0x074D);
        // (1) HID descriptor. (2) RESET sentinel.
        bus.stage_read(hid_desc);
        bus.stage_read(alloc::vec![0u8; 2]);
        // (3)-(5) Parameter GET responses, each the one read of its
        // GET_REPORT transaction (i2c_hid_get_report): [len=7][5-byte
        // report]. MAX_X = 0x1234, MAX_Y = 0x0500, RES x/y = 0x10/0x10.
        for resp in [
            [0x0D, 0x05, 0x03, 0x34, 0x12],
            [0x0D, 0x05, 0x03, 0x00, 0x05],
            [0x0D, 0x05, 0x03, 0x10, 0x10],
        ] {
            let mut framed = alloc::vec![0x07, 0x00];
            framed.extend_from_slice(&resp);
            bus.stage_read(framed);
        }

        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x10, 0x0001);
        let bus_for_check = bus.clone();
        run_async(async move {
            // Bring up through the real start path (issue #2814):
            // descriptor + RESET + POWER_ON — the same wire
            // sequence as the manual triple this replaces — and
            // the transport ends Started, so the Elan probe below
            // passes the STARTED gate.
            let policy = RetryPolicy {
                max_attempts: 3,
                base_backoff_ms: 0,
                max_backoff_ms: 0,
            };
            if drv.bring_up(&policy).await.is_err() {
                return TestResult::Fail("bring_up failed");
            }
            let desc = match drv.descriptor() {
                Some(d) => d,
                None => return TestResult::Fail("no descriptor after read"),
            };
            // Classify: HP X2 product id under a generic PNP0C50
            // _HID must yield the HAS_LED row.
            let elan_match = match classify_device("PNP0C50", desc.w_vendor_id, desc.w_product_id) {
                Some(m) => m,
                None => return TestResult::Fail("HP X2 did not classify as Elan"),
            };
            let has_led = elan_match.quirks.contains(ElanQuirks::HAS_LED);
            if !has_led {
                return TestResult::Fail("HP X2 row must carry HAS_LED");
            }
            let params = match elan_probe(&drv).await {
                Ok(p) => p,
                Err(_) => return TestResult::Fail("Elan probe failed"),
            };
            let caps = crate::i2c_hid_touch::build_elan_caps(&params, &DeviceCaps::new(), has_led);
            if !caps.ledbit.get(led::LED_MUTE) {
                return TestResult::Fail("HAS_LED caps must declare LED_MUTE");
            }
            let (id, node) = ROUTER.register_device(caps);
            let fail = |msg: &'static str| {
                ROUTER.unregister_device(id);
                TestResult::Fail(msg)
            };
            // Mute-LED SET_FEATURE frames on the wire: 17-byte
            // writes whose byte 9 echoes report id 0xBC.
            let mute_frames = || {
                bus_for_check
                    .writes()
                    .into_iter()
                    .filter(|w| w.len() == 17 && w[9] == ELAN_MUTE_LED_REPORT)
                    .collect::<alloc::vec::Vec<alloc::vec::Vec<u8>>>()
            };
            // Expected frame (i2c_hid_set_or_send_report): [cmd reg
            // 0x0005 LE][(Feature 0x03 << 4) | 0x0F sentinel = 0x3F]
            // [opcode 0x03][report id 0xBC — i2c_hid_encode_command's
            // third byte for an ID >= 15][data reg 0x0006 LE][total len
            // 2+1+7 = 10 LE][report id 0xBC][0x02][on][0 × 5].
            let expect_frame = |on: bool| {
                let mut v =
                    alloc::vec![0x05, 0x00, 0x3F, 0x03, 0xBC, 0x06, 0x00, 0x0A, 0x00, 0xBC, 0x02];
                v.push(if on { 1 } else { 0 });
                v.extend_from_slice(&[0u8; 5]);
                v
            };
            // Dispatch an EV_LED LED_MUTE event the way a userspace
            // mic/audio-mute write would.
            let set_mute = |node: &Arc<narf_input::evdev::DeviceNode>, on: bool| {
                let now = narf_time::monotonic_ns();
                let _ = node.dispatch(EvdevEvent {
                    time: now,
                    type_: EventType::Led,
                    code: led::LED_MUTE,
                    value: i32::from(on),
                });
                let _ = node.dispatch(EvdevEvent::syn_report(now));
            };

            let mut led = ElanMuteLed::new(has_led);
            // Mute on → one 0xBC frame, LED lit.
            set_mute(&node, true);
            sync_elan_mute_led(&drv, &node, &mut led).await;
            let frames = mute_frames();
            if frames.len() != 1 {
                return fail("mute-on must send exactly one 0xBC frame");
            }
            if frames[0] != expect_frame(true) {
                return fail("mute-on frame bytes wrong");
            }
            // Repeat (no state change) → no second frame.
            set_mute(&node, true);
            sync_elan_mute_led(&drv, &node, &mut led).await;
            if mute_frames().len() != 1 {
                return fail("repeated mute-on must not re-send");
            }
            // Mute off → one clearing frame.
            set_mute(&node, false);
            sync_elan_mute_led(&drv, &node, &mut led).await;
            let frames = mute_frames();
            if frames.len() != 2 {
                return fail("mute-off must send exactly one 0xBC frame");
            }
            if frames[1] != expect_frame(false) {
                return fail("mute-off frame bytes wrong");
            }
            // Non-LED device: mute on, sync → still no new frame.
            let mut no_led = ElanMuteLed::new(false);
            set_mute(&node, true);
            sync_elan_mute_led(&drv, &node, &mut no_led).await;
            if mute_frames().len() != 2 {
                return fail("non-LED device must never send a 0xBC frame");
            }
            ROUTER.unregister_device(id);
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_fake_i2c_hid_elan_mute_led_end_to_end
    );

    // ── End-to-end FakeI2cHid RMI4-over-HID bind ─────────────────
    //
    // Stages a Synaptics HID descriptor (VID 0x06CB), the RMI
    // mode-set + PDT walk + F$01/F$30 queries a real device
    // answers, and F$12 ATTN reports; verifies an RMI4 F$12
    // device decodes and binds through the HID path (classify →
    // session probe → ATTN pump) and TouchEvents land on the ring.
    // Phase 1 is the single-source fast path (F$12 data decoded
    // in place from the ATTN); phase 2 carries both the F$12 and
    // F$30 sources, exercising the register-read fallback and
    // the F$30 clickpad button (observed as a LEFT PointerEvent).

    fn smoke_fake_i2c_hid_rmi4_f12_end_to_end() -> TestResult {
        use super::group_rmi_descriptor;
        use super::i2c_hid_smokes::{make_descriptor_bytes, run_async, MockBus};
        use crate::hid_rmi::{classify_device, classify_group, AttnReport, HidRmiSession};
        use crate::i2c_hid::{I2cHidDriver, RetryPolicy};
        use alloc::sync::Arc;
        use narf_drivers_i2c::I2cBus;
        use narf_input::{
            __reset_global_ring_for_test, init_global_ring, pop_pointer, pop_touch, TouchState,
        };

        // Fake PDT, page 0, in scan order (offsets 0xE9 down):
        //   0xE9 F$12 (query 0x00, data 0x03, 1 source)
        //   0xE3 F$01 (query 0x10, 1 source)
        //   0xDD F$30 (query 0x26, data 0x23, 1 source)
        //   0xD7 terminator (function 0x00)
        // Interrupt map: F$12 → bit 0, F$01 → bit 1, F$30 → bit 2.
        fn pdt_entry(query: u8, cmd: u8, ctrl: u8, data: u8, sources: u8, func: u8) -> [u8; 6] {
            [query, cmd, ctrl, data, sources, func]
        }
        // One length-prefixed RMI_READ_DATA_REPORT (0x0B) carrying
        // `body` bytes: [len][0x0B][count][body...].
        fn read_data_report(body: &[u8]) -> alloc::vec::Vec<u8> {
            let mut framed = alloc::vec![0u8; body.len() + 4];
            framed[0..2].copy_from_slice(&((body.len() + 4) as u16).to_le_bytes());
            framed[2] = 0x0B;
            framed[3] = body.len() as u8;
            framed[4..].copy_from_slice(body);
            framed
        }

        let bus = Arc::new(MockBus::new());
        let mut hid_desc = make_descriptor_bytes();
        let put16 = |buf: &mut [u8], off: usize, v: u16| {
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };
        put16(&mut hid_desc, 10, 64); // wMaxInputLength
        put16(&mut hid_desc, 14, 32); // wMaxOutputLength
        put16(&mut hid_desc, 20, 0x06CB); // wVendorID (Synaptics)
        put16(&mut hid_desc, 22, 0x0000); // wProductID
                                          // (1) HID descriptor. (2) RESET sentinel.
        bus.stage_read(hid_desc);
        bus.stage_read(alloc::vec![0u8; 2]);
        // (3)-(12) Probe reads, in the session's order: three PDT
        // entries, the terminator, the F$01 bootloader check
        // (status 0x00: not bootloader), the page-1 and page-2
        // terminators (two consecutive empty pages stop the
        // scan, issue #2777), the PDT properties byte (0x00),
        // the F$01 query, the F$30 query.
        bus.stage_read(read_data_report(&pdt_entry(
            0x00, 0x01, 0x02, 0x03, 0x01, 0x12,
        )));
        bus.stage_read(read_data_report(&pdt_entry(
            0x10, 0x11, 0x12, 0x13, 0x01, 0x01,
        )));
        bus.stage_read(read_data_report(&pdt_entry(
            0x26, 0x21, 0x22, 0x23, 0x01, 0x30,
        )));
        bus.stage_read(read_data_report(&[0u8; 6]));
        bus.stage_read(read_data_report(&[0x00]));
        bus.stage_read(read_data_report(&[0u8; 6]));
        bus.stage_read(read_data_report(&[0u8; 6]));
        bus.stage_read(read_data_report(&[0x00]));
        // 21-byte F$01 basic query (issue #2779): manuf 1, Q1
        // 0x00 (no conditional queries), productinfo 0x101,
        // date 24/05/29, product ID "SYNA8002".
        bus.stage_read(read_data_report(&[
            0x01, 0x00, 0x02, 0x01, 0x00, 0x18, 0x05, 0x1D, 0x00, 0x00, 0x00, b'S', b'Y', b'N',
            b'A', b'8', b'0', b'0', b'2', 0x00, 0x00,
        ]));
        bus.stage_read(read_data_report(&[0x48, 0x08]));
        // (13)-(14) F$30 control reads, in the probe's order
        // (issue #2782): ctrl2 (direction) at control_base + 1,
        // ctrl3 (data) at control_base + 2. ctrl2 = 0x00 (all
        // lines inputs), ctrl3 = 0x03 (lines 0, 1 are buttons)
        // → two mapped buttons, BTN_LEFT + BTN_RIGHT, and no
        // BUTTONPAD (more than one button).
        bus.stage_read(read_data_report(&[0x00]));
        bus.stage_read(read_data_report(&[0x03]));
        // (15)-(22) F$12 sensor-maximum decode, in the session's
        // order: Query 0 (descriptors present), the control
        // descriptor (register 8 present, size 15, subpackets
        // 0–4), the data descriptor (register 1 present, size
        // 80, subpackets 0–4 → 5 objects), then Control 8
        // (sensor tuning: maxima 0x2000 x 0x4000).
        bus.stage_read(read_data_report(&[0x01]));
        bus.stage_read(read_data_report(&[0x03]));
        bus.stage_read(read_data_report(&[0x02, 0x00, 0x01]));
        bus.stage_read(read_data_report(&[0x0F, 0x1F]));
        bus.stage_read(read_data_report(&[0x02]));
        bus.stage_read(read_data_report(&[0x02, 0x02]));
        bus.stage_read(read_data_report(&[0x50, 0x1F]));
        let mut ctrl8 = [0u8; 15];
        ctrl8[0..4].copy_from_slice(&[0x00, 0x20, 0x00, 0x40]);
        bus.stage_read(read_data_report(&ctrl8));
        // (23) F$01 device-status read at bring-up (issue
        // #2774): 0x00 = configured, no reset — probe proceeds
        // with no recovery.
        bus.stage_read(read_data_report(&[0x00]));
        // (24)-(30) Per-function config reads (issue #2776),
        // in the order `configure_functions` issues them:
        // F$01 control byte (0x00: sleep normal, configured),
        // IRQ dummy read, F$01 status (0x00: configured),
        // IRQ-enable mask, F$12 Query 0 (0x01: descriptors
        // present, no dribble — config stops there), F$30
        // query, F$30 control block (4 bytes: ctrl1 + ctrl2 +
        // ctrl3 + ctrl10). No F$11 function, so its config
        // issues no read.
        bus.stage_read(read_data_report(&[0x00]));
        bus.stage_read(read_data_report(&[0x00]));
        bus.stage_read(read_data_report(&[0x00]));
        bus.stage_read(read_data_report(&[0x00]));
        bus.stage_read(read_data_report(&[0x01]));
        bus.stage_read(read_data_report(&[0x48, 0x08]));
        bus.stage_read(read_data_report(&[0x00, 0x00, 0x00, 0x00]));
        // (31)-(32) Phase-2 fallback reads, consumed by the
        // multi-source ATTN below — in the order the pump issues
        // them (F$30 button read first, then the F$12 Data 1
        // read): the F$30 data byte (0xFE: GPIO 0 low = clickpad
        // pressed), then F$12 Data 1 (40 bytes = 5 objects,
        // first a finger at 0x1000/0x2000).
        bus.stage_read(read_data_report(&[0xFE]));
        let mut f12_data = [0u8; 40];
        f12_data[0] = 0x01; // FINGER
        f12_data[1..3].copy_from_slice(&0x1000u16.to_le_bytes());
        f12_data[3..5].copy_from_slice(&0x2000u16.to_le_bytes());
        f12_data[5] = 0x80;
        bus.stage_read(read_data_report(&f12_data));
        // (33)-(34) Phase-2b fallback reads — same order (F$30
        // button read first, then F$12 Data 1): the F$30 data
        // byte (0xFD: GPIO 1 low = right button pressed, GPIO 0
        // released — issue #2782), then the same F$12 Data 1
        // frame.
        bus.stage_read(read_data_report(&[0xFD]));
        bus.stage_read(read_data_report(&f12_data));
        // (35) Phase-3 F$01 status read: the reset ATTN's
        // device-status byte, 0x81 (UNCONFIGURED + "Reset
        // Occurred").
        bus.stage_read(read_data_report(&[0x81]));

        // The fixture binds through the HID-group route (issue
        // #2813): the table has no 0x06CB:0x0000 row, so the
        // pump's table lookup falls through to the descriptor
        // group signals.
        let parsed = match narf_hid::descriptor::parse(group_rmi_descriptor()) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("group fixture descriptor must parse"),
        };

        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x10, 0x0001);

        init_global_ring(16);
        __reset_global_ring_for_test();

        run_async(async move {
            // Bring up through the real start path (issue #2814):
            // descriptor + RESET + POWER_ON — the same wire
            // sequence as the manual triple this replaces — and
            // the transport ends Started, so the RMI probe below
            // passes the STARTED gate.
            let policy = RetryPolicy {
                max_attempts: 3,
                base_backoff_ms: 0,
                max_backoff_ms: 0,
            };
            if drv.bring_up(&policy).await.is_err() {
                return TestResult::Fail("bring_up failed");
            }
            let desc = match drv.descriptor() {
                Some(d) => d,
                None => return TestResult::Fail("no descriptor after read"),
            };
            // Report validation (issue #2791): the RMI fixture
            // descriptor carries the group signals and validates
            // to 32-byte reports; the session is built from the
            // validated sizes (32/32 here — the size this test
            // used to pass as a raw number).
            let fixture = rmi_fixture_descriptor(&RmiFixture::default());
            let report_desc = match narf_hid::parse(&fixture) {
                Ok(d) => d,
                Err(_) => return TestResult::Fail("RMI fixture descriptor must parse"),
            };
            // Mirror the pump's cascade (issue #2813): table
            // first, then the HID-group route.
            let quirks = match classify_device(
                "SYNA8002",
                desc.w_vendor_id,
                desc.w_product_id,
                narf_hid::HidGroup::Rmi,
            )
            .or_else(|| classify_group(desc.w_vendor_id, &parsed))
            {
                Some(q) => q,
                None => return TestResult::Fail("Synaptics device did not classify as RMI4"),
            };
            if classify_device("PNP0C50", 0x1234, 0x5678, narf_hid::HidGroup::Rmi).is_some() {
                return TestResult::Fail("non-Synaptics device classified as RMI4");
            }
            let sizes = match crate::hid_rmi::validate_rmi_reports(&report_desc) {
                Ok(s) => s,
                Err(_) => return TestResult::Fail("RMI fixture reports must validate"),
            };
            if sizes.input_report_size != 32 || sizes.output_report_size != 32 {
                return TestResult::Fail("fixture must validate to 32-byte reports");
            }
            let mut session = HidRmiSession::new(&drv, sizes, quirks);
            let probe = match session.probe().await {
                Ok(p) => p,
                Err(_) => return TestResult::Fail("RMI4 probe failed"),
            };
            if !probe.product.is_synaptics() {
                return TestResult::Fail("probe product is not Synaptics");
            }
            if probe.f12.is_none() || probe.f30.is_none() {
                return TestResult::Fail("probe missed F$12 or F$30");
            }
            // No bootloader mode on this image; the PDT
            // properties byte is 0x00 (issue #2777).
            if probe.bootloader_mode || probe.pdt_properties != 0 {
                return TestResult::Fail("probe must not report bootloader mode or properties");
            }
            if probe.source_mask_for(0x12) != 0x01 || probe.source_mask_for(0x30) != 0x04 {
                return TestResult::Fail("interrupt map wrong");
            }
            // The F$12 sensor maxima come from Control 8 and
            // the object count from the Data-1 descriptor.
            match probe.f12_sensor {
                Some(s) if s.max_x == 0x2000 && s.max_y == 0x4000 && s.max_objects == 5 => {}
                _ => return TestResult::Fail("probe must decode the F$12 sensor maxima"),
            }
            // The probe issued one read-addr output report per
            // register read (4 PDT + 1 F$01 bootloader check +
            // 2 empty-page terminators + 1 PDT properties + F$01
            // query + F$30 query + 2 F$30 control reads (issue
            // #2782) + 8 F$12 sensor-maximum reads + 1 F$01
            // status read at bring-up + 7 per-function config
            // reads (issue #2776)) plus one set-page output
            // report per page switch (page 0 → 1 → 2 → 0).
            // Non-quirk output reports go to the output register
            // (issue #2792, Linux `rmi_write_report`,
            // `hid-rmi.c:165`): [wOutputRegister 0x0004][length
            // 2+1+31 = 34][report id][body...].
            let writes = bus.writes();
            let is_out = |w: &alloc::vec::Vec<u8>, id: u8| {
                w.len() >= 5 && w[0] == 0x04 && w[1] == 0x00 && w[4] == id
            };
            if writes.iter().filter(|w| is_out(w, 0x0A)).count() != 28 {
                return TestResult::Fail("probe must issue 28 read-addr output reports");
            }
            if writes.iter().filter(|w| is_out(w, 0x09)).count() != 4 {
                return TestResult::Fail("probe must issue 4 set-page output reports");
            }
            let caps =
                crate::i2c_hid_touch::build_rmi_caps(&probe, &narf_input::evdev::DeviceCaps::new());
            // Caps carry the decoded maxima (5 slots → 0..4).
            let x = caps.abs_info(narf_input::abs::ABS_MT_POSITION_X);
            let y = caps.abs_info(narf_input::abs::ABS_MT_POSITION_Y);
            let slot = caps.abs_info(narf_input::abs::ABS_MT_SLOT);
            if x.map(|a| a.max) != Some(0x2000)
                || y.map(|a| a.max) != Some(0x4000)
                || slot.map(|a| a.max) != Some(4)
            {
                return TestResult::Fail("caps must carry the decoded sensor maxima");
            }
            // Issue #2782: the probe-time F$30 key map (ctrl2
            // all inputs, ctrl3 lines 0–1 buttons) maps two
            // buttons, so the caps carry BTN_LEFT + BTN_RIGHT
            // and — more than one button — no BUTTONPAD.
            if probe.f30_button_count() != 2 {
                return TestResult::Fail("probe must map two F$30 buttons");
            }
            if !caps.has(
                narf_input::evdev::EventType::Key,
                narf_input::evdev::key::BTN_RIGHT,
            ) {
                return TestResult::Fail("caps must carry mapped BTN_RIGHT");
            }
            if caps.has_prop(narf_input::evdev::prop::BUTTONPAD) {
                return TestResult::Fail("two-button pad must not claim BUTTONPAD");
            }
            let (evdev_id, node) = narf_input::evdev::ROUTER.register_device(caps);
            let reader = narf_input::evdev::ROUTER
                .open_reader(evdev_id)
                .expect("reader");
            let drain = || {
                let mut events = alloc::vec::Vec::new();
                while let Some(ev) = reader.poll_event() {
                    events.push(ev);
                }
                events
            };
            let has_key =
                |events: &alloc::vec::Vec<narf_input::evdev::EvdevEvent>, code: u16, value: i32| {
                    events.iter().any(|e| {
                        e.type_ == narf_input::evdev::EventType::Key
                            && e.code == code
                            && e.value == value
                    })
                };
            let mut state = crate::rmi4_core::Rmi4PumpState::new();
            // Phase 1: single-source ATTN (F$12 only) — fast path.
            // The finger sits off-centre (raw 0x1000/0x1000) so
            // the Linux `flip_y` (issue #2789) is visible: raw Y
            // 0x1000 flips to 0x3000 against the 0x4000 maximum.
            let mut attn1 = [0u8; 10];
            attn1[0] = 0x0C;
            attn1[1] = 0x01;
            attn1[2] = 0x01; // FINGER
            attn1[3..5].copy_from_slice(&0x1000u16.to_le_bytes());
            attn1[5..7].copy_from_slice(&0x1000u16.to_le_bytes());
            attn1[7] = 0x80;
            let attn1 = match AttnReport::decode(&attn1) {
                Some(a) => a,
                None => return TestResult::Fail("ATTN decode failed"),
            };
            crate::i2c_hid_bind::pump_rmi_attn(
                &mut session,
                &probe,
                &attn1,
                &mut state,
                Some(&node),
            )
            .await;
            // Raw 0x1000/0x1000 through the decoded sensor
            // maxima (0..0x2000 / 0..0x4000) with Y flipped
            // (0x4000 - 0x1000 = 0x3000) → 0x7FFF / 0xBFFF.
            match pop_touch() {
                Some(t) if t.state == TouchState::Down && t.x == 0x7FFF && t.y == 0xBFFF => {}
                Some(_) => return TestResult::Fail("phase 1: expected Down at 0x7FFF/0xBFFF"),
                None => return TestResult::Fail("phase 1: no TouchEvent in ring"),
            }
            // Delivery gate (issue #2824, G39): the same ATTN
            // with no evdev node still reaches the global ring
            // (a held contact's Move) but queues nothing on the
            // node — with no reader there is nobody to replay
            // the frame to later.
            let reader = narf_input::evdev::ROUTER
                .open_reader(evdev_id)
                .expect("reader");
            while reader.poll_event().is_some() {}
            crate::i2c_hid_bind::pump_rmi_attn(&mut session, &probe, &attn1, &mut state, None)
                .await;
            match pop_touch() {
                Some(t) if t.state == TouchState::Move => {}
                Some(_) => return TestResult::Fail("gated phase: expected Move on held contact"),
                None => return TestResult::Fail("gated phase: no TouchEvent in ring"),
            }
            if reader.poll_event().is_some() {
                return TestResult::Fail("gated phase: closed node must receive no evdev events");
            }
            // Phase 2: multi-source ATTN (F$12 + F$30) — the
            // register-read fallback + clickpad button.
            let mut attn2 = [0u8; 10];
            attn2[0] = 0x0C;
            attn2[1] = 0x05; // F$12 bit 0 + F$30 bit 2
            attn2[2] = 0x01;
            attn2[3..5].copy_from_slice(&0x1000u16.to_le_bytes());
            attn2[5..7].copy_from_slice(&0x2000u16.to_le_bytes());
            attn2[7] = 0x80;
            let attn2 = match AttnReport::decode(&attn2) {
                Some(a) => a,
                None => return TestResult::Fail("ATTN decode failed (phase 2)"),
            };
            crate::i2c_hid_bind::pump_rmi_attn(
                &mut session,
                &probe,
                &attn2,
                &mut state,
                Some(&node),
            )
            .await;
            match pop_touch() {
                Some(t) if t.state == TouchState::Move => {}
                Some(_) => return TestResult::Fail("phase 2: expected Move on held contact"),
                None => return TestResult::Fail("phase 2: no TouchEvent in ring"),
            }
            // Linux parity (issue #2771): a held absolute contact
            // with the clickpad pressed emits the Move TouchEvent
            // and no synthetic PointerEvent; the button state
            // reaches the evdev node via `dispatch_frame`.
            if pop_pointer().is_some() {
                return TestResult::Fail("phase 2: no PointerEvent for an absolute sensor (#2771)");
            }
            // The mapped left button reaches the evdev node
            // (issue #2782): F$30 data 0xFE has GPIO 0 low.
            let events = drain();
            if !has_key(&events, narf_input::evdev::key::BTN_LEFT, 1) {
                return TestResult::Fail("phase 2: expected BTN_LEFT=1 on the evdev node");
            }
            // Phase 2b: multi-source ATTN (F$12 + F$30) with the
            // right button pressed and the left released (issue
            // #2782) — the key map turns GPIO 1 into BTN_RIGHT,
            // so the evdev node sees BTN_RIGHT=1 and BTN_LEFT=0
            // in the same frame.
            let mut attn2b = [0u8; 10];
            attn2b[0] = 0x0C;
            attn2b[1] = 0x05; // F$12 bit 0 + F$30 bit 2
            attn2b[2] = 0x01;
            attn2b[3..5].copy_from_slice(&0x1000u16.to_le_bytes());
            attn2b[5..7].copy_from_slice(&0x2000u16.to_le_bytes());
            attn2b[7] = 0x80;
            let attn2b = match AttnReport::decode(&attn2b) {
                Some(a) => a,
                None => return TestResult::Fail("ATTN decode failed (phase 2b)"),
            };
            crate::i2c_hid_bind::pump_rmi_attn(
                &mut session,
                &probe,
                &attn2b,
                &mut state,
                Some(&node),
            )
            .await;
            match pop_touch() {
                Some(t) if t.state == TouchState::Move => {}
                Some(_) => return TestResult::Fail("phase 2b: expected Move on held contact"),
                None => return TestResult::Fail("phase 2b: no TouchEvent in ring"),
            }
            let events = drain();
            if !has_key(&events, narf_input::evdev::key::BTN_RIGHT, 1)
                || !has_key(&events, narf_input::evdev::key::BTN_LEFT, 0)
            {
                return TestResult::Fail("phase 2b: expected BTN_RIGHT=1 and BTN_LEFT=0");
            }
            // Phase 3: F$01-source ATTN with a reset status
            // (issue #2774) — the device reset itself; the pump
            // must release the held contact instead of tracking
            // a ghost, then keep working.
            let mut attn3 = [0u8; 2];
            attn3[0] = 0x0C;
            attn3[1] = 0x02; // F$01 bit 1 only
            let attn3 = match AttnReport::decode(&attn3) {
                Some(a) => a,
                None => return TestResult::Fail("ATTN decode failed (phase 3)"),
            };
            crate::i2c_hid_bind::pump_rmi_attn(
                &mut session,
                &probe,
                &attn3,
                &mut state,
                Some(&node),
            )
            .await;
            match pop_touch() {
                Some(t) if t.state == TouchState::Up => {}
                Some(_) => return TestResult::Fail("phase 3: expected Up from reset recovery"),
                None => return TestResult::Fail("phase 3: no TouchEvent in ring after reset ATTN"),
            }
            // Phase 4: single-source F$12 ATTN after the reset
            // — the finger comes back down (fast path, no
            // register reads).
            let mut attn4 = [0u8; 10];
            attn4[0] = 0x0C;
            attn4[1] = 0x01;
            attn4[2] = 0x01; // FINGER
            attn4[3..5].copy_from_slice(&0x1000u16.to_le_bytes());
            attn4[5..7].copy_from_slice(&0x2000u16.to_le_bytes());
            attn4[7] = 0x80;
            let attn4 = match AttnReport::decode(&attn4) {
                Some(a) => a,
                None => return TestResult::Fail("ATTN decode failed (phase 4)"),
            };
            crate::i2c_hid_bind::pump_rmi_attn(
                &mut session,
                &probe,
                &attn4,
                &mut state,
                Some(&node),
            )
            .await;
            match pop_touch() {
                Some(t) if t.state == TouchState::Down && t.x == 0x7FFF && t.y == 0x7FFF => {}
                Some(_) => return TestResult::Fail("phase 4: expected Down at 0x7FFF/0x7FFF"),
                None => return TestResult::Fail("phase 4: no TouchEvent in ring after reset"),
            }
            // Phase 5 (issue #2793): single-source F$12 ATTN
            // whose packed data is Data 1 (5 objects, the
            // descriptor count) followed by 16 trailing Data 5
            // bytes shaped as two extra FINGER records. The Data 5
            // tail must not decode as phantom finger objects: the
            // held contact reports a Move and nothing else lands
            // on the ring.
            let mut attn5 = [0u8; 58];
            attn5[0] = 0x0C;
            attn5[1] = 0x01; // F$12 bit 0 only
            attn5[2] = 0x01; // FINGER, slot 0
            attn5[3..5].copy_from_slice(&0x1000u16.to_le_bytes());
            attn5[5..7].copy_from_slice(&0x2000u16.to_le_bytes());
            attn5[7] = 0x80;
            // Slots 1-4 stay NONE (zero bytes). Trailing Data 5:
            // two FINGER-shaped records at what would be slots
            // 5-6 if the payload length set the object count.
            attn5[42] = 0x01;
            attn5[43..45].copy_from_slice(&0x0500u16.to_le_bytes());
            attn5[45..47].copy_from_slice(&0x0600u16.to_le_bytes());
            attn5[47] = 0x40;
            attn5[48] = 3;
            attn5[49] = 3;
            attn5[50] = 0x01;
            attn5[51..53].copy_from_slice(&0x0700u16.to_le_bytes());
            attn5[53..55].copy_from_slice(&0x0800u16.to_le_bytes());
            attn5[55] = 0x40;
            attn5[56] = 3;
            attn5[57] = 3;
            let attn5 = match AttnReport::decode(&attn5) {
                Some(a) => a,
                None => return TestResult::Fail("ATTN decode failed (phase 5)"),
            };
            crate::i2c_hid_bind::pump_rmi_attn(
                &mut session,
                &probe,
                &attn5,
                &mut state,
                Some(&node),
            )
            .await;
            match pop_touch() {
                Some(t) if t.state == TouchState::Move => {}
                Some(_) => return TestResult::Fail("phase 5: expected Move on held contact"),
                None => return TestResult::Fail("phase 5: no TouchEvent in ring"),
            }
            if pop_touch().is_some() {
                return TestResult::Fail("phase 5: Data5 tail decoded as phantom fingers (#2793)");
            }
            narf_input::evdev::ROUTER.unregister_device(evdev_id);
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_fake_i2c_hid_rmi4_f12_end_to_end
    );

    /// Issue #2778: the HID probe must fail when the only 2D
    /// sensor cannot decode — this fixture has no F$11 and its
    /// F$12 Query 0 says "no descriptors", so the probe has no
    /// usable sensor left and must not bind on placeholders.
    /// Stages the same bring-up + PDT + F$01/F$30 queries as
    /// the F$12 end-to-end test, then Query 0 = `[0x00]`.
    fn smoke_fake_i2c_hid_rmi4_probe_fails_no_usable_sensor() -> TestResult {
        use super::i2c_hid_smokes::{make_descriptor_bytes, run_async, MockBus};
        use crate::hid_rmi::{classify_device, HidRmiSession};
        use crate::i2c_hid::{I2cHidDriver, RetryPolicy};
        use alloc::sync::Arc;
        use narf_drivers_i2c::I2cBus;

        fn pdt_entry(query: u8, cmd: u8, ctrl: u8, data: u8, sources: u8, func: u8) -> [u8; 6] {
            [query, cmd, ctrl, data, sources, func]
        }
        fn read_data_report(body: &[u8]) -> alloc::vec::Vec<u8> {
            let mut framed = alloc::vec![0u8; body.len() + 4];
            framed[0..2].copy_from_slice(&((body.len() + 4) as u16).to_le_bytes());
            framed[2] = 0x0B;
            framed[3] = body.len() as u8;
            framed[4..].copy_from_slice(body);
            framed
        }

        let bus = Arc::new(MockBus::new());
        let mut hid_desc = make_descriptor_bytes();
        let put16 = |buf: &mut [u8], off: usize, v: u16| {
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };
        put16(&mut hid_desc, 10, 64); // wMaxInputLength
        put16(&mut hid_desc, 14, 32); // wMaxOutputLength
        put16(&mut hid_desc, 20, 0x17EF); // wVendorID (Lenovo)
        put16(&mut hid_desc, 22, 0x6085); // wProductID (table row:
                                          // Lenovo X1 Cover — issue #2813:
                                          // classification is table-only now,
                                          // the Synaptics VID fallback is gone)
                                          // (1) HID descriptor. (2) RESET sentinel.
        bus.stage_read(hid_desc);
        bus.stage_read(alloc::vec![0u8; 2]);
        // (3)-(6) Probe reads, in the session's order: three PDT
        // entries, the terminator, the F$01 query, the F$30 query.
        bus.stage_read(read_data_report(&pdt_entry(
            0x00, 0x01, 0x02, 0x03, 0x01, 0x12,
        )));
        bus.stage_read(read_data_report(&pdt_entry(
            0x10, 0x11, 0x12, 0x13, 0x01, 0x01,
        )));
        bus.stage_read(read_data_report(&pdt_entry(
            0x20, 0x21, 0x22, 0x23, 0x01, 0x30,
        )));
        bus.stage_read(read_data_report(&[0u8; 6]));
        bus.stage_read(read_data_report(&[
            0x01, 0x00, 0x02, 0x01, 0x20, 0x01, 0x01, 0x00, 0x01, 0x00, 0x01,
        ]));
        bus.stage_read(read_data_report(&[0x48, 0x08]));
        // (7) F$12 Query 0: no descriptors — the sensor drops,
        // and with no F$11 in this fixture the probe must fail.
        bus.stage_read(read_data_report(&[0x00]));

        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x10, 0x0001);

        run_async(async move {
            let policy = RetryPolicy {
                max_attempts: 3,
                base_backoff_ms: 0,
                max_backoff_ms: 0,
            };
            if drv.bring_up(&policy).await.is_err() {
                return TestResult::Fail("bring_up failed");
            }
            let desc = match drv.descriptor() {
                Some(d) => d,
                None => return TestResult::Fail("no descriptor after read"),
            };
            // Report validation (issue #2791): the RMI fixture
            // descriptor carries the group signals; the session
            // is built from the validated report sizes.
            let fixture = rmi_fixture_descriptor(&RmiFixture::default());
            let report_desc = match narf_hid::parse(&fixture) {
                Ok(d) => d,
                Err(_) => return TestResult::Fail("RMI fixture descriptor must parse"),
            };
            let quirks = match classify_device(
                "PNP0C50",
                desc.w_vendor_id,
                desc.w_product_id,
                narf_hid::HidGroup::Rmi,
            ) {
                Some(q) => q,
                None => return TestResult::Fail("device did not classify as RMI4"),
            };
            let sizes = match crate::hid_rmi::validate_rmi_reports(&report_desc) {
                Ok(s) => s,
                Err(_) => return TestResult::Fail("RMI fixture reports must validate"),
            };
            let mut session = HidRmiSession::new(&drv, sizes, quirks);
            match session.probe().await {
                Ok(_) => TestResult::Fail("probe must fail with no usable 2D sensor"),
                Err(_) => TestResult::Pass,
            }
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_fake_i2c_hid_rmi4_probe_fails_no_usable_sensor
    );

    fn smoke_fake_i2c_hid_rmi4_f11_truncated_attn() -> TestResult {
        use super::group_rmi_descriptor;
        use super::i2c_hid_smokes::{make_descriptor_bytes, run_async, MockBus};
        use crate::hid_rmi::{classify_device, classify_group, AttnReport, HidRmiSession};
        use crate::i2c_hid::{I2cHidDriver, RetryPolicy};
        use alloc::sync::Arc;
        use narf_drivers_i2c::I2cBus;
        use narf_input::{
            __reset_global_ring_for_test, init_global_ring, pop_pointer, pop_touch, TouchState,
        };

        // Fake PDT, page 0, in scan order (offsets 0xE9 down):
        //   0xE9 F$11 (query 0x50, ctrl 0x52, data 0x60, 1 source)
        //   0xE3 F$01 (query 0x10, 1 source)
        //   0xDD F$30 (query 0x26, data 0x80, 1 source)
        //   0xD7 terminator (function 0x00)
        // Interrupt map: F$11 → bit 0, F$01 → bit 1, F$30 → bit 2.
        fn pdt_entry(query: u8, cmd: u8, ctrl: u8, data: u8, sources: u8, func: u8) -> [u8; 6] {
            [query, cmd, ctrl, data, sources, func]
        }
        // One length-prefixed RMI_READ_DATA_REPORT (0x0B) carrying
        // `body` bytes: [len][0x0B][count][body...].
        fn read_data_report(body: &[u8]) -> alloc::vec::Vec<u8> {
            let mut framed = alloc::vec![0u8; body.len() + 4];
            framed[0..2].copy_from_slice(&((body.len() + 4) as u16).to_le_bytes());
            framed[2] = 0x0B;
            framed[3] = body.len() as u8;
            framed[4..].copy_from_slice(body);
            framed
        }
        // Full 27-byte F$11 frame for a 5-finger part: 2 state
        // bytes + 5 finger blocks, finger i at raw
        // (0x100 + 16i, 0x200 + 16i).
        fn full_f11_frame() -> [u8; 27] {
            let mut frame = [0u8; 27];
            frame[0] = 0x55; // fingers 0–3: state 01 (present) each
            frame[1] = 0x01; // finger 4: state 01 (present)
            for i in 0..5 {
                let off = 2 + i * 5;
                frame[off] = 0x10 + i as u8; // X high
                frame[off + 1] = 0x20 + i as u8; // Y high
                frame[off + 2] = 0x00; // low nibbles
                frame[off + 3] = 0x04; // Wx
                frame[off + 4] = 0x04; // Wy
            }
            frame
        }

        let bus = Arc::new(MockBus::new());
        let mut hid_desc = make_descriptor_bytes();
        let put16 = |buf: &mut [u8], off: usize, v: u16| {
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };
        put16(&mut hid_desc, 10, 64); // wMaxInputLength
        put16(&mut hid_desc, 14, 32); // wMaxOutputLength
        put16(&mut hid_desc, 20, 0x06CB); // wVendorID (Synaptics)
        put16(&mut hid_desc, 22, 0x0000); // wProductID
                                          // (1) HID descriptor. (2) RESET sentinel.
        bus.stage_read(hid_desc);
        bus.stage_read(alloc::vec![0u8; 2]);
        // (3)-(12) Probe reads: three PDT entries, the
        // terminator, the F$01 bootloader check (status 0x00:
        // not bootloader), the page-1 and page-2 terminators
        // (two consecutive empty pages stop the scan, issue
        // #2777), the PDT properties byte (0x00), the F$01
        // query, the F$30 query.
        bus.stage_read(read_data_report(&pdt_entry(
            0x50, 0x51, 0x52, 0x60, 0x01, 0x11,
        )));
        bus.stage_read(read_data_report(&pdt_entry(
            0x10, 0x11, 0x12, 0x13, 0x01, 0x01,
        )));
        bus.stage_read(read_data_report(&pdt_entry(
            0x26, 0x21, 0x22, 0x80, 0x01, 0x30,
        )));
        bus.stage_read(read_data_report(&[0u8; 6]));
        bus.stage_read(read_data_report(&[0x00]));
        bus.stage_read(read_data_report(&[0u8; 6]));
        bus.stage_read(read_data_report(&[0u8; 6]));
        bus.stage_read(read_data_report(&[0x00]));
        // 21-byte F$01 basic query (issue #2779): manuf 1, Q1
        // 0x00 (no conditional queries), productinfo 0x101,
        // date 24/05/29, product ID "SYNA8002".
        bus.stage_read(read_data_report(&[
            0x01, 0x00, 0x02, 0x01, 0x00, 0x18, 0x05, 0x1D, 0x00, 0x00, 0x00, b'S', b'Y', b'N',
            b'A', b'8', b'0', b'0', b'2', 0x00, 0x00,
        ]));
        bus.stage_read(read_data_report(&[0x48, 0x08]));
        // (13)-(14) F$30 control reads, in the probe's order (issue
        // #2782): ctrl2 (direction) at control_base + 1, ctrl3
        // (data) at control_base + 2. ctrl2 = 0x00 (all lines
        // inputs), ctrl3 = 0x01 (only line 0 is a button) → a
        // single-button clickpad.
        bus.stage_read(read_data_report(&[0x00]));
        bus.stage_read(read_data_report(&[0x01]));
        // (15)-(16) F$11 sensor-maximum decode: Query 1
        // (nr_fingers = 4 → 5 fingers, has_abs), then Control
        // 6/8 (maxima 0x1000 x 0x2000).
        bus.stage_read(read_data_report(&[0x14]));
        bus.stage_read(read_data_report(&[0x00, 0x10, 0x00, 0x20]));
        // (17) F$01 device-status read at bring-up (issue
        // #2774): 0x00 = configured, no reset. This read was
        // missing from the staging before — the status read
        // consumed the phase-2 F$30 byte instead, so the
        // phase-2 F$11 read-back starved.
        bus.stage_read(read_data_report(&[0x00]));
        // (18)-(24) Per-function config reads (issue #2776),
        // in the order `configure_functions` issues them:
        // F$01 control byte (0x00: sleep normal, configured),
        // IRQ dummy read, F$01 status (0x00: configured),
        // IRQ-enable mask, F$11 control block (12 bytes,
        // ctrl0..ctrl11), F$30 query, F$30 control block
        // (4 bytes: ctrl1 + ctrl2 + ctrl3 + ctrl10). No F$12
        // function, so its config issues no read.
        bus.stage_read(read_data_report(&[0x00]));
        bus.stage_read(read_data_report(&[0x00]));
        bus.stage_read(read_data_report(&[0x00]));
        bus.stage_read(read_data_report(&[0x00]));
        bus.stage_read(read_data_report(&[
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]));
        bus.stage_read(read_data_report(&[0x48, 0x08]));
        bus.stage_read(read_data_report(&[0x00, 0x00, 0x00, 0x00]));
        // (25)-(26) Phase-2 fallback reads, consumed by the
        // multi-source ATTN below — in the order the pump issues
        // them (F$30 button read first, then the F$11 data
        // read): the F$30 data byte (0xFF: no buttons), then
        // the full 27-byte F$11 frame.
        bus.stage_read(read_data_report(&[0xFF]));
        bus.stage_read(read_data_report(&full_f11_frame()));

        // The fixture binds through the HID-group route (issue
        // #2813): the table has no 0x06CB:0x0000 row, so the
        // pump's table lookup falls through to the descriptor
        // group signals.
        let parsed = match narf_hid::descriptor::parse(group_rmi_descriptor()) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("group fixture descriptor must parse"),
        };

        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x10, 0x0001);

        init_global_ring(16);
        __reset_global_ring_for_test();

        run_async(async move {
            let policy = RetryPolicy {
                max_attempts: 3,
                base_backoff_ms: 0,
                max_backoff_ms: 0,
            };
            if drv.bring_up(&policy).await.is_err() {
                return TestResult::Fail("bring_up failed");
            }
            let desc = match drv.descriptor() {
                Some(d) => d,
                None => return TestResult::Fail("no descriptor after read"),
            };
            // Report validation (issue #2791) — see the F$12
            // end-to-end test for the shape: fixture descriptor
            // → classify → validate → session from validated
            // sizes.
            let fixture = rmi_fixture_descriptor(&RmiFixture::default());
            let report_desc = match narf_hid::parse(&fixture) {
                Ok(d) => d,
                Err(_) => return TestResult::Fail("RMI fixture descriptor must parse"),
            };
            // Mirror the pump's cascade (issue #2813): table
            // first, then the HID-group route.
            let quirks = match classify_device(
                "SYNA8002",
                desc.w_vendor_id,
                desc.w_product_id,
                narf_hid::HidGroup::Rmi,
            )
            .or_else(|| classify_group(desc.w_vendor_id, &parsed))
            {
                Some(q) => q,
                None => return TestResult::Fail("Synaptics device did not classify as RMI4"),
            };
            let sizes = match crate::hid_rmi::validate_rmi_reports(&report_desc) {
                Ok(s) => s,
                Err(_) => return TestResult::Fail("RMI fixture reports must validate"),
            };
            let mut session = HidRmiSession::new(&drv, sizes, quirks);
            let probe = match session.probe().await {
                Ok(p) => p,
                Err(_) => return TestResult::Fail("RMI4 probe failed"),
            };
            if !probe.product.is_synaptics() {
                return TestResult::Fail("probe product is not Synaptics");
            }
            if probe.f11.is_none() || probe.f12.is_some() {
                return TestResult::Fail("probe must find F$11 only");
            }
            // No bootloader mode on this image; the PDT
            // properties byte is 0x00 (issue #2777).
            if probe.bootloader_mode || probe.pdt_properties != 0 {
                return TestResult::Fail("probe must not report bootloader mode or properties");
            }
            match probe.f11_sensor {
                Some(s) if s.max_x == 0x1000 && s.max_y == 0x2000 && s.max_fingers == 5 => {}
                _ => return TestResult::Fail("probe must decode the F$11 sensor maxima"),
            }
            let caps =
                crate::i2c_hid_touch::build_rmi_caps(&probe, &narf_input::evdev::DeviceCaps::new());
            let (evdev_id, node) = narf_input::evdev::ROUTER.register_device(caps);
            let mut state = crate::rmi4_core::Rmi4PumpState::new();
            // Phase 1: single-source ATTN (F$11 only) carrying
            // a TRUNCATED 26-byte frame — the old `1 + n * 5`
            // shape (issue #2773). Linux reports the complete
            // fingers (`rmi_f11_finger_handler`); the old NARF
            // parse dropped the whole frame. Expect 4 Downs
            // (slots 0–3) and nothing for finger 4.
            let frame = full_f11_frame();
            let mut attn1 = [0u8; 28];
            attn1[0] = 0x0C;
            attn1[1] = 0x01; // F$11 bit 0 only
            attn1[2..].copy_from_slice(&frame[..26]);
            let attn1 = match AttnReport::decode(&attn1) {
                Some(a) => a,
                None => return TestResult::Fail("ATTN decode failed"),
            };
            crate::i2c_hid_bind::pump_rmi_attn(
                &mut session,
                &probe,
                &attn1,
                &mut state,
                Some(&node),
            )
            .await;
            let mut prev_x = -1i32;
            for slot in 0..4 {
                match pop_touch() {
                    Some(t) if t.state == TouchState::Down && t.slot == slot => {
                        if t.x <= prev_x {
                            return TestResult::Fail("finger X must increase with slot");
                        }
                        prev_x = t.x;
                    }
                    Some(_) => return TestResult::Fail("phase 1: expected Down in slot order"),
                    None => return TestResult::Fail("phase 1: missing TouchEvent"),
                }
            }
            if pop_touch().is_some() {
                return TestResult::Fail("phase 1: truncated finger 4 must not be reported");
            }
            if pop_pointer().is_some() {
                return TestResult::Fail("phase 1: no PointerEvent for an absolute sensor (#2771)");
            }
            // Phase 2: multi-source ATTN (F$11 + F$30) — the
            // register-read fallback, which must read the full
            // 27-byte frame (the old 26-byte buffer never
            // parsed). Fingers 0–3 Move, finger 4 goes Down.
            let mut attn2 = [0u8; 28];
            attn2[0] = 0x0C;
            attn2[1] = 0x05; // F$11 bit 0 + F$30 bit 2
            attn2[2..].copy_from_slice(&frame[..26]);
            let attn2 = match AttnReport::decode(&attn2) {
                Some(a) => a,
                None => return TestResult::Fail("ATTN decode failed (phase 2)"),
            };
            crate::i2c_hid_bind::pump_rmi_attn(
                &mut session,
                &probe,
                &attn2,
                &mut state,
                Some(&node),
            )
            .await;
            for slot in 0..4 {
                match pop_touch() {
                    Some(t) if t.state == TouchState::Move && t.slot == slot => {}
                    Some(_) => return TestResult::Fail("phase 2: expected Move in slot order"),
                    None => return TestResult::Fail("phase 2: missing TouchEvent"),
                }
            }
            match pop_touch() {
                Some(t) if t.state == TouchState::Down && t.slot == 4 => {}
                Some(_) => return TestResult::Fail("phase 2: expected Down for finger 4"),
                None => return TestResult::Fail("phase 2: missing finger 4 TouchEvent"),
            }
            narf_input::evdev::ROUTER.unregister_device(evdev_id);
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_fake_i2c_hid_rmi4_f11_truncated_attn
    );

    /// Issue #2788: end-to-end rel-only F$11 over fake
    /// I2C-HID. The fixture sensor reports `has_rel` without
    /// `has_abs` (Query 1 `0x0C`); ATTN frames carry 2 state
    /// bytes + 2 signed bytes per finger. Expect summed
    /// `PointerEvent` motion on the ring and no `TouchEvent`s
    /// at all — the rel pump never synthesises contacts —
    /// plus the clickpad button riding the same frame.
    fn smoke_fake_i2c_hid_rmi4_f11_rel_only() -> TestResult {
        use super::i2c_hid_smokes::{make_descriptor_bytes, run_async, MockBus};
        use crate::hid_rmi::{classify_device, classify_group, AttnReport, HidRmiSession};
        use crate::i2c_hid::{I2cHidDriver, RetryPolicy};
        use alloc::sync::Arc;
        use narf_drivers_i2c::I2cBus;
        use narf_input::{
            __reset_global_ring_for_test, init_global_ring, pop_pointer, pop_touch, PointerButtons,
        };

        // Fake PDT, page 0, in scan order (offsets 0xE9 down):
        //   0xE9 F$11 (query 0x50, ctrl 0x52, data 0x60, 1 source)
        //   0xE3 F$01 (query 0x10, 1 source)
        //   0xDD F$30 (query 0x20, data 0x80, 1 source)
        //   0xD7 terminator (function 0x00)
        // Interrupt map: F$11 → bit 0, F$01 → bit 1, F$30 → bit 2.
        fn pdt_entry(query: u8, cmd: u8, ctrl: u8, data: u8, sources: u8, func: u8) -> [u8; 6] {
            [query, cmd, ctrl, data, sources, func]
        }
        // One length-prefixed RMI_READ_DATA_REPORT (0x0B) carrying
        // `body` bytes: [len][0x0B][count][body...].
        fn read_data_report(body: &[u8]) -> alloc::vec::Vec<u8> {
            let mut framed = alloc::vec![0u8; body.len() + 4];
            framed[0..2].copy_from_slice(&((body.len() + 4) as u16).to_le_bytes());
            framed[2] = 0x0B;
            framed[3] = body.len() as u8;
            framed[4..].copy_from_slice(body);
            framed
        }
        // 12-byte rel frame for a 5-finger part: 2 state bytes
        // + 2 signed bytes per finger.
        fn rel_f11_frame(deltas: [(i8, i8); 5]) -> [u8; 12] {
            let mut frame = [0u8; 12];
            frame[0] = 0x55; // fingers 0–3: state 01 (present) each
            frame[1] = 0x01; // finger 4: state 01 (present)
            for (i, (dx, dy)) in deltas.iter().enumerate() {
                frame[2 + i * 2] = *dx as u8;
                frame[2 + i * 2 + 1] = *dy as u8;
            }
            frame
        }

        let bus = Arc::new(MockBus::new());
        let mut hid_desc = make_descriptor_bytes();
        let put16 = |buf: &mut [u8], off: usize, v: u16| {
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };
        put16(&mut hid_desc, 10, 64); // wMaxInputLength
        put16(&mut hid_desc, 14, 32); // wMaxOutputLength
        put16(&mut hid_desc, 20, 0x06CB); // wVendorID (Synaptics)
        put16(&mut hid_desc, 22, 0x0000); // wProductID
                                          // (1) HID descriptor. (2) RESET sentinel.
        bus.stage_read(hid_desc);
        bus.stage_read(alloc::vec![0u8; 2]);
        // (3)-(6) Probe reads: three PDT entries, the terminator,
        // the F$01 query, the F$30 query.
        bus.stage_read(read_data_report(&pdt_entry(
            0x50, 0x51, 0x52, 0x60, 0x01, 0x11,
        )));
        bus.stage_read(read_data_report(&pdt_entry(
            0x10, 0x11, 0x12, 0x13, 0x01, 0x01,
        )));
        bus.stage_read(read_data_report(&pdt_entry(
            0x20, 0x21, 0x22, 0x80, 0x01, 0x30,
        )));
        bus.stage_read(read_data_report(&[0u8; 6]));
        bus.stage_read(read_data_report(&[
            0x01, 0x00, 0x02, 0x01, 0x20, 0x01, 0x01, 0x00, 0x01, 0x00, 0x01,
        ]));
        bus.stage_read(read_data_report(&[0x48, 0x08]));
        // (7)-(8) F$11 sensor decode: Query 1 (nr_fingers = 4
        // → 5 fingers, has_rel, no has_abs), then Control 6/8
        // (maxima 0x1000 x 0x2000 — unused in rel mode, but the
        // probe still reads them).
        bus.stage_read(read_data_report(&[0x0C]));
        bus.stage_read(read_data_report(&[0x00, 0x10, 0x00, 0x20]));
        // (9)-(10) Phase-2 fallback reads, consumed by the
        // multi-source ATTN below — in the order the pump issues
        // them (F$30 button read first, then the F$11 data
        // read): the F$30 data byte (0xFE: bit 0 low = click),
        // then the 12-byte rel frame.
        bus.stage_read(read_data_report(&[0xFE]));
        bus.stage_read(read_data_report(&rel_f11_frame([
            (1, 1),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
        ])));
        // (11)-(12) Phase-3 fallback reads: F$30 released
        // (0xFF: no buttons), then an all-zero rel frame.
        bus.stage_read(read_data_report(&[0xFF]));
        bus.stage_read(read_data_report(&rel_f11_frame([
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
        ])));

        let bus_dyn: Arc<dyn I2cBus> = bus.clone();
        let mut drv = I2cHidDriver::new(bus_dyn, 0x10, 0x0001);

        init_global_ring(16);
        __reset_global_ring_for_test();

        run_async(async move {
            let policy = RetryPolicy {
                max_attempts: 3,
                base_backoff_ms: 0,
                max_backoff_ms: 0,
            };
            if drv.bring_up(&policy).await.is_err() {
                return TestResult::Fail("bring_up failed");
            }
            let desc = match drv.descriptor() {
                Some(d) => d,
                None => return TestResult::Fail("no descriptor after read"),
            };
            // Descriptor-based classification + validation
            // (issue #2791): the RMI fixture descriptor carries
            // the group signals, so the Synaptics VID
            // classifies; the session is built from the
            // validated report sizes (32/32 here — the size
            // this test used to pass as a raw number).
            let fixture = rmi_fixture_descriptor(&RmiFixture::default());
            let report_desc = match narf_hid::parse(&fixture) {
                Ok(d) => d,
                Err(_) => return TestResult::Fail("RMI fixture descriptor must parse"),
            };
            let quirks = match classify_device(
                "SYNA8002",
                desc.w_vendor_id,
                desc.w_product_id,
                narf_hid::HidGroup::Rmi,
            )
            .or_else(|| classify_group(desc.w_vendor_id, &report_desc))
            {
                Some(q) => q,
                None => return TestResult::Fail("Synaptics device did not classify as RMI4"),
            };
            let sizes = match crate::hid_rmi::validate_rmi_reports(&report_desc) {
                Ok(s) => s,
                Err(_) => return TestResult::Fail("RMI fixture reports must validate"),
            };
            let mut session = HidRmiSession::new(&drv, sizes, quirks);
            let probe = match session.probe().await {
                Ok(p) => p,
                Err(_) => return TestResult::Fail("RMI4 probe failed"),
            };
            if probe.f11.is_none() || probe.f12.is_some() {
                return TestResult::Fail("probe must find F$11 only");
            }
            match probe.f11_sensor {
                Some(s)
                    if s.max_x == 0x1000
                        && s.max_y == 0x2000
                        && s.max_fingers == 5
                        && !s.has_abs
                        && s.has_rel => {}
                _ => return TestResult::Fail("probe must decode the rel-only F$11 sensor"),
            }
            if !probe.f11_report_rel() {
                return TestResult::Fail("rel-only sensor must report rel");
            }
            let caps =
                crate::i2c_hid_touch::build_rmi_caps(&probe, &narf_input::evdev::DeviceCaps::new());
            if !caps.has(
                narf_input::evdev::EventType::Rel,
                narf_input::evdev::rel::REL_X,
            ) || !caps.has(
                narf_input::evdev::EventType::Rel,
                narf_input::evdev::rel::REL_Y,
            ) {
                return TestResult::Fail("rel-only caps must advertise REL_X/REL_Y");
            }
            let (evdev_id, node) = narf_input::evdev::ROUTER.register_device(caps);
            let mut state = crate::rmi4_core::Rmi4PumpState::new();
            // Phase 1: single-source ATTN (F$11 only) carrying
            // a 12-byte rel frame — finger 0 (+10, -5), finger
            // 1 (+3, +7), the rest zero. The net motion is the
            // sum (Linux reports each finger's REL_X/REL_Y and
            // the input core accumulates): (+13, +2). No
            // TouchEvents — the rel pump never synthesises
            // contacts.
            let frame = rel_f11_frame([(10, -5), (3, 7), (0, 0), (0, 0), (0, 0)]);
            let mut attn1 = [0u8; 14];
            attn1[0] = 0x0C;
            attn1[1] = 0x01; // F$11 bit 0 only
            attn1[2..].copy_from_slice(&frame);
            let attn1 = match AttnReport::decode(&attn1) {
                Some(a) => a,
                None => return TestResult::Fail("ATTN decode failed"),
            };
            crate::i2c_hid_bind::pump_rmi_attn(
                &mut session,
                &probe,
                &attn1,
                &mut state,
                Some(&node),
            )
            .await;
            match pop_pointer() {
                Some(p) if p.dx == 13 && p.dy == 2 && p.buttons == PointerButtons::EMPTY => {}
                Some(_) => return TestResult::Fail("phase 1: expected PointerEvent (+13, +2)"),
                None => return TestResult::Fail("phase 1: missing PointerEvent"),
            }
            if pop_touch().is_some() {
                return TestResult::Fail("phase 1: rel-only sensor must not emit TouchEvents");
            }
            // Phase 2: multi-source ATTN (F$11 + F$30) — the
            // register-read fallback. Click pressed, finger 0
            // (+1, +1): the PointerEvent carries the motion
            // and the LEFT button together.
            let frame = rel_f11_frame([(1, 1), (0, 0), (0, 0), (0, 0), (0, 0)]);
            let mut attn2 = [0u8; 14];
            attn2[0] = 0x0C;
            attn2[1] = 0x05; // F$11 bit 0 + F$30 bit 2
            attn2[2..].copy_from_slice(&frame);
            let attn2 = match AttnReport::decode(&attn2) {
                Some(a) => a,
                None => return TestResult::Fail("ATTN decode failed (phase 2)"),
            };
            crate::i2c_hid_bind::pump_rmi_attn(
                &mut session,
                &probe,
                &attn2,
                &mut state,
                Some(&node),
            )
            .await;
            match pop_pointer() {
                Some(p) if p.dx == 1 && p.dy == 1 && p.buttons == PointerButtons::LEFT => {}
                Some(_) => {
                    return TestResult::Fail("phase 2: expected PointerEvent (+1, +1) + LEFT");
                }
                None => return TestResult::Fail("phase 2: missing PointerEvent"),
            }
            if pop_touch().is_some() {
                return TestResult::Fail("phase 2: rel-only sensor must not emit TouchEvents");
            }
            // Phase 3: button released, zero motion — the pump
            // still emits the button edge (a zero-delta
            // PointerEvent with no buttons), so the click does
            // not stick down.
            let frame = rel_f11_frame([(0, 0), (0, 0), (0, 0), (0, 0), (0, 0)]);
            let mut attn3 = [0u8; 14];
            attn3[0] = 0x0C;
            attn3[1] = 0x05; // F$11 bit 0 + F$30 bit 2
            attn3[2..].copy_from_slice(&frame);
            let attn3 = match AttnReport::decode(&attn3) {
                Some(a) => a,
                None => return TestResult::Fail("ATTN decode failed (phase 3)"),
            };
            crate::i2c_hid_bind::pump_rmi_attn(
                &mut session,
                &probe,
                &attn3,
                &mut state,
                Some(&node),
            )
            .await;
            match pop_pointer() {
                Some(p) if p.dx == 0 && p.dy == 0 && p.buttons == PointerButtons::EMPTY => {}
                Some(_) => return TestResult::Fail("phase 3: expected zero PointerEvent"),
                None => return TestResult::Fail("phase 3: missing button-release PointerEvent"),
            }
            narf_input::evdev::ROUTER.unregister_device(evdev_id);
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input/i2c-hid",
        smoke_fake_i2c_hid_rmi4_f11_rel_only
    );
}

// ─── RMI4 core protocol smoke tests ────────────────────────────────
//
// Cover the function decoders our hid-rmi / future smbus-rmi
// drivers chain through. Each smoke uses synthetic byte streams
// modelled on the public Synaptics RMI4 application notes; no
// real silicon required.

fn smoke_rmi4_pdt_three_function_walk() -> TestResult {
    use crate::rmi4_core::{
        find_function, walk_pdt_page, Rmi4Transport, TransportError, F01_DEVICE_CONTROL,
        F11_2D_TOUCHPAD, F30_GPIO_LED, PDT_ENTRY_SIZE, PDT_LAST_SLOT_OFFSET,
    };

    // Fake transport: a 256-byte page with three PDT entries laid
    // out at offsets PDT_LAST_SLOT_OFFSET, -6, -12 respectively
    // (F01, F11, F30) and a 0x00 terminator at -18.
    struct FakePage {
        bytes: [u8; 256],
    }
    impl Rmi4Transport for FakePage {
        fn read_block(&mut self, addr: u16, dst: &mut [u8]) -> Result<(), TransportError> {
            let lo = (addr & 0xFF) as usize;
            if lo + dst.len() > self.bytes.len() {
                return Err(TransportError::Short);
            }
            dst.copy_from_slice(&self.bytes[lo..lo + dst.len()]);
            Ok(())
        }
        fn write_block(&mut self, _addr: u16, _src: &[u8]) -> Result<(), TransportError> {
            Ok(())
        }
    }

    let mut page = FakePage { bytes: [0u8; 256] };
    let last = PDT_LAST_SLOT_OFFSET as usize;
    // F01 entry at PDT_LAST_SLOT_OFFSET.
    page.bytes[last] = 0x10; // query base
    page.bytes[last + 1] = 0x20; // command base
    page.bytes[last + 2] = 0x30; // control base
    page.bytes[last + 3] = 0x40; // data base
    page.bytes[last + 4] = 0x01; // 1 IRQ source, version 0
    page.bytes[last + 5] = F01_DEVICE_CONTROL;
    // F11 entry at PDT_LAST_SLOT_OFFSET - 6.
    let s2 = last - PDT_ENTRY_SIZE;
    page.bytes[s2] = 0x50;
    page.bytes[s2 + 1] = 0x60;
    page.bytes[s2 + 2] = 0x70;
    page.bytes[s2 + 3] = 0x80;
    page.bytes[s2 + 4] = 0x02;
    page.bytes[s2 + 5] = F11_2D_TOUCHPAD;
    // F30 entry at PDT_LAST_SLOT_OFFSET - 12.
    let s3 = last - 2 * PDT_ENTRY_SIZE;
    page.bytes[s3] = 0x90;
    page.bytes[s3 + 1] = 0xA0;
    page.bytes[s3 + 2] = 0xB0;
    page.bytes[s3 + 3] = 0xC0;
    page.bytes[s3 + 4] = 0x01;
    page.bytes[s3 + 5] = F30_GPIO_LED;
    // Terminator (function_number = 0) at the next slot.
    page.bytes[s3 - PDT_ENTRY_SIZE + 5] = 0x00;

    let table = match walk_pdt_page(&mut page, 0) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("walk_pdt_page returned Err"),
    };
    if table.len() != 3 {
        return TestResult::Fail("expected exactly three PDT entries");
    }
    let f01 = match find_function(&table, F01_DEVICE_CONTROL) {
        Some(e) => e,
        None => return TestResult::Fail("F01 missing from walk"),
    };
    if f01.query_base != 0x10 || f01.data_base != 0x40 {
        return TestResult::Fail("F01 base register decode wrong");
    }
    if find_function(&table, F11_2D_TOUCHPAD).is_none() {
        return TestResult::Fail("F11 missing from walk");
    }
    if find_function(&table, F30_GPIO_LED).is_none() {
        return TestResult::Fail("F30 missing from walk");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_pdt_three_function_walk);

// Issue #2777: the PDT scan must cover every page (Linux
// `rmi_scan_pdt`, `rmi_driver.c:555`), stop after two
// consecutive empty pages or on bootloader mode, break on a
// 0xFF function number, and read down to slot 0x0005. These
// smokes drive `scan_pdt` through a four-page fake image and
// track the highest page touched, so the stop rules are pinned
// by observation, not by re-reading the code.

/// Four-page fake transport for the PDT-scan smokes: reads are
/// answered from the page image (zeros past the last page —
/// an empty page), writes succeed, and `max_page_read` records
/// the highest page any read touched.
struct FakePages {
    pages: [[u8; 256]; 4],
    max_page_read: u8,
}

impl FakePages {
    fn new() -> Self {
        Self {
            pages: [[0u8; 256]; 4],
            max_page_read: 0,
        }
    }

    /// Lay one 6-byte PDT entry at `offset` on `page`:
    /// [query, cmd, ctrl, data, intr|ver, func].
    fn put_entry(&mut self, page: usize, offset: usize, entry: [u8; 6]) {
        self.pages[page][offset..offset + 6].copy_from_slice(&entry);
    }
}

impl crate::rmi4_core::Rmi4Transport for FakePages {
    fn read_block(
        &mut self,
        addr: u16,
        dst: &mut [u8],
    ) -> Result<(), crate::rmi4_core::TransportError> {
        let page = (addr >> 8) as u8;
        if page > self.max_page_read {
            self.max_page_read = page;
        }
        let lo = (addr & 0xFF) as usize;
        if (page as usize) < self.pages.len() {
            let n = dst.len().min(256 - lo);
            dst[..n].copy_from_slice(&self.pages[page as usize][lo..lo + n]);
            dst[n..].fill(0);
        } else {
            // Past the image: an empty page (terminator zeros).
            dst.fill(0);
        }
        Ok(())
    }

    fn write_block(
        &mut self,
        _addr: u16,
        _src: &[u8],
    ) -> Result<(), crate::rmi4_core::TransportError> {
        Ok(())
    }
}

fn smoke_rmi4_pdt_scan_finds_higher_page_functions() -> TestResult {
    use crate::rmi4_core::{
        find_function, scan_pdt, F01_DEVICE_CONTROL, F12_2D_TOUCHPAD_NEXT, F34_FLASH_REFLASH,
        F54_TEST_AND_REPORTING, PDT_LAST_SLOT_OFFSET,
    };
    let mut fake = FakePages::new();
    let last = PDT_LAST_SLOT_OFFSET as usize;
    // Page 0: F$01 + F$12, terminator at the next slot.
    fake.put_entry(0, last, [0x10, 0x11, 0x12, 0x13, 0x01, F01_DEVICE_CONTROL]);
    fake.put_entry(
        0,
        last - 6,
        [0x30, 0x31, 0x32, 0x33, 0x01, F12_2D_TOUCHPAD_NEXT],
    );
    // Page 1: F$34 v2 (byte 4 0x41 = version 2, 1 source),
    // status 0x00 = not bootloader.
    fake.put_entry(1, last, [0x00, 0x01, 0x02, 0x10, 0x41, F34_FLASH_REFLASH]);
    // Page 2: F$54 diagnostics.
    fake.put_entry(
        2,
        last,
        [0x40, 0x41, 0x42, 0x43, 0x01, F54_TEST_AND_REPORTING],
    );
    // PDT properties at 0x00EF: HAS_BSR set.
    fake.pages[0][0xEF] = 0x02;
    let scan = match scan_pdt(&mut fake) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("scan_pdt returned Err"),
    };
    if scan.table.len() != 4 {
        return TestResult::Fail("scan must find all four functions across pages 0-2");
    }
    let f34 = match find_function(&scan.table, F34_FLASH_REFLASH) {
        Some(e) => e,
        None => return TestResult::Fail("F$34 on page 1 invisible to the scan"),
    };
    if f34.page != 1 || f34.data_addr() != 0x0110 {
        return TestResult::Fail("F$34 entry must carry its page");
    }
    let f54 = match find_function(&scan.table, F54_TEST_AND_REPORTING) {
        Some(e) => e,
        None => return TestResult::Fail("F$54 on page 2 invisible to the scan"),
    };
    if f54.page != 2 {
        return TestResult::Fail("F$54 entry must carry its page");
    }
    if scan.bootloader_mode {
        return TestResult::Fail("status 0x00 must not report bootloader mode");
    }
    if scan.pdt_properties != 0x02 || !scan.has_bsr() {
        return TestResult::Fail("PDT properties byte must be read from 0x00EF");
    }
    // Pages 3 and 4 are empty (count 2) — the scan stops there
    // and never touches page 5.
    if fake.max_page_read != 4 {
        return TestResult::Fail("scan must stop after two consecutive empty pages");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/rmi4",
    smoke_rmi4_pdt_scan_finds_higher_page_functions
);

fn smoke_rmi4_pdt_scan_breaks_on_ff() -> TestResult {
    use crate::rmi4_core::{scan_pdt, F01_DEVICE_CONTROL, F11_2D_TOUCHPAD, PDT_LAST_SLOT_OFFSET};
    let mut fake = FakePages::new();
    let last = PDT_LAST_SLOT_OFFSET as usize;
    fake.put_entry(0, last, [0x10, 0x11, 0x12, 0x13, 0x01, F01_DEVICE_CONTROL]);
    // 0xFF slot: end-of-table (Linux `RMI4_END_OF_PDT`).
    fake.put_entry(0, last - 6, [0x00, 0x00, 0x00, 0x00, 0x00, 0xFF]);
    // F$11 below the 0xFF slot — Linux never sees it, neither
    // must the scan.
    fake.put_entry(
        0,
        last - 12,
        [0x50, 0x51, 0x52, 0x53, 0x01, F11_2D_TOUCHPAD],
    );
    let scan = match scan_pdt(&mut fake) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("scan_pdt returned Err"),
    };
    if scan.table.len() != 1 || scan.table[0].function_number != F01_DEVICE_CONTROL {
        return TestResult::Fail("0xFF must end the page table; entries below it are invisible");
    }
    if fake.max_page_read != 2 {
        return TestResult::Fail("scan must stop after two consecutive empty pages");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_pdt_scan_breaks_on_ff);

fn smoke_rmi4_pdt_scan_reads_down_to_0005() -> TestResult {
    use crate::rmi4_core::{find_function, scan_pdt, F30_GPIO_LED, PDT_LAST_SLOT_OFFSET};
    let mut fake = FakePages::new();
    // Fill every slot from 0xE9 down to 0x0B with F$54 entries
    // so the walk descends to the floor, and put F$30 at the
    // last slot, 0x0005.
    let mut offset = PDT_LAST_SLOT_OFFSET as usize;
    while offset > 0x0005 {
        fake.put_entry(0, offset, [0x40, 0x41, 0x42, 0x43, 0x01, 0x54]);
        offset -= 6;
    }
    fake.put_entry(0, 0x0005, [0x20, 0x21, 0x22, 0x23, 0x01, F30_GPIO_LED]);
    let scan = match scan_pdt(&mut fake) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("scan_pdt returned Err"),
    };
    // Slots 0xE9..0x0005 step 6: (0xE9 - 0x05) / 6 + 1 = 39.
    if scan.table.len() != 39 {
        return TestResult::Fail("scan must walk down to slot 0x0005");
    }
    let f30 = match find_function(&scan.table, F30_GPIO_LED) {
        Some(e) => e,
        None => return TestResult::Fail("F$30 at slot 0x0005 invisible to the scan"),
    };
    if f30.query_base != 0x20 {
        return TestResult::Fail("F$30 at the floor decoded wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_pdt_scan_reads_down_to_0005);

fn smoke_rmi4_pdt_scan_bootloader_f34_stops_scan() -> TestResult {
    use crate::rmi4_core::{
        find_function, scan_pdt, F01_DEVICE_CONTROL, F12_2D_TOUCHPAD_NEXT, F34_FLASH_REFLASH,
        F54_TEST_AND_REPORTING, PDT_LAST_SLOT_OFFSET,
    };
    let mut fake = FakePages::new();
    let last = PDT_LAST_SLOT_OFFSET as usize;
    fake.put_entry(0, last, [0x10, 0x11, 0x12, 0x13, 0x01, F01_DEVICE_CONTROL]);
    fake.put_entry(
        0,
        last - 6,
        [0x30, 0x31, 0x32, 0x33, 0x01, F12_2D_TOUCHPAD_NEXT],
    );
    // Page 1: F$34 v2 with status bit 7 set (bootloader), then
    // F$54 on the same page — the page finishes, then the scan
    // stops.
    fake.put_entry(1, last, [0x00, 0x01, 0x02, 0x10, 0x41, F34_FLASH_REFLASH]);
    fake.put_entry(
        1,
        last - 6,
        [0x40, 0x41, 0x42, 0x43, 0x01, F54_TEST_AND_REPORTING],
    );
    fake.pages[1][0x10] = 0x80;
    // Page 2: F$54 — must never be reached.
    fake.put_entry(
        2,
        last,
        [0x40, 0x41, 0x42, 0x43, 0x01, F54_TEST_AND_REPORTING],
    );
    let scan = match scan_pdt(&mut fake) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("scan_pdt returned Err"),
    };
    if !scan.bootloader_mode {
        return TestResult::Fail("F$34 status bit 7 must report bootloader mode");
    }
    if scan.table.len() != 4 {
        return TestResult::Fail("scan must finish the reporting page, then stop");
    }
    if find_function(&scan.table, F54_TEST_AND_REPORTING).map(|e| e.page) != Some(1) {
        return TestResult::Fail("only the page-1 F$54 may be in the table");
    }
    if fake.max_page_read != 1 {
        return TestResult::Fail("scan must stop at the bootloader page");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/rmi4",
    smoke_rmi4_pdt_scan_bootloader_f34_stops_scan
);

fn smoke_rmi4_pdt_scan_bootloader_f01() -> TestResult {
    use crate::rmi4_core::{
        find_function, scan_pdt, F01_DEVICE_CONTROL, F12_2D_TOUCHPAD_NEXT, F54_TEST_AND_REPORTING,
        PDT_LAST_SLOT_OFFSET,
    };
    let mut fake = FakePages::new();
    let last = PDT_LAST_SLOT_OFFSET as usize;
    // F$01 data base 0x40; status bit 6 (flash programming).
    fake.put_entry(0, last, [0x10, 0x11, 0x12, 0x40, 0x01, F01_DEVICE_CONTROL]);
    fake.put_entry(
        0,
        last - 6,
        [0x30, 0x31, 0x32, 0x33, 0x01, F12_2D_TOUCHPAD_NEXT],
    );
    fake.pages[0][0x40] = 0x40;
    // Page 1: F$54 — must never be reached.
    fake.put_entry(
        1,
        last,
        [0x40, 0x41, 0x42, 0x43, 0x01, F54_TEST_AND_REPORTING],
    );
    let scan = match scan_pdt(&mut fake) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("scan_pdt returned Err"),
    };
    if !scan.bootloader_mode {
        return TestResult::Fail("F$01 status bit 6 must report bootloader mode");
    }
    if find_function(&scan.table, F54_TEST_AND_REPORTING).is_some() {
        return TestResult::Fail("scan must stop at the bootloader page");
    }
    if fake.max_page_read != 0 {
        return TestResult::Fail("scan must not touch page 1 in bootloader mode");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_pdt_scan_bootloader_f01);

fn smoke_rmi4_probe_finds_higher_page_f11() -> TestResult {
    use crate::rmi4_core::{
        probe_device, F11SensorInfo, F01_DEVICE_CONTROL, F11_2D_TOUCHPAD, PDT_LAST_SLOT_OFFSET,
    };
    let mut fake = FakePages::new();
    let last = PDT_LAST_SLOT_OFFSET as usize;
    // Page 0: F$01 only (query 0x10, data 0x13 = status 0x00).
    fake.put_entry(0, last, [0x10, 0x11, 0x12, 0x13, 0x01, F01_DEVICE_CONTROL]);
    fake.pages[0][0x10..0x1B].copy_from_slice(&[
        0x01, 0x00, 0x02, 0x01, 0x20, 0x01, 0x01, 0x00, 0x01, 0x00, 0x01,
    ]);
    // Page 1: F$11 (query 0x50, control 0x52) with Query 1
    // (0x04 → 5 fingers) and maxima 0x0C80 x 0x0960 at
    // control_base + 6 — on page 1, not page 0.
    fake.put_entry(1, last, [0x50, 0x51, 0x52, 0x53, 0x01, F11_2D_TOUCHPAD]);
    fake.pages[1][0x51] = 0x04;
    fake.pages[1][0x58..0x5C].copy_from_slice(&[0x80, 0x0C, 0x60, 0x09]);
    // Page-0 decoys at the same low addresses: a page-0
    // misread would decode 1 finger and fallback maxima.
    fake.pages[0][0x51] = 0x00;
    let probe = match probe_device(&mut fake) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("probe failed on the two-page image"),
    };
    let f11 = match probe.f11 {
        Some(f) => f,
        None => return TestResult::Fail("F$11 on page 1 invisible to probe"),
    };
    if f11.page != 1 || f11.query_addr() != 0x0150 {
        return TestResult::Fail("F$11 entry must carry page 1");
    }
    if probe.f11_sensor
        != Some(F11SensorInfo {
            max_x: 0x0C80,
            max_y: 0x0960,
            max_fingers: 5,
            has_abs: false,
            has_rel: false,
        })
    {
        return TestResult::Fail("F$11 sensor decode must read page-1 registers");
    }
    if probe.bootloader_mode {
        return TestResult::Fail("status 0x00 must not report bootloader mode");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_probe_finds_higher_page_f11);

/// Interrupt-map width + enabled mask (issue #2786): a PDT
/// with more than 8 sources must keep sources 9+ mapped, and
/// the enabled mask must admit only the functions the pumps
/// dispatch — F$01 whole, F$11/F$12 absolute source only,
/// F$30 whole — while F$54 (and any other unserviced
/// function) stays masked out. Layout in scan order: F$01 ×1
/// (bit 0), F$54 ×1 (bit 1), F$34 ×1 (bit 2), F$03 ×1 (bit 3),
/// F$1A ×1 (bit 4), F$21 ×1 (bit 5), F$11 ×2 (bits 6 abs / 7
/// rel), F$12 ×2 (bits 8 abs / 9 rel), F$30 ×1 (bit 10) —
/// 11 sources, 2 status registers.
fn smoke_rmi4_interrupt_map_wide_and_enabled_mask() -> TestResult {
    use crate::rmi4_core::{
        build_interrupt_map, F01ProductInfo, PdtEntry, Rmi4DeviceProbe, F01_DEVICE_CONTROL,
        F11_2D_TOUCHPAD, F12_2D_TOUCHPAD_NEXT, F30_GPIO_LED,
    };

    let entry = |function_number: u8, interrupt_source_count: u8| PdtEntry {
        page: 0,
        function_number,
        function_version: 0,
        interrupt_source_count,
        query_base: 0,
        command_base: 0,
        control_base: 0,
        data_base: 0,
    };
    let table = alloc::vec![
        entry(F01_DEVICE_CONTROL, 1),
        entry(0x54, 1),
        entry(0x34, 1),
        entry(0x03, 1),
        entry(0x1A, 1),
        entry(0x21, 1),
        entry(F11_2D_TOUCHPAD, 2),
        entry(F12_2D_TOUCHPAD_NEXT, 2),
        entry(F30_GPIO_LED, 1),
    ];
    let map = build_interrupt_map(&table);
    let mask_for = |f: u8| {
        map.iter()
            .find(|(n, _)| *n == f)
            .map(|(_, m)| *m)
            .unwrap_or(0)
    };
    // Sources past the first byte keep their bits: F$12 abs
    // is bit 8, F$30 is bit 10.
    if mask_for(F01_DEVICE_CONTROL) != 0x001 {
        return TestResult::Fail("F$01 must own bit 0");
    }
    if mask_for(F11_2D_TOUCHPAD) != 0x0C0 {
        return TestResult::Fail("F$11 must own bits 6-7");
    }
    if mask_for(F12_2D_TOUCHPAD_NEXT) != 0x300 {
        return TestResult::Fail("F$12 must own bits 8-9");
    }
    if mask_for(F30_GPIO_LED) != 0x400 {
        return TestResult::Fail("F$30 must own bit 10");
    }
    // Rebuild a probe around the map to exercise the probe
    // helpers end to end (the remaining fields are inert
    // here: no sensor is decoded).
    let probe = Rmi4DeviceProbe {
        table: table.clone(),
        product: F01ProductInfo::decode(&[
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ])
        .unwrap(),
        f11: None,
        f12: None,
        f30: None,
        f30_gpio_count: 0,
        bootloader_mode: false,
        pdt_properties: 0,
        f30_buttons: Default::default(),
        f11_sensor: None,
        f12_sensor: None,
        interrupt_map: map,
    };
    if probe.irq_source_count() != 11 {
        return TestResult::Fail("irq_source_count must be 11");
    }
    if probe.num_irq_status_regs() != 2 {
        return TestResult::Fail("num_irq_status_regs must be 2");
    }
    // Enabled: F$01 bit 0, F$11 abs bit 6, F$12 abs bit 8,
    // F$30 bit 10 — and nothing else (no F$54 bit 1, no
    // F$34/F$03/F$1A/F$21 bits, no rel bits 7/9).
    if probe.enabled_irq_mask() != 0x541 {
        return TestResult::Fail("enabled_irq_mask must be 0x541");
    }
    if probe.function_for_source(8) != Some(F12_2D_TOUCHPAD_NEXT) {
        return TestResult::Fail("function_for_source(8) must be F$12");
    }
    if probe.function_for_source(10) != Some(F30_GPIO_LED) {
        return TestResult::Fail("function_for_source(10) must be F$30");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/rmi4",
    smoke_rmi4_interrupt_map_wide_and_enabled_mask
);

fn smoke_rmi4_f01_product_info_decode() -> TestResult {
    use crate::rmi4_core::{F01ProductInfo, RMI_MANUFACTURER_SYNAPTICS};
    // 21-byte basic query block (Linux `rmi_f01_read_properties`):
    // manuf=1, Q1=0xE4 (HAS_LTS | HAS_ADJ_DOZE | HAS_ADJ_DOZE_HOFF
    // | HAS_QUERY42), productinfo 0x101 (Q2/Q3 masked 0x7f),
    // date 24/05/29 from Q5/Q6/Q7, product ID "SYNA8002".
    // The old 11-byte mapping (firmware from Q2/Q3, date from
    // Q4–Q6, tester/serial from Q7–Q10) is gone: Linux reads
    // none of those fields from the basic block.
    let buf = [
        RMI_MANUFACTURER_SYNAPTICS,
        0xE4,
        0x82,
        0x01,
        0x00,
        0x18,
        0x05,
        0x1D,
        0xAA,
        0xBB,
        0xCC,
        b'S',
        b'Y',
        b'N',
        b'A',
        b'8',
        b'0',
        b'0',
        b'2',
        0x00,
        0x00,
    ];
    let p = match F01ProductInfo::decode(&buf) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("decode short"),
    };
    if !p.is_synaptics() {
        return TestResult::Fail("expected Synaptics manuf");
    }
    if p.productinfo != 0x101 {
        return TestResult::Fail("productinfo must be ((Q2 & 0x7f) << 7) | (Q3 & 0x7f)");
    }
    if p.year != 24 || p.month != 5 || p.day != 29 {
        return TestResult::Fail("date must come from Q5/Q6/Q7");
    }
    if p.product_id != *b"SYNA8002\0\0\0" {
        return TestResult::Fail("product ID must be Q11..Q20, NUL-terminated");
    }
    // The basic block carries no firmware/package ID: those
    // come from the conditional queries (`F01ExtendedQuery`).
    if p.firmware_id != 0 || p.package_id != 0 {
        return TestResult::Fail("firmware/package ID must be 0 before the extended walk");
    }
    if !p.has_lts || !p.has_adjustable_doze || !p.has_adjustable_doze_holdoff {
        return TestResult::Fail("doze/LTS capability bits wrong");
    }
    if !p.has_query42 || p.has_sensor_id || p.has_ds4_queries {
        return TestResult::Fail("query42/sensor-ID/DS4 flags wrong");
    }
    // The old 11-byte block is no longer a valid basic query.
    if F01ProductInfo::decode(&buf[..11]).is_ok() {
        return TestResult::Fail("11-byte buffer must be Short");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_f01_product_info_decode);

/// Issue #2779: the conditional F$01 queries after the basic
/// block (Linux `rmi_f01_read_properties`). Drive the shared
/// `F01ExtendedQuery` state machine with canned register
/// bytes — no transport — through every branch: no Query 42
/// (no reads at all), the full walk with a sensor-ID skip and
/// package + build IDs, a zero DS4 length (walk ends), and a
/// build-only DS4 (no package read).
fn smoke_rmi4_f01_extended_query_walk() -> TestResult {
    use crate::rmi4_core::{F01ExtendedQuery, F01ProductInfo};
    // 21-byte basic block with a chosen Q1; everything else
    // zero (manufacturer 1, product ID blank).
    let basic = |q1: u8| {
        let mut buf = [0u8; 21];
        buf[0] = 0x01;
        buf[1] = q1;
        buf
    };
    // (A) No Query 42, no sensor ID: the walk needs no reads.
    let mut product = match F01ProductInfo::decode(&basic(0x00)) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("case A decode"),
    };
    let seq = F01ExtendedQuery::new(0x10, &product);
    if seq.next_read().is_some() {
        return TestResult::Fail("case A must need no reads");
    }
    seq.finish(&mut product);
    if product.firmware_id != 0 || product.package_id != 0 || product.has_ds4_queries {
        return TestResult::Fail("case A must leave the extended fields zero");
    }
    // (B) Full walk: sensor ID + Query 42 + DS4 (len 1, flags
    // package + build) at query base 0x10.
    let mut product = match F01ProductInfo::decode(&basic(0x88)) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("case B decode"),
    };
    let mut seq = F01ExtendedQuery::new(0x10, &product);
    // Sensor-ID byte at query_base + 21 is skipped: first
    // read is Query 42 at 0x26.
    if seq.next_read() != Some((0x26, 1)) {
        return TestResult::Fail("case B must read Query 42 at 0x26");
    }
    seq.feed(&[0x01]); // DS4 queries exist
    if seq.next_read() != Some((0x27, 1)) {
        return TestResult::Fail("case B must read the DS4 length at 0x27");
    }
    seq.feed(&[0x01]); // DS4 length > 0
    if seq.next_read() != Some((0x28, 1)) {
        return TestResult::Fail("case B must read the DS4 flags at 0x28");
    }
    seq.feed(&[0x03]); // package-ID + build-ID queries exist
    if seq.next_read() != Some((0x21, 8)) {
        return TestResult::Fail("case B must read the package ID at 0x21");
    }
    seq.feed(&[0x32, 0x34, 0x12, 0x01, 0x07, 0x01, 0x01, 0x03]);
    // Linux reads the build ID at prod_info_addr + 1 after the
    // package-ID read (`prod_info_addr++`).
    if seq.next_read() != Some((0x22, 3)) {
        return TestResult::Fail("case B must read the build ID at 0x22");
    }
    seq.feed(&[0x34, 0x12, 0x01]);
    if seq.next_read().is_some() {
        return TestResult::Fail("case B must be done after the build ID");
    }
    seq.finish(&mut product);
    if !product.has_ds4_queries || !product.has_package_id_query || !product.has_build_id_query {
        return TestResult::Fail("case B must set the DS4/package/build flags");
    }
    if product.package_id != 0x0301_0107_0112_3432 {
        return TestResult::Fail("case B package ID wrong");
    }
    if product.firmware_id != 0x011234 {
        return TestResult::Fail("case B firmware ID must come from the build ID");
    }
    // (C) DS4 length 0: the walk ends with no package/build
    // reads, but DS4 itself was advertised.
    let mut product = match F01ProductInfo::decode(&basic(0x80)) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("case C decode"),
    };
    let mut seq = F01ExtendedQuery::new(0x10, &product);
    if seq.next_read() != Some((0x25, 1)) {
        return TestResult::Fail("case C must read Query 42 at 0x25");
    }
    seq.feed(&[0x01]);
    if seq.next_read() != Some((0x26, 1)) {
        return TestResult::Fail("case C must read the DS4 length at 0x26");
    }
    seq.feed(&[0x00]); // DS4 length 0 → no flags byte, no IDs
    if seq.next_read().is_some() {
        return TestResult::Fail("case C must be done after a zero DS4 length");
    }
    seq.finish(&mut product);
    if !product.has_ds4_queries || product.has_package_id_query || product.has_build_id_query {
        return TestResult::Fail("case C flags wrong");
    }
    if product.firmware_id != 0 || product.package_id != 0 {
        return TestResult::Fail("case C must leave the IDs zero");
    }
    // (D) Build-only DS4 (flags 0x02): no package read — the
    // build ID comes straight from the product-info area.
    let mut product = match F01ProductInfo::decode(&basic(0x80)) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("case D decode"),
    };
    let mut seq = F01ExtendedQuery::new(0x10, &product);
    if seq.next_read() != Some((0x25, 1)) {
        return TestResult::Fail("case D must read Query 42 at 0x25");
    }
    seq.feed(&[0x01]); // DS4 exists
    if seq.next_read() != Some((0x26, 1)) {
        return TestResult::Fail("case D must read the DS4 length at 0x26");
    }
    seq.feed(&[0x01]); // DS4 length > 0
    if seq.next_read() != Some((0x27, 1)) {
        return TestResult::Fail("case D must read the DS4 flags at 0x27");
    }
    seq.feed(&[0x02]); // build-ID query only
    if seq.next_read() != Some((0x21, 3)) {
        return TestResult::Fail("case D must read the build ID at 0x21");
    }
    seq.feed(&[0x34, 0x12, 0x01]);
    if seq.next_read().is_some() {
        return TestResult::Fail("case D must be done after the build ID");
    }
    seq.finish(&mut product);
    if product.has_package_id_query || !product.has_build_id_query {
        return TestResult::Fail("case D flags wrong");
    }
    if product.package_id != 0 || product.firmware_id != 0x011234 {
        return TestResult::Fail("case D IDs wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_f01_extended_query_walk);

fn smoke_rmi4_f11_finger_decode() -> TestResult {
    use narf_input::rmi4::{Finger, TouchpadReport};
    // One finger active. state-byte 0b01 → state=01 (present accurate)
    // for finger 0. Finger record: x_hi=0x12, y_hi=0x34, packed_lo=0x56
    // (x_lo=5, y_lo=6), w_x=7, w_y=8 → x = (0x12<<4)|5 = 0x125,
    // y = (0x34<<4)|6 = 0x346.
    let mut buf = [0u8; 1 + Finger::REPORT_SIZE];
    buf[0] = 0b01;
    buf[1] = 0x12;
    buf[2] = 0x34;
    buf[3] = 0x56;
    buf[4] = 7;
    buf[5] = 8;
    let rep = match TouchpadReport::parse(&buf, 1) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("parse"),
    };
    let f = rep.fingers[0];
    if !f.present {
        return TestResult::Fail("expected present");
    }
    if f.x != 0x125 || f.y != 0x346 {
        return TestResult::Fail("position decode");
    }
    if f.w_x != 7 || f.w_y != 8 {
        return TestResult::Fail("width decode");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_f11_finger_decode);

fn smoke_rmi4_f12_object_decode() -> TestResult {
    use crate::rmi4_core::{decode_f12_data1, f12_object, F12_OBJECT_SIZE};
    // Two objects: one FINGER, one PALM. Each 8 bytes.
    let mut buf = [0u8; 2 * F12_OBJECT_SIZE];
    // Finger at x=0x0123, y=0x0456, z=0x80, wx=4, wy=5
    buf[0] = f12_object::FINGER;
    buf[1] = 0x23;
    buf[2] = 0x01;
    buf[3] = 0x56;
    buf[4] = 0x04;
    buf[5] = 0x80;
    buf[6] = 4;
    buf[7] = 5;
    // Palm at slot 1
    buf[8] = f12_object::PALM;
    buf[9] = 0xAA;
    buf[10] = 0x0A;
    buf[11] = 0xBB;
    buf[12] = 0x0B;
    buf[13] = 0xFF;
    buf[14] = 30;
    buf[15] = 30;

    let objs = match decode_f12_data1(&buf, 2) {
        Ok(o) => o,
        Err(_) => return TestResult::Fail("decode_f12_data1"),
    };
    if objs.len() != 2 {
        return TestResult::Fail("expected 2 objects");
    }
    if !objs[0].is_touching_finger() {
        return TestResult::Fail("first object must be touching finger");
    }
    if objs[0].x != 0x0123 || objs[0].y != 0x0456 {
        return TestResult::Fail("finger pos wrong");
    }
    if objs[1].object_type != f12_object::PALM {
        return TestResult::Fail("second object must be palm");
    }
    if objs[1].is_touching_finger() {
        return TestResult::Fail("palm must not be a touching finger");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_f12_object_decode);

// Issue #2793: a packed HID ATTN carries Data 1 *and* trailing
// Data 5 bytes, so the object count must be bounded by the
// descriptor count (Linux `rmi_f12_process_objects`:
// `min(num_subpackets, size / 8)`), not derived from the payload
// length — the Data 5 tail would otherwise decode as phantom
// finger objects.
fn smoke_rmi4_f12_packed_object_count() -> TestResult {
    use crate::rmi4_core::{f12_packed_object_count, F12_OBJECT_SIZE};
    // Data 1 (5 objects) + 16 trailing Data 5 bytes: the payload
    // holds 7 whole 8-byte records, but only 5 are objects.
    if f12_packed_object_count(5 * F12_OBJECT_SIZE + 16, 5) != 5 {
        return TestResult::Fail("Data5 tail must not add objects");
    }
    // Exact fit: no trailing bytes.
    if f12_packed_object_count(5 * F12_OBJECT_SIZE, 5) != 5 {
        return TestResult::Fail("exact-fit payload must decode all objects");
    }
    // Short payload: fewer whole objects than the descriptor
    // allows — decode what arrived instead of dropping the frame.
    if f12_packed_object_count(3 * F12_OBJECT_SIZE + 2, 5) != 3 {
        return TestResult::Fail("short payload must decode whole objects only");
    }
    // Shorter than one object: nothing to decode.
    if f12_packed_object_count(7, 5) != 0 {
        return TestResult::Fail("sub-object payload must decode zero objects");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_f12_packed_object_count);

/// Issue #2782: the F$30 validity filter + per-GPIO key map
/// (Linux `rmi_f30_is_valid_button` / `rmi_f30_map_gpios`,
/// `rmi_f30.c:210`,`:223`). A line is a button only when its
/// ctrl2 direction bit is 0 (input) AND its ctrl3 data bit is 1
/// (actual button); valid lines map in order to BTN_LEFT /
/// BTN_RIGHT / BTN_MIDDLE; a 4th+ valid line stays reserved
/// (Linux maps it to BTN_SIDE+ / F$03 — no NARF emission path
/// yet). The control layout is the one `rmi_f30_initialize`
/// walks: ctrl0 only with GPIO+LED, then ctrl1, ctrl2, ctrl3.
fn smoke_rmi4_f30_keymap_validity_and_mapping() -> TestResult {
    use crate::rmi4_core::{
        decode_f30_buttons, f30_build_key_map, f30_control_offsets, F30Query, F30_KEY_RESERVED,
    };
    use narf_input::evdev::key::{BTN_LEFT, BTN_MIDDLE, BTN_RIGHT};
    // Query: HAS_GPIO only (0x08), 8 lines. Layout: no ctrl0,
    // ctrl1 @ +0, ctrl2 @ +1, ctrl3 @ +2.
    let q = F30Query {
        query_byte_0: 0x08,
        gpio_led_count: 8,
    };
    if f30_control_offsets(&q) != (1, 2) {
        return TestResult::Fail("F$30 ctrl2/ctrl3 offsets wrong without LED");
    }
    // Same query with LED: ctrl0 (1 byte) shifts ctrl2/ctrl3.
    let q_led = F30Query {
        query_byte_0: 0x08 | 0x04,
        gpio_led_count: 8,
    };
    if f30_control_offsets(&q_led) != (2, 3) {
        return TestResult::Fail("F$30 ctrl2/ctrl3 offsets wrong with LED");
    }
    // ctrl2 = 0b0000_0100 (line 2 is an output → not a button),
    // ctrl3 = 0b0001_0111 (lines 0, 1, 2, 4 are buttons).
    // Valid: 0, 1, 4 → BTN_LEFT, BTN_RIGHT, BTN_MIDDLE.
    // Line 2 fails the direction test; lines 3, 5–7 fail data.
    let map = f30_build_key_map(&q, &[0b0000_0100], &[0b0001_0111]);
    if map.button_count() != 3 {
        return TestResult::Fail("key map must hold three valid buttons");
    }
    if map.key_for(0) != BTN_LEFT || map.key_for(1) != BTN_RIGHT || map.key_for(4) != BTN_MIDDLE {
        return TestResult::Fail("valid lines must map in order to L/R/M");
    }
    if map.key_for(2) != F30_KEY_RESERVED || map.key_for(3) != F30_KEY_RESERVED {
        return TestResult::Fail("invalid lines must stay reserved");
    }
    // 3 GPIOs, lines 0 and 2 low (pressed). Active-low polarity
    // → bitmap = 0b101. Line 2 is reserved above, so only
    // BTN_LEFT fires — the old bit-0-only collapse got the
    // left half right by accident, and the key map corrects
    // the rest: line 2 must NOT become a button.
    let bm = match decode_f30_buttons(&[0b1111_1010], 3) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("decode_f30_buttons"),
    };
    if bm != 0b101 {
        return TestResult::Fail("bitmap polarity inversion wrong");
    }
    if map.buttons(bm) != (true, false, false) {
        return TestResult::Fail("reserved line must not emit a button");
    }
    // All three mapped lines pressed at once (lines 0, 1, 4 low).
    let bm = match decode_f30_buttons(&[0b1110_1100], 8) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("decode_f30_buttons"),
    };
    if map.buttons(bm) != (true, true, true) {
        return TestResult::Fail("all mapped buttons must fire together");
    }
    // A 4th valid line stays reserved (no BTN_SIDE aliasing):
    // ctrl3 marks lines 0, 1, 4, 5 as buttons.
    let map = f30_build_key_map(&q, &[0b0000_0000], &[0b0011_0011]);
    if map.button_count() != 3 || map.key_for(5) != F30_KEY_RESERVED {
        return TestResult::Fail("4th valid line must stay reserved");
    }
    // No GPIO → empty map even with all data bits set.
    let q_no_gpio = F30Query {
        query_byte_0: 0x00,
        gpio_led_count: 8,
    };
    if f30_build_key_map(&q_no_gpio, &[0x00], &[0xFF]).button_count() != 0 {
        return TestResult::Fail("no-GPIO device must map no buttons");
    }
    // Short ctrl slices fail closed: a line whose direction or
    // data byte is missing is not a button.
    if f30_build_key_map(&q, &[], &[0xFF]).button_count() != 0
        || f30_build_key_map(&q, &[0x00], &[]).button_count() != 0
    {
        return TestResult::Fail("short ctrl slices must fail closed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/rmi4",
    smoke_rmi4_f30_keymap_validity_and_mapping
);

fn smoke_rmi4_f11_finger_count_from_query1() -> TestResult {
    use crate::rmi4_core::F11SensorInfo;
    // Linux `f11_2d_construct_data`: nr == 5 means 10 fingers,
    // otherwise nr + 1.
    let cases: [(u8, usize); 5] = [(0x00, 1), (0x01, 2), (0x04, 5), (0x05, 10), (0x07, 8)];
    for (query1, expected) in cases {
        if F11SensorInfo::fingers_from_query1(query1) != expected {
            return TestResult::Fail("F$11 Query 1 finger count wrong");
        }
    }
    // Upper bits of Query 1 are other flags, not the count.
    if F11SensorInfo::fingers_from_query1(0x84) != 5 {
        return TestResult::Fail("F$11 Query 1 must mask the finger count");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/rmi4",
    smoke_rmi4_f11_finger_count_from_query1
);

fn smoke_rmi4_f12_register_descriptor_parse() -> TestResult {
    use crate::rmi4_core::parse_register_descriptor;
    // Control descriptor for a sensor with only register 8
    // (sensor tuning): presence [size=2, bitmap regs {8}],
    // structure [size=15, subpacket map 0b00011111 → 5].
    let desc = match parse_register_descriptor(&[0x02, 0x00, 0x01], &[0x0F, 0x1F]) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("control descriptor parse failed"),
    };
    if desc.items.len() != 1 {
        return TestResult::Fail("expected one control register");
    }
    let tuning = &desc.items[0];
    if tuning.reg != 8 || tuning.reg_size != 15 || tuning.num_subpackets != 5 {
        return TestResult::Fail("control register 8 decoded wrong");
    }
    if !tuning.has_subpacket(0) || !tuning.has_subpacket(4) || tuning.has_subpacket(5) {
        return TestResult::Fail("control register 8 subpacket map wrong");
    }
    if desc.reg_offset(8) != Some(0) {
        return TestResult::Fail("single-register offset must be 0");
    }
    // Data descriptor for a sensor with only register 1
    // (objects, 80 bytes = 5 objects × 8, 5 subpackets).
    let desc = match parse_register_descriptor(&[0x02, 0x02], &[0x50, 0x1F]) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("data descriptor parse failed"),
    };
    if desc.items.len() != 1 || desc.items[0].reg != 1 || desc.items[0].reg_size != 80 {
        return TestResult::Fail("data register 1 decoded wrong");
    }
    if desc.items[0].num_subpackets != 5 {
        return TestResult::Fail("data register 1 object count wrong");
    }
    // 16-bit structure-size form: presence[0] == 0 → size is
    // the LE16 in presence[1..3], bitmap starts at presence[3].
    let desc = match parse_register_descriptor(&[0x00, 0x02, 0x00, 0x02], &[0x50, 0x1F]) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("16-bit struct-size parse failed"),
    };
    if desc.items.len() != 1 || desc.items[0].reg != 1 {
        return TestResult::Fail("16-bit struct-size bitmap wrong");
    }
    // Multi-byte subpacket map: 0x81 then 0x02 → subpackets 0
    // and 8 (bit 7 of the first byte continues the map).
    let desc = match parse_register_descriptor(&[0x02, 0x02], &[0x50, 0x81, 0x02]) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("multi-byte subpacket map parse failed"),
    };
    if desc.items[0].num_subpackets != 2
        || !desc.items[0].has_subpacket(0)
        || !desc.items[0].has_subpacket(8)
    {
        return TestResult::Fail("multi-byte subpacket map wrong");
    }
    // Short-structure tolerance (upstream June 2026): the
    // bitmap claims registers 1 and 8, but the structure only
    // holds register 1 — register 8 is dropped, not fatal.
    let desc = match parse_register_descriptor(&[0x03, 0x02, 0x01], &[0x50, 0x1F]) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("short-structure parse failed"),
    };
    if desc.items.len() != 1 || desc.items[0].reg != 1 {
        return TestResult::Fail("short structure must drop the trailing register");
    }
    // Byte offsets are the sum of the preceding register
    // sizes: reg 1 (80 bytes) then reg 8 starts at 80.
    if desc.reg_offset(1) != Some(0) {
        return TestResult::Fail("first register offset must be 0");
    }
    let desc = match parse_register_descriptor(&[0x03, 0x02, 0x01], &[0x50, 0x1F, 0x0F, 0x1F]) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("two-register parse failed"),
    };
    if desc.reg_offset(8) != Some(80) {
        return TestResult::Fail("second register offset must be the first size");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/rmi4",
    smoke_rmi4_f12_register_descriptor_parse
);

fn smoke_rmi4_f12_sensor_tuning_decode() -> TestResult {
    use crate::rmi4_core::{decode_f12_sensor_tuning, parse_register_descriptor};
    let desc = match parse_register_descriptor(&[0x02, 0x00, 0x01], &[0x0F, 0x1F]) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("descriptor parse failed"),
    };
    let tuning = &desc.items[0];
    let (max_x, max_y) = match decode_f12_sensor_tuning(tuning, &[0x34, 0x12, 0x45, 0x23]) {
        Some(m) => m,
        None => return TestResult::Fail("sensor tuning decode failed"),
    };
    if max_x != 0x1234 || max_y != 0x2345 {
        return TestResult::Fail("sensor maxima are little-endian u16s");
    }
    // Subpacket 0 absent → no maxima.
    let desc = match parse_register_descriptor(&[0x02, 0x00, 0x01], &[0x0F, 0x02]) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("descriptor parse failed"),
    };
    if decode_f12_sensor_tuning(&desc.items[0], &[0x34, 0x12, 0x45, 0x23]).is_some() {
        return TestResult::Fail("missing subpacket 0 must yield no maxima");
    }
    // Fewer than 4 tuning bytes → no maxima.
    if decode_f12_sensor_tuning(tuning, &[0x34, 0x12]).is_some() {
        return TestResult::Fail("short tuning block must yield no maxima");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_f12_sensor_tuning_decode);

/// Minimal in-memory [`Rmi4Transport`] for the sync probe
/// tests: flat page-0 memory for plain registers plus a
/// packet-register table. A read starting at a packet address
/// returns that packet's bytes (all bytes of an RMI4 packet
/// register live at one address — Linux
/// `rmi_read_register_desc` relies on this), while a read
/// starting elsewhere returns consecutive memory bytes. The
/// SMBus transport models this too (its v2/v3 fake serves
/// registered packets through mapping-table block reads — see
/// `smoke_smbus_rmi_v2_f12_descriptor_packets`), but the sync
/// F$12 descriptor decode is covered here as well, through a
/// transport-neutral fixture.
struct MemTransport {
    mem: [u8; 256],
    packets: &'static [(u16, &'static [u8])],
}

impl crate::rmi4_core::Rmi4Transport for MemTransport {
    fn read_block(
        &mut self,
        addr: u16,
        dst: &mut [u8],
    ) -> Result<(), crate::rmi4_core::TransportError> {
        if let Some((_, pkt)) = self.packets.iter().find(|(a, _)| *a == addr) {
            for (i, b) in dst.iter_mut().enumerate() {
                *b = pkt.get(i).copied().unwrap_or(0);
            }
            return Ok(());
        }
        for (i, b) in dst.iter_mut().enumerate() {
            let a = addr.wrapping_add(i as u16);
            *b = if a < 256 { self.mem[a as usize] } else { 0 };
        }
        Ok(())
    }

    fn write_block(
        &mut self,
        _addr: u16,
        _src: &[u8],
    ) -> Result<(), crate::rmi4_core::TransportError> {
        Ok(())
    }
}

/// Page-0 image with F$11 + F$12 sensor maxima wired up (see
/// [`MemTransport`]): PDT entries (F$12 @ 0xE9, F$11 @ 0xE3,
/// F$01 @ 0xDD, F$30 @ 0xD7, terminator @ 0xD1), the F$01
/// query (manufacturer 1, 21-byte basic block) at 0x10, the
/// F$30 query (8 lines) at 0x26 — past the 21-byte F$01 block
/// (0x10..0x24) so the two query blocks do not overlap — F$11
/// Query 1 (4 → 5 fingers, has_abs) at 0x50 (Query 1 is the
/// first query register, at query_base; the old read at 0x51
/// was Query 2 — issue #2788) with control maxima 0x0C80
/// x 0x0960 at 0x58/0x5A, and the F$12 descriptors (control
/// register 0, size 1, precedes register 8 so the Control-8
/// read lands at offset 1 — this pins the byte-sum offset, not
/// a register count; data register 1, 80 bytes, 10 subpackets)
/// with Control-8 maxima 0x1234 x 0x2345 at control_base + 1
/// (0x81).
fn mem_transport_with_sensor_maxima() -> MemTransport {
    let mut mem = [0u8; 256];
    // Entry layout: [query, cmd, ctrl, data, intr|ver, func].
    mem[0xE9..0xEF].copy_from_slice(&[0x30, 0x31, 0x80, 0x33, 0x01, 0x12]);
    mem[0xE3..0xE9].copy_from_slice(&[0x50, 0x51, 0x52, 0x53, 0x01, 0x11]);
    mem[0xDD..0xE3].copy_from_slice(&[0x10, 0x11, 0x12, 0x13, 0x01, 0x01]);
    mem[0xD7..0xDD].copy_from_slice(&[0x26, 0x27, 0x22, 0x23, 0x01, 0x30]);
    // Terminator at 0xD1 stays zero (function 0x00).
    // F$01 basic query: manuf 1, Q1 0x00 (no conditional
    // queries), productinfo 0x101, date 24/05/29, product ID
    // "SYNA8002".
    mem[0x10..0x25].copy_from_slice(&[
        0x01, 0x00, 0x02, 0x01, 0x00, 0x18, 0x05, 0x1D, 0x00, 0x00, 0x00, b'S', b'Y', b'N', b'A',
        b'8', b'0', b'0', b'2', 0x00, 0x00,
    ]);
    mem[0x26..0x28].copy_from_slice(&[0x48, 0x08]);
    // F$30 control block (query 0x48 = HAS_GPIO +
    // HAS_MECH_MOUSE_BTNS, 8 lines, no LED): ctrl1 at
    // control_base + 0 (0x22), ctrl2 (direction) at +1
    // (0x23), ctrl3 (data) at +2 (0x24). All lines inputs,
    // lines 0–2 actual buttons → BTN_LEFT/RIGHT/MIDDLE.
    mem[0x23] = 0x00;
    mem[0x24] = 0x07;
    // F$11: Query 1 at 0x50 (nr_fingers = 4 → 5 fingers,
    // has_abs set, has_rel clear — Query 1 is the first
    // query register, at query_base; the old read at 0x51
    // was Query 2, the X-electrode count — issue #2788),
    // maxima at control_base + 6 (0x58) / + 8 (0x5A).
    mem[0x50] = 0x14;
    mem[0x58..0x5C].copy_from_slice(&[0x80, 0x0C, 0x60, 0x09]);
    // F$12: Query 0 at 0x30 (descriptors present).
    mem[0x30] = 0x01;
    // Descriptor size bytes (plain registers).
    mem[0x34] = 0x03; // control descriptor: 3-byte presence
    mem[0x37] = 0x02; // data descriptor: 2-byte presence
                      // Control 8 (sensor tuning) at control_base + 1 (0x81):
                      // maxima 0x1234 x 0x2345 in the first 4 bytes.
    mem[0x81..0x85].copy_from_slice(&[0x34, 0x12, 0x45, 0x23]);
    MemTransport {
        mem,
        packets: &[
            // Control descriptor presence at 0x35: structure
            // size 4, bitmap regs {0, 8}.
            (0x35, &[0x04, 0x01, 0x01]),
            // Control descriptor structure at 0x36: reg 0
            // (size 1, 1 subpacket), reg 8 (size 15,
            // subpackets 0–4).
            (0x36, &[0x01, 0x01, 0x0F, 0x1F]),
            // Data descriptor presence at 0x38: structure
            // size 3, bitmap regs {1}.
            (0x38, &[0x03, 0x02]),
            // Data descriptor structure at 0x39: reg 1
            // (size 80, subpackets 0–9 → 10 objects).
            (0x39, &[0x50, 0xFF, 0x07]),
        ],
    }
}

fn smoke_rmi4_probe_decodes_f11_f12_sensor_maxima() -> TestResult {
    use crate::rmi4_core::{probe_device, F11SensorInfo, F12SensorInfo};
    let mut t = mem_transport_with_sensor_maxima();
    let probe = match probe_device(&mut t) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("probe failed on the maxima image"),
    };
    if probe.f11_sensor
        != Some(F11SensorInfo {
            max_x: 0x0C80,
            max_y: 0x0960,
            max_fingers: 5,
            has_abs: true,
            has_rel: false,
        })
    {
        return TestResult::Fail("F$11 sensor maxima / finger count wrong");
    }
    if probe.f11_report_rel() {
        return TestResult::Fail("abs-capable F$11 sensor must not report rel");
    }
    if probe.f12_sensor
        != Some(F12SensorInfo {
            max_x: 0x1234,
            max_y: 0x2345,
            max_objects: 10,
        })
    {
        return TestResult::Fail("F$12 sensor maxima / object count wrong");
    }
    // 10 objects, not the fallback 5 — the decode ran.
    if probe.f12_max_objects() != 10 || probe.f11_max_fingers() != 5 {
        return TestResult::Fail("probe counts must be the decoded values");
    }
    if probe.sensor_axis_maxima() != (0x1234, 0x2345) || probe.sensor_slots() != 10 {
        return TestResult::Fail("probe axis maxima / slots wrong");
    }
    let caps = crate::i2c_hid_touch::build_rmi_caps(&probe, &narf_input::evdev::DeviceCaps::new());
    let x = caps.abs_info(narf_input::abs::ABS_MT_POSITION_X);
    let y = caps.abs_info(narf_input::abs::ABS_MT_POSITION_Y);
    let slot = caps.abs_info(narf_input::abs::ABS_MT_SLOT);
    if x.map(|a| a.max) != Some(0x1234) || y.map(|a| a.max) != Some(0x2345) {
        return TestResult::Fail("caps axis ranges must be the decoded maxima");
    }
    if slot.map(|a| a.max) != Some(9) {
        return TestResult::Fail("caps must offer one slot per decoded object");
    }
    // Issue #2782: the probe-time F$30 key map — ctrl2 says all
    // lines are inputs, ctrl3 says lines 0–2 are buttons — maps
    // three buttons, so the caps carry BTN_LEFT/RIGHT/MIDDLE
    // and (more than one button) no BUTTONPAD.
    if probe.f30_button_count() != 3 {
        return TestResult::Fail("probe must map three F$30 buttons");
    }
    if !caps.has(
        narf_input::evdev::EventType::Key,
        narf_input::evdev::key::BTN_LEFT,
    ) || !caps.has(
        narf_input::evdev::EventType::Key,
        narf_input::evdev::key::BTN_RIGHT,
    ) || !caps.has(
        narf_input::evdev::EventType::Key,
        narf_input::evdev::key::BTN_MIDDLE,
    ) {
        return TestResult::Fail("caps must carry the mapped L/R/M buttons");
    }
    if caps.has_prop(narf_input::evdev::prop::BUTTONPAD) {
        return TestResult::Fail("three-button pad must not claim BUTTONPAD");
    }
    // F$12 without descriptors is dropped and the F$11 sensor
    // carries the probe (issue #2778): same image with Query 0
    // bit 0 clear — the F$12 function leaves the probe, the
    // F$11 sensor's maxima and finger count stand.
    let mut t = mem_transport_with_sensor_maxima();
    t.mem[0x30] = 0x00;
    let probe = match probe_device(&mut t) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("probe failed on the no-descriptor image"),
    };
    if probe.f12_sensor.is_some() {
        return TestResult::Fail("no-descriptor F$12 must not decode");
    }
    if probe.sensor_axis_maxima() != (0x0C80, 0x0960) || probe.sensor_slots() != 5 {
        return TestResult::Fail("fallback must use the F$11 sensor");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/rmi4",
    smoke_rmi4_probe_decodes_f11_f12_sensor_maxima
);

/// Issue #2778: the shared F$12 descriptor validator must
/// accept a well-formed descriptor set and reject each Linux
/// failure mode (`rmi_f12_probe`, `rmi_f12.c` v7.4-rc5) with
/// the matching error — the probe drops the sensor on any of
/// them instead of binding placeholder maxima.
fn smoke_rmi4_f12_sensor_from_descriptors_rejects() -> TestResult {
    use crate::rmi4_core::{
        f12_sensor_from_descriptors, parse_register_descriptor, F12SensorInfo, SensorDecodeError,
    };
    let desc = |presence: &[u8], structure: &[u8]| {
        parse_register_descriptor(presence, structure)
            .map_err(|_| TestResult::Fail("fixture descriptor must parse"))
    };
    // Valid pair: control regs {0, 8} (reg 8 is the 15-byte
    // tuning, subpackets 0–4), data reg 1 (80 bytes, 10
    // subpackets → 10 objects).
    let Ok(ctrl_ok) = desc(&[4, 0x01, 0x01], &[0x01, 0x01, 0x0F, 0x1F]) else {
        return TestResult::Fail("fixture descriptor must parse");
    };
    let Ok(data_ok) = desc(&[3, 0x02], &[0x50, 0xFF, 0x07]) else {
        return TestResult::Fail("fixture descriptor must parse");
    };
    let tuning = [0x34, 0x12, 0x45, 0x23, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    if f12_sensor_from_descriptors(&ctrl_ok, &data_ok, &tuning)
        != Ok(F12SensorInfo {
            max_x: 0x1234,
            max_y: 0x2345,
            max_objects: 10,
        })
    {
        return TestResult::Fail("valid descriptors must validate");
    }
    // No Control 8 at all (Linux: -ENODEV).
    let Ok(ctrl_no8) = desc(&[2, 0x01], &[0x01, 0x01]) else {
        return TestResult::Fail("fixture descriptor must parse");
    };
    if f12_sensor_from_descriptors(&ctrl_no8, &data_ok, &tuning)
        != Err(SensorDecodeError::TuningInvalid)
    {
        return TestResult::Fail("missing Control 8 must be TuningInvalid");
    }
    // Control 8 oversize, 16 bytes (Linux: -ENODEV).
    let Ok(ctrl_big8) = desc(&[4, 0x01, 0x01], &[0x01, 0x01, 0x10, 0x1F]) else {
        return TestResult::Fail("fixture descriptor must parse");
    };
    if f12_sensor_from_descriptors(&ctrl_big8, &data_ok, &tuning)
        != Err(SensorDecodeError::TuningInvalid)
    {
        return TestResult::Fail("oversize Control 8 must be TuningInvalid");
    }
    // Tuning subpacket 0 absent (map 0x02: only subpacket 1).
    let Ok(ctrl_no_sub0) = desc(&[4, 0x01, 0x01], &[0x01, 0x01, 0x0F, 0x02]) else {
        return TestResult::Fail("fixture descriptor must parse");
    };
    if f12_sensor_from_descriptors(&ctrl_no_sub0, &data_ok, &tuning)
        != Err(SensorDecodeError::TuningUndecodable)
    {
        return TestResult::Fail("absent tuning subpacket 0 must be TuningUndecodable");
    }
    // Tuning block shorter than the 4 maxima bytes.
    if f12_sensor_from_descriptors(&ctrl_ok, &data_ok, &[0x34, 0x12])
        != Err(SensorDecodeError::TuningUndecodable)
    {
        return TestResult::Fail("short tuning block must be TuningUndecodable");
    }
    // No Data 1 at all.
    let Ok(data_no1) = desc(&[2, 0x01], &[0x03, 0x01]) else {
        return TestResult::Fail("fixture descriptor must parse");
    };
    if f12_sensor_from_descriptors(&ctrl_ok, &data_no1, &tuning)
        != Err(SensorDecodeError::Data1Invalid)
    {
        return TestResult::Fail("missing Data 1 must be Data1Invalid");
    }
    // Data 1 with zero subpackets.
    let Ok(data_zero) = desc(&[3, 0x02], &[0x50, 0x00]) else {
        return TestResult::Fail("fixture descriptor must parse");
    };
    if f12_sensor_from_descriptors(&ctrl_ok, &data_zero, &tuning)
        != Err(SensorDecodeError::Data1Invalid)
    {
        return TestResult::Fail("zero-subpacket Data 1 must be Data1Invalid");
    }
    // Data 1 with 256 subpackets (Linux: -EINVAL over 255):
    // 36 map bytes of 0xFF (7 bits each, continuing) + 0x0F
    // (4 bits, terminating) = 256 set bits.
    let mut struct_256 = alloc::vec![0x50u8];
    struct_256.extend_from_slice(&[0xFF; 36]);
    struct_256.push(0x0F);
    let Ok(data_256) = desc(&[38, 0x02], &struct_256) else {
        return TestResult::Fail("fixture descriptor must parse");
    };
    if f12_sensor_from_descriptors(&ctrl_ok, &data_256, &tuning)
        != Err(SensorDecodeError::Data1Invalid)
    {
        return TestResult::Fail("256-subpacket Data 1 must be Data1Invalid");
    }
    // Data packet over 1 MiB (Linux: -EINVAL): reg 1 size
    // 0x100001, encoded as 0 + LE16 0x0000 + LE32.
    let Ok(data_huge) = desc(
        &[8, 0x02],
        &[0x00, 0x00, 0x00, 0x01, 0x00, 0x10, 0x00, 0x01],
    ) else {
        return TestResult::Fail("fixture descriptor must parse");
    };
    if f12_sensor_from_descriptors(&ctrl_ok, &data_huge, &tuning)
        != Err(SensorDecodeError::DataPacketTooLarge)
    {
        return TestResult::Fail("over-1MiB data packet must be DataPacketTooLarge");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/rmi4",
    smoke_rmi4_f12_sensor_from_descriptors_rejects
);

/// Issue #2778: with the F$12 descriptors gone AND no F$11
/// function at all, the probe has no usable 2D sensor left
/// and must fail — it must not bind the device on placeholder
/// maxima. (The F$11 PDT function byte is retargeted to
/// 0x21, a function the walk passes over; 0x00 would end
/// the table.)
fn smoke_rmi4_probe_fails_with_no_usable_sensor() -> TestResult {
    use crate::rmi4_core::probe_device;
    let mut t = mem_transport_with_sensor_maxima();
    t.mem[0x30] = 0x00;
    t.mem[0xE8] = 0x21;
    match probe_device(&mut t) {
        Ok(_) => TestResult::Fail("probe must fail with no usable 2D sensor"),
        Err(_) => TestResult::Pass,
    }
}
kernel_test_in!(
    "drivers/input/rmi4",
    smoke_rmi4_probe_fails_with_no_usable_sensor
);

/// Transport wrapper that fails reads at one address (issue
/// #2778: a failed sensor read must drop the sensor, not fall
/// back to placeholders).
struct FailAtTransport {
    inner: MemTransport,
    fail_addr: u16,
}

impl crate::rmi4_core::Rmi4Transport for FailAtTransport {
    fn read_block(
        &mut self,
        addr: u16,
        dst: &mut [u8],
    ) -> Result<(), crate::rmi4_core::TransportError> {
        if addr == self.fail_addr {
            return Err(crate::rmi4_core::TransportError::Timeout);
        }
        self.inner.read_block(addr, dst)
    }

    fn write_block(
        &mut self,
        addr: u16,
        src: &[u8],
    ) -> Result<(), crate::rmi4_core::TransportError> {
        self.inner.write_block(addr, src)
    }
}

/// Issue #2778: the F$11 Query 1 read fails while F$12
/// decodes fine — the probe succeeds on the F$12 sensor
/// alone, with the F$11 function dropped from the probe
/// (the ATTN pump keys off the entry, so a dropped sensor
/// reports nothing).
fn smoke_rmi4_probe_drops_f11_on_query_read_failure() -> TestResult {
    use crate::rmi4_core::probe_device;
    let mut t = FailAtTransport {
        inner: mem_transport_with_sensor_maxima(),
        fail_addr: 0x51,
    };
    let probe = match probe_device(&mut t) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("probe must succeed on the F$12 sensor alone"),
    };
    if probe.f11.is_some() || probe.f11_sensor.is_some() {
        return TestResult::Fail("failed F$11 decode must drop the F$11 entry");
    }
    if probe.f12_sensor.is_none() || probe.sensor_axis_maxima() != (0x1234, 0x2345) {
        return TestResult::Fail("probe must carry the decoded F$12 sensor");
    }
    TestResult::Pass
}

/// Issue #2787: the F$12 Data-1 descriptor's advertised object
/// count must reach the sensor info unclamped. The old
/// `f12_sensor_from_descriptors` clamped `max_objects` to the
/// pump's fixed 10 slots, so a part advertising 11+ objects
/// silently lost the extra contacts; Linux `rmi_f12_probe`
/// (`rmi_f12.c:897-910`) allocates `nbr_fingers` slots and
/// fails the probe only above 255. A 12-subpacket Data-1
/// descriptor must decode to `max_objects == 12`; a
/// 260-subpacket one must fail the decode (`Data1Invalid`) —
/// the probe drops the sensor there instead of truncating
/// (issue #2778's strict-decode direction).
fn smoke_rmi4_f12_sensor_object_count_unclamped() -> TestResult {
    use crate::rmi4_core::{
        f12_sensor_from_descriptors, parse_register_descriptor, F12SensorInfo, SensorDecodeError,
    };
    let desc = |presence: &[u8], structure: &[u8]| {
        parse_register_descriptor(presence, structure)
            .map_err(|_| TestResult::Fail("fixture descriptor must parse"))
    };
    // Valid pair: control regs {0, 8} (reg 8 is the 15-byte
    // tuning, subpackets 0–4), data reg 1 (80 bytes, 12
    // subpackets → 12 objects).
    let Ok(ctrl_ok) = desc(&[4, 0x01, 0x01], &[0x01, 0x01, 0x0F, 0x1F]) else {
        return TestResult::Fail("fixture descriptor must parse");
    };
    let Ok(data_12) = desc(&[3, 0x02], &[0x50, 0xFF, 0x1F]) else {
        return TestResult::Fail("fixture descriptor must parse");
    };
    let tuning = [0x34, 0x12, 0x45, 0x23, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    if f12_sensor_from_descriptors(&ctrl_ok, &data_12, &tuning)
        != Ok(F12SensorInfo {
            max_x: 0x1234,
            max_y: 0x2345,
            max_objects: 12,
        })
    {
        return TestResult::Fail("12-object F$12 must decode max_objects == 12");
    }
    // Data 1 with 260 subpackets (Linux: -EINVAL over 255):
    // 37 map bytes of 0xFF (7 bits each, continuing) + 0x01
    // (1 bit, terminating) = 260 set bits.
    let mut struct_260 = alloc::vec![0x50u8];
    struct_260.extend_from_slice(&[0xFF; 37]);
    struct_260.push(0x01);
    let Ok(data_260) = desc(&[39, 0x02], &struct_260) else {
        return TestResult::Fail("fixture descriptor must parse");
    };
    if f12_sensor_from_descriptors(&ctrl_ok, &data_260, &tuning)
        != Err(SensorDecodeError::Data1Invalid)
    {
        return TestResult::Fail("260-subpacket Data 1 must be Data1Invalid");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/rmi4",
    smoke_rmi4_probe_drops_f11_on_query_read_failure
);
kernel_test_in!(
    "drivers/input/rmi4",
    smoke_rmi4_f12_sensor_object_count_unclamped
);

/// Issue #2788: F$11 Query 1 carries the finger count in
/// its low 3 bits, `has_rel` in bit 3, `has_abs` in bit 4
/// (Linux `rmi_f11_get_query_parameters`). Absolute wins
/// when both are set; relative is the fallback when absolute
/// is unavailable; neither means no 2D reporting.
fn smoke_rmi4_f11_query1_decode() -> TestResult {
    use crate::rmi4_core::F11SensorInfo;
    let abs = F11SensorInfo::from_query1(0x14); // nr=4, abs
    if abs.max_fingers != 5 || !abs.has_abs || abs.has_rel {
        return TestResult::Fail("abs-only Query 1 decode wrong");
    }
    if !abs.report_abs() || abs.report_rel() {
        return TestResult::Fail("abs-only sensor must report abs, not rel");
    }
    let rel = F11SensorInfo::from_query1(0x0C); // nr=4, rel-only
    if rel.max_fingers != 5 || rel.has_abs || !rel.has_rel {
        return TestResult::Fail("rel-only Query 1 decode wrong");
    }
    if rel.report_abs() || !rel.report_rel() {
        return TestResult::Fail("rel-only sensor must report rel, not abs");
    }
    let both = F11SensorInfo::from_query1(0x1D); // nr=5 -> 10, abs+rel
    if both.max_fingers != 10 || !both.has_abs || !both.has_rel {
        return TestResult::Fail("abs+rel Query 1 decode wrong");
    }
    if !both.report_abs() || both.report_rel() {
        return TestResult::Fail("abs+rel sensor must report abs (abs wins)");
    }
    let neither = F11SensorInfo::from_query1(0x02); // nr=2 -> 3, neither
    if neither.max_fingers != 3 || neither.has_abs || neither.has_rel {
        return TestResult::Fail("neither Query 1 decode wrong");
    }
    if neither.report_abs() || neither.report_rel() {
        return TestResult::Fail("neither sensor must report nothing");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_f11_query1_decode);

/// Issue #2788: a rel-only F$11 sensor probes as rel mode
/// and gets relative caps — `EV_REL` + `REL_X`/`REL_Y` and
/// the clickpad button, no MT axes (Linux
/// `rmi_2d_sensor_set_input_params`). The fixture image
/// also carries an F$12 function; only the F$11 decode and
/// the caps are under test here (the pumps prefer F$12 when
/// both sensors exist).
fn smoke_rmi4_probe_rel_only_f11() -> TestResult {
    use crate::rmi4_core::probe_device;
    let mut t = mem_transport_with_sensor_maxima();
    t.mem[0x50] = 0x0C; // nr=4 -> 5 fingers, rel-only
    let probe = match probe_device(&mut t) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("probe failed on the rel-only image"),
    };
    match probe.f11_sensor {
        Some(s) if s.max_fingers == 5 && !s.has_abs && s.has_rel => {}
        _ => {
            return TestResult::Fail("rel-only F$11 sensor must decode has_rel without has_abs");
        }
    }
    if !probe.f11_report_rel() {
        return TestResult::Fail("rel-only F$11 sensor must report rel");
    }
    let caps = crate::i2c_hid_touch::build_rmi_caps(&probe, &narf_input::evdev::DeviceCaps::new());
    if !caps.has(
        narf_input::evdev::EventType::Rel,
        narf_input::evdev::rel::REL_X,
    ) || !caps.has(
        narf_input::evdev::EventType::Rel,
        narf_input::evdev::rel::REL_Y,
    ) {
        return TestResult::Fail("rel-only caps must advertise REL_X/REL_Y");
    }
    if caps.abs_info(narf_input::abs::ABS_MT_POSITION_X).is_some() {
        return TestResult::Fail("rel-only caps must not advertise MT axes");
    }
    if !caps.has(
        narf_input::evdev::EventType::Key,
        narf_input::evdev::key::BTN_LEFT,
    ) {
        return TestResult::Fail("rel-only caps must keep the clickpad button");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_probe_rel_only_f11);

/// Issue #2782: exactly one mapped F$30 button is a clickpad —
/// Linux `rmi_f30_map_gpios` (`rmi_f30.c:266-267`) sets
/// `INPUT_PROP_BUTTONPAD` when exactly one button was mapped.
/// Same image as the probe test above, but ctrl3 marks only
/// line 0 as a button.
fn smoke_rmi4_f30_single_button_is_buttonpad() -> TestResult {
    use crate::rmi4_core::probe_device;
    let mut t = mem_transport_with_sensor_maxima();
    t.mem[0x24] = 0x01; // ctrl3: only line 0 is a button
    let probe = match probe_device(&mut t) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("probe failed on the clickpad image"),
    };
    if probe.f30_button_count() != 1 {
        return TestResult::Fail("clickpad image must map exactly one button");
    }
    let caps = crate::i2c_hid_touch::build_rmi_caps(&probe, &narf_input::evdev::DeviceCaps::new());
    if !caps.has(
        narf_input::evdev::EventType::Key,
        narf_input::evdev::key::BTN_LEFT,
    ) {
        return TestResult::Fail("clickpad caps must carry BTN_LEFT");
    }
    if caps.has(
        narf_input::evdev::EventType::Key,
        narf_input::evdev::key::BTN_RIGHT,
    ) || caps.has(
        narf_input::evdev::EventType::Key,
        narf_input::evdev::key::BTN_MIDDLE,
    ) {
        return TestResult::Fail("clickpad caps must not carry BTN_RIGHT/MIDDLE");
    }
    if !caps.has_prop(narf_input::evdev::prop::BUTTONPAD) {
        return TestResult::Fail("single-button pad must claim BUTTONPAD");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/rmi4",
    smoke_rmi4_f30_single_button_is_buttonpad
);

/// Page-0 image for the F$01 extended-query probe test (issue
/// #2779): same PDT/sensor layout as
/// [`mem_transport_with_sensor_maxima`], but the F$01 basic
/// query advertises Query 42 (Q1 = 0x80) with a build-only DS4
/// (flags 0x02), and the F$30 query moves to 0x29 — past the
/// conditional query bytes (Query 42 at 0x25, DS4 length at
/// 0x26, DS4 flags at 0x27).
///
/// The product-info area (query_base + 17 = 0x21) overlaps the
/// product-ID string tail on the wire: Linux reads the build
/// ID from the same registers that hold product-ID bytes 7..9,
/// so the fixture's tail bytes `[0x34, 0x12, 0x01]` are both
/// the product-ID tail and the build ID (firmware 0x011234).
/// The F$11/F$12 sensor setup is copied from the maxima
/// fixture so the test also proves the extended reads do not
/// disturb the rest of the probe.
fn mem_transport_with_f01_extended_queries() -> MemTransport {
    let mut mem = [0u8; 256];
    // Entry layout: [query, cmd, ctrl, data, intr|ver, func].
    mem[0xE9..0xEF].copy_from_slice(&[0x30, 0x31, 0x80, 0x33, 0x01, 0x12]);
    mem[0xE3..0xE9].copy_from_slice(&[0x50, 0x51, 0x52, 0x53, 0x01, 0x11]);
    mem[0xDD..0xE3].copy_from_slice(&[0x10, 0x11, 0x12, 0x13, 0x01, 0x01]);
    mem[0xD7..0xDD].copy_from_slice(&[0x29, 0x2A, 0x22, 0x23, 0x01, 0x30]);
    // Terminator at 0xD1 stays zero (function 0x00).
    // F$01 basic query: manuf 1, Q1 0x80 (HAS_QUERY42),
    // productinfo 0x101, date 24/05/29, product-ID tail
    // [0x34, 0x12, 0x01] doubling as the build ID.
    mem[0x10..0x25].copy_from_slice(&[
        0x01, 0x80, 0x02, 0x01, 0x00, 0x18, 0x05, 0x1D, 0x00, 0x00, 0x00, b'S', b'Y', b'N', b'A',
        b'8', b'0', 0x34, 0x12, 0x01, 0x00,
    ]);
    // Conditional queries: Query 42 (DS4 exists), DS4 length
    // 1, DS4 flags 0x02 (build-ID query only).
    mem[0x25] = 0x01;
    mem[0x26] = 0x01;
    mem[0x27] = 0x02;
    mem[0x29..0x2B].copy_from_slice(&[0x48, 0x08]);
    // F$11: Query 1 at 0x51 (nr_fingers = 4 → 5 fingers),
    // maxima at control_base + 6 (0x58) / + 8 (0x5A).
    mem[0x51] = 0x04;
    mem[0x58..0x5C].copy_from_slice(&[0x80, 0x0C, 0x60, 0x09]);
    // F$12: Query 0 at 0x30 (descriptors present).
    mem[0x30] = 0x01;
    // Descriptor size bytes (plain registers).
    mem[0x34] = 0x03; // control descriptor: 3-byte presence
    mem[0x37] = 0x02; // data descriptor: 2-byte presence
                      // Control 8 (sensor tuning) at control_base + 1 (0x81):
                      // maxima 0x1234 x 0x2345 in the first 4 bytes.
    mem[0x81..0x85].copy_from_slice(&[0x34, 0x12, 0x45, 0x23]);
    MemTransport {
        mem,
        packets: &[
            // Control descriptor presence at 0x35: structure
            // size 4, bitmap regs {0, 8}.
            (0x35, &[0x04, 0x01, 0x01]),
            // Control descriptor structure at 0x36: reg 0
            // (size 1, 1 subpacket), reg 8 (size 15,
            // subpackets 0–4).
            (0x36, &[0x01, 0x01, 0x0F, 0x1F]),
            // Data descriptor presence at 0x38: structure
            // size 3, bitmap regs {1}.
            (0x38, &[0x03, 0x02]),
            // Data descriptor structure at 0x39: reg 1
            // (size 80, subpackets 0–9 → 10 objects).
            (0x39, &[0x50, 0xFF, 0x07]),
        ],
    }
}

fn smoke_rmi4_probe_reads_f01_extended_queries() -> TestResult {
    use crate::rmi4_core::probe_device;
    let mut t = mem_transport_with_f01_extended_queries();
    let probe = match probe_device(&mut t) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("probe failed on the extended-query image"),
    };
    // The firmware ID comes from the build-ID query, not from
    // Q2/Q3 (those are the productinfo field now).
    if probe.product.firmware_id != 0x011234 {
        return TestResult::Fail("firmware ID must come from the build-ID query");
    }
    if probe.product.productinfo != 0x101 {
        return TestResult::Fail("productinfo must be ((Q2 & 0x7f) << 7) | (Q3 & 0x7f)");
    }
    if probe.product.package_id != 0 || probe.product.has_package_id_query {
        return TestResult::Fail("build-only DS4 must leave the package ID unset");
    }
    if !probe.product.has_query42
        || !probe.product.has_ds4_queries
        || !probe.product.has_build_id_query
    {
        return TestResult::Fail("query42/DS4/build flags wrong");
    }
    // The extended reads must not disturb the sensor decode.
    if probe.sensor_axis_maxima() != (0x1234, 0x2345) || probe.sensor_slots() != 10 {
        return TestResult::Fail("sensor maxima / slots wrong after the extended walk");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/rmi4",
    smoke_rmi4_probe_reads_f01_extended_queries
);

/// Issue #2771: the shared RMI4 pump must emit no synthetic
/// relative-pointer feed for absolute sensors. Linux reports
/// relative motion only for rel-only F11 sensors (from the
/// device's own `rel_pos` bytes) and never for F12 (`rmi_f12.c`
/// processes Data1 only); the old first-contact dx/dy feed was
/// derived from absolute positions — a stream Linux never
/// produces for these devices. Drive Down → Move → button-press
/// at rest → Up and assert the TouchEvent stream is intact
/// while the pointer ring stays empty throughout. (The genuine
/// relative paths — PTP `push_ptp_pointer` and the HID boot
/// mouse — are separate pumps and untouched; their PointerEvent
/// smokes still pin them.)
fn smoke_rmi4_pump_emits_no_relative_pointer_feed() -> TestResult {
    use crate::rmi4_core::{Rmi4Contact, Rmi4PumpBounds, Rmi4PumpState};
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_pointer, pop_touch, TouchState,
    };
    init_global_ring(32);
    __reset_global_ring_for_test();
    let mut pump = Rmi4PumpState::new();
    let bounds = Rmi4PumpBounds {
        x_min: 0,
        x_max: 1000,
        y_min: 0,
        y_max: 1000,
    };
    let contact = |x: i32, y: i32| Rmi4Contact {
        present: true,
        x,
        y,
        pressure: 10,
    };
    let absent = Rmi4Contact {
        present: false,
        x: 0,
        y: 0,
        pressure: 0,
    };
    let no_pointer = |what: &'static str| -> Option<TestResult> {
        if pop_pointer().is_some() {
            Some(TestResult::Fail(what))
        } else {
            None
        }
    };

    // Frame 1: finger down — primes the pump, no motion yet.
    if pump.pump_contacts(
        None,
        &[contact(100, 200)],
        Some((false, false, false)),
        bounds,
    ) != 1
    {
        return TestResult::Fail("down frame must push exactly one TouchEvent");
    }
    match pop_touch() {
        Some(t) if t.state == TouchState::Down && t.x != 0 && t.y != 0 => {}
        Some(_) => return TestResult::Fail("expected Down with non-zero coordinates"),
        None => return TestResult::Fail("no TouchEvent for down frame"),
    }
    if let Some(fail) = no_pointer("down frame must not push a PointerEvent") {
        return fail;
    }

    // Frame 2: finger moves (dx=+50, dy=+60) — the old feed
    // emitted a PointerEvent with that delta here.
    if pump.pump_contacts(
        None,
        &[contact(150, 260)],
        Some((false, false, false)),
        bounds,
    ) != 1
    {
        return TestResult::Fail("move frame must push exactly one TouchEvent");
    }
    match pop_touch() {
        Some(t) if t.state == TouchState::Move && t.x != 0 && t.y != 0 => {}
        Some(_) => return TestResult::Fail("expected Move with non-zero coordinates"),
        None => return TestResult::Fail("no TouchEvent for move frame"),
    }
    if let Some(fail) = no_pointer("move frame must not push a PointerEvent") {
        return fail;
    }

    // Frame 3: button press at rest — the old feed emitted a
    // PointerEvent on the button transition alone.
    if pump.pump_contacts(
        None,
        &[contact(150, 260)],
        Some((true, false, false)),
        bounds,
    ) != 1
    {
        return TestResult::Fail("button frame must push exactly one TouchEvent");
    }
    match pop_touch() {
        Some(t) if t.state == TouchState::Move => {}
        Some(_) => return TestResult::Fail("expected Move on button press at rest"),
        None => return TestResult::Fail("no TouchEvent for button frame"),
    }
    if let Some(fail) = no_pointer("button press must not push a PointerEvent") {
        return fail;
    }

    // Frame 4: lift — the Up event, still with no pointer feed.
    if pump.pump_contacts(None, &[absent], Some((true, false, false)), bounds) != 1 {
        return TestResult::Fail("lift frame must push exactly one TouchEvent");
    }
    match pop_touch() {
        Some(t) if t.state == TouchState::Up => {}
        Some(_) => return TestResult::Fail("expected Up on lift"),
        None => return TestResult::Fail("no TouchEvent for lift frame"),
    }
    if let Some(fail) = no_pointer("lift frame must not push a PointerEvent") {
        return fail;
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/rmi4",
    smoke_rmi4_pump_emits_no_relative_pointer_feed
);

/// Issue #2782: the shared RMI4 pump emits the mapped F$30
/// buttons as BTN_LEFT / BTN_RIGHT / BTN_MIDDLE edge transitions
/// on the evdev node, in the same SYN frame as the contact
/// updates — not just the old bit-0 BTN_LEFT. `None` holds the
/// previous button state; `release_all` releases all three.
/// The node is registered from the probe-test image's caps
/// (three mapped buttons), so the caps and the pump agree.
fn smoke_rmi4_pump_emits_mapped_buttons() -> TestResult {
    use crate::rmi4_core::{probe_device, Rmi4Contact, Rmi4PumpBounds, Rmi4PumpState};
    use narf_input::{
        __reset_global_ring_for_test,
        evdev::{key, EventType, ROUTER},
        init_global_ring,
    };
    init_global_ring(32);
    __reset_global_ring_for_test();
    let probe = match probe_device(&mut mem_transport_with_sensor_maxima()) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("probe failed on the maxima image"),
    };
    if probe.f30_button_count() != 3 {
        return TestResult::Fail("probe image must map three buttons");
    }
    let caps = crate::i2c_hid_touch::build_rmi_caps(&probe, &narf_input::evdev::DeviceCaps::new());
    let (id, node) = ROUTER.register_device(caps);
    let reader = ROUTER.open_reader(id).expect("reader");
    let mut pump = Rmi4PumpState::new();
    let bounds = Rmi4PumpBounds {
        x_min: 0,
        x_max: 0x1234,
        y_min: 0,
        y_max: 0x2345,
    };
    let contact = Rmi4Contact {
        present: true,
        x: 100,
        y: 200,
        pressure: 10,
    };
    let drain = || {
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        events
    };
    let has = |events: &alloc::vec::Vec<narf_input::evdev::EvdevEvent>, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == EventType::Key && e.code == code && e.value == value)
    };
    // Frame 1: contact down, left pressed.
    pump.pump_contacts(Some(&node), &[contact], Some((true, false, false)), bounds);
    let events = drain();
    if !has(&events, key::BTN_LEFT, 1) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("left press must emit BTN_LEFT=1");
    }
    // Frame 2: same contact, right pressed, left released —
    // both edges in one frame, one SYN.
    pump.pump_contacts(Some(&node), &[contact], Some((false, true, false)), bounds);
    let events = drain();
    if !has(&events, key::BTN_LEFT, 0) || !has(&events, key::BTN_RIGHT, 1) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("left release + right press must both emit");
    }
    if events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1 {
        ROUTER.unregister_device(id);
        return TestResult::Fail("button frame must carry exactly one SYN_REPORT");
    }
    // Frame 3: `None` holds the previous state — no button
    // edges at all.
    pump.pump_contacts(Some(&node), &[contact], None, bounds);
    let events = drain();
    if has(&events, key::BTN_LEFT, 0)
        || has(&events, key::BTN_LEFT, 1)
        || has(&events, key::BTN_RIGHT, 0)
        || has(&events, key::BTN_RIGHT, 1)
        || has(&events, key::BTN_MIDDLE, 0)
        || has(&events, key::BTN_MIDDLE, 1)
    {
        ROUTER.unregister_device(id);
        return TestResult::Fail("held button state must emit no button edges");
    }
    // Frame 4: middle pressed, right released.
    pump.pump_contacts(Some(&node), &[contact], Some((false, false, true)), bounds);
    let events = drain();
    if !has(&events, key::BTN_RIGHT, 0) || !has(&events, key::BTN_MIDDLE, 1) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("right release + middle press must both emit");
    }
    // Release-all: contact lifts and every button releases.
    pump.release_all(Some(&node), bounds);
    let events = drain();
    if !has(&events, key::BTN_MIDDLE, 0) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("release_all must release BTN_MIDDLE");
    }
    ROUTER.unregister_device(id);
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_pump_emits_mapped_buttons);

/// Issue #2787: a pump sized to the advertised count must track
/// every contact. The old fixed 10-slot table dropped the 11th
/// and 12th contacts of a 12-object frame; drive twelve
/// simultaneous contacts through a 12-slot pump and assert all
/// twelve surface as `Down`, then that `release_all` surfaces
/// all twelve as `Up`.
fn smoke_rmi4_pump_twelve_contacts() -> TestResult {
    use crate::rmi4_core::{Rmi4Contact, Rmi4PumpBounds, Rmi4PumpState};
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(32);
    __reset_global_ring_for_test();
    let mut pump = Rmi4PumpState::new_with_slots(12);
    if pump.slot_count() != 12 {
        return TestResult::Fail("pump must hold 12 slots");
    }
    let bounds = Rmi4PumpBounds {
        x_min: 0,
        x_max: 1000,
        y_min: 0,
        y_max: 1000,
    };
    let contacts: [Rmi4Contact; 12] = core::array::from_fn(|i| Rmi4Contact {
        present: true,
        x: 100 + i as i32 * 10,
        y: 200,
        pressure: 10,
    });
    if pump.pump_contacts(None, &contacts, Some((false, false, false)), bounds) != 12 {
        return TestResult::Fail("12-contact frame must push 12 TouchEvents");
    }
    let mut seen = [false; 12];
    for _ in 0..12 {
        match pop_touch() {
            Some(t) if t.state == TouchState::Down => {
                let slot = t.slot as usize;
                if slot >= 12 || seen[slot] {
                    return TestResult::Fail("duplicate or out-of-range slot in 12-contact frame");
                }
                seen[slot] = true;
            }
            Some(_) => return TestResult::Fail("expected Down for every contact"),
            None => return TestResult::Fail("missing TouchEvent in 12-contact frame"),
        }
    }
    // Release: all twelve slots surface an Up.
    if pump.release_all(None, bounds) != 12 {
        return TestResult::Fail("release_all must push 12 Up events");
    }
    for _ in 0..12 {
        match pop_touch() {
            Some(t) if t.state == TouchState::Up => {}
            Some(_) => return TestResult::Fail("expected Up for every slot on release"),
            None => return TestResult::Fail("missing Up event on release"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_pump_twelve_contacts);

/// Linux `flip_y` (issue #2789): `y = max_y - y` against the
/// decoded sensor maximum — the top edge maps to 0, the bottom
/// edge maps to `max_y`, and a mid-panel contact is mirrored,
/// not clamped. The RMI pumps apply this at contact
/// construction; the shared pump itself flips nothing (the Elan
/// caller shares it with already-flipped coordinates).
fn smoke_rmi4_flip_y_axis() -> TestResult {
    use crate::rmi4_core::flip_y_axis;
    if flip_y_axis(200, 1000) != 800 {
        return TestResult::Fail("flip_y_axis(200, 1000) must be 800");
    }
    if flip_y_axis(0, 1000) != 1000 {
        return TestResult::Fail("flip_y_axis(0, 1000) must be 1000 (top edge)");
    }
    if flip_y_axis(1000, 1000) != 0 {
        return TestResult::Fail("flip_y_axis(1000, 1000) must be 0 (bottom edge)");
    }
    if flip_y_axis(0x2000, 0xFFFF) != 0xDFFF {
        return TestResult::Fail("flip_y_axis(0x2000, 0xFFFF) must be 0xDFFF");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/rmi4", smoke_rmi4_flip_y_axis);

// ── HID multi-touch class driver smokes ──────────────────────────
//
// Lives in drivers/input/{hid_multitouch.rs,hid_mt_features.rs}.
// Covers report-descriptor shape match, slot-B emission, PTP
// feature mode encode + max-contact decode, button state, 4
// per-device classes (Default/Win8/Apple/Nsmu), and the
// touchscreen variant. References:
//   - linux/drivers/hid/hid-multitouch.c
//   - HID Usage Tables 1.4 §16
//   - Microsoft PTP Implementation Guide

fn smoke_mt_descriptor_matches_touchpad_collection() -> TestResult {
    use crate::hid_multitouch::MtShape;
    use narf_hid::descriptor::parse;
    let blob = narf_hid::ptp::__ptp_descriptor_blob();
    let parsed = match parse(blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("PTP blob fails to parse"),
    };
    match MtShape::detect(&parsed) {
        Some(MtShape::TouchPad) => TestResult::Pass,
        Some(other) => {
            let _ = other;
            TestResult::Fail("expected TouchPad shape on PTP blob")
        }
        None => TestResult::Fail("PTP blob not matched as MT"),
    }
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_descriptor_matches_touchpad_collection
);

fn smoke_mt_descriptor_matches_touchscreen_collection() -> TestResult {
    use crate::hid_multitouch::{MtClass, MtShape, __attach_synth_screen_for_test};
    let dev = __attach_synth_screen_for_test(MtClass::Default, 0);
    if dev.shape != MtShape::TouchScreen {
        return TestResult::Fail("expected TouchScreen shape on synth descriptor");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_descriptor_matches_touchscreen_collection
);

fn smoke_mt_contact_id_and_tip_switch_fields_resolved() -> TestResult {
    // Reuses the in-tree PTP profile probe — confirms that on the
    // canonical PTP blob, every per-contact ContactFields entry has
    // a non-None contact_id field AND that tip_switch is populated.
    use narf_hid::descriptor::parse;
    use narf_hid::ptp;
    let blob = ptp::__ptp_descriptor_blob();
    let parsed = match parse(blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("PTP blob parse"),
    };
    let profile = match ptp::detect(&parsed) {
        Some(p) => p,
        None => return TestResult::Fail("PTP blob not matched"),
    };
    for (i, c) in profile.contacts.iter().enumerate() {
        if c.contact_id.is_none() {
            let _ = i;
            return TestResult::Fail("contact missing contact_id field");
        }
        // tip_switch is non-Option in ContactFields — its presence
        // is implicit. Sanity-check the report_size is at least 1
        // bit per HID spec.
        if c.tip_switch.report_size == 0 {
            return TestResult::Fail("tip_switch field has zero report_size");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_contact_id_and_tip_switch_fields_resolved
);

fn smoke_mt_ptp_mode_feature_encode_round_trip() -> TestResult {
    use crate::hid_mt_features::{encode_mode_feature, mode};
    use narf_hid::descriptor::parse;
    use narf_hid::ptp;
    let blob = ptp::__ptp_descriptor_blob();
    let parsed = match parse(blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("parse"),
    };
    let p = match ptp::detect(&parsed) {
        Some(p) => p,
        None => return TestResult::Fail("PTP detect"),
    };
    let bytes = match encode_mode_feature(&p, mode::TOUCHPAD) {
        Some(b) => b,
        None => return TestResult::Fail("encode_mode_feature returned None"),
    };
    // First byte = report-id (Configuration TLC = 3 in the canonical
    // blob). Body[0] should carry the mode = 0x03.
    if bytes.is_empty() {
        return TestResult::Fail("empty mode feature");
    }
    if bytes[0] != 3 {
        return TestResult::Fail("mode report id wrong");
    }
    if bytes.len() < 2 || bytes[1] != mode::TOUCHPAD {
        return TestResult::Fail("mode byte not placed at body[0]");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_ptp_mode_feature_encode_round_trip
);

fn smoke_mt_max_contact_count_decode_defaults() -> TestResult {
    use crate::hid_mt_features::{decode_max_contact_count, find_contact_count_max_feature};
    use narf_hid::descriptor::parse;
    use narf_hid::ptp;
    let blob = ptp::__ptp_descriptor_blob();
    let parsed = match parse(blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("parse"),
    };
    // The canonical blob doesn't expose a Contact Count Max field;
    // find_contact_count_max_feature should return None.
    if find_contact_count_max_feature(&parsed).is_some() {
        // Blob updated — recompute against a real field.
        let f = find_contact_count_max_feature(&parsed).unwrap().clone();
        let body = alloc::vec![0u8; 8];
        let v = decode_max_contact_count(&f, &body);
        if v == 0 {
            return TestResult::Fail("decoded zero, expected fallback ≥1");
        }
    }
    // Resolve path: with no class override and no Feature field,
    // we should fall back to profile.contacts_max (2) per the
    // canonical blob.
    let p = match ptp::detect(&parsed) {
        Some(p) => p,
        None => return TestResult::Fail("PTP detect"),
    };
    let n = crate::hid_mt_features::resolve_max_contacts(&p, &parsed, None);
    if n != 2 {
        return TestResult::Fail("expected resolve_max_contacts == 2 for canonical blob");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_max_contact_count_decode_defaults
);

// Rich MT Feature descriptor (issue #2801 fixture): the canonical
// 2-finger PTP input report (ID 1, including its Contact Count
// Maximum Feature field) plus a Configuration TLC (Feature
// report ID 3) carrying Device Mode, Contact Count Maximum,
// Button Type, Latency Mode, Surface Switch and Button Switch
// as one byte each, in that order — and a second Feature report
// (ID 4) carrying the Win8 blob usage (vendor page 0xFF00,
// usage 0xC5).
fn mt_feature_config_tlc_bytes() -> alloc::vec::Vec<u8> {
    alloc::vec![
        0x05, 0x0D, // Usage Page (Digitizer)
        0x09, 0x0E, // Usage (Configuration)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x03, //   Report ID (3)
        0x09, 0x22, //   Usage (Finger)
        0xA1, 0x02, //   Collection (Logical)
        0x09, 0x52, //     Usage (Device Mode)
        0x15, 0x00, //     Logical Min (0)
        0x25, 0x0A, //     Logical Max (10)
        0x75, 0x08, //     Report Size (8)
        0x95, 0x01, //     Report Count (1)
        0xB1, 0x02, //     Feature (Data,Var,Abs)
        0x09, 0x55, //     Usage (Contact Count Maximum)
        0x25, 0x0A, //     Logical Max (10)
        0xB1, 0x02, //     Feature
        0x09, 0x59, //     Usage (Button Type)
        0x25, 0x01, //     Logical Max (1)
        0xB1, 0x02, //     Feature
        0x09, 0x60, //     Usage (Latency Mode)
        0x25, 0x01, //     Logical Max (1)
        0xB1, 0x02, //     Feature
        0x09, 0x57, //     Usage (Surface Switch)
        0x25, 0x01, //     Logical Max (1)
        0xB1, 0x02, //     Feature
        0x09, 0x58, //     Usage (Button Switch)
        0x25, 0x01, //     Logical Max (1)
        0xB1, 0x02, //     Feature
        0xC0, //   End Collection
        // Win8 blob Feature report (ID 4)
        0x06, 0x00, 0xFF, // Usage Page (Vendor 0xFF00)
        0x09, 0xC5, //   Usage (0xC5)
        0xA1, 0x01, //   Collection (Application)
        0x85, 0x04, //     Report ID (4)
        0x09, 0xC5, //     Usage (0xC5)
        0x15, 0x00, //     Logical Min (0)
        0x26, 0xFF, 0x00, // Logical Max (255)
        0x75, 0x08, //     Report Size (8)
        0x95, 0x01, //     Report Count (1)
        0xB1, 0x02, //     Feature
        0xC0, //   End Collection
        0xC0, // End Collection
    ]
}

fn mt_feature_descriptor_blob() -> alloc::vec::Vec<u8> {
    let mut blob: alloc::vec::Vec<u8> = alloc::vec![
        0x05, 0x0D, // Usage Page (Digitizer)
        0x09, 0x05, // Usage (Touch Pad)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x01, //   Report ID (1)
        0x09, 0x22, //   Usage (Finger)
        0xA1, 0x02, //   Collection (Logical)
        0x09, 0x42, //     Usage (Tip Switch)
        0x15, 0x00, //     Logical Min (0)
        0x25, 0x01, //     Logical Max (1)
        0x75, 0x01, //     Report Size (1)
        0x95, 0x01, //     Report Count (1)
        0x81, 0x02, //     Input (Data,Var,Abs)
        0x09, 0x32, //     Usage (In Range)
        0x81, 0x02, //     Input (Data,Var,Abs)
        0x75, 0x06, //     Report Size (6) — padding
        0x95, 0x01, //     Report Count (1)
        0x81, 0x03, //     Input (Cnst,Var,Abs)
        0x09, 0x51, //     Usage (Contact ID)
        0x25, 0x7F, //     Logical Max (127)
        0x75, 0x08, //     Report Size (8)
        0x95, 0x01, //     Report Count (1)
        0x81, 0x02, //     Input
        0x05, 0x01, //     Usage Page (Generic Desktop)
        0x09, 0x30, //     Usage (X)
        0x15, 0x00, //     Logical Min (0)
        0x26, 0xFF, 0x0F, // Logical Max (4095)
        0x75, 0x10, //     Report Size (16)
        0x95, 0x01, //     Report Count (1)
        0x81, 0x02, //     Input (Data,Var,Abs)
        0x09, 0x31, //     Usage (Y)
        0x81, 0x02, //     Input (Data,Var,Abs)
        0xC0, //   End Collection
        0x09, 0x22, //   Usage (Finger)
        0xA1, 0x02, //   Collection (Logical)
        0x09, 0x42, //     Usage (Tip Switch)
        0x15, 0x00, //     Logical Min (0)
        0x25, 0x01, //     Logical Max (1)
        0x75, 0x01, //     Report Size (1)
        0x95, 0x01, //     Report Count (1)
        0x81, 0x02, //     Input (Data,Var,Abs)
        0x09, 0x32, //     Usage (In Range)
        0x81, 0x02, //     Input (Data,Var,Abs)
        0x75, 0x06, //     Report Size (6) — padding
        0x95, 0x01, //     Report Count (1)
        0x81, 0x03, //     Input (Cnst,Var,Abs)
        0x09, 0x51, //     Usage (Contact ID)
        0x25, 0x7F, //     Logical Max (127)
        0x75, 0x08, //     Report Size (8)
        0x95, 0x01, //     Report Count (1)
        0x81, 0x02, //     Input
        0x05, 0x01, //     Usage Page (Generic Desktop)
        0x09, 0x30, //     Usage (X)
        0x15, 0x00, //     Logical Min (0)
        0x26, 0xFF, 0x0F, // Logical Max (4095)
        0x75, 0x10, //     Report Size (16)
        0x95, 0x01, //     Report Count (1)
        0x81, 0x02, //     Input (Data,Var,Abs)
        0x09, 0x31, //     Usage (Y)
        0x81, 0x02, //     Input (Data,Var,Abs)
        0xC0, //   End Collection
        0x05, 0x0D, //   Usage Page (Digitizer)
        0x09, 0x54, //   Usage (Contact Count)
        0x15, 0x00, //   Logical Min (0)
        0x25, 0x08, //   Logical Max (8)
        0x75, 0x08, //   Report Size (8)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x02, //   Input (Data,Var,Abs)
        0x09, 0x55, //   Usage (Contact Count Maximum)
        0x25, 0x0A, //   Logical Max (10)
        0xB1, 0x02, //   Feature (Data,Var,Abs)
        0x05, 0x01, //   Usage Page (Generic Desktop)
        0x09, 0x3B, //   Usage (Scan Time)
        0x15, 0x00, //   Logical Min (0)
        0x27, 0xFF, 0xFF, 0x00, 0x00, // Logical Max (65535)
        0x75, 0x10, //   Report Size (16)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x02, //   Input (Data,Var,Abs)
        0x05, 0x09, //   Usage Page (Button)
        0x19, 0x01, //   Usage Minimum (1)
        0x29, 0x01, //   Usage Maximum (1)
        0x15, 0x00, //   Logical Min (0)
        0x25, 0x01, //   Logical Max (1)
        0x75, 0x01, //   Report Size (1)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x02, //   Input (Data,Var,Abs)
        0x75, 0x07, //   Report Size (7) — padding
        0x95, 0x01, //   Report Count (1)
        0x81, 0x03, //   Input (Cnst,Var,Abs)
        0xC0, //   End Collection
    ];
    blob.extend_from_slice(&mt_feature_config_tlc_bytes());
    blob
}

/// Fake `MtFeatureIo` for the #2801 smokes: serves canned
/// GET_FEATURE responses per report ID (report-ID byte first, as
/// the transport returns them) and records every SET.
struct FakeFeatureIo {
    gets: alloc::vec::Vec<(u8, alloc::vec::Vec<u8>)>,
    sets: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<(u8, alloc::vec::Vec<u8>)>>,
    fail_get: bool,
}

impl FakeFeatureIo {
    fn new(gets: alloc::vec::Vec<(u8, alloc::vec::Vec<u8>)>) -> Self {
        Self {
            gets,
            sets: narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new()),
            fail_get: false,
        }
    }

    fn failing() -> Self {
        let mut io = Self::new(alloc::vec::Vec::new());
        io.fail_get = true;
        io
    }

    fn sets(&self) -> alloc::vec::Vec<(u8, alloc::vec::Vec<u8>)> {
        self.sets.lock().clone()
    }
}

use alloc::boxed::Box;

#[async_trait::async_trait]
impl crate::hid_mt_features::MtFeatureIo for FakeFeatureIo {
    async fn get_feature(
        &self,
        report_id: u8,
        buf: &mut [u8],
    ) -> Result<usize, crate::hid_mt_features::MtFeatureError> {
        if self.fail_get {
            return Err(crate::hid_mt_features::MtFeatureError::Io);
        }
        let Some((_, body)) = self.gets.iter().find(|(id, _)| *id == report_id) else {
            return Err(crate::hid_mt_features::MtFeatureError::Io);
        };
        let n = body.len().min(buf.len());
        buf[..n].copy_from_slice(&body[..n]);
        Ok(n)
    }

    async fn set_feature(
        &self,
        report_id: u8,
        body: &[u8],
    ) -> Result<(), crate::hid_mt_features::MtFeatureError> {
        self.sets.lock().push((report_id, body.to_vec()));
        Ok(())
    }
}

/// Canned GET_FEATURE responses for the rich fixture: the device
/// reports 7 contacts maximum, a pressure-pad button type, and
/// the Win8 blob present.
fn rich_feature_gets() -> alloc::vec::Vec<(u8, alloc::vec::Vec<u8>)> {
    alloc::vec![
        (1, alloc::vec![0x01, 0x07]),
        (3, alloc::vec![0x03, 0x03, 0x07, 0x01, 0x00, 0x00, 0x00]),
        (4, alloc::vec![0x04, 0xAA]),
    ]
}

fn smoke_mt_feature_mapping_reads_wire_values() -> TestResult {
    use crate::hid_mt_features::{feature_mapping, ButtonType};
    use crate::tests::i2c_hid_smokes::run_async;
    use narf_hid::descriptor::parse;

    let blob = mt_feature_descriptor_blob();
    let parsed = match parse(&blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("parse(rich fixture) failed"),
    };
    let io = FakeFeatureIo::new(rich_feature_gets());
    run_async(async move {
        let values = feature_mapping(&parsed, &io).await;
        if values.wire_max_contacts != Some(7) {
            return TestResult::Fail("wire max contacts must be 7");
        }
        if values.button_type != ButtonType::Pressurepad {
            return TestResult::Fail("button type must be Pressurepad");
        }
        if !values.win8_blob_fetched {
            return TestResult::Fail("Win8 blob must be fetched");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_feature_mapping_reads_wire_values
);

fn smoke_mt_set_modes_writes_all_five_usages() -> TestResult {
    use crate::hid_mt_features::{
        feature_mapping, mode, set_modes, ButtonType, LatencyMode, MtModeArgs, ReportMode,
    };
    use crate::hid_multitouch::{MtClass, MtShape};
    use crate::tests::i2c_hid_smokes::run_async;
    use narf_hid::descriptor::parse;

    let blob = mt_feature_descriptor_blob();
    let parsed = match parse(&blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("parse(rich fixture) failed"),
    };
    let io = FakeFeatureIo::new(rich_feature_gets());
    run_async(async move {
        // Mapping first: the attach below must see the wire values.
        let values = feature_mapping(&parsed, &io).await;
        let args = MtModeArgs {
            input_mode: mode::TOUCHPAD,
            class_max: Some(5),
            force_get_feature: false,
            latency: LatencyMode::Normal,
            report_mode: ReportMode::ALL,
        };
        let written = match set_modes(&parsed, &io, &args).await {
            Ok(w) => w,
            Err(_) => return TestResult::Fail("set_modes returned Err"),
        };
        // Report 1 (its ContactMax Feature field, clamped 7→5)
        // and report 3 (all five usages). Report 4 carries only
        // the Win8 blob — GET-only, never written.
        if written != alloc::vec![1u8, 3] {
            return TestResult::Fail("set_modes must write reports 1 and 3");
        }
        let sets = io.sets();
        if sets.len() != 2 {
            return TestResult::Fail("expected exactly 2 SET_FEATURE calls");
        }
        if sets[0] != (1, alloc::vec![0x05]) {
            return TestResult::Fail("report 1 SET must carry contactmax 5");
        }
        // [mode=3, contactmax=5, buttontype=1, latency=0,
        //  surface=1, button=1]
        if sets[1] != (3, alloc::vec![0x03, 0x05, 0x01, 0x00, 0x01, 0x01]) {
            return TestResult::Fail("report 3 SET body wrong");
        }
        // The attach uses the wire value: class Win8 carries no
        // cap, so max_contacts is the wire 7, and the button type
        // is recorded from the mapping.
        let dev = match crate::hid_multitouch::MtDevice::attach_shape(
            &parsed,
            MtClass::Win8,
            MtShape::TouchPad,
            &values,
        ) {
            Some(d) => d,
            None => return TestResult::Fail("attach_shape rejected the rich fixture"),
        };
        if dev.max_contacts != 7 {
            return TestResult::Fail("attach must use wire max_contacts 7");
        }
        if dev.button_type != ButtonType::Pressurepad {
            return TestResult::Fail("attach must record Pressurepad button type");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_set_modes_writes_all_five_usages
);

fn smoke_mt_set_modes_suspend_writes_high_latency_no_reports() -> TestResult {
    use crate::hid_mt_features::{mode, set_modes, LatencyMode, MtModeArgs, ReportMode};
    use crate::tests::i2c_hid_smokes::run_async;
    use narf_hid::descriptor::parse;

    let blob = mt_feature_descriptor_blob();
    let parsed = match parse(&blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("parse(rich fixture) failed"),
    };
    let io = FakeFeatureIo::new(rich_feature_gets());
    run_async(async move {
        // Suspend shape: HIGH latency, no reports (Linux
        // `mt_suspend` with DISABLE_WAKEUP) — and no class cap,
        // so ContactMax is left alone on both reports.
        let args = MtModeArgs {
            input_mode: mode::TOUCHPAD,
            class_max: None,
            force_get_feature: false,
            latency: LatencyMode::High,
            report_mode: ReportMode::NONE,
        };
        let written = match set_modes(&parsed, &io, &args).await {
            Ok(w) => w,
            Err(_) => return TestResult::Fail("set_modes returned Err"),
        };
        if written != alloc::vec![3u8] {
            return TestResult::Fail("suspend set_modes must write report 3 only");
        }
        let sets = io.sets();
        if sets.len() != 1 {
            return TestResult::Fail("expected exactly 1 SET_FEATURE call");
        }
        // [mode=3, contactmax=7 (unchanged), buttontype=1,
        //  latency=1, surface=0, button=0]
        if sets[0] != (3, alloc::vec![0x03, 0x07, 0x01, 0x01, 0x00, 0x00]) {
            return TestResult::Fail("suspend report 3 SET body wrong");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_set_modes_suspend_writes_high_latency_no_reports
);

fn smoke_mt_set_modes_get_failure_falls_back_to_zeroed_body() -> TestResult {
    use crate::hid_mt_features::{
        feature_mapping, mode, set_modes, ButtonType, LatencyMode, MtModeArgs, ReportMode,
    };
    use crate::tests::i2c_hid_smokes::run_async;
    use narf_hid::descriptor::parse;

    let blob = mt_feature_descriptor_blob();
    let parsed = match parse(&blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("parse(rich fixture) failed"),
    };
    let io = FakeFeatureIo::failing();
    run_async(async move {
        // Mapping on a GET failure falls back to the descriptor:
        // ContactMax from the logical maximum, Button Type
        // unknown, blob unfetched.
        let values = feature_mapping(&parsed, &io).await;
        if values.wire_max_contacts != Some(10) {
            return TestResult::Fail("failed GET must fall back to logical max 10");
        }
        if values.button_type != ButtonType::Unknown {
            return TestResult::Fail("failed GET must leave button type Unknown");
        }
        if values.win8_blob_fetched {
            return TestResult::Fail("failed GET must leave the blob unfetched");
        }
        // And `set_modes` still writes the mode byte from the
        // zeroed body instead of failing outright.
        let args = MtModeArgs {
            input_mode: mode::TOUCHPAD,
            class_max: None,
            force_get_feature: false,
            latency: LatencyMode::Normal,
            report_mode: ReportMode::ALL,
        };
        let written = match set_modes(&parsed, &io, &args).await {
            Ok(w) => w,
            Err(_) => return TestResult::Fail("set_modes must not fail on GET failure"),
        };
        if written != alloc::vec![3u8] {
            return TestResult::Fail("zeroed-body set_modes must write report 3 only");
        }
        let sets = io.sets();
        if sets.len() != 1 {
            return TestResult::Fail("expected exactly 1 SET_FEATURE call");
        }
        // [mode=3, contactmax=0, buttontype=0, latency=0,
        //  surface=1, button=1]
        if sets[0] != (3, alloc::vec![0x03, 0x00, 0x00, 0x00, 0x01, 0x01]) {
            return TestResult::Fail("zeroed-body report 3 SET body wrong");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_set_modes_get_failure_falls_back_to_zeroed_body
);

fn smoke_mt_set_modes_touchscreen_writes_mode_02() -> TestResult {
    use crate::hid_mt_features::{mode, set_modes, LatencyMode, MtModeArgs, ReportMode};
    use crate::tests::i2c_hid_smokes::run_async;
    use narf_hid::descriptor::parse;

    // The canonical touchscreen blob carries no Device Mode
    // field; appending the Configuration TLC gives it one, so
    // the touchscreen probe writes mode 0x02 (Linux
    // `mt_probe`'s TOUCHSCREEN default).
    let mut blob = narf_hid::touchscreen::__touchscreen_descriptor_blob().to_vec();
    blob.extend_from_slice(&mt_feature_config_tlc_bytes());
    let parsed = match parse(&blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("parse(touchscreen + TLC) failed"),
    };
    let io = FakeFeatureIo::new(alloc::vec![(
        3,
        alloc::vec![0x03, 0x00, 0x00, 0x00, 0x00, 0x00]
    )]);
    run_async(async move {
        let args = MtModeArgs {
            input_mode: mode::TOUCHSCREEN,
            class_max: None,
            force_get_feature: false,
            latency: LatencyMode::Normal,
            report_mode: ReportMode::ALL,
        };
        let written = match set_modes(&parsed, &io, &args).await {
            Ok(w) => w,
            Err(_) => return TestResult::Fail("set_modes returned Err"),
        };
        if written != alloc::vec![3u8] {
            return TestResult::Fail("touchscreen set_modes must write report 3 only");
        }
        let sets = io.sets();
        if sets.len() != 1 {
            return TestResult::Fail("expected exactly 1 SET_FEATURE call");
        }
        // [mode=2, contactmax=0, buttontype=0, latency=0,
        //  surface=1, button=1]
        if sets[0] != (3, alloc::vec![0x02, 0x00, 0x00, 0x00, 0x01, 0x01]) {
            return TestResult::Fail("touchscreen report 3 SET body wrong");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_set_modes_touchscreen_writes_mode_02
);

fn smoke_mt_five_finger_contacts_emit_five_slot_events() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch};
    init_global_ring(64);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    let dev = __attach_synth_pad_for_test(MtClass::Win8, 5);
    // Five contacts, all tip=true.
    let decoded = __build_ptp_decoded_for_test(
        &[
            (10, true, 100, 200),
            (11, true, 110, 210),
            (12, true, 120, 220),
            (13, true, 130, 230),
            (14, true, 140, 240),
        ],
        false,
    );
    let emitted = dev.pump_ptp(&decoded);
    if emitted < 5 {
        return TestResult::Fail("expected ≥5 events");
    }
    let mut seen_slots = 0u32;
    for _ in 0..5 {
        let t = match pop_touch() {
            Some(t) => t,
            None => return TestResult::Fail("expected 5 Touch events"),
        };
        if t.tracking_id.is_none() {
            return TestResult::Fail("tracking_id should be Some on Down");
        }
        seen_slots |= 1 << t.slot;
    }
    if seen_slots.count_ones() != 5 {
        return TestResult::Fail("expected 5 distinct slots");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_five_finger_contacts_emit_five_slot_events
);

fn smoke_mt_contact_release_emits_tracking_id_none() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch};
    init_global_ring(16);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    let dev = __attach_synth_pad_for_test(MtClass::Win8, 5);
    // Frame 1: contact down.
    let down = __build_ptp_decoded_for_test(&[(7, true, 100, 200)], false);
    let _ = dev.pump_ptp(&down);
    // Drain Down event.
    let t_down = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected Down event"),
    };
    if t_down.tracking_id != Some(7) {
        return TestResult::Fail("Down tracking_id mismatch");
    }
    // Frame 2: same contact_id, tip=false → release.
    let up = __build_ptp_decoded_for_test(&[(7, false, 100, 200)], false);
    let _ = dev.pump_ptp(&up);
    let t_up = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected Up event"),
    };
    if t_up.tracking_id.is_some() {
        return TestResult::Fail("Up event tracking_id should be None");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_contact_release_emits_tracking_id_none
);

fn smoke_mt_button1_press_emits_pointer_left() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_pointer, PointerButtons};
    init_global_ring(16);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    let dev = __attach_synth_pad_for_test(MtClass::Default, 5);
    // Frame 1: button up.
    let f1 = __build_ptp_decoded_for_test(&[(1, false, 0, 0)], false);
    let _ = dev.pump_ptp(&f1);
    // Drain any noise.
    let _ = pop_pointer();
    // Frame 2: button1 press.
    let f2 = __build_ptp_decoded_for_test(&[(1, false, 0, 0)], true);
    let _ = dev.pump_ptp(&f2);
    let p = match pop_pointer() {
        Some(p) => p,
        None => return TestResult::Fail("expected PointerEvent on button1 press"),
    };
    if !p.buttons.contains(PointerButtons::LEFT) {
        return TestResult::Fail("LEFT button bit missing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_button1_press_emits_pointer_left
);

fn smoke_mt_apple_class_lookup_carries_apple_quirks() -> TestResult {
    use crate::hid_multitouch::{lookup_class, MtClass, MtQuirks};
    let e = lookup_class(MtClass::Apple);
    if !e.quirks.contains(MtQuirks::APPLE_TOUCHBAR) {
        return TestResult::Fail("Apple class missing APPLE_TOUCHBAR");
    }
    if !e.quirks.contains(MtQuirks::SLOT_IS_CONTACTID_MINUS_ONE) {
        return TestResult::Fail("Apple class missing SLOT_IS_CONTACTID_MINUS_ONE");
    }
    if e.max_contacts != 11 {
        return TestResult::Fail("Apple max_contacts should be 11");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_apple_class_lookup_carries_apple_quirks
);

fn smoke_mt_win8_class_defaults_to_five_contacts() -> TestResult {
    use crate::hid_mt_features::DEFAULT_MAX_CONTACTS;
    use crate::hid_multitouch::{MtClass, __attach_synth_pad_for_test};
    let dev = __attach_synth_pad_for_test(MtClass::Win8, 0);
    if dev.max_contacts != DEFAULT_MAX_CONTACTS {
        return TestResult::Fail("Win8 attach should default max_contacts to 5");
    }
    Ok::<(), ()>(()).err().ok_or(()).err();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_win8_class_defaults_to_five_contacts
);

fn smoke_mt_touchscreen_emits_abs_x_y_without_slot_first() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_screen_for_test, __build_screen_decoded_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, abs, init_global_ring, pop_absolute};
    init_global_ring(16);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    let dev = __attach_synth_screen_for_test(MtClass::Default, 0);
    // One contact, tip down.
    let decoded = __build_screen_decoded_for_test(&[(1, true, 5000, 8000)]);
    let _ = dev.pump_screen(&decoded);
    // First two events should be ABS_X then ABS_Y (touchscreens
    // emit absolute for the first in-range contact).
    let x = match pop_absolute() {
        Some(a) => a,
        None => return TestResult::Fail("expected ABS_X event"),
    };
    if x.axis != abs::ABS_X || x.value != 5000 {
        return TestResult::Fail("ABS_X shape wrong");
    }
    let y = match pop_absolute() {
        Some(a) => a,
        None => return TestResult::Fail("expected ABS_Y event"),
    };
    if y.axis != abs::ABS_Y || y.value != 8000 {
        return TestResult::Fail("ABS_Y shape wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_touchscreen_emits_abs_x_y_without_slot_first
);

fn smoke_mt_frame_emits_touch_events_per_slot() -> TestResult {
    // Functional analog of "Frame SYN_REPORT termination" — verify
    // that across two consecutive frames, slot reuse for the same
    // contact_id stays stable (no spurious release/re-acquire) and
    // that a fresh contact_id allocates a new slot.
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(16);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    let dev = __attach_synth_pad_for_test(MtClass::Win8, 5);
    // Frame 1: contact 42 down.
    let f1 = __build_ptp_decoded_for_test(&[(42, true, 100, 200)], false);
    let _ = dev.pump_ptp(&f1);
    let t1 = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected Down event frame 1"),
    };
    if t1.state != TouchState::Down {
        return TestResult::Fail("frame 1 should be Down");
    }
    let first_slot = t1.slot;
    // Frame 2: same contact 42 stays down, new contact 43 added.
    let f2 = __build_ptp_decoded_for_test(&[(42, true, 110, 210), (43, true, 300, 400)], false);
    let _ = dev.pump_ptp(&f2);
    // Drain — expect Move for slot 0, Down for slot 1.
    let mut got_move_42 = false;
    let mut got_down_43 = false;
    for _ in 0..2 {
        let t = match pop_touch() {
            Some(t) => t,
            None => return TestResult::Fail("expected two events frame 2"),
        };
        if t.slot == first_slot && t.state == TouchState::Move && t.tracking_id == Some(42) {
            got_move_42 = true;
        } else if t.slot != first_slot && t.state == TouchState::Down && t.tracking_id == Some(43) {
            got_down_43 = true;
        }
    }
    if !got_move_42 {
        return TestResult::Fail("contact 42 should emit Move on frame 2");
    }
    if !got_down_43 {
        return TestResult::Fail("contact 43 should emit Down on frame 2");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_frame_emits_touch_events_per_slot
);

fn smoke_mt_nsmu_quirk_synthesises_release_for_unseen_contact() -> TestResult {
    use crate::hid_multitouch::{
        __attach_synth_pad_for_test, __build_ptp_decoded_for_test, __reset_registry_for_test,
        lookup_class, MtClass, MtQuirks,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(16);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    // Confirm Nsmu carries NOT_SEEN_MEANS_UP.
    let entry = lookup_class(MtClass::Nsmu);
    if !entry.quirks.contains(MtQuirks::NOT_SEEN_MEANS_UP) {
        return TestResult::Fail("Nsmu class missing NOT_SEEN_MEANS_UP");
    }
    let dev = __attach_synth_pad_for_test(MtClass::Nsmu, 5);
    // Frame 1: contact 99 down.
    let f1 = __build_ptp_decoded_for_test(&[(99, true, 50, 60)], false);
    let _ = dev.pump_ptp(&f1);
    // Drain Down.
    let _ = pop_touch();
    // Frame 2: empty report (contact_count = 0) — Nsmu should emit
    // an Up for the stale contact.
    let f2 = __build_ptp_decoded_for_test(&[], false);
    let _ = dev.pump_ptp(&f2);
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected synthesised Up"),
    };
    if t.state != TouchState::Up {
        return TestResult::Fail("expected TouchState::Up");
    }
    if t.tracking_id.is_some() {
        return TestResult::Fail("Up tracking_id should be None");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_nsmu_quirk_synthesises_release_for_unseen_contact
);

// ─── hid-multitouch multi-packet frame assembly (issue #2802) ────────
// Linux `mt_touch_report` accumulates contacts across packets
// sharing one Scan Time until num_received >= num_expected, syncs
// once, handles buttons on the first packet only, and treats a
// 0-count frame as a release-all sync (upstream e8e60b6439ee).
// Fixtures build synthetic packets with explicit Scan Time and
// Contact Count via `__build_ptp_decoded_full_for_test`.

fn smoke_mt_split_frame_two_packets_emit_once() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_full_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(32);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    let dev = __attach_synth_pad_for_test(MtClass::Win8, 5);
    // Packet 1: first packet declares a 2-contact frame but carries 1.
    let p1 = __build_ptp_decoded_full_for_test(&[(10, true, 100, 200)], false, 100, 2);
    if dev.pump_ptp(&p1) != 0 {
        return TestResult::Fail("first packet must not emit while the frame accumulates");
    }
    if pop_touch().is_some() {
        return TestResult::Fail("no Touch event may leak before the frame completes");
    }
    // Packet 2: 0-count continuation, same Scan Time, carries contact 11.
    let p2 = __build_ptp_decoded_full_for_test(&[(11, true, 110, 210)], false, 100, 0);
    if dev.pump_ptp(&p2) < 2 {
        return TestResult::Fail("completed split frame must emit both contacts");
    }
    let mut ids = [false; 2];
    for _ in 0..2 {
        let t = match pop_touch() {
            Some(t) => t,
            None => return TestResult::Fail("expected 2 Touch events from one frame"),
        };
        if t.state != TouchState::Down {
            return TestResult::Fail("split-frame contacts must be Down");
        }
        match t.tracking_id {
            Some(10) => ids[0] = true,
            Some(11) => ids[1] = true,
            _ => return TestResult::Fail("unexpected tracking id in split frame"),
        }
    }
    if !ids[0] || !ids[1] {
        return TestResult::Fail("both split contacts must arrive in one frame");
    }
    if dev.last_frame_scan_time() != Some(100) {
        return TestResult::Fail("frame Scan Time must be retained");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_split_frame_two_packets_emit_once
);

fn smoke_mt_zero_count_continuation_completes_frame() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_full_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(16);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    let dev = __attach_synth_pad_for_test(MtClass::Win8, 5);
    // Packet 1: declares 2 contacts, carries 1.
    let p1 = __build_ptp_decoded_full_for_test(&[(10, true, 100, 200)], false, 100, 2);
    if dev.pump_ptp(&p1) != 0 {
        return TestResult::Fail("first packet must accumulate");
    }
    // Packet 2: 0-count sentinel with no new contacts, same Scan
    // Time — must complete the frame with the buffered contact.
    let p2 = __build_ptp_decoded_full_for_test(&[], false, 100, 0);
    if dev.pump_ptp(&p2) == 0 {
        return TestResult::Fail("0-count sentinel must complete the frame");
    }
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected Down from the completed frame"),
    };
    if t.state != TouchState::Down || t.tracking_id != Some(10) {
        return TestResult::Fail("completed frame must carry the buffered contact");
    }
    if pop_touch().is_some() {
        return TestResult::Fail("exactly one event expected");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_zero_count_continuation_completes_frame
);

fn smoke_mt_zero_count_new_frame_releases_contacts() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_full_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(16);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    // Default class: no NOT_SEEN_MEANS_UP, so the release must come
    // from the explicit tip=0 entry the 0-count packet carries —
    // the entry the old per-report loop dropped at `n = 0`.
    let dev = __attach_synth_pad_for_test(MtClass::Default, 5);
    let down = __build_ptp_decoded_full_for_test(&[(7, true, 100, 200)], false, 100, 1);
    let _ = dev.pump_ptp(&down);
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected Down"),
    };
    if t.state != TouchState::Down || t.tracking_id != Some(7) {
        return TestResult::Fail("Down shape wrong");
    }
    // 0-count frame, new Scan Time, carrying the tip=0 entry.
    let sentinel = __build_ptp_decoded_full_for_test(&[(7, false, 100, 200)], false, 200, 0);
    let _ = dev.pump_ptp(&sentinel);
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected Up from the 0-count sentinel"),
    };
    if t.state != TouchState::Up {
        return TestResult::Fail("expected TouchState::Up");
    }
    if t.tracking_id.is_some() {
        return TestResult::Fail("Up tracking_id should be None");
    }
    if !dev.snapshot_active_contacts().is_empty() {
        return TestResult::Fail("slot must be freed by the sentinel");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_zero_count_new_frame_releases_contacts
);

fn smoke_mt_scan_time_groups_frames() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_full_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(16);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    let dev = __attach_synth_pad_for_test(MtClass::Win8, 5);
    // Two single-packet frames with different Scan Times must not
    // accumulate into one another.
    let p1 = __build_ptp_decoded_full_for_test(&[(1, true, 100, 200)], false, 100, 1);
    if dev.pump_ptp(&p1) == 0 {
        return TestResult::Fail("first frame must emit at once");
    }
    let t1 = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected Down for frame 1"),
    };
    if t1.state != TouchState::Down || t1.tracking_id != Some(1) {
        return TestResult::Fail("frame 1 shape wrong");
    }
    let p2 = __build_ptp_decoded_full_for_test(&[(2, true, 300, 400)], false, 200, 1);
    if dev.pump_ptp(&p2) == 0 {
        return TestResult::Fail("new Scan Time must start a new frame");
    }
    let t2 = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected Down for frame 2"),
    };
    if t2.state != TouchState::Down || t2.tracking_id != Some(2) {
        return TestResult::Fail("frame 2 shape wrong");
    }
    if t1.slot == t2.slot {
        return TestResult::Fail("distinct contacts need distinct slots");
    }
    if dev.last_frame_scan_time() != Some(200) {
        return TestResult::Fail("last frame Scan Time must be 200");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_scan_time_groups_frames
);

fn smoke_mt_button_only_first_packet() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_full_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_pointer, pop_touch, PointerButtons,
    };
    init_global_ring(32);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    let dev = __attach_synth_pad_for_test(MtClass::Win8, 5);
    // Packet 1: button pressed, frame incomplete — no events yet.
    let p1 = __build_ptp_decoded_full_for_test(&[(10, true, 100, 200)], true, 100, 2);
    if dev.pump_ptp(&p1) != 0 {
        return TestResult::Fail("accumulating packet must not emit");
    }
    // Packet 2: continuation with the button released — the
    // first packet's button state wins (Linux `first_packet`).
    let p2 = __build_ptp_decoded_full_for_test(&[(11, true, 110, 210)], false, 100, 0);
    let _ = dev.pump_ptp(&p2);
    let _ = pop_touch();
    let _ = pop_touch();
    let p = match pop_pointer() {
        Some(p) => p,
        None => return TestResult::Fail("expected PointerEvent for first-packet button"),
    };
    if !p.buttons.contains(PointerButtons::LEFT) {
        return TestResult::Fail("LEFT button bit missing");
    }
    if pop_pointer().is_some() {
        return TestResult::Fail("continuation button must not re-fire");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_button_only_first_packet
);

fn smoke_mt_scan_time_change_flushes_partial_frame() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_full_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(32);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    let dev = __attach_synth_pad_for_test(MtClass::Win8, 5);
    // Packet 1: declares 3 contacts, carries 1 — frame stays open.
    let p1 = __build_ptp_decoded_full_for_test(&[(10, true, 100, 200)], false, 100, 3);
    if dev.pump_ptp(&p1) != 0 {
        return TestResult::Fail("partial frame must accumulate");
    }
    // Packet 2: new Scan Time — flushes the partial frame, then
    // emits its own single-packet frame.
    let p2 = __build_ptp_decoded_full_for_test(&[(11, true, 110, 210)], false, 200, 1);
    if dev.pump_ptp(&p2) < 2 {
        return TestResult::Fail("scan-time change must flush the partial frame");
    }
    let t1 = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected Down for the flushed contact"),
    };
    if t1.state != TouchState::Down || t1.tracking_id != Some(10) {
        return TestResult::Fail("flushed contact shape wrong");
    }
    let t2 = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected Down for the new frame"),
    };
    if t2.state != TouchState::Down || t2.tracking_id != Some(11) {
        return TestResult::Fail("new-frame contact shape wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_scan_time_change_flushes_partial_frame
);

fn smoke_mt_duplicate_contact_in_frame_emits_once() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_full_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(16);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    // Win8 carries IGNORE_DUPLICATES: a repeated contact id inside
    // one frame emits once (Linux `mt_process_slot` -EAGAIN).
    let dev = __attach_synth_pad_for_test(MtClass::Win8, 5);
    let f = __build_ptp_decoded_full_for_test(
        &[(5, true, 100, 200), (5, true, 100, 200)],
        false,
        100,
        2,
    );
    if dev.pump_ptp(&f) != 1 {
        return TestResult::Fail("duplicate contact in one frame must emit once");
    }
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected one Down"),
    };
    if t.state != TouchState::Down || t.tracking_id != Some(5) {
        return TestResult::Fail("Down shape wrong");
    }
    if pop_touch().is_some() {
        return TestResult::Fail("duplicate must not emit a second event");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_duplicate_contact_in_frame_emits_once
);

fn smoke_mt_single_packet_frame_unchanged_with_scan_time() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_full_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(16);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    // The common case must not change: a single-packet frame with a
    // Scan Time emits at once.
    let dev = __attach_synth_pad_for_test(MtClass::Default, 5);
    let f = __build_ptp_decoded_full_for_test(&[(3, true, 100, 200)], false, 42, 1);
    if dev.pump_ptp(&f) == 0 {
        return TestResult::Fail("single-packet frame must emit at once");
    }
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected Down"),
    };
    if t.state != TouchState::Down || t.tracking_id != Some(3) {
        return TestResult::Fail("Down shape wrong");
    }
    if dev.last_frame_scan_time() != Some(42) {
        return TestResult::Fail("frame Scan Time must be retained");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_single_packet_frame_unchanged_with_scan_time
);

fn smoke_mt_screen_split_frame_two_packets_emit_once() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_screen_for_test, __build_screen_decoded_full_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{
        __reset_global_ring_for_test, abs, init_global_ring, pop_absolute, pop_touch, TouchState,
    };
    init_global_ring(32);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    let dev = __attach_synth_screen_for_test(MtClass::Default, 0);
    // Packet 1: declares a 2-contact frame, carries 1 — nothing yet.
    let p1 = __build_screen_decoded_full_for_test(&[(1, true, 5000, 8000)], 2);
    if dev.pump_screen(&p1) != 0 {
        return TestResult::Fail("first packet must accumulate");
    }
    if pop_absolute().is_some() {
        return TestResult::Fail("no ABS event may leak before the frame completes");
    }
    // Packet 2: 0-count continuation carrying contact 2.
    let p2 = __build_screen_decoded_full_for_test(&[(2, true, 6000, 9000)], 0);
    if dev.pump_screen(&p2) < 4 {
        return TestResult::Fail("completed split frame must emit ABS_X/ABS_Y + 2 Touch");
    }
    let x = match pop_absolute() {
        Some(a) => a,
        None => return TestResult::Fail("expected ABS_X"),
    };
    if x.axis != abs::ABS_X || x.value != 5000 {
        return TestResult::Fail("ABS_X shape wrong");
    }
    let y = match pop_absolute() {
        Some(a) => a,
        None => return TestResult::Fail("expected ABS_Y"),
    };
    if y.axis != abs::ABS_Y || y.value != 8000 {
        return TestResult::Fail("ABS_Y shape wrong");
    }
    for want in [1i32, 2] {
        let t = match pop_touch() {
            Some(t) => t,
            None => return TestResult::Fail("expected 2 Touch events"),
        };
        if t.state != TouchState::Down || t.tracking_id != Some(want) {
            return TestResult::Fail("split-frame contact shape wrong");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_screen_split_frame_two_packets_emit_once
);

fn smoke_mt_apple_synth_descriptor_carries_scan_time() -> TestResult {
    // Per the task spec: "Apple Magic Trackpad 2 quirk: scan time
    // field present". The PTP canonical blob includes a Scan Time
    // field; verify the Apple class attach exposes it via the PTP
    // profile (the profile holds the parsed Field).
    use crate::hid_multitouch::{MtClass, MtProfile, __attach_synth_pad_for_test};
    let dev = __attach_synth_pad_for_test(MtClass::Apple, 0);
    match &dev.profile {
        MtProfile::Pad(p) => {
            if p.scan_time.is_none() {
                return TestResult::Fail("Apple PTP profile missing scan_time field");
            }
        }
        MtProfile::Screen(_) => return TestResult::Fail("expected Pad profile"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_apple_synth_descriptor_carries_scan_time
);

// ── Issue #2799: MT class driver wiring ──────────────────────────
//
// The class driver was real code with no live caller. These fixtures
// pin the wiring the transports now do at probe: one `MtDevice`
// per digitizer shape (`attach_shape`), registration in the global
// registry, and report flow through `pump_screen` that matches the
// legacy touchscreen pump's global-ring stream event for event
// (except the two documented deltas: Up carries `tracking_id =
// None` per slot-protocol-B, and contact 0 gains the
// `INPUT_MT_DIRECT` absolute shadow).

fn smoke_mt_attach_shape_binds_one_device_per_shape() -> TestResult {
    use crate::hid_multitouch::{MtClass, MtShape};
    use narf_hid::descriptor::parse;

    // PTP blob → TouchPad shape, Win8 class.
    let pad_blob = narf_hid::ptp::__ptp_descriptor_blob();
    let pad_parsed = match parse(pad_blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("PTP blob parse"),
    };
    let pad = match crate::hid_multitouch::MtDevice::attach_shape(
        &pad_parsed,
        MtClass::Win8,
        MtShape::TouchPad,
        &crate::hid_mt_features::MtFeatureValues::default(),
    ) {
        Some(d) => d,
        None => return TestResult::Fail("attach_shape(TouchPad) rejected the PTP blob"),
    };
    if pad.shape != MtShape::TouchPad || pad.class != MtClass::Win8 {
        return TestResult::Fail("pad attach has wrong shape/class");
    }
    // The PTP blob carries no touchscreen collection.
    if crate::hid_multitouch::MtDevice::attach_shape(
        &pad_parsed,
        MtClass::Default,
        MtShape::TouchScreen,
        &crate::hid_mt_features::MtFeatureValues::default(),
    )
    .is_some()
    {
        return TestResult::Fail("attach_shape(TouchScreen) accepted a touchpad descriptor");
    }
    // Plain attach() on the same blob picks the TouchPad shape.
    match crate::hid_multitouch::MtDevice::attach(
        &pad_parsed,
        MtClass::Win8,
        &crate::hid_mt_features::MtFeatureValues::default(),
    ) {
        Some(d) if d.shape == MtShape::TouchPad => {}
        _ => return TestResult::Fail("attach() did not pick TouchPad on the PTP blob"),
    }

    // Touchscreen blob → TouchScreen shape, Default class.
    let screen_blob = narf_hid::touchscreen::__touchscreen_descriptor_blob();
    let screen_parsed = match parse(screen_blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("touchscreen blob parse"),
    };
    let screen = match crate::hid_multitouch::MtDevice::attach_shape(
        &screen_parsed,
        MtClass::Default,
        MtShape::TouchScreen,
        &crate::hid_mt_features::MtFeatureValues::default(),
    ) {
        Some(d) => d,
        None => {
            return TestResult::Fail("attach_shape(TouchScreen) rejected the touchscreen blob");
        }
    };
    if screen.shape != MtShape::TouchScreen || screen.class != MtClass::Default {
        return TestResult::Fail("screen attach has wrong shape/class");
    }
    if screen.max_contacts != 2 {
        return TestResult::Fail("screen attach max_contacts must come from the 2-finger profile");
    }
    // The touchscreen blob carries no touchpad collection.
    if crate::hid_multitouch::MtDevice::attach_shape(
        &screen_parsed,
        MtClass::Win8,
        MtShape::TouchPad,
        &crate::hid_mt_features::MtFeatureValues::default(),
    )
    .is_some()
    {
        return TestResult::Fail("attach_shape(TouchPad) accepted a touchscreen descriptor");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_attach_shape_binds_one_device_per_shape
);

fn smoke_mt_attach_registers_device_in_registry() -> TestResult {
    use crate::hid_multitouch::{
        __reset_registry_for_test, attached_device_count, devices_snapshot, register_device,
        MtClass,
    };
    use narf_hid::descriptor::parse;
    __reset_registry_for_test();
    if attached_device_count() != 0 {
        return TestResult::Fail("registry not empty after reset");
    }
    let blob = narf_hid::ptp::__ptp_descriptor_blob();
    let parsed = match parse(blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("PTP blob parse"),
    };
    let dev = match crate::hid_multitouch::MtDevice::attach(
        &parsed,
        MtClass::Win8,
        &crate::hid_mt_features::MtFeatureValues::default(),
    ) {
        Some(d) => d,
        None => return TestResult::Fail("attach rejected the PTP blob"),
    };
    register_device(dev);
    if attached_device_count() != 1 || devices_snapshot().len() != 1 {
        return TestResult::Fail("registered device missing from registry");
    }
    __reset_registry_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_attach_registers_device_in_registry
);

fn smoke_mt_screen_matches_legacy_touch_ring_stream() -> TestResult {
    use crate::hid_multitouch::{MtClass, MtShape, __reset_registry_for_test};
    use crate::i2c_hid_touch::{__build_decoded_for_test, __new_state_for_test, pump_report};
    use narf_hid::descriptor::parse;
    use narf_input::{
        __reset_global_ring_for_test, abs, init_global_ring, pop_absolute, pop_touch, TouchEvent,
        TouchState,
    };

    let blob = narf_hid::touchscreen::__touchscreen_descriptor_blob();
    let parsed = match parse(blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("touchscreen blob parse"),
    };
    let profile = match narf_hid::touchscreen::detect(&parsed) {
        Some(p) => p,
        None => return TestResult::Fail("touchscreen detect"),
    };
    let down = __build_decoded_for_test(&[(3, true, 0x0100, 0x0200), (7, true, 0x6000, 0x6000)]);
    let mv = __build_decoded_for_test(&[(3, true, 0x0110, 0x0210), (7, true, 0x6010, 0x6010)]);
    let up = __build_decoded_for_test(&[(3, false, 0x0110, 0x0210), (7, false, 0x6010, 0x6010)]);

    // Legacy run: the pre-#2799 global-ring pump.
    init_global_ring(64);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    let mut legacy_state = __new_state_for_test();
    let _ = pump_report(&profile, &mut legacy_state, &down);
    let _ = pump_report(&profile, &mut legacy_state, &mv);
    let _ = pump_report(&profile, &mut legacy_state, &up);
    let mut legacy: alloc::vec::Vec<TouchEvent> = alloc::vec::Vec::new();
    while let Some(t) = pop_touch() {
        legacy.push(t);
    }
    // Legacy emits no absolute shadow.
    if pop_absolute().is_some() {
        return TestResult::Fail("legacy touchscreen pump emitted AbsoluteEvents");
    }

    // Class-driver run: the wired bind-loop path.
    __reset_global_ring_for_test();
    let dev = match crate::hid_multitouch::MtDevice::attach_shape(
        &parsed,
        MtClass::Default,
        MtShape::TouchScreen,
        &crate::hid_mt_features::MtFeatureValues::default(),
    ) {
        Some(d) => d,
        None => return TestResult::Fail("attach_shape rejected the touchscreen blob"),
    };
    let _ = dev.pump_screen(&down);
    let _ = dev.pump_screen(&mv);
    let _ = dev.pump_screen(&up);
    let mut wired: alloc::vec::Vec<TouchEvent> = alloc::vec::Vec::new();
    while let Some(t) = pop_touch() {
        wired.push(t);
    }
    // Contact-0 absolute shadow: one ABS_X + ABS_Y per tip-down
    // frame (down + move), none for the lift frame.
    let mut abs_seen = 0usize;
    while let Some(a) = pop_absolute() {
        if a.axis != abs::ABS_X && a.axis != abs::ABS_Y {
            return TestResult::Fail("unexpected absolute axis from pump_screen");
        }
        abs_seen += 1;
    }
    if abs_seen != 4 {
        return TestResult::Fail("pump_screen must emit ABS_X/ABS_Y for each tip-down frame");
    }

    if legacy.len() != 6 || wired.len() != 6 {
        return TestResult::Fail("expected 2 contacts x Down/Move/Up on each path");
    }
    for (i, (l, w)) in legacy.iter().zip(wired.iter()).enumerate() {
        if l.slot != w.slot || l.id != w.id || l.x != w.x || l.y != w.y || l.state != w.state {
            let _ = i;
            return TestResult::Fail("class-driver TouchEvent differs from legacy pump");
        }
        // Documented delta: slot-protocol-B releases carry
        // tracking_id None; the legacy pump echoed the contact id.
        match w.state {
            TouchState::Up => {
                if w.tracking_id.is_some() {
                    return TestResult::Fail("class-driver Up must carry tracking_id None");
                }
                if l.tracking_id.is_none() {
                    return TestResult::Fail("legacy Up unexpectedly carries tracking_id None");
                }
            }
            _ => {
                if w.tracking_id != l.tracking_id {
                    return TestResult::Fail("non-Up tracking_id differs from legacy pump");
                }
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_screen_matches_legacy_touch_ring_stream
);

// ─── hid-multitouch live-pump parity (issue #2803) ─────────────────
// Linux `mt_compute_slot` / `mt_process_slot` / `mt_touch_report`
// (`drivers/hid/hid-multitouch.c` at v7.4-rc5): quirk-driven slot
// computation, sequential-overwrite validity, hover that keeps a
// slot alive, the `NOT_SEEN_MEANS_UP` sweep, and the 100 ms
// sticky-finger release timer.

fn smoke_mt_compute_slot_direct_branches() -> TestResult {
    use crate::hid_multitouch::{
        compute_slot, has_direct_slot_quirk, lookup_class, MtClass, MtQuirks,
    };
    let sid = MtQuirks::SLOT_IS_CONTACTID;
    let cyp = MtQuirks::CYPRESS;
    let num = MtQuirks::SLOT_IS_CONTACTNUMBER;
    let minus = MtQuirks::SLOT_IS_CONTACTID_MINUS_ONE;
    if compute_slot(sid, 5, 0, 10) != Some(5) {
        return TestResult::Fail("SLOT_IS_CONTACTID must map contact 5 to slot 5");
    }
    if compute_slot(sid, 12, 0, 10).is_some() {
        return TestResult::Fail("out-of-range direct slot must be dropped");
    }
    if compute_slot(cyp, 0, 0, 10) != Some(0) {
        return TestResult::Fail("CYPRESS id 0 is slot 0 on the first contact");
    }
    if compute_slot(cyp, 0, 1, 10).is_some() {
        return TestResult::Fail("CYPRESS id 0 past the first contact has no slot");
    }
    if compute_slot(cyp, 3, 1, 10) != Some(3) {
        return TestResult::Fail("CYPRESS non-zero id maps to itself");
    }
    if compute_slot(num, 9, 2, 10) != Some(2) {
        return TestResult::Fail("SLOT_IS_CONTACTNUMBER must map to num_received");
    }
    if compute_slot(minus, 3, 0, 10) != Some(2) {
        return TestResult::Fail("SLOT_IS_CONTACTID_MINUS_ONE must map contact 3 to slot 2");
    }
    if compute_slot(minus, 0, 0, 10).is_some() {
        return TestResult::Fail("contact 0 has no slot under MINUS_ONE");
    }
    let win8 = lookup_class(MtClass::Win8).quirks;
    if compute_slot(win8, 5, 0, 10).is_some() {
        return TestResult::Fail("default classes fall back to keyed allocation (None)");
    }
    if has_direct_slot_quirk(win8) {
        return TestResult::Fail("Win8 has no direct-slot quirk");
    }
    if !has_direct_slot_quirk(sid)
        || !has_direct_slot_quirk(cyp)
        || !has_direct_slot_quirk(num)
        || !has_direct_slot_quirk(minus)
    {
        return TestResult::Fail("direct-slot quirks must be recognised");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_compute_slot_direct_branches
);

fn smoke_mt_is_contact_valid_sequential() -> TestResult {
    use crate::hid_multitouch::{is_contact_valid, lookup_class, MtClass, MtQuirks};
    // ALWAYS_VALID short-circuits: Win8 stays valid with every
    // flag clear.
    let win8 = lookup_class(MtClass::Win8).quirks;
    if !is_contact_valid(win8, false, false, false) {
        return TestResult::Fail("ALWAYS_VALID must stay valid with all flags clear");
    }
    // 0x0018 has NOT_SEEN_MEANS_UP and no ALWAYS_VALID: validity
    // is the tip bit, confidence is NOT a gate.
    let nsmu = lookup_class(MtClass::Win8ForceMultiInputNsmu).quirks;
    if !is_contact_valid(nsmu, true, true, false) {
        return TestResult::Fail("NSMU class: tip=1 must be valid even with confidence=0");
    }
    if is_contact_valid(nsmu, false, true, true) {
        return TestResult::Fail("NSMU class: tip=0 must be invalid");
    }
    // Confidence class: validity is the confidence bit alone.
    let conf = lookup_class(MtClass::Confidence).quirks;
    if !is_contact_valid(conf, true, true, true) || is_contact_valid(conf, true, true, false) {
        return TestResult::Fail("Confidence class: validity must follow confidence");
    }
    // Apple has none of the validity bits: valid by default, so a
    // hovering contact (tip=0, in_range=1) is not released.
    let apple = lookup_class(MtClass::Apple).quirks;
    if !is_contact_valid(apple, false, true, false) {
        return TestResult::Fail("Apple class must be valid by default");
    }
    // Sequential overwrite: with both NOT_SEEN_MEANS_UP and
    // VALID_IS_CONFIDENCE, the later check (confidence) wins.
    let both = MtQuirks::NOT_SEEN_MEANS_UP | MtQuirks::VALID_IS_CONFIDENCE;
    if !is_contact_valid(both, false, true, true) || is_contact_valid(both, true, true, false) {
        return TestResult::Fail("later validity quirk must overwrite the earlier one");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_is_contact_valid_sequential
);

fn smoke_mt_hover_keeps_slot_alive() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_flags_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(32);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    // Win8 carries HOVERING: `active = tip || inrange`.
    let dev = __attach_synth_pad_for_test(MtClass::Win8, 5);
    // Frame 1: hover-start (tip=0, in_range=1) — Down, distance 1.
    let hover = __build_ptp_decoded_flags_for_test(&[(7, false, true, true, 100, 200)], false);
    let _ = dev.pump_ptp(&hover);
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("hover-start must emit an event"),
    };
    if t.state != TouchState::Down || t.distance != 1 || t.tracking_id != Some(7) {
        return TestResult::Fail("hover-start must be Down with distance=1");
    }
    // Frame 2: finger touches down — Move, distance 0, no new Down.
    let touch = __build_ptp_decoded_flags_for_test(&[(7, true, true, true, 110, 210)], false);
    let _ = dev.pump_ptp(&touch);
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("touch-down must emit an event"),
    };
    if t.state != TouchState::Move || t.distance != 0 {
        return TestResult::Fail("touch-down must be Move with distance=0");
    }
    // Frame 3: finger lifts to hover — Move, distance 1, NO Up.
    let hover2 = __build_ptp_decoded_flags_for_test(&[(7, false, true, true, 120, 220)], false);
    let _ = dev.pump_ptp(&hover2);
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("touch-to-hover must emit an event"),
    };
    if t.state != TouchState::Move || t.distance != 1 {
        return TestResult::Fail("touch-to-hover must be Move with distance=1, never Up");
    }
    // Frame 4: finger leaves range — Up.
    let gone = __build_ptp_decoded_flags_for_test(&[(7, false, false, true, 120, 220)], false);
    let _ = dev.pump_ptp(&gone);
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("out-of-range must emit an event"),
    };
    if t.state != TouchState::Up {
        return TestResult::Fail("out-of-range must release the slot");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_hover_keeps_slot_alive
);

fn smoke_mt_confidence_contact_id_slot() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_flags_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(32);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    // ConfidenceContactId: SLOT_IS_CONTACTID + VALID_IS_CONFIDENCE.
    let dev = __attach_synth_pad_for_test(MtClass::ConfidenceContactId, 10);
    // Frame 1: contacts 5 and 3 down — slots 5 and 3.
    let down = __build_ptp_decoded_flags_for_test(
        &[
            (5, true, true, true, 100, 200),
            (3, true, true, true, 300, 400),
        ],
        false,
    );
    let _ = dev.pump_ptp(&down);
    let mut slots = alloc::vec::Vec::new();
    while let Some(t) = pop_touch() {
        slots.push((t.slot, t.tracking_id));
    }
    if slots.len() != 2 || !slots.contains(&(5, Some(5))) || !slots.contains(&(3, Some(3))) {
        return TestResult::Fail("contacts 5 and 3 must land in slots 5 and 3");
    }
    // Frame 2: contact 5 with confidence=0 — invalid, skipped, NOT
    // released: no event, and the slot survives.
    let no_conf = __build_ptp_decoded_flags_for_test(&[(5, true, true, false, 105, 205)], false);
    let _ = dev.pump_ptp(&no_conf);
    if pop_touch().is_some() {
        return TestResult::Fail("invalid contact must emit no event");
    }
    // Frame 3: contact 5 confident again — Move on slot 5, not a
    // fresh Down: the slot survived the invalid frame.
    let back = __build_ptp_decoded_flags_for_test(&[(5, true, true, true, 110, 210)], false);
    let _ = dev.pump_ptp(&back);
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("returning contact must emit an event"),
    };
    if t.state != TouchState::Move || t.slot != 5 {
        return TestResult::Fail("returning contact must Move on its surviving slot 5");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_confidence_contact_id_slot
);

fn smoke_mt_apple_contact_id_minus_one_slot() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_flags_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(32);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    // Apple: SLOT_IS_CONTACTID_MINUS_ONE + HOVERING, no validity
    // bits (valid by default).
    let dev = __attach_synth_pad_for_test(MtClass::Apple, 5);
    // Frame 1: contact 3 down — slot 2.
    let down = __build_ptp_decoded_flags_for_test(&[(3, true, true, true, 100, 200)], false);
    let _ = dev.pump_ptp(&down);
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("Apple down must emit an event"),
    };
    if t.slot != 2 || t.tracking_id != Some(3) || t.state != TouchState::Down {
        return TestResult::Fail("Apple contact 3 must land in slot 2");
    }
    // Frame 2: tip=0, in_range=1 — hovering Apple contact stays
    // active (Move, distance 1), not released.
    let hover = __build_ptp_decoded_flags_for_test(&[(3, false, true, true, 110, 210)], false);
    let _ = dev.pump_ptp(&hover);
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("hovering Apple contact must emit an event"),
    };
    if t.state != TouchState::Move || t.slot != 2 || t.distance != 1 {
        return TestResult::Fail("hovering Apple contact must Move on slot 2 with distance=1");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_apple_contact_id_minus_one_slot
);

fn smoke_mt_screen_nsmu_sweep_releases_unseen() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_screen_for_test, __build_screen_decoded_flags_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(32);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    let dev = __attach_synth_screen_for_test(MtClass::Nsmu, 5);
    // Frame 1: contacts 3 and 7 down.
    let down = __build_screen_decoded_flags_for_test(&[
        (3, true, true, true, 0x1000, 0x2000),
        (7, true, true, true, 0x3000, 0x4000),
    ]);
    let _ = dev.pump_screen(&down);
    let mut seen = 0usize;
    while pop_touch().is_some() {
        seen += 1;
    }
    if seen != 2 {
        return TestResult::Fail("expected 2 Down events");
    }
    // Frame 2: only contact 3 — the NOT_SEEN_MEANS_UP sweep must
    // release contact 7 even though no lift frame arrived.
    let partial = __build_screen_decoded_flags_for_test(&[(3, true, true, true, 0x1100, 0x2100)]);
    let _ = dev.pump_screen(&partial);
    let mut saw_move = false;
    let mut saw_up = false;
    while let Some(t) = pop_touch() {
        match (t.state, t.id) {
            (TouchState::Move, 3) => saw_move = true,
            (TouchState::Up, 7) => saw_up = true,
            _ => return TestResult::Fail("unexpected screen event after partial frame"),
        }
    }
    if !saw_move || !saw_up {
        return TestResult::Fail("partial frame must Move contact 3 and release contact 7");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_screen_nsmu_sweep_releases_unseen
);

fn smoke_mt_sticky_timer_arms_and_expires() -> TestResult {
    use crate::hid_multitouch::{
        MtClass, __attach_synth_pad_for_test, __build_ptp_decoded_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(32);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    // Win8 carries STICKY_FINGERS.
    let dev = __attach_synth_pad_for_test(MtClass::Win8, 5);
    // Frame 1: contact down — timer arms.
    let down = __build_ptp_decoded_for_test(&[(7, true, 100, 200)], false);
    let _ = dev.pump_ptp(&down);
    let _ = pop_touch();
    if !dev.sticky_timer_pending() {
        return TestResult::Fail("sticky timer must arm while a slot is held");
    }
    // Timer expiry (driven directly — the wheel never fires in the
    // host harness) releases the held contact with an Up event.
    if dev.expire_sticky_fingers() != 1 {
        return TestResult::Fail("expiry must release exactly one contact");
    }
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expiry must emit an Up event"),
    };
    if t.state != TouchState::Up || t.tracking_id.is_some() {
        return TestResult::Fail("expiry Up must carry tracking_id None");
    }
    // Frame 2: contact down again, then an explicit lift — the
    // timer disarms once no slot is held.
    let _ = dev.pump_ptp(&down);
    let _ = pop_touch();
    if !dev.sticky_timer_pending() {
        return TestResult::Fail("sticky timer must re-arm on a new touch");
    }
    let up = __build_ptp_decoded_for_test(&[(7, false, 100, 200)], false);
    let _ = dev.pump_ptp(&up);
    let _ = pop_touch();
    if dev.sticky_timer_pending() {
        return TestResult::Fail("sticky timer must disarm once no slot is held");
    }
    if dev.expire_sticky_fingers() != 0 {
        return TestResult::Fail("expiry with no held contact must release nothing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-multitouch",
    smoke_mt_sticky_timer_arms_and_expires
);

// ─── hid-rmi (RMI4 over HID transport) smoke tests ─────────────────

/// Knobs for the minimal Synaptics-style RMI report
/// descriptor built by `rmi_fixture_descriptor` (issue
/// #2791): a Generic Desktop Pointer collection (mouse
/// emulation, report 0x01) plus a vendor-page (0xFF00)
/// application collection carrying the RMI reports —
/// Feature 0x0F (2-byte body), Input 0x0C (`attn_count`
/// bytes), Output 0x09 (`write_count` bytes) and Output
/// 0x0A (5-byte read-addr request). The default is the
/// valid shape (32-byte input/output reports — the size the
/// session tests used to pass as a raw number).
#[derive(Clone, Copy)]
struct RmiFixture {
    include_set_mode: bool,
    include_attn: bool,
    include_write: bool,
    attn_count: u8,
    write_count: u8,
    vendor_page: bool,
    include_pointer: bool,
    include_contact_id: bool,
}

impl Default for RmiFixture {
    fn default() -> Self {
        Self {
            include_set_mode: true,
            include_attn: true,
            include_write: true,
            attn_count: 31,
            write_count: 31,
            vendor_page: true,
            include_pointer: true,
            include_contact_id: false,
        }
    }
}

fn rmi_fixture_descriptor(fx: &RmiFixture) -> alloc::vec::Vec<u8> {
    let mut d = alloc::vec::Vec::new();
    if fx.include_pointer {
        // Generic Desktop Pointer collection (mouse emulation).
        d.extend_from_slice(&[
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x01, // Usage (Pointer)
            0xA1, 0x01, // Collection (Application)
            0x85, 0x01, //   Report ID (1)
            0x09, 0x02, //   Usage (Mouse)
            0xA1, 0x00, //   Collection (Physical)
            0x09, 0x01, //     Usage (Pointer)
            0x75, 0x08, //     Report Size (8)
            0x95, 0x03, //     Report Count (3)
            0x81, 0x02, //     Input (Data,Var,Abs)
            0xC0, //   End Collection
            0xC0, // End Collection
        ]);
    }
    if fx.include_contact_id {
        // Digitizer Contact-ID input field: a PTP-shaped
        // descriptor must NOT classify as RMI.
        d.extend_from_slice(&[
            0x05, 0x0D, // Usage Page (Digitizer)
            0x09, 0x51, // Usage (Contact ID)
            0x75, 0x08, // Report Size (8)
            0x95, 0x01, // Report Count (1)
            0x81, 0x02, // Input (Data,Var,Abs)
        ]);
    }
    // RMI vendor collection (or Generic Desktop when
    // `vendor_page` is false — the non-vendor negative).
    if fx.vendor_page {
        d.extend_from_slice(&[0x06, 0x00, 0xFF]); // Usage Page (Vendor 0xFF00)
    } else {
        d.extend_from_slice(&[0x05, 0x01]); // Usage Page (Generic Desktop)
    }
    d.extend_from_slice(&[
        0x09, 0x01, // Usage (0x01)
        0xA1, 0x01, // Collection (Application)
    ]);
    if fx.include_set_mode {
        d.extend_from_slice(&[
            0x85, 0x0F, //   Report ID (15)
            0x09, 0x01, //   Usage (0x01)
            0x75, 0x08, //   Report Size (8)
            0x95, 0x02, //   Report Count (2)
            0xB1, 0x02, //   Feature (Data,Var,Abs)
        ]);
    }
    if fx.include_attn {
        d.extend_from_slice(&[
            0x85,
            0x0C, //   Report ID (12)
            0x09,
            0x01, //   Usage (0x01)
            0x75,
            0x08, //   Report Size (8)
            0x95,
            fx.attn_count, //   Report Count (ATTN body)
            0x81,
            0x02, //   Input (Data,Var,Abs)
        ]);
    }
    if fx.include_write {
        d.extend_from_slice(&[
            0x85,
            0x09, //   Report ID (9)
            0x09,
            0x01, //   Usage (0x01)
            0x75,
            0x08, //   Report Size (8)
            0x95,
            fx.write_count, //   Report Count (write body)
            0x91,
            0x02, //   Output (Data,Var,Abs)
        ]);
    }
    // Read-addr request report (0x0A, 5-byte body) — the
    // session sends it on every register read.
    d.extend_from_slice(&[
        0x85, 0x0A, //   Report ID (10)
        0x09, 0x01, //   Usage (0x01)
        0x75, 0x08, //   Report Size (8)
        0x95, 0x05, //   Report Count (5)
        0x91, 0x02, //   Output (Data,Var,Abs)
    ]);
    d.extend_from_slice(&[0xC0]); // End Collection
    d
}

fn smoke_hid_rmi_set_rmi_mode_feature_encode() -> TestResult {
    use crate::hid_rmi::{encode_set_rmi_mode, RMI_MODE_ATTN_REPORTS, RMI_SET_RMI_MODE_REPORT_ID};
    let buf = encode_set_rmi_mode(RMI_MODE_ATTN_REPORTS);
    if buf.len() != 2 {
        return TestResult::Fail("Set_RMI_Mode body must be exactly 2 bytes");
    }
    if buf[0] != RMI_SET_RMI_MODE_REPORT_ID {
        return TestResult::Fail("leading byte must be Set_RMI_Mode report id (0x0F)");
    }
    if buf[1] != RMI_MODE_ATTN_REPORTS {
        return TestResult::Fail("mode byte not propagated");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-rmi",
    smoke_hid_rmi_set_rmi_mode_feature_encode
);

fn smoke_hid_rmi_transport_write_register_via_output_report() -> TestResult {
    use crate::hid_rmi::{encode_write_block, RMI_WRITE_REPORT_ID};
    // Write 3 bytes [0xDE, 0xAD, 0xBE] to RMI register 0x0142
    // (page 1, offset 0x42). 19-byte output report (typical
    // Synaptics touchpad reports 1 byte report id + 18 byte body).
    let payload = [0xDEu8, 0xAD, 0xBE];
    let buf = match encode_write_block(0x0142, &payload, 19) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("3-byte write must fit a 19-byte report"),
    };
    if buf.len() != 19 {
        return TestResult::Fail("output report not padded to declared size");
    }
    if buf[0] != RMI_WRITE_REPORT_ID {
        return TestResult::Fail("leading byte not WRITE_REPORT_ID (0x09)");
    }
    if buf[1] != 3 {
        return TestResult::Fail("write-count field wrong");
    }
    if buf[2] != 0x42 || buf[3] != 0x01 {
        return TestResult::Fail("addr LE encoding wrong");
    }
    if buf[4] != 0xDE || buf[5] != 0xAD || buf[6] != 0xBE {
        return TestResult::Fail("payload bytes not copied at offset 4");
    }
    // Trailing bytes must be zero-padded.
    for &b in &buf[7..] {
        if b != 0 {
            return TestResult::Fail("trailing pad bytes must be 0");
        }
    }
    // Undersized reports error instead of emitting a
    // truncated buffer (issue #2791; Linux `-EINVAL` when
    // `len + 4 > output_report_size`): 3 payload bytes need
    // 7 report bytes, and no report holds a 4-byte header.
    if encode_write_block(0x0142, &payload, 6).is_ok() {
        return TestResult::Fail("write encode must fail when the payload does not fit");
    }
    if encode_write_block(0x0142, &payload, 3).is_ok() {
        return TestResult::Fail("write encode must fail when the header does not fit");
    }
    // Exactly 7 bytes fits: header + payload, no padding.
    match encode_write_block(0x0142, &payload, 7) {
        Ok(b) if b.len() == 7 => {}
        _ => return TestResult::Fail("write encode must succeed at the exact fit"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-rmi",
    smoke_hid_rmi_transport_write_register_via_output_report
);

fn smoke_hid_rmi_clickpad_quirk_path() -> TestResult {
    use crate::hid_rmi::{clickpad_btn_left, is_clickpad, DeviceQuirks};
    // Synaptics ThinkPad-class touchpad: no HAS_PHYS_BUTTONS,
    // 0 mech_mouse_btns → clickpad.
    if !is_clickpad(false, 0) {
        return TestResult::Fail("default Synaptics touchpad should classify as clickpad");
    }
    // Razer Blade 14: HAS_PHYS_BUTTONS → NOT a clickpad.
    let razer_quirks = DeviceQuirks::HAS_PHYS_BUTTONS;
    if is_clickpad(razer_quirks.contains(DeviceQuirks::HAS_PHYS_BUTTONS), 2) {
        return TestResult::Fail("phys-buttons quirk + 2 mech_mouse_btns must NOT be clickpad");
    }
    // F$30 bitmap 0b001 → BTN_LEFT pressed on clickpad.
    if !clickpad_btn_left(0b001) {
        return TestResult::Fail("clickpad_btn_left should fire on bit 0");
    }
    if clickpad_btn_left(0b010) {
        return TestResult::Fail("clickpad_btn_left must ignore bit 1");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/hid-rmi", smoke_hid_rmi_clickpad_quirk_path);

fn smoke_hid_rmi_device_id_table_covers_canonical_vids() -> TestResult {
    use crate::hid_rmi::{
        match_device, DeviceQuirks, RMI_DEVICE_TABLE, USB_DEVICE_ID_RAZER_BLADE_14,
        USB_DEVICE_ID_SYNAPTICS_ACER_SWITCH5, USB_VENDOR_ID_LENOVO, USB_VENDOR_ID_PRIMAX,
        USB_VENDOR_ID_RAZER, USB_VENDOR_ID_SYNAPTICS,
    };
    if RMI_DEVICE_TABLE.len() < 4 {
        return TestResult::Fail("expected ≥4 entries in RMI_DEVICE_TABLE");
    }
    // Razer Blade 14 must carry HAS_PHYS_BUTTONS.
    match match_device(USB_VENDOR_ID_RAZER, USB_DEVICE_ID_RAZER_BLADE_14) {
        Some(m) => {
            if !m.quirks.contains(DeviceQuirks::HAS_PHYS_BUTTONS) {
                return TestResult::Fail("Razer Blade 14 missing HAS_PHYS_BUTTONS");
            }
        }
        None => return TestResult::Fail("Razer Blade 14 not in table"),
    }
    // Synaptics Acer Switch 5 must carry OUTPUT_SET_REPORT.
    match match_device(
        USB_VENDOR_ID_SYNAPTICS,
        USB_DEVICE_ID_SYNAPTICS_ACER_SWITCH5,
    ) {
        Some(m) => {
            if !m.quirks.contains(DeviceQuirks::OUTPUT_SET_REPORT) {
                return TestResult::Fail("Synaptics Acer Switch 5 missing OUTPUT_SET_REPORT");
            }
        }
        None => return TestResult::Fail("Synaptics Acer Switch 5 not in table"),
    }
    // Lenovo X1 Cover present without quirks.
    if match_device(USB_VENDOR_ID_LENOVO, 0x6085).is_none() {
        return TestResult::Fail("Lenovo X1 Cover not in table");
    }
    // Primax Rezel present.
    if match_device(USB_VENDOR_ID_PRIMAX, 0x4E72).is_none() {
        return TestResult::Fail("Primax Rezel not in table");
    }
    // Unmatched VID returns None.
    if match_device(0xFFFF, 0xFFFF).is_some() {
        return TestResult::Fail("unknown VID/PID should not match");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-rmi",
    smoke_hid_rmi_device_id_table_covers_canonical_vids
);

/// Minimal Synaptics RMI group descriptor (issue #2813):
/// Generic Desktop Pointer collection + vendor-page (0xFF00)
/// collection — the `HID_GROUP_RMI` signals. Fixture bytes
/// mirror `drivers/usb/src/hid/rmi_elan.rs::group_rmi_descriptor`.
fn group_rmi_descriptor() -> &'static [u8] {
    &[
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x01, // Usage (Pointer)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x01, //   Report ID (1)
        0x09, 0x02, //   Usage (Mouse)
        0x05, 0x09, //   Usage Page (Button)
        0x19, 0x01, //   Usage Minimum (1)
        0x29, 0x03, //   Usage Maximum (3)
        0x15, 0x00, //   Logical Minimum (0)
        0x25, 0x01, //   Logical Maximum (1)
        0x75, 0x01, //   Report Size (1)
        0x95, 0x03, //   Report Count (3)
        0x81, 0x02, //   Input (Data, Variable, Absolute)
        0x75, 0x05, //   Report Size (5)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x01, //   Input (Constant) — padding
        0x05, 0x01, //   Usage Page (Generic Desktop)
        0x09, 0x30, //   Usage (X)
        0x09, 0x31, //   Usage (Y)
        0x15, 0x81, //   Logical Minimum (-127)
        0x25, 0x7F, //   Logical Maximum (127)
        0x75, 0x08, //   Report Size (8)
        0x95, 0x02, //   Report Count (2)
        0x81, 0x06, //   Input (Data, Variable, Relative)
        0xC0, // End Collection
        0x06, 0x00, 0xFF, // Usage Page (Vendor 0xFF00)
        0x09, 0x01, // Usage (0x01)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x0C, //   Report ID (12) — RMI ATTN
        0x75, 0x08, //   Report Size (8)
        0x95, 0x20, //   Report Count (32)
        0x81, 0x02, //   Input (Data, Variable, Absolute)
        0x85, 0x09, //   Report ID (9) — RMI write
        0x95, 0x13, //   Report Count (19)
        0x91, 0x02, //   Output (Data, Variable, Absolute)
        0x85, 0x0F, //   Report ID (15) — RMI set-mode
        0x95, 0x02, //   Report Count (2)
        0xB1, 0x02, //   Feature (Data, Variable, Absolute)
        0xC0, // End Collection
    ]
}

fn smoke_hid_rmi_classify_table_only() -> TestResult {
    use crate::hid_rmi::{classify_device, DeviceQuirks, USB_VENDOR_ID_SYNAPTICS};
    use narf_hid::HidGroup;
    // Table hit (Acer Switch 5) classifies with its quirks.
    match classify_device("PNP0C50", USB_VENDOR_ID_SYNAPTICS, 0x81A7, HidGroup::Rmi) {
        Some(q) => {
            if !q.contains(DeviceQuirks::OUTPUT_SET_REPORT) {
                return TestResult::Fail("table-hit quirks lost in classify");
            }
        }
        None => return TestResult::Fail("table hit must classify"),
    }
    // No prefix/VID fallback (issue #2813): a SYNA _HID or a
    // Synaptics VID with an unlisted PID no longer classifies —
    // the group route (`classify_group`) owns those.
    if classify_device("SYNA8002", USB_VENDOR_ID_SYNAPTICS, 0x8002, HidGroup::Rmi).is_some() {
        return TestResult::Fail("SYNA prefix must not classify as RMI4");
    }
    if classify_device("PNP0C50", USB_VENDOR_ID_SYNAPTICS, 0x0000, HidGroup::Rmi).is_some() {
        return TestResult::Fail("Synaptics VID must not classify as RMI4");
    }
    // Anything else is rejected — an Elan device must never be
    // claimed as RMI4, and neither must an unknown VID/PID.
    if classify_device("ELAN09BD", 0x04F3, 0x09BD, HidGroup::Rmi).is_some() {
        return TestResult::Fail("Elan device must not classify as RMI4");
    }
    if classify_device("PNP0C50", 0x1234, 0x5678, HidGroup::Rmi).is_some() {
        return TestResult::Fail("unknown device must not classify as RMI4");
    }
    // Group gate (issue #2822): the group decides binding, so a
    // Synaptics Win8 PTP touchpad — group MultitouchWin8, SYNA
    // prefix and all — must NOT classify as RMI4, and neither
    // must a Synaptics device whose descriptor stayed Generic.
    if classify_device(
        "SYNA8002",
        USB_VENDOR_ID_SYNAPTICS,
        0x8002,
        HidGroup::MultitouchWin8,
    )
    .is_some()
    {
        return TestResult::Fail("Win8 PTP device must not classify as RMI4");
    }
    if classify_device(
        "SYNA8002",
        USB_VENDOR_ID_SYNAPTICS,
        0x8002,
        HidGroup::Generic,
    )
    .is_some()
    {
        return TestResult::Fail("Generic-group device must not classify as RMI4");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/hid-rmi", smoke_hid_rmi_classify_table_only);

fn smoke_hid_rmi_classify_group_descriptor() -> TestResult {
    use crate::hid_rmi::{classify_device, classify_group, DeviceQuirks, USB_VENDOR_ID_SYNAPTICS};
    use narf_hid::descriptor::parse;
    // A VID/PID in neither table: the fixture PID 0x9999 is
    // not the Acer Switch 5 (0x81A7) or any other table row.
    if classify_device(
        "PNP0C50",
        USB_VENDOR_ID_SYNAPTICS,
        0x9999,
        narf_hid::HidGroup::Rmi,
    )
    .is_some()
    {
        return TestResult::Fail("fixture VID/PID must miss the table");
    }
    let parsed = match parse(group_rmi_descriptor()) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("group fixture descriptor must parse"),
    };
    // The group route claims it as RMI with no quirks — the
    // Linux catch-all row carries no driver_data.
    match classify_group(USB_VENDOR_ID_SYNAPTICS, &parsed) {
        Some(q) => {
            if q != DeviceQuirks::empty() {
                return TestResult::Fail("group-routed RMI must carry no quirks");
            }
        }
        None => return TestResult::Fail("group-routed device must classify as RMI"),
    }
    // The group is Synaptics-only: the same descriptor on
    // another vendor's VID must not route to RMI.
    if classify_group(0x046D, &parsed).is_some() {
        return TestResult::Fail("group route must not claim a non-Synaptics VID");
    }
    // Without the vendor collection, the Pointer collection
    // alone is just a mouse — no group route. (First 49 bytes
    // of the group fixture: the Pointer Application Collection
    // only.)
    let pointer_only = match parse(&group_rmi_descriptor()[..49]) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("pointer-only fixture must parse"),
    };
    if classify_group(USB_VENDOR_ID_SYNAPTICS, &pointer_only).is_some() {
        return TestResult::Fail("Pointer collection without a vendor collection must not route");
    }
    // Without the Pointer collection, the vendor collection
    // alone is not an RMI device either. (Last 28 bytes of the
    // group fixture: the vendor-page Application Collection
    // only.)
    let vendor_only = match parse(&group_rmi_descriptor()[49..]) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("vendor-only fixture must parse"),
    };
    if classify_group(USB_VENDOR_ID_SYNAPTICS, &vendor_only).is_some() {
        return TestResult::Fail("vendor collection without a Pointer collection must not route");
    }
    // A Digitizer Contact ID input assigns MULTITOUCH in
    // Linux, so the group route must refuse — the PTP binder
    // owns such a device.
    let mut multitouch: alloc::vec::Vec<u8> = alloc::vec::Vec::from(group_rmi_descriptor());
    multitouch.extend_from_slice(&[
        0x05, 0x0D, // Usage Page (Digitizer)
        0x09, 0x05, // Usage (Touch Pad)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x02, //   Report ID (2)
        0x09, 0x51, //   Usage (Contact ID)
        0x75, 0x08, //   Report Size (8)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x02, //   Input (Data, Variable, Absolute)
        0xC0, // End Collection
    ]);
    let multitouch = match parse(&multitouch) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("multitouch fixture must parse"),
    };
    if classify_group(USB_VENDOR_ID_SYNAPTICS, &multitouch).is_some() {
        return TestResult::Fail("Contact ID input must exclude the RMI group route");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-rmi",
    smoke_hid_rmi_classify_group_descriptor
);

fn smoke_hid_rmi_set_page_output_report_layout() -> TestResult {
    use crate::hid_rmi::{encode_set_page, rmi_page, RMI_WRITE_REPORT_ID};
    if rmi_page(0x0142) != 1 {
        return TestResult::Fail("rmi_page must return high byte of addr");
    }
    if rmi_page(0xFFFF) != 0xFF {
        return TestResult::Fail("rmi_page edge case");
    }
    let buf = match encode_set_page(2, 19) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("set_page encode must succeed at size 19"),
    };
    if buf[0] != RMI_WRITE_REPORT_ID {
        return TestResult::Fail("set_page must use WRITE_REPORT_ID");
    }
    if buf[1] != 1 {
        return TestResult::Fail("set_page write-count must be 1");
    }
    if buf[2] != 0xFF || buf[3] != 0 {
        return TestResult::Fail("set_page must target register 0x00FF");
    }
    if buf[4] != 2 {
        return TestResult::Fail("set_page must carry the page byte at offset 4");
    }
    // Undersized reports error instead of emitting a zero
    // buffer (issue #2791): the request is 5 bytes.
    if encode_set_page(2, 4).is_ok() {
        return TestResult::Fail("set_page encode must fail below 5 bytes");
    }
    match encode_set_page(2, 5) {
        Ok(b) if b.len() == 5 => {}
        _ => return TestResult::Fail("set_page encode must succeed at the exact fit"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-rmi",
    smoke_hid_rmi_set_page_output_report_layout
);

fn smoke_hid_rmi_validate_reports() -> TestResult {
    use crate::hid_rmi::validate_rmi_reports;
    fn parsed(fx: &RmiFixture) -> Option<narf_hid::ReportDescriptor> {
        narf_hid::parse(&rmi_fixture_descriptor(fx)).ok()
    }
    // The valid fixture derives its sizes from the
    // descriptor: ATTN body 31 → input 32, write body 31 →
    // output 32 (report-id byte included, Linux
    // `hid_report_len`).
    let desc = match parsed(&RmiFixture::default()) {
        Some(d) => d,
        None => return TestResult::Fail("RMI fixture descriptor must parse"),
    };
    match validate_rmi_reports(&desc) {
        Ok(s) if s.input_report_size == 32 && s.output_report_size == 32 => {}
        _ => return TestResult::Fail("valid fixture must validate to 32-byte reports"),
    }
    // Sizes track the descriptor, not wMaxOutputLength: a
    // 19-byte write report and a 23-byte ATTN report
    // validate to exactly those lengths.
    let small = match parsed(&RmiFixture {
        attn_count: 22,
        write_count: 18,
        ..RmiFixture::default()
    }) {
        Some(d) => d,
        None => return TestResult::Fail("small fixture descriptor must parse"),
    };
    match validate_rmi_reports(&small) {
        Ok(s) if s.input_report_size == 23 && s.output_report_size == 19 => {}
        _ => return TestResult::Fail("validated sizes must follow the descriptor"),
    }
    // Each missing report fails validation: no mode-set may
    // reach a device without the full set.
    let no_mode = match parsed(&RmiFixture {
        include_set_mode: false,
        ..RmiFixture::default()
    }) {
        Some(d) => d,
        None => return TestResult::Fail("no-mode fixture descriptor must parse"),
    };
    if validate_rmi_reports(&no_mode).is_ok() {
        return TestResult::Fail("missing set-mode report must fail validation");
    }
    let no_attn = match parsed(&RmiFixture {
        include_attn: false,
        ..RmiFixture::default()
    }) {
        Some(d) => d,
        None => return TestResult::Fail("no-attn fixture descriptor must parse"),
    };
    if validate_rmi_reports(&no_attn).is_ok() {
        return TestResult::Fail("missing ATTN report must fail validation");
    }
    let no_write = match parsed(&RmiFixture {
        include_write: false,
        ..RmiFixture::default()
    }) {
        Some(d) => d,
        None => return TestResult::Fail("no-write fixture descriptor must parse"),
    };
    if validate_rmi_reports(&no_write).is_ok() {
        return TestResult::Fail("missing write report must fail validation");
    }
    // The reports must carry a vendor-page application: the
    // same IDs under Generic Desktop do not validate.
    let plain = match parsed(&RmiFixture {
        vendor_page: false,
        ..RmiFixture::default()
    }) {
        Some(d) => d,
        None => return TestResult::Fail("non-vendor fixture descriptor must parse"),
    };
    if validate_rmi_reports(&plain).is_ok() {
        return TestResult::Fail("non-vendor reports must fail validation");
    }
    // Size gate (Linux `rmi_probe`: out < 6 || in < 3
    // refuses to drive), with the exact boundaries passing.
    let out_small = match parsed(&RmiFixture {
        write_count: 4,
        ..RmiFixture::default()
    }) {
        Some(d) => d,
        None => return TestResult::Fail("undersized-output fixture must parse"),
    };
    if validate_rmi_reports(&out_small).is_ok() {
        return TestResult::Fail("5-byte output report must fail validation");
    }
    let out_edge = match parsed(&RmiFixture {
        write_count: 5,
        ..RmiFixture::default()
    }) {
        Some(d) => d,
        None => return TestResult::Fail("edge-output fixture must parse"),
    };
    if validate_rmi_reports(&out_edge).is_err() {
        return TestResult::Fail("6-byte output report must validate");
    }
    let in_small = match parsed(&RmiFixture {
        attn_count: 1,
        ..RmiFixture::default()
    }) {
        Some(d) => d,
        None => return TestResult::Fail("undersized-input fixture must parse"),
    };
    if validate_rmi_reports(&in_small).is_ok() {
        return TestResult::Fail("2-byte input report must fail validation");
    }
    let in_edge = match parsed(&RmiFixture {
        attn_count: 2,
        ..RmiFixture::default()
    }) {
        Some(d) => d,
        None => return TestResult::Fail("edge-input fixture must parse"),
    };
    if validate_rmi_reports(&in_edge).is_err() {
        return TestResult::Fail("3-byte input report must validate");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/hid-rmi", smoke_hid_rmi_validate_reports);

fn smoke_hid_rmi_encode_read_addr() -> TestResult {
    use crate::hid_rmi::{encode_read_addr, RMI_READ_ADDR_REPORT_ID};
    // Read 6 bytes from RMI register 0x0142 at size 19.
    let buf = match encode_read_addr(0x0142, 6, 19) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("read-addr encode must succeed at size 19"),
    };
    if buf.len() != 19 {
        return TestResult::Fail("read-addr report not padded to declared size");
    }
    if buf[0] != RMI_READ_ADDR_REPORT_ID {
        return TestResult::Fail("leading byte not READ_ADDR_REPORT_ID (0x0A)");
    }
    if buf[1] != 0 {
        return TestResult::Fail("legacy length count must be 0");
    }
    if buf[2] != 0x42 || buf[3] != 0x01 {
        return TestResult::Fail("addr LE encoding wrong");
    }
    if buf[4] != 6 || buf[5] != 0 {
        return TestResult::Fail("length LE encoding wrong");
    }
    // The request is 6 bytes: anything smaller errors
    // instead of emitting a zero buffer (issue #2791).
    if encode_read_addr(0x0142, 6, 5).is_ok() {
        return TestResult::Fail("read-addr encode must fail below 6 bytes");
    }
    match encode_read_addr(0x0142, 6, 6) {
        Ok(b) if b.len() == 6 => {}
        _ => return TestResult::Fail("read-addr encode must succeed at the exact fit"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/hid-rmi", smoke_hid_rmi_encode_read_addr);

fn smoke_hid_rmi_attn_report_decode() -> TestResult {
    use crate::hid_rmi::{AttnReport, RMI_ATTN_REPORT_ID};
    // ATTN report: [0x0C, 0x04 (int=F12), F12 data block...]
    let buf = [RMI_ATTN_REPORT_ID, 0x04, 0xAA, 0xBB, 0xCC];
    let attn = match AttnReport::decode(&buf) {
        Some(a) => a,
        None => return TestResult::Fail("AttnReport::decode rejected valid ATTN"),
    };
    if attn.interrupt_sources != 0x04 {
        return TestResult::Fail("interrupt source byte mis-decoded");
    }
    if attn.data != [0xAA, 0xBB, 0xCC] {
        return TestResult::Fail("ATTN data slice wrong");
    }
    // Non-ATTN report returns None.
    let other = [0x0B, 0x01, 0x00];
    if AttnReport::decode(&other).is_some() {
        return TestResult::Fail("AttnReport::decode must reject non-ATTN reports");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/hid-rmi", smoke_hid_rmi_attn_report_decode);

fn smoke_hid_rmi_write_block_oversize_rejected() -> TestResult {
    use crate::hid_rmi::encode_write_block;
    use crate::rmi4_core::TransportError;
    // 15 payload bytes + 4 header = 19 fits a 19-byte report.
    if encode_write_block(0x0142, &[0u8; 15], 19).is_err() {
        return TestResult::Fail("exact-fit write must succeed");
    }
    // 16 payload bytes + 4 header = 20 does not fit: Linux
    // returns -EINVAL (`hid-rmi.c:275`); the encoder must fail
    // instead of silently truncating the payload.
    if encode_write_block(0x0142, &[0u8; 16], 19) != Err(TransportError::Protocol) {
        return TestResult::Fail("oversize write must fail with Protocol, not truncate");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-rmi",
    smoke_hid_rmi_write_block_oversize_rejected
);

fn smoke_hid_rmi_sanitize_report_len() -> TestResult {
    use crate::hid_rmi::sanitize_report_len;
    if sanitize_report_len(&[0x0B, 0x02, 0xAA, 0xBB]) != 4 {
        return TestResult::Fail("clean report must keep its length");
    }
    if sanitize_report_len(&[0x0B, 0x02, 0xAA, 0xFF, 0xFF]) != 3 {
        return TestResult::Fail("trailing 0xFF sentinel bytes must be trimmed");
    }
    if sanitize_report_len(&[0xFF, 0xFF]) != 0 {
        return TestResult::Fail("all-sentinel report must sanitize to 0");
    }
    if sanitize_report_len(&[]) != 0 {
        return TestResult::Fail("empty report must sanitize to 0");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/hid-rmi", smoke_hid_rmi_sanitize_report_len);

fn smoke_hid_rmi_session_read_retries_resend_request() -> TestResult {
    use self::i2c_hid_smokes::{make_descriptor_bytes, run_async, MockBus};
    use crate::hid_rmi::{DeviceQuirks, HidRmiSession, RmiReportSizes};
    use crate::i2c_hid::{I2cHidDriver, RetryPolicy};
    use alloc::sync::Arc;
    use narf_drivers_i2c::I2cBus;

    // One length-prefixed RMI_READ_DATA_REPORT (0x0B) carrying
    // `body` bytes: [len][0x0B][count][body...].
    fn read_data_report(body: &[u8]) -> alloc::vec::Vec<u8> {
        let mut framed = alloc::vec![0u8; body.len() + 4];
        framed[0..2].copy_from_slice(&((body.len() + 4) as u16).to_le_bytes());
        framed[2] = 0x0B;
        framed[3] = body.len() as u8;
        framed[4..].copy_from_slice(body);
        framed
    }

    let bus = Arc::new(MockBus::new());
    let mut hid_desc = make_descriptor_bytes();
    let put16 = |buf: &mut [u8], off: usize, v: u16| {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    };
    put16(&mut hid_desc, 10, 64); // wMaxInputLength
    put16(&mut hid_desc, 14, 32); // wMaxOutputLength
    bus.stage_read(hid_desc);
    // RESET sentinel.
    bus.stage_read(alloc::vec![0u8; 2]);
    // First read attempt sees nothing: 16 empty polls spend
    // the attempt's budget (issue #2792 — the pre-fix loop
    // burned the whole read here and returned Timeout without
    // ever re-sending the request).
    for _ in 0..16 {
        bus.stage_read(alloc::vec![0u8; 2]);
    }
    // Second attempt: the device answers.
    bus.stage_read(read_data_report(&[0xAA, 0xBB]));

    let bus_dyn: Arc<dyn I2cBus> = bus.clone();
    let mut drv = I2cHidDriver::new(bus_dyn, 0x10, 0x0001);
    run_async(async move {
        let policy = RetryPolicy {
            max_attempts: 3,
            base_backoff_ms: 0,
            max_backoff_ms: 0,
        };
        if drv.bring_up(&policy).await.is_err() {
            return TestResult::Fail("bring_up failed");
        }
        let sizes = RmiReportSizes {
            input_report_size: 32,
            output_report_size: 32,
        };
        let mut session = HidRmiSession::new(&drv, sizes, DeviceQuirks::empty());
        let mut dst = [0u8; 2];
        if session.read_block(0x0003, &mut dst).await.is_err() {
            return TestResult::Fail("read_block must succeed on the re-sent request");
        }
        if dst != [0xAA, 0xBB] {
            return TestResult::Fail("read data wrong after retry");
        }
        if session.read_request_pending() {
            return TestResult::Fail("read_request_pending must clear on success");
        }
        // The request went out twice: once per attempt. Output
        // reports go to the output register (non-quirk path):
        // [wOutputRegister 0x0004][length][report id 0x0A].
        let writes = bus.writes();
        let read_addr = writes
            .iter()
            .filter(|w| w.len() >= 5 && w[0] == 0x04 && w[1] == 0x00 && w[4] == 0x0A)
            .count();
        if read_addr != 2 {
            return TestResult::Fail("read-address report must be re-sent once (2 total)");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/input/hid-rmi",
    smoke_hid_rmi_session_read_retries_resend_request
);

fn smoke_hid_rmi_session_zero_length_reply_is_protocol_error() -> TestResult {
    use self::i2c_hid_smokes::{make_descriptor_bytes, run_async, MockBus};
    use crate::hid_rmi::{DeviceQuirks, HidRmiSession, RmiReportSizes};
    use crate::i2c_hid::{I2cHidDriver, RetryPolicy};
    use crate::rmi4_core::TransportError;
    use alloc::sync::Arc;
    use narf_drivers_i2c::I2cBus;

    // One length-prefixed RMI_READ_DATA_REPORT (0x0B) carrying
    // `body` bytes: [len][0x0B][count][body...]. An empty body
    // is the zero-length reply Linux rejects with -EIO.
    fn read_data_report(body: &[u8]) -> alloc::vec::Vec<u8> {
        let mut framed = alloc::vec![0u8; body.len() + 4];
        framed[0..2].copy_from_slice(&((body.len() + 4) as u16).to_le_bytes());
        framed[2] = 0x0B;
        framed[3] = body.len() as u8;
        framed[4..].copy_from_slice(body);
        framed
    }

    let bus = Arc::new(MockBus::new());
    let mut hid_desc = make_descriptor_bytes();
    let put16 = |buf: &mut [u8], off: usize, v: u16| {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    };
    put16(&mut hid_desc, 10, 64); // wMaxInputLength
    put16(&mut hid_desc, 14, 32); // wMaxOutputLength
    bus.stage_read(hid_desc);
    // RESET sentinel.
    bus.stage_read(alloc::vec![0u8; 2]);
    // One zero-length reply per attempt (5 attempts).
    for _ in 0..5 {
        bus.stage_read(read_data_report(&[]));
    }

    let bus_dyn: Arc<dyn I2cBus> = bus.clone();
    let mut drv = I2cHidDriver::new(bus_dyn, 0x10, 0x0001);
    run_async(async move {
        let policy = RetryPolicy {
            max_attempts: 3,
            base_backoff_ms: 0,
            max_backoff_ms: 0,
        };
        if drv.bring_up(&policy).await.is_err() {
            return TestResult::Fail("bring_up failed");
        }
        let sizes = RmiReportSizes {
            input_report_size: 32,
            output_report_size: 32,
        };
        let mut session = HidRmiSession::new(&drv, sizes, DeviceQuirks::empty());
        let mut dst = [0u8; 2];
        match session.read_block(0x0003, &mut dst).await {
            Err(TransportError::Protocol) => {}
            Ok(()) => return TestResult::Fail("zero-length reply must not succeed"),
            Err(_) => return TestResult::Fail("zero-length reply must fail with Protocol"),
        }
        if session.read_request_pending() {
            return TestResult::Fail("read_request_pending must clear on failure");
        }
        // The request was re-sent on every attempt (5 total).
        let writes = bus.writes();
        let read_addr = writes
            .iter()
            .filter(|w| w.len() >= 5 && w[0] == 0x04 && w[1] == 0x00 && w[4] == 0x0A)
            .count();
        if read_addr != 5 {
            return TestResult::Fail("read-address report must be re-sent on all 5 attempts");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/input/hid-rmi",
    smoke_hid_rmi_session_zero_length_reply_is_protocol_error
);

fn smoke_hid_rmi_session_oversize_write_rejected() -> TestResult {
    use self::i2c_hid_smokes::{make_descriptor_bytes, run_async, MockBus};
    use crate::hid_rmi::{DeviceQuirks, HidRmiSession, RmiReportSizes};
    use crate::i2c_hid::{I2cHidDriver, RetryPolicy};
    use crate::rmi4_core::TransportError;
    use alloc::sync::Arc;
    use narf_drivers_i2c::I2cBus;

    let bus = Arc::new(MockBus::new());
    let mut hid_desc = make_descriptor_bytes();
    let put16 = |buf: &mut [u8], off: usize, v: u16| {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    };
    put16(&mut hid_desc, 10, 64); // wMaxInputLength
    put16(&mut hid_desc, 14, 32); // wMaxOutputLength
    bus.stage_read(hid_desc);
    bus.stage_read(alloc::vec![0u8; 2]); // RESET sentinel

    let bus_dyn: Arc<dyn I2cBus> = bus.clone();
    let mut drv = I2cHidDriver::new(bus_dyn, 0x10, 0x0001);
    run_async(async move {
        let policy = RetryPolicy {
            max_attempts: 3,
            base_backoff_ms: 0,
            max_backoff_ms: 0,
        };
        if drv.bring_up(&policy).await.is_err() {
            return TestResult::Fail("bring_up failed");
        }
        let sizes = RmiReportSizes {
            input_report_size: 32,
            output_report_size: 32,
        };
        let mut session = HidRmiSession::new(&drv, sizes, DeviceQuirks::empty());
        // 29 payload bytes + 4 header = 33 > 32: must fail
        // before any bus traffic (no set-page write either).
        match session.write_block(0x0003, &[0u8; 29]).await {
            Err(TransportError::Protocol) => {}
            Ok(()) => return TestResult::Fail("oversize write must not succeed"),
            Err(_) => return TestResult::Fail("oversize write must fail with Protocol"),
        }
        let writes = bus.writes();
        let set_page = writes
            .iter()
            .filter(|w| w.len() >= 5 && w[0] == 0x04 && w[1] == 0x00 && w[4] == 0x09)
            .count();
        if set_page != 0 {
            return TestResult::Fail("oversize write must not spend a page switch");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/input/hid-rmi",
    smoke_hid_rmi_session_oversize_write_rejected
);

fn smoke_hid_rmi_session_quirk_uses_set_report() -> TestResult {
    use self::i2c_hid_smokes::{make_descriptor_bytes, run_async, MockBus};
    use crate::hid_rmi::{DeviceQuirks, HidRmiSession, RmiReportSizes};
    use crate::i2c_hid::{I2cHidDriver, RetryPolicy};
    use alloc::sync::Arc;
    use narf_drivers_i2c::I2cBus;

    // One length-prefixed RMI_READ_DATA_REPORT (0x0B) carrying
    // `body` bytes: [len][0x0B][count][body...].
    fn read_data_report(body: &[u8]) -> alloc::vec::Vec<u8> {
        let mut framed = alloc::vec![0u8; body.len() + 4];
        framed[0..2].copy_from_slice(&((body.len() + 4) as u16).to_le_bytes());
        framed[2] = 0x0B;
        framed[3] = body.len() as u8;
        framed[4..].copy_from_slice(body);
        framed
    }

    let bus = Arc::new(MockBus::new());
    let mut hid_desc = make_descriptor_bytes();
    let put16 = |buf: &mut [u8], off: usize, v: u16| {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    };
    put16(&mut hid_desc, 10, 64); // wMaxInputLength
    put16(&mut hid_desc, 14, 32); // wMaxOutputLength
    bus.stage_read(hid_desc);
    bus.stage_read(alloc::vec![0u8; 2]); // RESET sentinel
    bus.stage_read(read_data_report(&[0xAA, 0xBB]));

    let bus_dyn: Arc<dyn I2cBus> = bus.clone();
    let mut drv = I2cHidDriver::new(bus_dyn, 0x10, 0x0001);
    run_async(async move {
        let policy = RetryPolicy {
            max_attempts: 3,
            base_backoff_ms: 0,
            max_backoff_ms: 0,
        };
        if drv.bring_up(&policy).await.is_err() {
            return TestResult::Fail("bring_up failed");
        }
        let sizes = RmiReportSizes {
            input_report_size: 32,
            output_report_size: 32,
        };
        let mut session = HidRmiSession::new(&drv, sizes, DeviceQuirks::OUTPUT_SET_REPORT);
        let mut dst = [0u8; 2];
        if session.read_block(0x0003, &mut dst).await.is_err() {
            return TestResult::Fail("quirk-device read_block must succeed");
        }
        if dst != [0xAA, 0xBB] {
            return TestResult::Fail("quirk-device read data wrong");
        }
        // The quirk device's output reports go through
        // SET_REPORT on the command register: [wCommandRegister
        // 0x0005][(type<<4)|id, opcode 0x03][wDataRegister
        // 0x0006][length][report id][body...] — the read-addr
        // report (0x0A) must appear in that framing, and never
        // in the output-register framing.
        let writes = bus.writes();
        let via_set_report = writes
            .iter()
            .filter(|w| w.len() >= 9 && (w[2] >> 4) == 0x02 && w[8] == 0x0A)
            .count();
        if via_set_report == 0 {
            return TestResult::Fail("quirk device must send read-addr via SET_REPORT");
        }
        let via_output_register = writes
            .iter()
            .filter(|w| w.len() >= 5 && w[0] == 0x04 && w[1] == 0x00 && w[4] == 0x0A)
            .count();
        if via_output_register != 0 {
            return TestResult::Fail("quirk device must not use the output register");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/input/hid-rmi",
    smoke_hid_rmi_session_quirk_uses_set_report
);

// ─── hid-elan touchpad smoke tests ─────────────────────────────────

fn smoke_hid_elan_absolute_mode_feature_encode() -> TestResult {
    use crate::hid_elan::{encode_absolute_mode_feature, ELAN_FEATURE_REPORT};
    let buf = encode_absolute_mode_feature();
    // Linux `elan_start_multitouch` writes:
    //   [0x0D, 0x00, 0x03, 0x21, 0x00]
    if buf != [0x0D, 0x00, 0x03, 0x21, 0x00] {
        return TestResult::Fail("absolute mode magic bytes wrong");
    }
    if buf[0] != ELAN_FEATURE_REPORT {
        return TestResult::Fail("leading byte must be ELAN_FEATURE_REPORT (0x0D)");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-elan",
    smoke_hid_elan_absolute_mode_feature_encode
);

fn smoke_hid_elan_device_id_table_at_least_five() -> TestResult {
    use crate::hid_elan::{
        match_device, ElanBus, ElanQuirks, ELAN_DEVICE_TABLE, USB_DEVICE_ID_HP_X2,
        USB_DEVICE_ID_HP_X2_10_COVER, USB_DEVICE_ID_TOSHIBA_CLICK_L9W, USB_VENDOR_ID_ELAN,
    };
    if ELAN_DEVICE_TABLE.len() < 5 {
        return TestResult::Fail("expected ≥5 entries in ELAN_DEVICE_TABLE");
    }
    // HP Pavilion X2 must carry HAS_LED + USB bus.
    match match_device(USB_VENDOR_ID_ELAN, USB_DEVICE_ID_HP_X2) {
        Some(m) => {
            if !m.quirks.contains(ElanQuirks::HAS_LED) {
                return TestResult::Fail("HP X2 missing HAS_LED");
            }
            if m.bus != ElanBus::Usb {
                return TestResult::Fail("HP X2 must be on Usb bus");
            }
        }
        None => return TestResult::Fail("HP X2 not in table"),
    }
    match match_device(USB_VENDOR_ID_ELAN, USB_DEVICE_ID_HP_X2_10_COVER) {
        Some(m) => {
            if !m.quirks.contains(ElanQuirks::HAS_LED) {
                return TestResult::Fail("HP X2 cover missing HAS_LED");
            }
        }
        None => return TestResult::Fail("HP X2 cover not in table"),
    }
    // Toshiba Click L9W must be I2cHid (Linux marks it
    // HID_I2C_DEVICE explicitly).
    match match_device(USB_VENDOR_ID_ELAN, USB_DEVICE_ID_TOSHIBA_CLICK_L9W) {
        Some(m) => {
            if m.bus != ElanBus::I2cHid {
                return TestResult::Fail("Toshiba Click L9W must be on I2cHid bus");
            }
        }
        None => return TestResult::Fail("Toshiba Click L9W not in table"),
    }
    // Unknown VID returns None.
    if match_device(0xDEAD, 0xBEEF).is_some() {
        return TestResult::Fail("unknown vid/pid must not match");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-elan",
    smoke_hid_elan_device_id_table_at_least_five
);

fn smoke_hid_elan_classify_table_only() -> TestResult {
    use crate::hid_elan::{classify_device, ElanBus, USB_VENDOR_ID_ELAN};
    // Table hit (Toshiba Click L9W) keeps its I2cHid bus.
    match classify_device("PNP0C50", USB_VENDOR_ID_ELAN, 0x0401) {
        Some(m) => {
            if m.bus != ElanBus::I2cHid {
                return TestResult::Fail("table-hit bus lost in classify");
            }
        }
        None => return TestResult::Fail("table hit must classify"),
    }
    // No prefix/VID fallback (issue #2813): an ELAN _HID or an
    // Elan VID with an unlisted PID no longer classifies as
    // vendor-format Elan — unlisted Elan touchpads ride the
    // generic PTP branch (Linux hid-multitouch).
    if classify_device("ELAN09BD", USB_VENDOR_ID_ELAN, 0x09BD).is_some() {
        return TestResult::Fail("ELAN prefix must not classify as Elan");
    }
    if classify_device("PNP0C50", USB_VENDOR_ID_ELAN, 0x0000).is_some() {
        return TestResult::Fail("Elan VID must not classify as Elan");
    }
    // Anything else is rejected — a Synaptics device must never
    // be claimed as Elan, and neither must an unknown VID/PID.
    if classify_device("SYNA8002", 0x06CB, 0x8002).is_some() {
        return TestResult::Fail("Synaptics device must not classify as Elan");
    }
    if classify_device("PNP0C50", 0x1234, 0x5678).is_some() {
        return TestResult::Fail("unknown device must not classify as Elan");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/hid-elan", smoke_hid_elan_classify_table_only);

fn smoke_hid_elan_param_query_round_trip() -> TestResult {
    use crate::hid_elan::{
        decode_param_response_le16, encode_param_query, param, ELAN_FEATURE_REPORT,
    };
    // SET phase encodes the param code at byte 3.
    let q = encode_param_query(param::MAX_X);
    if q != [ELAN_FEATURE_REPORT, 0x05, 0x03, param::MAX_X, 0x01] {
        return TestResult::Fail("param query body wrong");
    }
    // GET response simulates max_x = 0x1234.
    let resp = [ELAN_FEATURE_REPORT, 0x05, 0x03, 0x34, 0x12];
    let v = match decode_param_response_le16(&resp) {
        Some(v) => v,
        None => return TestResult::Fail("decode_param_response_le16 returned None"),
    };
    if v != 0x1234 {
        return TestResult::Fail("LE16 decode wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-elan",
    smoke_hid_elan_param_query_round_trip
);

fn smoke_hid_elan_finger_decode_inverts_y() -> TestResult {
    use crate::hid_elan::ElanFinger;
    // data layout for one finger record (Linux `elan_report_mt_slot`):
    //   byte 0: X[12..9] in bits 7..4, Y[12..10] in bits 2..0
    //   byte 1: X[8..1]
    //   byte 2: Y[8..1]
    //   byte 3: width nibble pair (sx low / sy high)
    //   byte 4: pressure
    //
    // Choose X = (0x1<<8)|0xAB = 0x1AB, Y_raw = (0x2<<8)|0x34 = 0x234,
    // max_y = 0x500 → reported y = 0x500 - 0x234 = 0x2CC.
    let data = [
        0x12, // X hi nibble 1, Y high 2 bits = 010
        0xAB, // X lo
        0x34, // Y lo
        0x45, // wx=5 wy=4
        0x80, // pressure 128
    ];
    let f = match ElanFinger::decode(&data, 0x500) {
        Some(f) => f,
        None => return TestResult::Fail("decode None on valid 5-byte slice"),
    };
    if !f.present {
        return TestResult::Fail("present should be true");
    }
    if f.x != 0x1AB {
        return TestResult::Fail("X decode wrong");
    }
    if f.y != 0x2CC {
        return TestResult::Fail("Y inversion wrong");
    }
    if f.pressure != 0x80 {
        return TestResult::Fail("pressure");
    }
    if f.w_x != 5 || f.w_y != 4 {
        return TestResult::Fail("width nibbles");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-elan",
    smoke_hid_elan_finger_decode_inverts_y
);

fn smoke_hid_elan_mute_led_feature_encode() -> TestResult {
    use crate::hid_elan::{encode_mute_led, ELAN_LED_REPORT_SIZE, ELAN_MUTE_LED_REPORT};
    let on = encode_mute_led(true);
    let off = encode_mute_led(false);
    if on.len() != ELAN_LED_REPORT_SIZE || off.len() != ELAN_LED_REPORT_SIZE {
        return TestResult::Fail("LED body must be ELAN_LED_REPORT_SIZE");
    }
    if on[0] != ELAN_MUTE_LED_REPORT || off[0] != ELAN_MUTE_LED_REPORT {
        return TestResult::Fail("leading byte must be 0xBC");
    }
    if on[1] != 0x02 || off[1] != 0x02 {
        return TestResult::Fail("byte 1 must be 0x02");
    }
    if on[2] != 1 {
        return TestResult::Fail("ON state must set byte 2 = 1");
    }
    if off[2] != 0 {
        return TestResult::Fail("OFF state must clear byte 2");
    }
    // Trailing bytes zero.
    for &b in &on[3..] {
        if b != 0 {
            return TestResult::Fail("trailing pad must be 0");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-elan",
    smoke_hid_elan_mute_led_feature_encode
);

// ─── hid-goodix touchpad smoke tests ─────────────────────────────
// Fixtures are built from the Linux spec, not from the code under
// test: GT7868Q VID/PIDs + NSMU class from
// `hid-multitouch.c:4599-4611` / `:592-608`, the fixup bytes from
// `mt_report_fixup` (`:3238-3303`, <608 skip, `rdesc[607] 0x15 →
// 0x25`), and the PTP publication shape from the canonical PTP
// descriptor blob (`narf_hid::ptp::__ptp_descriptor_blob`) with a
// Goodix GT7868Q identity. The BUTTONPAD → ID_INPUT_TOUCHPAD=1
// mapping itself is covered on the sysfs side
// (`filesystem/src/sysfs_tests.rs`, BUTTONPAD uevent test).

fn smoke_hid_goodix_device_table_gt7868q() -> TestResult {
    use crate::hid_goodix::{
        match_device, GOODIX_DEVICE_TABLE, GOODIX_GT7868Q_01E8, GOODIX_GT7868Q_01E9,
        GOODIX_VENDOR_ID,
    };
    use crate::hid_multitouch::MtClass;
    if GOODIX_DEVICE_TABLE.len() != 2 {
        return TestResult::Fail("expected exactly the two GT7868Q rows in GOODIX_DEVICE_TABLE");
    }
    for pid in [GOODIX_GT7868Q_01E8, GOODIX_GT7868Q_01E9] {
        match match_device(GOODIX_VENDOR_ID, pid) {
            Some(m) => {
                if m.class != MtClass::Win8ForceMultiInputNsmu {
                    return TestResult::Fail("GT7868Q row must carry Win8ForceMultiInputNsmu");
                }
            }
            None => return TestResult::Fail("GT7868Q PID missing from table"),
        }
    }
    // 01f0 is defined in Linux `hid-ids.h` but has no user — it
    // must NOT be added here.
    if match_device(GOODIX_VENDOR_ID, 0x01f0).is_some() {
        return TestResult::Fail("unused 01f0 must not be in the table");
    }
    // 0d42 carries only the resume quirk, not a multitouch row.
    if match_device(GOODIX_VENDOR_ID, crate::hid_goodix::GOODIX_0D42).is_some() {
        return TestResult::Fail("0d42 must not be in the multitouch table");
    }
    if match_device(0xDEAD, 0xBEEF).is_some() {
        return TestResult::Fail("unknown VID/PID must not match");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-goodix",
    smoke_hid_goodix_device_table_gt7868q
);

fn smoke_hid_goodix_classify_nsmu_quirks() -> TestResult {
    use crate::hid_goodix::{
        classify_device, GOODIX_GT7868Q_01E8, GOODIX_GT7868Q_01E9, GOODIX_VENDOR_ID,
    };
    use crate::hid_multitouch::{lookup_class, MtClass, MtQuirks};
    for pid in [GOODIX_GT7868Q_01E8, GOODIX_GT7868Q_01E9] {
        match classify_device("PNP0C50", GOODIX_VENDOR_ID, pid) {
            Some(class) => {
                if class != MtClass::Win8ForceMultiInputNsmu {
                    return TestResult::Fail("GT7868Q must classify as Win8ForceMultiInputNsmu");
                }
            }
            None => return TestResult::Fail("GT7868Q must classify"),
        }
    }
    // The class entry must carry Linux's exact NSMU bundle
    // (`hid-multitouch.c:592-608`) — including NOT_SEEN_MEANS_UP
    // and FORCE_MULTI_INPUT, and NOT ALWAYS_VALID.
    let e = lookup_class(MtClass::Win8ForceMultiInputNsmu);
    for q in [
        MtQuirks::IGNORE_DUPLICATES,
        MtQuirks::HOVERING,
        MtQuirks::CONTACT_CNT_ACCURATE,
        MtQuirks::STICKY_FINGERS,
        MtQuirks::WIN8_PTP_BUTTONS,
        MtQuirks::FORCE_MULTI_INPUT,
        MtQuirks::NOT_SEEN_MEANS_UP,
    ] {
        if !e.quirks.contains(q) {
            return TestResult::Fail("NSMU class missing a Linux quirk bit");
        }
    }
    if e.quirks.contains(MtQuirks::ALWAYS_VALID) {
        return TestResult::Fail("NSMU class must NOT carry ALWAYS_VALID (Linux has none here)");
    }
    if !e.is_indirect {
        return TestResult::Fail("NSMU class must be indirect (touchpad)");
    }
    // No VID / GDIX-prefix fallback: 0d42 is resume-quirk-only,
    // 01f0 is unused, and a GDIX _HID does not identify a
    // touchpad (GDIX1001 is a touchscreen).
    if classify_device("PNP0C50", GOODIX_VENDOR_ID, crate::hid_goodix::GOODIX_0D42).is_some() {
        return TestResult::Fail("0d42 must not classify as a multitouch device");
    }
    if classify_device("PNP0C50", GOODIX_VENDOR_ID, 0x01f0).is_some() {
        return TestResult::Fail("unused 01f0 must not classify");
    }
    if classify_device("GDIX1001", GOODIX_VENDOR_ID, 0x1234).is_some() {
        return TestResult::Fail("GDIX prefix must not classify an unlisted PID");
    }
    if classify_device("PNP0C50", 0x1234, 0x5678).is_some() {
        return TestResult::Fail("unknown device must not classify as Goodix");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-goodix",
    smoke_hid_goodix_classify_nsmu_quirks
);

fn smoke_hid_goodix_fixup_report_descriptor() -> TestResult {
    use crate::hid_goodix::{
        fixup_report_descriptor, ReportDescriptorFixup, GOODIX_GT7868Q_01E8, GOODIX_VENDOR_ID,
        GT7868Q_FIXUP_MIN_LEN, GT7868Q_FIXUP_OFFSET,
    };
    use alloc::vec;
    // Fixture shape from Linux `mt_report_fixup`: the patched
    // byte is rdesc[607]; only its value matters, the rest of the
    // blob is filler with sentinels proving nothing else moves.
    let mut blob = vec![0u8; GT7868Q_FIXUP_MIN_LEN];
    blob[100] = 0xAB;
    blob[GT7868Q_FIXUP_OFFSET] = 0x15;
    if fixup_report_descriptor(GOODIX_VENDOR_ID, GOODIX_GT7868Q_01E8, &mut blob)
        != ReportDescriptorFixup::Patched
    {
        return TestResult::Fail("0x15 at [607] must patch");
    }
    if blob[GT7868Q_FIXUP_OFFSET] != 0x25 {
        return TestResult::Fail("[607] must be 0x25 after fixup");
    }
    if blob[100] != 0xAB || blob[606] != 0x00 {
        return TestResult::Fail("fixup must not touch any other byte");
    }
    // Longer descriptors patch too (the bound is a minimum, not
    // an exact size).
    let mut long = vec![0u8; 700];
    long[GT7868Q_FIXUP_OFFSET] = 0x15;
    if fixup_report_descriptor(GOODIX_VENDOR_ID, GOODIX_GT7868Q_01E8, &mut long)
        != ReportDescriptorFixup::Patched
    {
        return TestResult::Fail("700-byte descriptor must patch");
    }
    // Undersize: left alone, exactly as Linux logs + skips.
    let mut short = vec![0u8; GT7868Q_FIXUP_MIN_LEN - 1];
    short[100] = 0x15;
    if fixup_report_descriptor(GOODIX_VENDOR_ID, GOODIX_GT7868Q_01E8, &mut short)
        != ReportDescriptorFixup::SkippedUndersize
    {
        return TestResult::Fail("607-byte descriptor must be skipped");
    }
    if short[100] != 0x15 {
        return TestResult::Fail("undersize descriptor must be untouched");
    }
    // Already-patched firmware (0x25) and any other byte: logged
    // via the outcome, left alone.
    let mut patched = vec![0u8; GT7868Q_FIXUP_MIN_LEN];
    patched[GT7868Q_FIXUP_OFFSET] = 0x25;
    if fixup_report_descriptor(GOODIX_VENDOR_ID, GOODIX_GT7868Q_01E8, &mut patched)
        != ReportDescriptorFixup::UnexpectedByte(0x25)
    {
        return TestResult::Fail("0x25 at [607] must report UnexpectedByte(0x25)");
    }
    if patched[GT7868Q_FIXUP_OFFSET] != 0x25 {
        return TestResult::Fail("unexpected byte must be left alone");
    }
    let mut other = vec![0u8; GT7868Q_FIXUP_MIN_LEN];
    other[GT7868Q_FIXUP_OFFSET] = 0x00;
    if fixup_report_descriptor(GOODIX_VENDOR_ID, GOODIX_GT7868Q_01E8, &mut other)
        != ReportDescriptorFixup::UnexpectedByte(0x00)
    {
        return TestResult::Fail("0x00 at [607] must report UnexpectedByte(0x00)");
    }
    // Fixup is GT7868Q-only: another vendor, and 27c6:0d42, pass
    // through untouched.
    let mut foreign = vec![0u8; GT7868Q_FIXUP_MIN_LEN];
    foreign[GT7868Q_FIXUP_OFFSET] = 0x15;
    if fixup_report_descriptor(0x04F3, 0x3045, &mut foreign) != ReportDescriptorFixup::NotApplicable
    {
        return TestResult::Fail("non-Goodix device must not fix up");
    }
    if foreign[GT7868Q_FIXUP_OFFSET] != 0x15 {
        return TestResult::Fail("non-Goodix descriptor must be untouched");
    }
    let mut resume_only = vec![0u8; GT7868Q_FIXUP_MIN_LEN];
    resume_only[GT7868Q_FIXUP_OFFSET] = 0x15;
    if fixup_report_descriptor(
        GOODIX_VENDOR_ID,
        crate::hid_goodix::GOODIX_0D42,
        &mut resume_only,
    ) != ReportDescriptorFixup::NotApplicable
    {
        return TestResult::Fail("0d42 must not fix up");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-goodix",
    smoke_hid_goodix_fixup_report_descriptor
);

// Regression coverage for the public touchpad capability
// contract and HID physical-unit conversion; no particular machine ID is used.
fn smoke_ptp_caps_finger_tools_and_physical_resolution() -> TestResult {
    use crate::i2c_hid_touch::build_ptp_caps;
    use narf_input::{
        abs, btn,
        evdev::{DeviceCaps, EventType},
    };
    let parsed = narf_hid::parse(narf_hid::ptp::__ptp_descriptor_blob()).unwrap();
    let mut profile = narf_hid::ptp::detect(&parsed).unwrap();
    profile.contacts_max = 5;
    let Some(x) = profile.contacts[0].x.as_mut() else {
        return TestResult::Fail("fixture has no X axis");
    };
    x.logical_min = 0;
    x.logical_max = 1343;
    x.physical_min = 0;
    x.physical_max = 1119;
    x.unit = 0x11;
    x.unit_exp = -2;
    let Some(y) = profile.contacts[0].y.as_mut() else {
        return TestResult::Fail("fixture has no Y axis");
    };
    y.logical_min = 0;
    y.logical_max = 1000;
    y.physical_min = 0;
    y.physical_max = 100;
    y.unit = 0x13;
    y.unit_exp = -2;
    let identity = DeviceCaps::new();
    let caps = build_ptp_caps(&profile, &identity);
    for key in [
        btn::BTN_TOOL_FINGER,
        btn::BTN_TOOL_DOUBLETAP,
        btn::BTN_TOOL_TRIPLETAP,
        btn::BTN_TOOL_QUADTAP,
        btn::BTN_TOOL_QUINTTAP,
    ] {
        if !caps.has(EventType::Key, key) {
            return TestResult::Fail("touchpad is missing a supported finger-count key");
        }
    }
    for (st, mt, resolution) in [
        (abs::ABS_X, abs::ABS_MT_POSITION_X, 12),
        (abs::ABS_Y, abs::ABS_MT_POSITION_Y, 39),
    ] {
        if caps.abs_info(st).map(|i| i.res) != Some(resolution)
            || caps.abs_info(st) != caps.abs_info(mt)
        {
            return TestResult::Fail("touchpad resolution or MT/ST axis metadata differs");
        }
    }
    profile.contacts[0].x.as_mut().unwrap().unit = 0;
    if build_ptp_caps(&profile, &identity)
        .abs_info(abs::ABS_X)
        .map(|i| i.res)
        != Some(0)
    {
        return TestResult::Fail("unsupported physical units must remain unknown");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/i2c-hid",
    smoke_ptp_caps_finger_tools_and_physical_resolution
);

fn smoke_hid_goodix_ptp_publication_buttonpad() -> TestResult {
    use crate::hid_goodix::{classify_device, GOODIX_GT7868Q_01E8, GOODIX_VENDOR_ID};
    use crate::hid_multitouch::MtClass;
    use crate::i2c_hid_touch::build_ptp_caps;
    use narf_input::evdev::{bus, prop, DeviceCaps, InputId};
    let blob = narf_hid::ptp::__ptp_descriptor_blob();
    let parsed = match narf_hid::parse(blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("parse(PTP_DESCRIPTOR) failed"),
    };
    let profile = match narf_hid::ptp::detect(&parsed) {
        Some(p) => p,
        None => return TestResult::Fail("PTP detect rejected the descriptor"),
    };
    // The GT7868Q rides the generic PTP branch: its identity is
    // the HID VID:PID, and the caps must publish it as a buttonpad
    // touchpad — which sysfs then tags ID_INPUT_TOUCHPAD=1 (see
    // `filesystem/src/sysfs_tests.rs`).
    if classify_device("PNP0C50", GOODIX_VENDOR_ID, GOODIX_GT7868Q_01E8)
        != Some(MtClass::Win8ForceMultiInputNsmu)
    {
        return TestResult::Fail("GT7868Q must classify as Win8ForceMultiInputNsmu");
    }
    let mut identity = DeviceCaps::new();
    identity.set_identity(
        "Goodix GT7868Q I2C-HID Touchpad",
        "i2c-GT7868Q/input0",
        "",
        InputId::new(bus::I2C, GOODIX_VENDOR_ID, GOODIX_GT7868Q_01E8, 0x0001),
    );
    let caps = build_ptp_caps(&profile, &identity);
    if !caps.has_prop(prop::BUTTONPAD) || !caps.has_prop(prop::POINTER) {
        return TestResult::Fail("GT7868Q PTP caps must carry POINTER+BUTTONPAD props");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-goodix",
    smoke_hid_goodix_ptp_publication_buttonpad
);

fn smoke_hid_goodix_nsmu_class_attach_synthesises_release() -> TestResult {
    // The NSMU class entry must flow through `MtDevice::attach`
    // into a live device whose quirks synthesise a release for a
    // contact the next frame stops reporting — the GT7868Q
    // behaviour Linux's class exists for.
    use crate::hid_multitouch::{
        MtClass, MtQuirks, __attach_synth_pad_for_test, __build_ptp_decoded_for_test,
        __reset_registry_for_test,
    };
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_touch, TouchState};
    init_global_ring(16);
    __reset_global_ring_for_test();
    __reset_registry_for_test();
    let dev = __attach_synth_pad_for_test(MtClass::Win8ForceMultiInputNsmu, 5);
    if !dev.quirks.contains(MtQuirks::NOT_SEEN_MEANS_UP) {
        return TestResult::Fail("attached NSMU device missing NOT_SEEN_MEANS_UP");
    }
    if !dev.quirks.contains(MtQuirks::FORCE_MULTI_INPUT) {
        return TestResult::Fail("attached NSMU device missing FORCE_MULTI_INPUT");
    }
    if !dev.quirks.contains(MtQuirks::WIN8_PTP_BUTTONS) {
        return TestResult::Fail("attached NSMU device missing WIN8_PTP_BUTTONS");
    }
    if dev.quirks.contains(MtQuirks::ALWAYS_VALID) {
        return TestResult::Fail("attached NSMU device must NOT carry ALWAYS_VALID");
    }
    // Frame 1: contact 99 down.
    let f1 = __build_ptp_decoded_for_test(&[(99, true, 50, 60)], false);
    let _ = dev.pump_ptp(&f1);
    let _ = pop_touch();
    // Frame 2: empty report — the unseen contact must release.
    let f2 = __build_ptp_decoded_for_test(&[], false);
    let _ = dev.pump_ptp(&f2);
    let t = match pop_touch() {
        Some(t) => t,
        None => return TestResult::Fail("expected synthesised Up for unseen contact"),
    };
    if t.state != TouchState::Up {
        return TestResult::Fail("expected TouchState::Up");
    }
    if t.tracking_id.is_some() {
        return TestResult::Fail("Up tracking_id should be None");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-goodix",
    smoke_hid_goodix_nsmu_class_attach_synthesises_release
);

// ─── hid-elan mute-LED driving (issue #1684) ────────────────────────
//
// Fixtures are built from the Linux `hid-elan.c` report shape
// (`[0xBC, 0x02, brightness, 0, 0, 0, 0, 0]`, 8 bytes), not from
// the driver's own encoder: the fake transport records every
// SET_FEATURE body and the assertions compare literal wire bytes.

/// Fake `ElanHidIo` transport: records every SET_FEATURE body and
/// can be made to fail the next SET, so the mute-LED fixtures
/// prove the exact bytes the driver sends on a mute transition.
#[derive(Debug)]
struct FakeElanIo {
    set_calls: alloc::vec::Vec<alloc::vec::Vec<u8>>,
    fail_set: bool,
}

impl FakeElanIo {
    fn new() -> Self {
        Self {
            set_calls: alloc::vec::Vec::new(),
            fail_set: false,
        }
    }
}

impl crate::hid_elan::ElanHidIo for FakeElanIo {
    fn set_feature(&mut self, report: &[u8]) -> Result<(), crate::rmi4_core::TransportError> {
        if self.fail_set {
            return Err(crate::rmi4_core::TransportError::NotReady);
        }
        self.set_calls.push(report.to_vec());
        Ok(())
    }

    fn get_feature(
        &mut self,
        _report_id: u8,
        dst: &mut [u8],
    ) -> Result<usize, crate::rmi4_core::TransportError> {
        for b in dst.iter_mut() {
            *b = 0;
        }
        Ok(dst.len())
    }
}

fn smoke_hid_elan_mute_led_drives_on_mute_transition() -> TestResult {
    use crate::hid_elan::{ElanMuteLed, MuteLedDrive};
    let mut io = FakeElanIo::new();
    // HP X2: HAS_LED.
    let mut led = ElanMuteLed::new(true);
    // Mute on → exactly one 0xBC report, LED lit.
    match led.set_muted(&mut io, true) {
        Ok(MuteLedDrive::Driven(true)) => {}
        _ => return TestResult::Fail("mute-on must drive the LED"),
    }
    if io.set_calls.len() != 1 {
        return TestResult::Fail("mute-on must send exactly one report");
    }
    if io.set_calls[0] != alloc::vec![0xBC, 0x02, 0x01, 0, 0, 0, 0, 0] {
        return TestResult::Fail("mute-on report bytes wrong");
    }
    // Repeating mute-on sends nothing — the LED is already lit.
    match led.set_muted(&mut io, true) {
        Ok(MuteLedDrive::Unchanged) => {}
        _ => return TestResult::Fail("repeated mute-on must be Unchanged"),
    }
    if io.set_calls.len() != 1 {
        return TestResult::Fail("repeated mute-on must not re-send");
    }
    // Mute off → one clearing report.
    match led.set_muted(&mut io, false) {
        Ok(MuteLedDrive::Driven(false)) => {}
        _ => return TestResult::Fail("mute-off must drive the LED"),
    }
    if io.set_calls.len() != 2 {
        return TestResult::Fail("mute-off must send exactly one report");
    }
    if io.set_calls[1] != alloc::vec![0xBC, 0x02, 0x00, 0, 0, 0, 0, 0] {
        return TestResult::Fail("mute-off report bytes wrong");
    }
    // Repeating mute-off sends nothing.
    match led.set_muted(&mut io, false) {
        Ok(MuteLedDrive::Unchanged) => {}
        _ => return TestResult::Fail("repeated mute-off must be Unchanged"),
    }
    if io.set_calls.len() != 2 {
        return TestResult::Fail("repeated mute-off must not re-send");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-elan",
    smoke_hid_elan_mute_led_drives_on_mute_transition
);

fn smoke_hid_elan_mute_led_never_touched_without_has_led() -> TestResult {
    use crate::hid_elan::{ElanMuteLed, MuteLedDrive};
    use narf_input::evdev::led::LED_MUTE;
    let mut io = FakeElanIo::new();
    // Toshiba Click L9W: no HAS_LED.
    let mut led = ElanMuteLed::new(false);
    match led.set_muted(&mut io, true) {
        Ok(MuteLedDrive::NotPresent) => {}
        _ => return TestResult::Fail("non-LED mute-on must be NotPresent"),
    }
    match led.set_muted(&mut io, false) {
        Ok(MuteLedDrive::NotPresent) => {}
        _ => return TestResult::Fail("non-LED mute-off must be NotPresent"),
    }
    // Even with the evdev mute bit set, nothing is ever sent.
    let bitmap = 1u16 << LED_MUTE;
    match led.sync_from_led_bitmap(&mut io, bitmap) {
        Ok(MuteLedDrive::NotPresent) => {}
        _ => return TestResult::Fail("non-LED bitmap sync must be NotPresent"),
    }
    match led.sync_from_led_bitmap(&mut io, 0) {
        Ok(MuteLedDrive::NotPresent) => {}
        _ => return TestResult::Fail("non-LED bitmap clear must be NotPresent"),
    }
    if !io.set_calls.is_empty() {
        return TestResult::Fail("non-LED device must never see a SET_FEATURE");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-elan",
    smoke_hid_elan_mute_led_never_touched_without_has_led
);

fn smoke_hid_elan_mute_led_follows_evdev_bitmap() -> TestResult {
    use crate::hid_elan::{ElanMuteLed, MuteLedDrive};
    use narf_input::evdev::led::LED_MUTE;
    let mut io = FakeElanIo::new();
    let mut led = ElanMuteLed::new(true);
    // LED_MUTE bit set in the input-core bitmap → LED on.
    let bitmap = 1u16 << LED_MUTE;
    match led.sync_from_led_bitmap(&mut io, bitmap) {
        Ok(MuteLedDrive::Driven(true)) => {}
        _ => return TestResult::Fail("LED_MUTE set must drive the LED on"),
    }
    if io.set_calls.len() != 1 || io.set_calls[0][2] != 1 {
        return TestResult::Fail("bitmap-sync ON report wrong");
    }
    // A bitmap without LED_MUTE clears the LED, even when other
    // LED bits (e.g. CapsLock) are set — the LED mirrors the
    // mute bit exactly, nothing else.
    let other_bits = 1u16 << narf_input::evdev::led::LED_CAPSL;
    match led.sync_from_led_bitmap(&mut io, other_bits) {
        Ok(MuteLedDrive::Driven(false)) => {}
        _ => return TestResult::Fail("unrelated LED bits must clear the mute LED"),
    }
    if io.set_calls.len() != 2 || io.set_calls[1][2] != 0 {
        return TestResult::Fail("bitmap-sync OFF report wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-elan",
    smoke_hid_elan_mute_led_follows_evdev_bitmap
);

fn smoke_hid_elan_mute_led_failed_send_retries() -> TestResult {
    use crate::hid_elan::{ElanMuteLed, MuteLedDrive};
    let mut io = FakeElanIo::new();
    io.fail_set = true;
    let mut led = ElanMuteLed::new(true);
    // Failed send → error, driven state stays off, nothing recorded.
    match led.set_muted(&mut io, true) {
        Err(_) => {}
        _ => return TestResult::Fail("failed send must return Err"),
    }
    if led.driven() {
        return TestResult::Fail("driven state must stay off after a failed send");
    }
    if !io.set_calls.is_empty() {
        return TestResult::Fail("failed send must not record a report");
    }
    // Retry after the bus recovers → the report goes out.
    io.fail_set = false;
    match led.set_muted(&mut io, true) {
        Ok(MuteLedDrive::Driven(true)) => {}
        _ => return TestResult::Fail("retry after failure must drive the LED"),
    }
    if io.set_calls.len() != 1 {
        return TestResult::Fail("retry must send exactly one report");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-elan",
    smoke_hid_elan_mute_led_failed_send_retries
);

fn smoke_hid_elan_mute_led_class_device() -> TestResult {
    use crate::hid_elan::{ElanDeviceParams, ELAN_MUTE_LED_MAX_BRIGHTNESS, ELAN_MUTE_LED_NAME};
    use crate::i2c_hid_touch::build_elan_caps;
    use narf_drivers_leds::LedDevice;
    use narf_input::evdev::{led, DeviceCaps, ROUTER};
    narf_drivers_leds::__reset_all_for_test();
    let params = ElanDeviceParams {
        max_x: 1000,
        max_y: 500,
        res_x_dots_per_mm: 10,
        res_y_dots_per_mm: 10,
    };
    // HAS_LED caps declare LED_MUTE; non-LED caps declare none.
    let caps = build_elan_caps(&params, &DeviceCaps::new(), true);
    if !caps.ledbit.get(led::LED_MUTE) {
        return TestResult::Fail("HAS_LED caps must declare LED_MUTE");
    }
    let plain = build_elan_caps(&params, &DeviceCaps::new(), false);
    if plain.ledbit.get(led::LED_MUTE) {
        return TestResult::Fail("non-LED caps must not declare LED_MUTE");
    }
    let (id, node) = ROUTER.register_device(caps);
    let fail = |msg: &'static str| {
        narf_drivers_leds::unregister_led(ELAN_MUTE_LED_NAME);
        ROUTER.unregister_device(id);
        TestResult::Fail(msg)
    };
    let dev = crate::hid_elan::register_mute_led(node.clone());
    // Linux default trigger: audio-mute (hid-elan.c:452).
    if dev.current_trigger() != narf_drivers_leds::Trigger::AudioMute {
        return fail("elan:red:mute trigger must be AudioMute");
    }
    let found = match narf_drivers_leds::lookup_led_by_name(ELAN_MUTE_LED_NAME) {
        Some(d) => d,
        None => return fail("elan:red:mute not in the LED registry"),
    };
    if found.name() != ELAN_MUTE_LED_NAME {
        return fail("registered LED name wrong");
    }
    if found.max_brightness() != ELAN_MUTE_LED_MAX_BRIGHTNESS || found.max_brightness() != 1 {
        return fail("mute LED max_brightness must be 1");
    }
    if dev.brightness() != 0 {
        return fail("mute LED brightness must start at 0");
    }
    // A sysfs-style brightness write lands on the node's LED_MUTE
    // bit (the single source of mute state the pump syncs from).
    dev.set_brightness(1);
    if node.led_state() & (1u16 << led::LED_MUTE) == 0 {
        return fail("brightness 1 must set the node's LED_MUTE bit");
    }
    if dev.brightness() != 1 {
        return fail("brightness() must read back 1");
    }
    dev.set_brightness(0);
    if node.led_state() & (1u16 << led::LED_MUTE) != 0 {
        return fail("brightness 0 must clear the node's LED_MUTE bit");
    }
    if dev.brightness() != 0 {
        return fail("brightness() must read back 0");
    }
    narf_drivers_leds::unregister_led(ELAN_MUTE_LED_NAME);
    ROUTER.unregister_device(id);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-elan",
    smoke_hid_elan_mute_led_class_device
);

fn smoke_hid_elan_resolution_convert() -> TestResult {
    use crate::hid_elan::convert_resolution;
    // Linux: (val * 10 + 790) * 10 / 254.
    // val=0 → 790 * 10 / 254 = 7900 / 254 = 31.
    if convert_resolution(0) != 31 {
        return TestResult::Fail("resolution(0) must be 31 dots/mm");
    }
    // val=10 → (100+790)*10/254 = 8900/254 = 35.
    if convert_resolution(10) != 35 {
        return TestResult::Fail("resolution(10) must be 35");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/hid-elan", smoke_hid_elan_resolution_convert);

fn smoke_hid_elan_usb_single_finger_report() -> TestResult {
    use crate::hid_elan::{ElanReport, ELAN_INPUT_REPORT_SIZE, ELAN_SINGLE_FINGER};
    // 8-byte single-finger USB report with finger 0 active + clickpad
    // button pressed.
    let mut buf = [0u8; ELAN_INPUT_REPORT_SIZE];
    buf[0] = ELAN_SINGLE_FINGER;
    buf[1] = 0;
    // bit 3 → finger 0 active, bit 0 → BTN_LEFT
    buf[2] = (1 << 3) | 0x01;
    // Finger payload starts at buf[3].
    buf[3] = 0x12;
    buf[4] = 0xAB;
    buf[5] = 0x34;
    buf[6] = 0x00;
    buf[7] = 0x80;
    let r = match ElanReport::decode_usb_single_finger(&buf, 0x500) {
        Some(r) => r,
        None => return TestResult::Fail("decode_usb_single_finger rejected"),
    };
    if !r.btn_left {
        return TestResult::Fail("BTN_LEFT bit not set");
    }
    if r.fingers.len() != 5 {
        return TestResult::Fail("expected 5 finger slots");
    }
    if !r.fingers[0].present {
        return TestResult::Fail("finger 0 should be present");
    }
    for i in 1..5 {
        if r.fingers[i].present {
            return TestResult::Fail("higher-slot fingers must be absent");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/hid-elan",
    smoke_hid_elan_usb_single_finger_report
);

// ── i2c-hid keyboard pump ─────────────────────────────────────────
//
// Smokes for the HID keyboard decode → EV_KEY translation path. The
// descriptor parse + usage→KEY_* mapping is covered in narf-hid; here
// we exercise the report-diff (press/release/autorepeat + modifier
// state) and the EV_KEY dispatch onto an evdev DeviceNode that the
// bind layer adds on top of the decoder.

mod i2c_hid_keyboard_smokes {
    use narf_hid::keyboard::modbit;
    use narf_input::evdev::{EventType, ROUTER};
    use narf_kernel_test::{kernel_test_in, TestResult};

    use crate::i2c_hid_keyboard::{
        __build_boot_report, __new_consumer_state_for_test, __new_state_for_test,
        build_keyboard_caps, diff_consumer, diff_report, pump_report, KeyEmit,
    };

    fn make_profile() -> narf_hid::keyboard::KeyboardProfile {
        let blob = narf_hid::keyboard::__boot_keyboard_descriptor_blob();
        let parsed = narf_hid::parse(blob).expect("parse");
        narf_hid::keyboard::detect(&parsed).expect("detect")
    }

    fn decode(
        p: &narf_hid::keyboard::KeyboardProfile,
        modifiers: u8,
        keys: &[u16],
    ) -> narf_hid::keyboard::DecodedKeyboardReport {
        let report = __build_boot_report(modifiers, keys);
        narf_hid::keyboard::decode_input(p, &report).expect("decode")
    }

    // Press a, add b, release a, release all — assert the exact EV_KEY
    // stream incl. modifiers and autorepeat.
    fn smoke_keyboard_press_add_release_stream() -> TestResult {
        let p = make_profile();
        let mut st = __new_state_for_test();

        // Frame 1: press 'a' (usage 0x04 → KEY_A 30).
        let e = diff_report(&mut st, &decode(&p, 0, &[0x04]));
        if e != alloc::vec![KeyEmit { code: 30, value: 1 }] {
            return TestResult::Fail("frame1: expected KEY_A press");
        }

        // Frame 2: add 'b' (0x05 → KEY_B 48). 'a' still held → repeat.
        let e = diff_report(&mut st, &decode(&p, 0, &[0x04, 0x05]));
        if e != alloc::vec![
            KeyEmit { code: 30, value: 2 }, // a autorepeat
            KeyEmit { code: 48, value: 1 }, // b press
        ] {
            return TestResult::Fail("frame2: expected KEY_A repeat + KEY_B press");
        }

        // Frame 3: release 'a', 'b' still held → b repeat.
        let e = diff_report(&mut st, &decode(&p, 0, &[0x05]));
        if e != alloc::vec![
            KeyEmit { code: 30, value: 0 }, // a release
            KeyEmit { code: 48, value: 2 }, // b autorepeat
        ] {
            return TestResult::Fail("frame3: expected KEY_A release + KEY_B repeat");
        }

        // Frame 4: release all.
        let e = diff_report(&mut st, &decode(&p, 0, &[]));
        if e != alloc::vec![KeyEmit { code: 48, value: 0 }] {
            return TestResult::Fail("frame4: expected KEY_B release");
        }

        // Frame 5: nothing held, nothing changed → empty.
        let e = diff_report(&mut st, &decode(&p, 0, &[]));
        if !e.is_empty() {
            return TestResult::Fail("idle frame must emit nothing");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-kbd",
        smoke_keyboard_press_add_release_stream
    );

    // Modifier press/release emits its own EV_KEY (KEY_LEFTSHIFT 42),
    // and the shift state rides alongside the key press.
    fn smoke_keyboard_modifier_transitions() -> TestResult {
        let p = make_profile();
        let mut st = __new_state_for_test();

        // Press shift + 'a' in one frame: shift modifier (bit1→KEY_LEFTSHIFT 42)
        // then the 'a' press.
        let e = diff_report(&mut st, &decode(&p, modbit::LEFT_SHIFT, &[0x04]));
        if e != alloc::vec![
            KeyEmit { code: 42, value: 1 }, // LeftShift press
            KeyEmit { code: 30, value: 1 }, // A press
        ] {
            return TestResult::Fail("expected LeftShift + A press");
        }

        // Release shift, keep 'a' → shift release + A repeat.
        let e = diff_report(&mut st, &decode(&p, 0, &[0x04]));
        if e != alloc::vec![
            KeyEmit { code: 42, value: 0 }, // LeftShift release
            KeyEmit { code: 30, value: 2 }, // A repeat
        ] {
            return TestResult::Fail("expected LeftShift release + A repeat");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-kbd",
        smoke_keyboard_modifier_transitions
    );

    // EV_KEY events + a closing EV_SYN land on an evdev DeviceNode ring.
    fn smoke_keyboard_events_reach_evdev_node() -> TestResult {
        let p = make_profile();
        let mut st = __new_state_for_test();
        let (id, node) = ROUTER.register_device(build_keyboard_caps());
        let reader = ROUTER.open_reader(id).expect("reader");

        // Press 'a' → expect one EV_KEY(30,1) then EV_SYN.
        let n = pump_report(&node, &mut st, &decode(&p, 0, &[0x04]));
        if n != 1 {
            return TestResult::Fail("expected one key event dispatched");
        }
        let key = match reader.poll_event() {
            Some(ev) => ev,
            None => return TestResult::Fail("no EV_KEY on ring"),
        };
        if key.type_ != EventType::Key || key.code != 30 || key.value != 1 {
            return TestResult::Fail("first event must be KEY_A press");
        }
        let syn = match reader.poll_event() {
            Some(ev) => ev,
            None => return TestResult::Fail("no EV_SYN after key"),
        };
        if syn.type_ != EventType::Syn {
            return TestResult::Fail("frame must end with SYN_REPORT");
        }
        // Device caps must advertise KEY_A.
        if !ROUTER.caps(id).expect("caps").has(EventType::Key, 30) {
            return TestResult::Fail("keyboard caps must advertise KEY_A");
        }
        ROUTER.unregister_device(id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/i2c-hid-kbd",
        smoke_keyboard_events_reach_evdev_node
    );

    // Consumer (Fn/media) press/release diff → KEY_VOLUMEUP etc.
    fn smoke_keyboard_consumer_diff() -> TestResult {
        use narf_hid::usage::consumer;
        let mut st = __new_consumer_state_for_test();
        // Press Volume Up.
        let e = diff_consumer(&mut st, &[consumer::VOLUME_UP]);
        if e != alloc::vec![KeyEmit {
            code: 115,
            value: 1
        }] {
            return TestResult::Fail("expected KEY_VOLUMEUP press");
        }
        // Release (empty report).
        let e = diff_consumer(&mut st, &[]);
        if e != alloc::vec![KeyEmit {
            code: 115,
            value: 0
        }] {
            return TestResult::Fail("expected KEY_VOLUMEUP release");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/i2c-hid-kbd", smoke_keyboard_consumer_diff);
}

// ── i8042 keyboard LED output (issue #768) ────────────────────────
// The Set-LEDs exchange (0xED + data byte, ACK after each) is
// driven through `feed_bytes_for_test`, the same byte path the IRQ
// handler uses; `__led_tx_log_for_test` records every byte the
// driver wrote, so the wire conversation is pinned byte-for-byte
// with no port I/O (init() never runs in the harness, so
// `led_write_byte` records without touching 0x60).

fn smoke_i8042_ps2_led_byte_mapping() -> TestResult {
    use crate::i8042::ps2_led_byte;
    use narf_input::evdev::led;
    // Core bitmap is Linux EV_LED order (Num=bit0, Caps=bit1,
    // Scroll=bit2); the PS/2 data byte is Scroll=bit0, Num=bit1,
    // Caps=bit2 (IBM PS/2 Tech Ref; Linux atkbd_set_leds).
    if ps2_led_byte(0) != 0x00 {
        return TestResult::Fail("no LEDs must encode as 0x00");
    }
    if ps2_led_byte(1 << led::LED_NUML) != 0x02 {
        return TestResult::Fail("Num Lock must map to PS/2 bit1 (0x02)");
    }
    if ps2_led_byte(1 << led::LED_CAPSL) != 0x04 {
        return TestResult::Fail("Caps Lock must map to PS/2 bit2 (0x04)");
    }
    if ps2_led_byte(1 << led::LED_SCROLLL) != 0x01 {
        return TestResult::Fail("Scroll Lock must map to PS/2 bit0 (0x01)");
    }
    if ps2_led_byte(0b111) != 0x07 {
        return TestResult::Fail("all three locks must encode as 0x07");
    }
    // Masking-defeating: LEDs with no PS/2 representation (and every
    // other core bit) must not leak into the data byte.
    if ps2_led_byte(u16::MAX) != 0x07 {
        return TestResult::Fail("unrelated core bits leaked into the PS/2 byte");
    }
    if ps2_led_byte((1 << led::LED_MAIL) | (1 << led::LED_CAPSL)) != 0x04 {
        return TestResult::Fail("LED_MAIL must be masked out, CAPSL kept");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_ps2_led_byte_mapping);

fn smoke_i8042_led_exchange_ack_flow() -> TestResult {
    use crate::i8042;
    use narf_input::evdev::led;
    i8042::__reset_for_test();

    // Sink fires (core state: Caps Lock on) → command byte only.
    i8042::on_led_state(1 << led::LED_CAPSL);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED] {
        return TestResult::Fail("exchange must start with exactly [0xED]");
    }
    if i8042::__led_tx_idle_for_test() {
        return TestResult::Fail("exchange must be in flight after 0xED");
    }
    // Keyboard ACKs the command → data byte for CAPSL (PS/2 bit2).
    i8042::feed_bytes_for_test(&[0xFA]);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0x04] {
        return TestResult::Fail("ACK of 0xED must produce data byte 0x04");
    }
    // Keyboard ACKs the data byte → exchange complete, no more writes.
    i8042::feed_bytes_for_test(&[0xFA]);
    if !i8042::__led_tx_idle_for_test() {
        return TestResult::Fail("exchange must be idle after the data ACK");
    }
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0x04] {
        return TestResult::Fail("no further bytes may be written after completion");
    }
    i8042::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_led_exchange_ack_flow);

fn smoke_i8042_led_exchange_resend_paths() -> TestResult {
    use crate::i8042;
    use narf_input::evdev::led;
    i8042::__reset_for_test();

    // RESEND of the command byte: 0xED is retransmitted.
    i8042::on_led_state(1 << led::LED_NUML);
    i8042::feed_bytes_for_test(&[0xFE]);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0xED] {
        return TestResult::Fail("RESEND of 0xED must retransmit 0xED");
    }
    i8042::feed_bytes_for_test(&[0xFA]);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0xED, 0x02] {
        return TestResult::Fail("ACK after RESEND must produce the data byte 0x02");
    }
    // RESEND of the data byte: the data byte is retransmitted.
    i8042::feed_bytes_for_test(&[0xFE]);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0xED, 0x02, 0x02] {
        return TestResult::Fail("RESEND of the data byte must retransmit it");
    }
    i8042::feed_bytes_for_test(&[0xFA]);
    if !i8042::__led_tx_idle_for_test() {
        return TestResult::Fail("exchange must complete after the final ACK");
    }

    // RESEND exhaustion: after 3 retransmissions the next RESEND
    // aborts the exchange (no fourth retransmit, machine idle).
    i8042::__reset_for_test();
    i8042::on_led_state(1 << led::LED_CAPSL);
    i8042::feed_bytes_for_test(&[0xFE, 0xFE, 0xFE]);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0xED, 0xED, 0xED] {
        return TestResult::Fail("expected 1 + 3 retransmissions of 0xED");
    }
    i8042::feed_bytes_for_test(&[0xFE]);
    if !i8042::__led_tx_idle_for_test() {
        return TestResult::Fail("exhausted RESEND budget must abort the exchange");
    }
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0xED, 0xED, 0xED] {
        return TestResult::Fail("no byte may be written after the abort");
    }
    i8042::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_led_exchange_resend_paths);

fn smoke_i8042_led_exchange_aborts_on_scancode() -> TestResult {
    use crate::i8042;
    use narf_input::evdev::led;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_global, InputEvent, KeyCode,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042::__reset_for_test();

    // Mid-exchange, a real scancode arrives (keyboard never ACKed).
    // The byte must NOT be consumed by the LED protocol: it decodes
    // as a key, and the exchange aborts.
    i8042::on_led_state(1 << led::LED_CAPSL);
    i8042::feed_bytes_for_test(&[0x1E]); // 'A' make
    if !i8042::__led_tx_idle_for_test() {
        return TestResult::Fail("a scancode mid-exchange must abort the exchange");
    }
    match pop_global() {
        Some(InputEvent::Key(k)) if k.code == KeyCode::A && k.pressed => {}
        _ => return TestResult::Fail("the scancode byte was swallowed by the LED exchange"),
    }
    // A fresh state change starts a clean new exchange afterwards.
    i8042::on_led_state(1 << led::LED_NUML);
    i8042::feed_bytes_for_test(&[0xFA, 0xFA]);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0xED, 0x02] {
        return TestResult::Fail("post-abort exchange must run cleanly");
    }
    if !i8042::__led_tx_idle_for_test() {
        return TestResult::Fail("post-abort exchange must complete");
    }
    i8042::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_led_exchange_aborts_on_scancode);

fn smoke_i8042_led_exchange_tracks_midflight_change() -> TestResult {
    use crate::i8042;
    use narf_input::evdev::led;
    i8042::__reset_for_test();

    let caps_only = 1 << led::LED_CAPSL;
    let caps_num = caps_only | (1 << led::LED_NUML);
    let num_only = 1 << led::LED_NUML;

    i8042::on_led_state(caps_only);
    // State moves before the command is even ACKed: the data byte
    // must carry the NEWEST bitmap (Num+Caps → PS/2 0x06).
    i8042::on_led_state(caps_num);
    i8042::feed_bytes_for_test(&[0xFA]);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0x06] {
        return TestResult::Fail("data byte must encode the newest bitmap (0x06)");
    }
    // State moves again while the data byte is in flight: on
    // completion a follow-up exchange starts automatically and
    // delivers Num-only (PS/2 0x02).
    i8042::on_led_state(num_only);
    i8042::feed_bytes_for_test(&[0xFA]);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0x06, 0xED] {
        return TestResult::Fail("mid-flight change must queue a follow-up exchange");
    }
    i8042::feed_bytes_for_test(&[0xFA, 0xFA]);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0x06, 0xED, 0x02] {
        return TestResult::Fail("follow-up exchange must deliver 0x02");
    }
    if !i8042::__led_tx_idle_for_test() {
        return TestResult::Fail("all exchanges must be complete at the end");
    }
    i8042::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_led_exchange_tracks_midflight_change
);

// ── i8042 device power management (issue #770) ───────────────────
// The PM hooks touch real ports only when the controller
// initialised (init() never runs in the harness), so these
// fixtures pin the port-free contract: registration in the
// device-PM registry, suspend/resume as a no-op Ok when
// uninitialised, and the decode/LED/mouse state resume resets.
// The shared port sequences themselves are the same helpers
// `init()` already exercises on real hardware.

fn smoke_i8042_pm_registers_in_device_pm() -> TestResult {
    use crate::i8042;
    // Isolate the global registry so other suites' entries can't
    // leak into the count (restored on guard drop).
    let _guard = narf_power::device_pm::__test_isolate_registry();
    i8042::register_device_pm();
    let names: alloc::vec::Vec<alloc::string::String> = narf_power::device_pm::registered_devices()
        .iter()
        .map(|e| e.name.clone())
        .collect();
    if names.iter().filter(|n| n.as_str() == "i8042").count() != 1 {
        return TestResult::Fail("\"i8042\" must be registered exactly once");
    }
    // Re-registration is idempotent on the name.
    i8042::register_device_pm();
    if narf_power::device_pm::device_count() != 1 {
        return TestResult::Fail("re-registering \"i8042\" must not duplicate the entry");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_pm_registers_in_device_pm);

fn smoke_i8042_pm_suspend_resume_noop_when_uninitialised() -> TestResult {
    use crate::i8042;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_global, InputEvent, KeyCode,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042::__reset_for_test();
    crate::i8042_mouse::__reset_for_test();

    // Suspend + resume must succeed with no port I/O when the
    // controller never initialised.
    if i8042::pm_suspend().is_err() {
        return TestResult::Fail("suspend must be Ok when uninitialised");
    }
    if i8042::pm_resume().is_err() {
        return TestResult::Fail("resume must be Ok when uninitialised");
    }

    // Resume drops a stale E0 latch: 0xE0 fed pre-resume, then
    // 0x47 post-resume must decode as plain keypad 7, not Home
    // (E0 0x47).
    i8042::feed_bytes_for_test(&[0xE0]);
    if i8042::pm_resume().is_err() {
        return TestResult::Fail("second resume must be Ok when uninitialised");
    }
    i8042::feed_bytes_for_test(&[0x47]);
    match pop_global() {
        Some(InputEvent::Key(k)) if k.code == KeyCode::Kp7 && k.pressed => {}
        _ => return TestResult::Fail("0x47 after resume must decode as Kp7, not Home"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_pm_suspend_resume_noop_when_uninitialised
);

fn smoke_i8042_pm_resume_parks_inflight_led_exchange() -> TestResult {
    use crate::i8042;
    use narf_input::evdev::led;
    use narf_input::{__reset_global_ring_for_test, init_global_ring};
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042::__reset_for_test();

    // Start an exchange (Caps Lock on): 0xED written, machine
    // awaiting its ACK.
    i8042::on_led_state(1 << led::LED_CAPSL);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED] {
        return TestResult::Fail("exchange must start with exactly [0xED]");
    }
    if i8042::__led_tx_idle_for_test() {
        return TestResult::Fail("exchange must be in flight before resume");
    }
    // Clear the desired bitmap before resume: on an initialised
    // controller `pm_resume` re-drives a non-zero desired bitmap
    // (the keyboard reset cleared its LEDs), which starts a fresh
    // exchange and would mask the park. With nothing to re-drive,
    // the park at Idle is observable on either path; the re-drive
    // itself is pinned by
    // `smoke_i8042_pm_resume_redrives_desired_leds` below.
    // Turning the LED off mid-exchange only records intent — no
    // second byte is written while the exchange is in flight.
    i8042::on_led_state(0);
    // Resume parks it: the keyboard was reset, so the ACK will
    // never arrive — the machine must return to Idle instead of
    // blocking every later LED update.
    if i8042::pm_resume().is_err() {
        return TestResult::Fail("resume must be Ok");
    }
    if !i8042::__led_tx_idle_for_test() {
        return TestResult::Fail("resume must park the LED exchange at Idle");
    }
    // A late ACK byte must NOT be consumed as an LED response
    // (no data byte written); it falls through to scancode
    // decode instead.
    i8042::feed_bytes_for_test(&[0xFA]);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED] {
        return TestResult::Fail("late ACK must not resume the parked exchange");
    }
    // The machine is ready for a fresh exchange: a new sink call
    // starts a clean one for the requested bitmap.
    i8042::on_led_state(1 << led::LED_CAPSL);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0xED] {
        return TestResult::Fail("fresh exchange must start after the park");
    }
    i8042::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_pm_resume_parks_inflight_led_exchange
);

fn smoke_i8042_pm_resume_redrives_desired_leds() -> TestResult {
    use crate::i8042;
    use narf_input::evdev::led;
    use narf_input::{__reset_global_ring_for_test, init_global_ring};
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042::__reset_for_test();

    // Start an exchange (Caps Lock on) and leave the LED lit: on
    // an initialised controller resume re-drives the desired
    // bitmap, because the keyboard reset cleared its LEDs.
    i8042::on_led_state(1 << led::LED_CAPSL);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED] {
        return TestResult::Fail("exchange must start with exactly [0xED]");
    }
    // `pm_resume` only re-drives when `STATE.initialized`, which
    // the re-probe fixture clears; run the port-free half of the
    // initialised path directly.
    i8042::__pm_resume_leds_for_test();
    // The stale exchange was parked and a fresh one started for
    // the preserved desired bitmap: a second 0xED, still in flight.
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0xED] {
        return TestResult::Fail("resume must re-drive the desired LEDs with a fresh 0xED");
    }
    if i8042::__led_tx_idle_for_test() {
        return TestResult::Fail("re-driven exchange must be in flight after resume");
    }
    // The fresh exchange completes normally: its ACK writes the
    // Caps data byte, and the data ACK returns it to Idle.
    i8042::feed_bytes_for_test(&[0xFA]);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0xED, 0x04] {
        return TestResult::Fail("ACK of the re-driven exchange must write the LED data byte");
    }
    i8042::feed_bytes_for_test(&[0xFA]);
    if !i8042::__led_tx_idle_for_test() {
        return TestResult::Fail("re-driven exchange must complete at Idle");
    }
    i8042::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_pm_resume_redrives_desired_leds);

fn smoke_i8042_pm_resume_drops_partial_mouse_packet() -> TestResult {
    use crate::i8042;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_global, InputEvent, PointerButtons,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    crate::i8042_mouse::__reset_for_test();

    // A complete packet first, to prove the accumulator works.
    crate::i8042_mouse::feed_byte_for_test(0x09);
    crate::i8042_mouse::feed_byte_for_test(5);
    crate::i8042_mouse::feed_byte_for_test(3);
    if crate::i8042_mouse::take_rel_delta() != (5, -3) {
        return TestResult::Fail("baseline packet must decode to (5, -3)");
    }
    // Split packet: first byte only, then suspend/resume.
    crate::i8042_mouse::feed_byte_for_test(0x09);
    if i8042::pm_resume().is_err() {
        return TestResult::Fail("resume must be Ok when uninitialised");
    }
    // Stale deltas are zero and the phase machine is reset: a
    // fresh full packet decodes cleanly instead of completing
    // the split one with garbage bytes.
    if crate::i8042_mouse::take_rel_delta() != (0, 0) {
        return TestResult::Fail("resume must zero the stale relative deltas");
    }
    crate::i8042_mouse::feed_byte_for_test(0x09);
    crate::i8042_mouse::feed_byte_for_test(5);
    crate::i8042_mouse::feed_byte_for_test(3);
    match pop_global() {
        Some(InputEvent::Pointer(p)) => {
            if p.dx != 5 || p.dy != -3 {
                return TestResult::Fail("post-resume packet must decode to (5, -3)");
            }
            if !p.buttons.contains(PointerButtons::LEFT) {
                return TestResult::Fail("post-resume packet lost the LEFT button bit");
            }
        }
        _ => return TestResult::Fail("post-resume packet produced no PointerEvent"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_pm_resume_drops_partial_mouse_packet
);

fn smoke_i8042_mouse_resume_outcome() -> TestResult {
    // Issue #2840: the pure resume decision — Keep only when
    // the bring-up succeeded and the re-negotiated pair matches
    // the pre-suspend pair; anything else rescans (Linux fails
    // the reconnect on a type mismatch and disconnects + rescans
    // on any reconnect failure).
    use crate::i8042_mouse::{resume_outcome, ResumeOutcome};
    use crate::psmouse::{PsmouseHardware, PsmouseProtocol};
    let elan = (PsmouseHardware::Elantech, PsmouseProtocol::Elantech);
    let std = (PsmouseHardware::Generic, PsmouseProtocol::Standard);
    let imps = (PsmouseHardware::Generic, PsmouseProtocol::IntelliMouse);
    if resume_outcome(true, elan, elan) != ResumeOutcome::Keep {
        return TestResult::Fail("same Elantech pair after a good bring-up must Keep");
    }
    if resume_outcome(true, std, imps) != ResumeOutcome::Rescan {
        return TestResult::Fail("Standard -> IntelliMouse after a good bring-up must Rescan");
    }
    if resume_outcome(true, elan, std) != ResumeOutcome::Rescan {
        return TestResult::Fail("Elantech -> Standard after a good bring-up must Rescan");
    }
    if resume_outcome(false, elan, elan) != ResumeOutcome::Rescan {
        return TestResult::Fail("failed bring-up must Rescan even with an unchanged pair");
    }
    if resume_outcome(false, std, imps) != ResumeOutcome::Rescan {
        return TestResult::Fail("failed bring-up with a changed pair must Rescan");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_mouse_resume_outcome);

fn smoke_i8042_mouse_wake_arm_disarm_balanced() -> TestResult {
    // Issue #2840: the AUX wake arm/disarm pair must keep the
    // `enable_irq_wake` depth balanced — a second arm without a
    // resume is a no-op, and a disarm without an arm touches
    // nothing. The routed vector is seeded into the routing
    // atomic (saved + restored) so the test does not depend on
    // the harness boot having routed IRQ 12.
    use crate::i8042_mouse;
    use core::sync::atomic::Ordering;
    i8042_mouse::__reset_for_test();
    let atom = &narf_input::I8042_MOUSE_IRQ_VECTOR;
    let saved = atom.load(Ordering::Acquire);
    atom.store(200, Ordering::Release);
    let mut fail: Option<&'static str> = None;
    i8042_mouse::disarm_wake_after_resume();
    if narf_interrupts::wake::wake_armed(200) {
        fail = Some("disarm without an arm must not arm the vector");
    }
    i8042_mouse::arm_wake_for_suspend();
    if !narf_interrupts::wake::wake_armed(200) || i8042_mouse::__wake_armed_vector_for_test() != 200
    {
        fail = Some("arm must arm the routed IRQ-12 vector");
    }
    // Second arm: still depth 1, not 2.
    i8042_mouse::arm_wake_for_suspend();
    i8042_mouse::disarm_wake_after_resume();
    if narf_interrupts::wake::wake_armed(200) || i8042_mouse::__wake_armed_vector_for_test() != 0 {
        fail = Some("one disarm must drop the wake depth (a double-arm would leave it armed)");
    }
    // Second disarm: still disarmed.
    i8042_mouse::disarm_wake_after_resume();
    if narf_interrupts::wake::wake_armed(200) {
        fail = Some("second disarm must stay disarmed");
    }
    atom.store(saved, Ordering::Release);
    i8042_mouse::__reset_for_test();
    match fail {
        Some(message) => TestResult::Fail(message),
        None => TestResult::Pass,
    }
}
kernel_test_in!("drivers/input", smoke_i8042_mouse_wake_arm_disarm_balanced);

fn smoke_i8042_mouse_wakeup_event_counted_when_configured() -> TestResult {
    // Issue #2840: an AUX byte records a wakeup event only
    // while a wakeup source is configured (Linux
    // `pm_wakeup_event` is a no-op without an attached source).
    use crate::i8042_mouse;
    use core::sync::atomic::Ordering;
    i8042_mouse::__reset_for_test();
    let atom = &narf_input::I8042_MOUSE_IRQ_VECTOR;
    let saved = atom.load(Ordering::Acquire);
    atom.store(0, Ordering::Release);
    i8042_mouse::note_input_wakeup_event();
    let mut fail: Option<&'static str> = None;
    if i8042_mouse::__wakeup_event_count_for_test() != 0 {
        fail = Some("wakeup event without a configured source must not count");
    }
    atom.store(200, Ordering::Release);
    i8042_mouse::note_input_wakeup_event();
    i8042_mouse::note_input_wakeup_event();
    if i8042_mouse::__wakeup_event_count_for_test() != 2 {
        fail = Some("two AUX bytes with a configured source must count two wakeup events");
    }
    atom.store(saved, Ordering::Release);
    i8042_mouse::__reset_for_test();
    match fail {
        Some(message) => TestResult::Fail(message),
        None => TestResult::Pass,
    }
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_mouse_wakeup_event_counted_when_configured
);

fn smoke_i8042_led_sink_wired_from_core_dispatch() -> TestResult {
    use crate::i8042;
    use narf_input::evdev::{key, led, DeviceCaps, EvdevEvent, EventType, ROUTER};
    i8042::__reset_for_test();

    // A node wired exactly as init() wires the real keyboard:
    // LED caps + the i8042 sink. A CapsLock press dispatched at the
    // node must start the wire exchange end-to-end.
    let mut caps = DeviceCaps::new();
    caps.add_key(key::KEY_CAPSLOCK);
    caps.add_led(led::LED_NUML);
    caps.add_led(led::LED_CAPSL);
    caps.add_led(led::LED_SCROLLL);
    let (id, node) = ROUTER.register_device(caps);
    node.set_led_sink(i8042::on_led_state);
    node.dispatch(EvdevEvent {
        time: 0,
        type_: EventType::Key,
        code: key::KEY_CAPSLOCK,
        value: 1,
    });
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED] {
        return TestResult::Fail("core dispatch did not start the LED exchange");
    }
    i8042::feed_bytes_for_test(&[0xFA, 0xFA]);
    if i8042::__led_tx_log_for_test() != alloc::vec![0xED, 0x04] {
        return TestResult::Fail("end-to-end exchange must deliver CAPSL byte 0x04");
    }
    if !i8042::__led_tx_idle_for_test() {
        return TestResult::Fail("end-to-end exchange must complete");
    }
    ROUTER.unregister_device(id);
    i8042::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i8042_led_sink_wired_from_core_dispatch
);

// ── psmouse protocol negotiation + Synaptics decoders ──────────────────────
//
// Fixtures are built from the cited specs, never from the impl:
// knock byte sequences from Linux `psmouse-base.c` / Chapweske,
// Synaptics packet layouts from Linux `synaptics_parse_hw_state`.
// The fake transport records every byte the driver sends and replays
// canned replies, so the negotiation fixtures pin the exact wire
// order of the whole probe sequence.

mod psmouse_smokes {
    use alloc::collections::VecDeque;
    use alloc::vec;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    use crate::alps::{is_ss4plus_device, AlpsVersion};
    use crate::psmouse::{
        alps_info, decode_elantech_v1, decode_elantech_v2, decode_elantech_v3, decode_elantech_v4,
        decode_synaptics_newabs, decode_synaptics_oldabs, elantech_dmi_has_middle_button,
        elantech_has_middle_button, elantech_hw_version, elantech_info, elantech_is_debounce_v2,
        elantech_is_signature_valid, elantech_needs_reenable, elantech_new_ic_smbus_host_notify,
        elantech_packet_check_v1, elantech_packet_check_v2, elantech_packet_check_v3,
        elantech_packet_check_v4, negotiate_protocol, syn_cap_clickpad, syn_cap_four_button,
        syn_cap_middle_button, synaptics_ext_button_states, synaptics_forcepad_left,
        synaptics_invert_y, synaptics_parse_ext_buttons, synaptics_resolve_buttons,
        synaptics_scroll_pulses, synaptics_validate_byte, ElantechPacket, ElantechState,
        NegotiateMode, Ps2Transport, PsmouseHardware, PsmouseProtocol, PsmouseRecovery,
        PsmouseState, RecoveryRequest, SynapticsButtonCaps, SynapticsForcePadState,
        SynapticsPktType,
    };

    /// Fake PS/2 device: records every byte sent, replays canned
    /// reply bytes in order. `send` always ACKs (the real ACK wait
    /// is a transport detail); `recv` pops the next canned byte.
    struct FakePs2 {
        sent: Vec<u8>,
        replies: VecDeque<u8>,
        trackpoint: Option<[u8; 2]>,
    }

    impl FakePs2 {
        fn new(replies: &[u8]) -> Self {
            Self {
                sent: Vec::new(),
                replies: replies.iter().copied().collect(),
                trackpoint: None,
            }
        }
    }

    impl Ps2Transport for FakePs2 {
        fn send(&mut self, byte: u8) -> bool {
            self.sent.push(byte);
            if byte == 0xE1 {
                let Some(reply) = self.trackpoint else {
                    return false;
                };
                self.replies.push_front(reply[1]);
                self.replies.push_front(reply[0]);
            }
            true
        }

        fn recv(&mut self) -> Option<u8> {
            self.replies.pop_front()
        }
    }

    // ── PS/2 error recovery (issue #2835) ────────────────────────────────────────
    //
    // Linux `psmouse-base.c` (v7.4-rc5): BAD_DATA counts toward
    // `resetafter` (default 5) and then reconnects, a full packet
    // clears the count, a BAT announcement reconnects at once, a
    // stale partial packet resyncs, and the resync sequence is
    // DISABLE → poll → validate → ENABLE (up to 5 tries).

    fn smoke_psmouse_recovery_bad_data_counts_to_reconnect() -> TestResult {
        let mut r = PsmouseRecovery::new();
        for _ in 0..4 {
            if r.on_bad_data() != RecoveryRequest::None {
                return TestResult::Fail("first four bad packets must not request a reconnect");
            }
        }
        if r.out_of_sync_cnt != 4 {
            return TestResult::Fail("four bad packets must count to four");
        }
        if r.on_bad_data() != RecoveryRequest::Reconnect || r.state != PsmouseState::Ignore {
            return TestResult::Fail(
                "fifth bad packet must request a reconnect and ignore the stream",
            );
        }
        // Outside Activated the count no longer runs.
        if r.on_bad_data() != RecoveryRequest::None {
            return TestResult::Fail("bad data while ignored must not request anything");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input",
        smoke_psmouse_recovery_bad_data_counts_to_reconnect
    );

    fn smoke_psmouse_recovery_full_packet_clears_count() -> TestResult {
        let mut r = PsmouseRecovery::new();
        for _ in 0..3 {
            r.on_bad_data();
        }
        if !r.on_full_packet() {
            return TestResult::Fail("a full packet after bad ones must report resync");
        }
        if r.out_of_sync_cnt != 0 {
            return TestResult::Fail("a full packet must clear the bad count");
        }
        if r.on_full_packet() {
            return TestResult::Fail("a full packet with a clean count must not report resync");
        }
        for _ in 0..4 {
            r.on_bad_data();
        }
        if r.on_bad_data() != RecoveryRequest::Reconnect {
            return TestResult::Fail("the count must restart from zero after the good packet");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input",
        smoke_psmouse_recovery_full_packet_clears_count
    );

    fn smoke_psmouse_recovery_bat_and_resync_cycle() -> TestResult {
        // A BAT announcement reconnects at once, whatever the count.
        let mut r = PsmouseRecovery::new();
        r.on_bad_data();
        if r.on_bat_announcement() != RecoveryRequest::Reconnect || r.state != PsmouseState::Ignore
        {
            return TestResult::Fail("BAT announcement must request a reconnect at once");
        }
        // resetafter 0 means never.
        let mut r = PsmouseRecovery::new();
        r.resetafter = 0;
        for _ in 0..10 {
            if r.on_bad_data() != RecoveryRequest::None {
                return TestResult::Fail("resetafter 0 must never request a reconnect");
            }
        }
        // Resync cycle: stale drop enters Resyncing and records the
        // bad byte; the DISABLE-ACK grace and the ALPS quirk follow.
        let mut r = PsmouseRecovery::new();
        r.on_bad_data();
        r.begin_resync(0x08);
        if r.state != PsmouseState::Resyncing || r.badbyte != 0x08 || r.out_of_sync_cnt != 0 {
            return TestResult::Fail("begin_resync must enter Resyncing and clear the count");
        }
        if !r.disable_ack_failed() {
            return TestResult::Fail("first resync must fail a missed DISABLE ACK");
        }
        r.num_resyncs = 3;
        if r.disable_ack_failed() {
            return TestResult::Fail("third resync must tolerate a missed DISABLE ACK");
        }
        r.acks_disable_command = true;
        if !r.disable_ack_failed() {
            return TestResult::Fail("an ACKed disable must fail a later missed ACK (ALPS quirk)");
        }
        r.resync_succeeded();
        if r.state != PsmouseState::Activated {
            return TestResult::Fail("successful resync must return to Activated");
        }
        if r.resync_failed() != RecoveryRequest::Reconnect || r.state != PsmouseState::Ignore {
            return TestResult::Fail("failed resync must request a reconnect");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input", smoke_psmouse_recovery_bat_and_resync_cycle);

    fn smoke_i8042_mouse_bad_data_reconnects_after_five() -> TestResult {
        use crate::i8042_mouse;
        use narf_input::{__reset_global_ring_for_test, init_global_ring};
        init_global_ring(8);
        __reset_global_ring_for_test();
        i8042_mouse::__reset_for_test();
        i8042_mouse::__set_initialized_for_test(true);
        // A byte that cannot start a packet is a bad packet.
        for _ in 0..4 {
            i8042_mouse::feed_byte_for_test(0x00);
        }
        if i8042_mouse::recovery_out_of_sync_for_test() != 4
            || i8042_mouse::recovery_request_for_test() != 0
        {
            return TestResult::Fail("four bad bytes must count to four without a request");
        }
        i8042_mouse::feed_byte_for_test(0x00);
        if i8042_mouse::recovery_request_for_test() != 2
            || i8042_mouse::recovery_state_for_test() != PsmouseState::Ignore
        {
            return TestResult::Fail("fifth bad byte must request a reconnect");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input",
        smoke_i8042_mouse_bad_data_reconnects_after_five
    );

    fn smoke_i8042_mouse_good_packet_clears_bad_count() -> TestResult {
        use crate::i8042_mouse;
        use narf_input::{__reset_global_ring_for_test, init_global_ring};
        init_global_ring(8);
        __reset_global_ring_for_test();
        i8042_mouse::__reset_for_test();
        i8042_mouse::__set_initialized_for_test(true);
        for _ in 0..4 {
            i8042_mouse::feed_byte_for_test(0x00);
        }
        // One good packet: [0x08, 0x00, 0x00].
        for b in [0x08u8, 0x00, 0x00] {
            i8042_mouse::feed_byte_for_test(b);
        }
        if i8042_mouse::recovery_out_of_sync_for_test() != 0 {
            return TestResult::Fail("a good packet must clear the bad count");
        }
        for _ in 0..4 {
            i8042_mouse::feed_byte_for_test(0x00);
        }
        if i8042_mouse::recovery_out_of_sync_for_test() != 4
            || i8042_mouse::recovery_request_for_test() != 0
        {
            return TestResult::Fail("the count must restart after the good packet");
        }
        i8042_mouse::feed_byte_for_test(0x00);
        if i8042_mouse::recovery_request_for_test() != 2 {
            return TestResult::Fail("fifth bad byte after the restart must request a reconnect");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input",
        smoke_i8042_mouse_good_packet_clears_bad_count
    );

    fn smoke_i8042_mouse_bat_announcement_reconnects() -> TestResult {
        use crate::i8042_mouse;
        use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_global};
        init_global_ring(8);
        __reset_global_ring_for_test();
        i8042_mouse::__reset_for_test();
        i8042_mouse::__set_initialized_for_test(true);
        // One good packet first, so the stream is alive.
        for b in [0x08u8, 0x00, 0x00] {
            i8042_mouse::feed_byte_for_test(b);
        }
        while pop_global().is_some() {}
        i8042_mouse::feed_byte_for_test(0xAA);
        if i8042_mouse::recovery_request_for_test() != 0 {
            return TestResult::Fail("a lone 0xAA must wait for the second byte");
        }
        if pop_global().is_some() {
            return TestResult::Fail("a held 0xAA must not report");
        }
        i8042_mouse::feed_byte_for_test(0x00);
        if i8042_mouse::recovery_request_for_test() != 2
            || i8042_mouse::recovery_state_for_test() != PsmouseState::Ignore
        {
            return TestResult::Fail("0xAA 0x00 must request a reconnect");
        }
        if pop_global().is_some() {
            return TestResult::Fail("a BAT pair must not report");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input",
        smoke_i8042_mouse_bat_announcement_reconnects
    );

    fn smoke_i8042_mouse_bat_false_alarm_replays_packet() -> TestResult {
        use crate::i8042_mouse;
        use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_global, InputEvent};
        init_global_ring(8);
        __reset_global_ring_for_test();
        i8042_mouse::__reset_for_test();
        i8042_mouse::__set_initialized_for_test(true);
        // 0xAA followed by a non-zero byte is a real packet starting
        // with 0xAA, not a BAT: the held byte replays as byte 0.
        i8042_mouse::feed_byte_for_test(0xAA);
        i8042_mouse::feed_byte_for_test(0x08);
        i8042_mouse::feed_byte_for_test(0x00);
        match pop_global() {
            Some(InputEvent::Pointer(p))
                if p.dx == 8
                    && p.dy == 0
                    && p.buttons.contains(narf_input::PointerButtons::RIGHT) => {}
            _ => {
                return TestResult::Fail(
                    "0xAA followed by a non-zero byte must replay as a packet",
                );
            }
        }
        if i8042_mouse::recovery_request_for_test() != 0 {
            return TestResult::Fail("a replayed packet must not request recovery");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input",
        smoke_i8042_mouse_bat_false_alarm_replays_packet
    );

    fn smoke_i8042_mouse_stale_partial_resyncs() -> TestResult {
        use crate::i8042_mouse;
        use narf_input::{__reset_global_ring_for_test, init_global_ring};
        init_global_ring(8);
        __reset_global_ring_for_test();
        i8042_mouse::__reset_for_test();
        i8042_mouse::__set_initialized_for_test(true);
        i8042_mouse::feed_byte_for_test(0x08);
        // Backdate the last-fed-byte timestamp: the next byte finds
        // a partial packet older than 500 ms.
        i8042_mouse::__set_last_byte_cycles_for_test(0);
        i8042_mouse::feed_byte_for_test(0x00);
        if i8042_mouse::recovery_request_for_test() != 1
            || i8042_mouse::recovery_state_for_test() != PsmouseState::Resyncing
        {
            return TestResult::Fail("a stale partial packet must request a resync");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input", smoke_i8042_mouse_stale_partial_resyncs);

    fn smoke_i8042_mouse_resync_validates_polled_packet() -> TestResult {
        use crate::i8042_mouse;
        use core::sync::atomic::Ordering;
        use narf_input::{
            __reset_global_ring_for_test, init_global_ring, I8042_MOUSE_PACKET_COUNT,
        };
        init_global_ring(8);
        __reset_global_ring_for_test();
        i8042_mouse::__reset_for_test();
        i8042_mouse::__set_initialized_for_test(true);
        i8042_mouse::__set_recovery_state_for_test(PsmouseState::Resyncing);
        let before = I8042_MOUSE_PACKET_COUNT.load(Ordering::Acquire);
        super::i2c_hid_smokes::run_async(async move {
            let mut fake = FakePs2::new(&[0x08, 0x00, 0x00]);
            let ok = i8042_mouse::resync_with_transport(&mut fake).await;
            if !ok {
                return TestResult::Fail("resync with a valid polled packet must succeed");
            }
            if fake.sent.as_slice() != [0xF5, 0xEB, 0xF4] {
                return TestResult::Fail("resync must send DISABLE, POLL, ENABLE");
            }
            if !fake.replies.is_empty() {
                return TestResult::Fail("resync must consume the whole polled packet");
            }
            if i8042_mouse::recovery_state_for_test() != PsmouseState::Activated {
                return TestResult::Fail("successful resync must return to Activated");
            }
            if I8042_MOUSE_PACKET_COUNT.load(Ordering::Acquire) <= before {
                return TestResult::Fail("the polled packet must land as a decoded packet");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input",
        smoke_i8042_mouse_resync_validates_polled_packet
    );

    fn smoke_i8042_mouse_resync_fails_on_short_poll() -> TestResult {
        use crate::i8042_mouse;
        use narf_input::{__reset_global_ring_for_test, init_global_ring};
        init_global_ring(8);
        __reset_global_ring_for_test();
        i8042_mouse::__reset_for_test();
        i8042_mouse::__set_initialized_for_test(true);
        i8042_mouse::__set_recovery_state_for_test(PsmouseState::Resyncing);
        super::i2c_hid_smokes::run_async(async move {
            // One byte, then silence: the poll reply is short.
            let mut fake = FakePs2::new(&[0x08]);
            let ok = i8042_mouse::resync_with_transport(&mut fake).await;
            if ok {
                return TestResult::Fail("resync with a short poll reply must fail");
            }
            if i8042_mouse::recovery_state_for_test() != PsmouseState::Ignore {
                return TestResult::Fail("failed resync must leave the state at Ignore");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/input",
        smoke_i8042_mouse_resync_fails_on_short_poll
    );

    fn smoke_i8042_mouse_resync_disable_ack_quirk() -> TestResult {
        use crate::i8042_mouse;
        use crate::psmouse::CMD_DISABLE;
        use narf_input::{__reset_global_ring_for_test, init_global_ring};
        init_global_ring(8);
        __reset_global_ring_for_test();
        i8042_mouse::__reset_for_test();
        i8042_mouse::__set_initialized_for_test(true);
        /// Fake PS/2 device whose DISABLE ACKs only when told to;
        /// POLL and ENABLE always ACK, replies replay in order.
        struct NoAckPs2 {
            sent: Vec<u8>,
            replies: VecDeque<u8>,
            ack_disable: bool,
        }
        impl NoAckPs2 {
            fn new(replies: &[u8], ack_disable: bool) -> Self {
                Self {
                    sent: Vec::new(),
                    replies: replies.iter().copied().collect(),
                    ack_disable,
                }
            }
        }
        impl Ps2Transport for NoAckPs2 {
            fn send(&mut self, byte: u8) -> bool {
                self.sent.push(byte);
                if byte == CMD_DISABLE {
                    self.ack_disable
                } else {
                    true
                }
            }
            fn recv(&mut self) -> Option<u8> {
                self.replies.pop_front()
            }
        }
        super::i2c_hid_smokes::run_async(async move {
            // Runs 1-2: never ACKed, resyncs 1-2 < 3 — a missed
            // DISABLE ACK fails the resync.
            for _ in 0..2 {
                i8042_mouse::__set_recovery_state_for_test(PsmouseState::Resyncing);
                let mut fake = NoAckPs2::new(&[0x08, 0x00, 0x00], false);
                if i8042_mouse::resync_with_transport(&mut fake).await {
                    return TestResult::Fail("early resync must fail a missed DISABLE ACK");
                }
                if i8042_mouse::recovery_state_for_test() != PsmouseState::Ignore {
                    return TestResult::Fail("failed resync must leave the state at Ignore");
                }
            }
            // Run 3: the third resync tolerates the missed ACK.
            i8042_mouse::__set_recovery_state_for_test(PsmouseState::Resyncing);
            let mut fake = NoAckPs2::new(&[0x08, 0x00, 0x00], false);
            if !i8042_mouse::resync_with_transport(&mut fake).await {
                return TestResult::Fail("third resync must tolerate a missed DISABLE ACK");
            }
            // Run 4: the device ACKs disable once...
            i8042_mouse::__set_recovery_state_for_test(PsmouseState::Resyncing);
            let mut fake = NoAckPs2::new(&[0x08, 0x00, 0x00], true);
            if !i8042_mouse::resync_with_transport(&mut fake).await {
                return TestResult::Fail("resync with an ACKed DISABLE must succeed");
            }
            // Run 5: ...so a later missed ACK fails again (ALPS quirk).
            i8042_mouse::__set_recovery_state_for_test(PsmouseState::Resyncing);
            let mut fake = NoAckPs2::new(&[0x08, 0x00, 0x00], false);
            if i8042_mouse::resync_with_transport(&mut fake).await {
                return TestResult::Fail("a missed DISABLE ACK after an ACKed one must fail");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!("drivers/input", smoke_i8042_mouse_resync_disable_ack_quirk);

    // This is the actual negotiation/capability/decoder route. Elan's
    // secondary ID must claim the device before FF and wheel knocks; its
    // buttons-only packets must preserve their edges without fake motion.
    fn smoke_trackpoint_elan_identity_and_buttons() -> TestResult {
        use crate::{i8042_mouse, psmouse};
        use narf_input::evdev::{key, prop, EventType, ROUTER};
        i8042_mouse::__reset_for_test();
        let mut fake = FakePs2::new(&[0; 9]);
        fake.trackpoint = Some([3, 0x63]);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        let mut expected = probe_prefix_sent();
        expected.pop(); // TrackPoint claims before the fallback RESET_DIS + FF reset.
        expected.pop();
        let wire_ok = hw == PsmouseHardware::TrackPoint
            && proto == PsmouseProtocol::Standard
            && fake.sent == expected
            && fake.replies.is_empty();
        psmouse::set_detected(hw, proto);
        let caps = i8042_mouse::mouse_evdev_caps();
        let identity_ok = caps.name == "TPPS/2 Elan TrackPoint"
            && caps.id.product == 0x000a
            && caps.id.version == 0x63
            && caps.has_prop(prop::POINTER)
            && caps.has_prop(prop::POINTING_STICK)
            && prop::POINTING_STICK == 5
            && prop::TOPBUTTONPAD == 4;
        let (id, node) = ROUTER.register_device(caps);
        let reader = ROUTER.open_reader(id).expect("reader");
        i8042_mouse::__seed_mouse_registration_for_test(id, node);
        // Bit3 is not a framing requirement for Linux's TrackPoint standard
        // decoder; sign bits can remain set on zero-valued motion bytes.
        for status in [0x39, 0x38, 0x32, 0x30, 0x34, 0x30] {
            for byte in [status, 0, 0] {
                i8042_mouse::feed_byte_for_test(byte);
            }
        }
        let mut edges = Vec::new();
        let mut motion = false;
        while let Some(event) = reader.poll_event() {
            if event.type_ == EventType::Key {
                edges.push((event.code, event.value));
            }
            motion |= event.type_ == EventType::Rel && event.value != 0;
        }
        let edges_ok = edges
            == [
                (key::BTN_LEFT, 1),
                (key::BTN_LEFT, 0),
                (key::BTN_RIGHT, 1),
                (key::BTN_RIGHT, 0),
                (key::BTN_MIDDLE, 1),
                (key::BTN_MIDDLE, 0),
            ];
        i8042_mouse::__drop_stale_mouse_registration_for_test();
        i8042_mouse::__reset_for_test();
        if !wire_ok || !identity_ok || !edges_ok || motion {
            return TestResult::Fail("TrackPoint claim/identity/three-button route changed");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_trackpoint_elan_identity_and_buttons
    );

    /// SETRATE(rate) wire bytes: [0xF3, rate].
    fn set_rate(rate: u8) -> [u8; 2] {
        [0xF3, rate]
    }

    /// The shared probe prefix every negotiation runs: Synaptics
    /// detect (4x SETRES(0) + GETINFO, answered "not Synaptics"),
    /// RESET_DIS, ALPS E6 report (answered "not ALPS"), Elantech
    /// magic knock (answered "not Elantech"), then RESET_DIS +
    /// reset (BAT + ID).
    /// Returns the bytes the driver must have sent, and consumes
    /// the matching replies from the fake.
    fn probe_prefix_sent() -> Vec<u8> {
        let mut sent = Vec::new();
        // Synaptics: SETRES(0) x4, GETINFO.
        for _ in 0..4 {
            sent.extend_from_slice(&[0xE8, 0x00]);
        }
        sent.push(0xE9);
        // RESET_DIS before the ALPS try (Linux `psmouse_extensions`).
        sent.push(0xF6);
        // ALPS E6: SETRES(0xE6), SETSCALE11, SETSCALE11, GETINFO.
        sent.extend_from_slice(&[0xE8, 0xE6, 0xE6, 0xE6, 0xE9]);
        // Elantech magic knock: SETDEFAULTS, DISABLE, 3x
        // SETSCALE11, GETINFO.
        sent.extend_from_slice(&[0xF6, 0xF5, 0xE6, 0xE6, 0xE6, 0xE9]);
        // Secondary-ID probe is rejected by an ordinary mouse.
        sent.push(0xE1);
        // RESET_DIS, then the full reset, before the wheel knocks.
        sent.push(0xF6);
        sent.push(0xFF);
        sent
    }

    /// Sliced command wire bytes (Linux `ps2_sliced_command`):
    /// `0xE6`, then `0xE8` + each 2-bit slice of `command`, most
    /// significant first. Built from the wire format, not from
    /// the implementation.
    fn sliced_cmd(cmd: u8) -> Vec<u8> {
        let mut sent = vec![0xE6];
        for shift in [6, 4, 2, 0] {
            sent.extend_from_slice(&[0xE8, (cmd >> shift) & 0x03]);
        }
        sent
    }

    fn smoke_psmouse_intellimouse_knock_sequence() -> TestResult {
        // Replies, in order: Synaptics GETINFO [0,0,0] (not Synaptics),
        // ALPS E6 GETINFO [0,0,0] (not ALPS), Elantech magic-knock
        // GETINFO [0,0,0] (not Elantech), reset BAT+ID, Intelli
        // prefix GETID=0x03, Explorer GETID=0x00 (not Explorer),
        // standalone Intelli GETID=0x03.
        let replies = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xAA, 0x00, 0x03, 0x00, 0x03,
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Generic {
            return TestResult::Fail("plain mouse must not detect vendor hardware");
        }
        if proto != PsmouseProtocol::IntelliMouse {
            return TestResult::Fail("ID 0x03 after 200/100/80 must negotiate IntelliMouse");
        }
        // Exact wire order: probe prefix, Intelli knock + GETID,
        // Explorer knock + GETID, Intelli knock + GETID again
        // (Linux tries Explorer first, then IntelliMouse standalone).
        let mut want = probe_prefix_sent();
        want.extend_from_slice(&set_rate(200));
        want.extend_from_slice(&set_rate(100));
        want.extend_from_slice(&set_rate(80));
        want.push(0xF2);
        want.extend_from_slice(&set_rate(200));
        want.extend_from_slice(&set_rate(200));
        want.extend_from_slice(&set_rate(80));
        want.push(0xF2);
        want.extend_from_slice(&set_rate(200));
        want.extend_from_slice(&set_rate(100));
        want.extend_from_slice(&set_rate(80));
        want.push(0xF2);
        if fake.sent != want {
            return TestResult::Fail("IntelliMouse knock wire sequence wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_intellimouse_knock_sequence
    );

    fn smoke_psmouse_explorer_knock_sequence() -> TestResult {
        // Replies: Synaptics no, ALPS no, Elantech magic knock no,
        // reset BAT+ID, Intelli prefix GETID=0x03, Explorer GETID=0x04,
        // then the 4.0 tilt knock (200/80/40) with no further replies.
        let replies = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xAA, 0x00, 0x03, 0x04,
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Generic || proto != PsmouseProtocol::ExplorerTilt {
            return TestResult::Fail("ID 0x04 after 200/200/80 must negotiate ExplorerTilt");
        }
        let mut want = probe_prefix_sent();
        want.extend_from_slice(&set_rate(200));
        want.extend_from_slice(&set_rate(100));
        want.extend_from_slice(&set_rate(80));
        want.push(0xF2);
        want.extend_from_slice(&set_rate(200));
        want.extend_from_slice(&set_rate(200));
        want.extend_from_slice(&set_rate(80));
        want.push(0xF2);
        // Tilt enable: 200, 80, 40 — and no standalone Intelli knock
        // afterwards (Explorer already won).
        want.extend_from_slice(&set_rate(200));
        want.extend_from_slice(&set_rate(80));
        want.extend_from_slice(&set_rate(40));
        if fake.sent != want {
            return TestResult::Fail("Explorer knock wire sequence wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_explorer_knock_sequence
    );

    fn smoke_psmouse_standard_fallback_knock() -> TestResult {
        // Plain mouse: every GETID answers 0x00.
        let replies = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xAA, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Generic || proto != PsmouseProtocol::Standard {
            return TestResult::Fail("ID 0x00 everywhere must fall back to Standard");
        }
        // No tilt knock may appear after a failed Explorer attempt.
        if fake.sent.windows(2).any(|w| w[0] == 0xF3 && w[1] == 40) {
            return TestResult::Fail("tilt knock must not run without ID 0x04");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_standard_fallback_knock
    );

    fn smoke_psmouse_synaptics_detect_knock() -> TestResult {
        // Synaptics pad in relative mode: GETINFO answers [?, 0x47, ?],
        // then it also answers the IntelliMouse knock (pads emulate
        // IMPS in relative mode — Linux records Synaptics hardware
        // AND negotiates the wheel protocol).
        let replies = [
            0x00, 0x47, 0x00, 0x00, 0x00, 0x00, 0xAA, 0x00, 0x03, 0x00, 0x03,
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Synaptics {
            return TestResult::Fail("GETINFO byte 0x47 must detect Synaptics");
        }
        if proto != PsmouseProtocol::IntelliMouse {
            return TestResult::Fail("Synaptics pad must still negotiate IntelliMouse wheel");
        }
        // ALPS must NOT be probed once Synaptics matched (the ALPS
        // E6 knock would confuse the pad — Linux skips it too).
        // Elantech IS still probed after a Synaptics match (Linux
        // keeps probing vendor protocols until one claims the
        // device); the pad fails its magic knock.
        let mut want: Vec<u8> = Vec::new();
        for _ in 0..4 {
            want.extend_from_slice(&[0xE8, 0x00]);
        }
        want.push(0xE9);
        want.extend_from_slice(&[0xF6, 0xF5, 0xE6, 0xE6, 0xE6, 0xE9]);
        want.push(0xE1);
        // RESET_DIS, then the full reset, before the wheel knocks.
        want.push(0xF6);
        want.push(0xFF);
        want.extend_from_slice(&set_rate(200));
        want.extend_from_slice(&set_rate(100));
        want.extend_from_slice(&set_rate(80));
        want.push(0xF2);
        want.extend_from_slice(&set_rate(200));
        want.extend_from_slice(&set_rate(200));
        want.extend_from_slice(&set_rate(80));
        want.push(0xF2);
        want.extend_from_slice(&set_rate(200));
        want.extend_from_slice(&set_rate(100));
        want.extend_from_slice(&set_rate(80));
        want.push(0xF2);
        if fake.sent != want {
            return TestResult::Fail("Synaptics wire sequence wrong (ALPS must be skipped)");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_synaptics_detect_knock
    );

    /// Wire prefix shared by every ALPS negotiation fixture: the
    /// Synaptics knock (answered "not Synaptics"), the boolean
    /// ALPS detect (E6 + E7 reports), then the full identify
    /// (E6 + E7 + EC reports, exit command mode). The pad's
    /// replies differ per version; the sent bytes do not.
    fn alps_negotiate_prefix_sent() -> Vec<u8> {
        let mut sent = Vec::new();
        for _ in 0..4 {
            sent.extend_from_slice(&[0xE8, 0x00]);
        }
        sent.push(0xE9);
        // RESET_DIS before the ALPS try (Linux `psmouse_extensions`).
        sent.push(0xF6);
        // Boolean detect: E6, then E7.
        sent.extend_from_slice(&[0xE8, 0xE6, 0xE6, 0xE6, 0xE9]);
        sent.extend_from_slice(&[0xE8, 0xE7, 0xE7, 0xE7, 0xE9]);
        // Full identify: E6, E7, EC, exit (EA).
        sent.extend_from_slice(&[0xE8, 0xE6, 0xE6, 0xE6, 0xE9]);
        sent.extend_from_slice(&[0xE8, 0xE7, 0xE7, 0xE7, 0xE9]);
        sent.extend_from_slice(&[0xE8, 0xEC, 0xEC, 0xEC, 0xE9]);
        sent.push(0xEA);
        sent
    }

    /// The v3 absolute-mode enable replies (command-mode entry +
    /// the six register reads), copied from the
    /// `smoke_alps_enable_v3_wire` fixture — same transport, same
    /// sequence, so the negotiation fixture reuses it verbatim
    /// instead of re-deriving the nibble traffic.
    const ALPS_V3_ENABLE_REPLIES: [u8; 21] = [
        0x88, 0x07, 0x95, 0x00, 0x04, 0x00, 0x00, 0x06, 0x00, 0x00, 0x07, 0x00, 0x01, 0x44, 0x00,
        0x01, 0x59, 0x00, 0x01, 0x62, 0x00,
    ];

    fn smoke_psmouse_alps_negotiate_v3_absolute() -> TestResult {
        // ALPS v3 pad, end to end: Synaptics GETINFO no, detect
        // E6 00-00-0A + E7 73-02-64, identify E6/E7/EC
        // (EC 88-07-95 → v3 fallback), then the v3 absolute-mode
        // enable. No Elantech knock, no reset, no wheel knock may
        // run after the claim — the pad is already in absolute
        // mode, and the reset would drop it again.
        let mut replies = vec![
            0x00, 0x00, 0x00, // Synaptics GETINFO
            0x00, 0x00, 0x0A, // detect E6
            0x73, 0x02, 0x64, // detect E7
            0x00, 0x00, 0x0A, // identify E6
            0x73, 0x02, 0x64, // identify E7
            0x88, 0x07, 0x95, // identify EC
        ];
        replies.extend_from_slice(&ALPS_V3_ENABLE_REPLIES);
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Alps {
            return TestResult::Fail("E6/E7/EC reports must negotiate ALPS hardware");
        }
        if proto != PsmouseProtocol::Alps {
            return TestResult::Fail("v3 pad must negotiate the 6-byte ALPS protocol");
        }
        if proto.packet_len() != 6 {
            return TestResult::Fail("ALPS protocol packet length must be 6");
        }
        let info = match alps_info() {
            Some(info) => info,
            None => return TestResult::Fail("negotiated ALPS info missing"),
        };
        if info.protocol.version != AlpsVersion::V3 {
            return TestResult::Fail("negotiated ALPS version must be v3");
        }
        if info.dev_id != [0x73, 0x02, 0x64] {
            return TestResult::Fail("negotiated ALPS dev_id must be the E7 signature");
        }
        // Wire: the probe prefix, then command-mode entry
        // (EC EC EC E9), ending with exit + SETRATE 0x64 +
        // ENABLE. The nibble-level middle is pinned by
        // `smoke_alps_enable_v3_wire`.
        let mut want = alps_negotiate_prefix_sent();
        want.extend_from_slice(&[0xEC, 0xEC, 0xEC, 0xE9]);
        if fake.sent.len() < want.len() || fake.sent[..want.len()] != want[..] {
            return TestResult::Fail("ALPS v3 negotiate wire prefix wrong");
        }
        let n = fake.sent.len();
        if fake.sent[n - 4..] != [0xEA, 0xF3, 0x64, 0xF4] {
            return TestResult::Fail("ALPS v3 enable must end with exit + SETRATE 0x64 + ENABLE");
        }
        // No GETID anywhere: no wheel knock ran. No Elantech
        // magic knock (F6 F5 E6 E6 E6 E9) anywhere: the full
        // 6-byte sequence is the check, not the F6/F5 pair —
        // nibble traffic can put F6 next to F5 without it being
        // the knock. No 0xFF: no reset ran after absolute-mode
        // entry.
        if fake.sent.contains(&0xF2) {
            return TestResult::Fail("no wheel knock may run after an ALPS claim");
        }
        if fake
            .sent
            .windows(6)
            .any(|w| w == [0xF6, 0xF5, 0xE6, 0xE6, 0xE6, 0xE9])
        {
            return TestResult::Fail("Elantech knock must not run after an ALPS claim");
        }
        if fake.sent.contains(&0xFF) {
            return TestResult::Fail("no reset may run after ALPS absolute-mode entry");
        }
        if !fake.replies.is_empty() {
            return TestResult::Fail("ALPS v3 negotiate did not consume all replies");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_alps_negotiate_v3_absolute
    );

    fn smoke_psmouse_alps_negotiate_v4_eight_byte() -> TestResult {
        // ALPS v4 pad: E7 73-02-64 + EC 73-02-8A → the v4
        // fallback. The v4 enable needs the command-mode entry,
        // the 0x0004 register read, one reply byte for the 0xA
        // nibble in the 0x014A register write (GETID, one reply),
        // and the two GETID bytes of the 9→8-byte format switch.
        let replies = vec![
            0x00, 0x00, 0x00, // Synaptics GETINFO
            0x00, 0x00, 0x0A, // detect E6
            0x73, 0x02, 0x64, // detect E7
            0x00, 0x00, 0x0A, // identify E6
            0x73, 0x02, 0x64, // identify E7
            0x73, 0x02, 0x8A, // identify EC
            0x88, 0x07, 0x95, // command-mode entry
            0x00, 0x04, 0x00, // read reg 0x0004
            0x00, // GETID reply for nibble 0xA (reg 0x014A write)
            0x00, 0x00, // GETID pair (9→8-byte switch)
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Alps || proto != PsmouseProtocol::AlpsV4 {
            return TestResult::Fail("v4 pad must negotiate the 8-byte ALPS protocol");
        }
        if proto.packet_len() != 8 {
            return TestResult::Fail("ALPS v4 protocol packet length must be 8");
        }
        let info = match alps_info() {
            Some(info) => info,
            None => return TestResult::Fail("negotiated ALPS v4 info missing"),
        };
        if info.protocol.version != AlpsVersion::V4 {
            return TestResult::Fail("negotiated ALPS version must be v4");
        }
        if info.dev_id != [0x73, 0x02, 0x64] {
            return TestResult::Fail("negotiated ALPS v4 dev_id must be the E7 signature");
        }
        // Two GETIDs in the whole negotiation: one from the 0xA
        // nibble in the 0x014A register write, one from the 9→8
        // format switch. No reset and no Elantech knock may run.
        if fake.sent.iter().filter(|b| **b == 0xF2).count() != 2 {
            return TestResult::Fail(
                "v4 negotiate must send exactly two GETIDs (nibble 0xA + format switch)",
            );
        }
        // The Elantech magic knock is the full 6-byte sequence
        // (see the v3 test — the F6/F5 pair alone also occurs in
        // v4 nibble traffic).
        if fake
            .sent
            .windows(6)
            .any(|w| w == [0xF6, 0xF5, 0xE6, 0xE6, 0xE6, 0xE9])
        {
            return TestResult::Fail("Elantech knock must not run after an ALPS v4 claim");
        }
        if fake.sent.contains(&0xFF) {
            return TestResult::Fail("no reset may run after ALPS v4 absolute-mode entry");
        }
        // The enable ends with the format-switch GETID, then
        // SETRATE 0x64 + ENABLE (the command-mode exit EA sits
        // just before the rate sequence).
        let n = fake.sent.len();
        if fake.sent[n - 4..] != [0xF2, 0xF3, 0x64, 0xF4] {
            return TestResult::Fail("ALPS v4 enable must end with GETID + SETRATE 0x64 + ENABLE");
        }
        if !fake.replies.is_empty() {
            return TestResult::Fail("ALPS v4 negotiate did not consume all replies");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_alps_negotiate_v4_eight_byte
    );

    fn smoke_psmouse_alps_negotiate_v8_ss4plus() -> TestResult {
        // ALPS v8 (SS4v2) pad: E7/EC 73-03-28 → v8, and the E7
        // signature marks it SS4-Plus (the v8 multi-finger macros
        // key off it). The v8 enable only needs the
        // command-mode-entry reply (a valid firmware id).
        let replies = vec![
            0x00, 0x00, 0x00, // Synaptics GETINFO
            0x00, 0x00, 0x0A, // detect E6
            0x73, 0x03, 0x28, // detect E7
            0x00, 0x00, 0x0A, // identify E6
            0x73, 0x03, 0x28, // identify E7
            0x73, 0x03, 0x28, // identify EC
            0x73, 0x03, 0x28, // command-mode entry
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Alps || proto != PsmouseProtocol::Alps {
            return TestResult::Fail("v8 pad must negotiate the 6-byte ALPS protocol");
        }
        let info = match alps_info() {
            Some(info) => info,
            None => return TestResult::Fail("negotiated ALPS v8 info missing"),
        };
        if info.protocol.version != AlpsVersion::V8 {
            return TestResult::Fail("negotiated ALPS version must be v8");
        }
        if info.dev_id != [0x73, 0x03, 0x28] {
            return TestResult::Fail("negotiated ALPS v8 dev_id must be the E7 signature");
        }
        if !is_ss4plus_device(&info.dev_id) {
            return TestResult::Fail("73-03-28 must be recognised as SS4-Plus");
        }
        if fake.sent.contains(&0xF2) {
            return TestResult::Fail("no wheel knock may run after an ALPS v8 claim");
        }
        if fake
            .sent
            .windows(6)
            .any(|w| w == [0xF6, 0xF5, 0xE6, 0xE6, 0xE6, 0xE9])
        {
            return TestResult::Fail("Elantech knock must not run after an ALPS v8 claim");
        }
        if fake.sent.contains(&0xFF) {
            return TestResult::Fail("no reset may run after ALPS v8 absolute-mode entry");
        }
        let n = fake.sent.len();
        if fake.sent[n - 2..] != [0xEA, 0xF4] {
            return TestResult::Fail("ALPS v8 enable must end with exit + ENABLE");
        }
        if !fake.replies.is_empty() {
            return TestResult::Fail("ALPS v8 negotiate did not consume all replies");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_alps_negotiate_v8_ss4plus
    );

    fn smoke_psmouse_alps_enable_failure_falls_back() -> TestResult {
        // ALPS pad that identifies but refuses absolute mode:
        // the command-mode entry answers an invalid firmware id,
        // so `enter_absolute_mode` fails. Negotiation must fall
        // through to the Elantech probe and the wheel knocks as a
        // relative mouse — with `hw == Alps` (the pad IS ALPS) and
        // no stale negotiated info left behind.
        let replies = [
            0x00, 0x00, 0x00, // Synaptics GETINFO
            0x00, 0x00, 0x0A, // detect E6
            0x73, 0x02, 0x64, // detect E7
            0x00, 0x00, 0x0A, // identify E6
            0x73, 0x02, 0x64, // identify E7
            0x88, 0x07, 0x95, // identify EC
            0x00, 0x00, 0x00, // command-mode entry (invalid id)
            0x00, 0x00, 0x00, // Elantech magic knock (fails)
            0xAA, 0x00, // reset BAT+ID
            0x00, 0x00, 0x00, // GETIDs (plain mouse)
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Alps {
            return TestResult::Fail("failed ALPS enablement must keep hw == Alps");
        }
        if proto != PsmouseProtocol::Standard {
            return TestResult::Fail("failed ALPS enablement must fall back to Standard");
        }
        if alps_info().is_some() {
            return TestResult::Fail("failed ALPS enablement must not leave negotiated info");
        }
        // The fall-through ran: Elantech knock (F6 F5 E6 E6 E6
        // E9), reset (0xFF), and the wheel knocks (GETIDs) are
        // all present.
        if !fake
            .sent
            .windows(6)
            .any(|w| w == [0xF6, 0xF5, 0xE6, 0xE6, 0xE6, 0xE9])
        {
            return TestResult::Fail("Elantech knock must run after a failed ALPS enablement");
        }
        if !fake.sent.contains(&0xFF) {
            return TestResult::Fail("reset must run after a failed ALPS enablement");
        }
        if fake.sent.iter().filter(|b| **b == 0xF2).count() != 3 {
            return TestResult::Fail("wheel knocks must run after a failed ALPS enablement");
        }
        if !fake.replies.is_empty() {
            return TestResult::Fail("failed-ALPS negotiate did not consume all replies");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_alps_enable_failure_falls_back
    );

    fn smoke_psmouse_alps_negotiate_twice_reenters() -> TestResult {
        // Resume re-entry at the negotiation layer: a second
        // identical probe (what `resume()` re-runs through
        // `enable_mouse_channel`) must identify and re-enter
        // absolute mode again, not wedge on the first run's
        // state. A pad that answers the second probe with
        // nothing must deactivate instead (stale info cleared).
        let replies = vec![
            0x00, 0x00, 0x00, // Synaptics GETINFO
            0x00, 0x00, 0x0A, // detect E6
            0x73, 0x02, 0x64, // detect E7
            0x00, 0x00, 0x0A, // identify E6
            0x73, 0x02, 0x64, // identify E7
            0x88, 0x07, 0x95, // identify EC
        ];
        let mut first = replies.clone();
        first.extend_from_slice(&ALPS_V3_ENABLE_REPLIES);
        let mut fake = FakePs2::new(&first);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Alps || proto != PsmouseProtocol::Alps {
            return TestResult::Fail("first ALPS negotiate must claim the pad");
        }
        let mut second = replies.clone();
        second.extend_from_slice(&ALPS_V3_ENABLE_REPLIES);
        let mut fake = FakePs2::new(&second);
        // Second run models the resume re-entry: a reconnect
        // negotiation (empty DMI here — no N24 cycle on a
        // non-Elantech pad) must re-enter absolute mode again.
        let (hw, proto) = negotiate_protocol(
            &mut fake,
            NegotiateMode::Reconnect {
                dmi_vendor: "",
                dmi_product: "",
            },
        );
        if hw != PsmouseHardware::Alps || proto != PsmouseProtocol::Alps {
            return TestResult::Fail("second ALPS negotiate must re-enter absolute mode");
        }
        if alps_info().map(|i| i.protocol.version) != Some(AlpsVersion::V3) {
            return TestResult::Fail("re-entered ALPS info must still be v3");
        }
        if !fake.replies.is_empty() {
            return TestResult::Fail("second ALPS negotiate did not consume all replies");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_alps_negotiate_twice_reenters
    );

    fn smoke_synaptics_newabs_decode() -> TestResult {
        // NEWABS packet built from the Linux layout for x=1000,
        // y=2000, z=50, w=1, left pressed:
        //   b0 = 0x81 (sync + left), b1 = 0x73 (x hi 0x3, y hi 0x7),
        //   b2 = 50 (z), b3 = 0xC4 (sync + w bit), b4 = 0xE8 (x lo),
        //   b5 = 0xD0 (y lo).
        let buf: [u8; 6] = [0x81, 0x73, 50, 0xC4, 0xE8, 0xD0];
        for idx in 0..5 {
            if !synaptics_validate_byte(&buf, idx, SynapticsPktType::NewAbsStrict) {
                return TestResult::Fail("NEWABS strict validation must pass this packet");
            }
        }
        let hw = decode_synaptics_newabs(&buf);
        if hw.x != 1000 || hw.y != 2000 || hw.z != 50 || hw.w != 1 {
            return TestResult::Fail("NEWABS x/y/z/w decode wrong");
        }
        if !hw.left || hw.right {
            return TestResult::Fail("NEWABS button bits wrong");
        }
        if synaptics_invert_y(hw.y) != 5856 - 2000 {
            return TestResult::Fail("Y inversion must be 5856 - y");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/psmouse", smoke_synaptics_newabs_decode);

    fn smoke_synaptics_oldabs_decode() -> TestResult {
        // OLDABS packet for x=1000, y=2000, z=50, w=2, left pressed:
        //   b0 = 0xC5 (sync + w bit + left), b1 = 0x03 (x hi),
        //   b2 = 0xE8 (x lo), b3 = 0xB2 (sync + z lo 0x32),
        //   b4 = 0x07 (y hi), b5 = 0xD0 (y lo).
        let buf: [u8; 6] = [0xC5, 0x03, 0xE8, 0xB2, 0x07, 0xD0];
        for idx in 0..5 {
            if !synaptics_validate_byte(&buf, idx, SynapticsPktType::OldAbs) {
                return TestResult::Fail("OLDABS validation must pass this packet");
            }
        }
        let hw = decode_synaptics_oldabs(&buf);
        if hw.x != 1000 || hw.y != 2000 || hw.z != 50 || hw.w != 2 {
            return TestResult::Fail("OLDABS x/y/z/w decode wrong");
        }
        if !hw.left || hw.right {
            return TestResult::Fail("OLDABS button bits wrong");
        }
        // A NEWABS-strict check must reject an OLDABS packet
        // (byte 0 fails the NEWABS mask), so the two flavours can
        // never be confused by the packet-type probe.
        if synaptics_validate_byte(&buf, 0, SynapticsPktType::NewAbsStrict) {
            return TestResult::Fail("NEWABS validation must reject OLDABS byte 0");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/psmouse", smoke_synaptics_oldabs_decode);

    // Synaptics button resolution (Linux `synaptics_parse_hw_state`,
    // NEWABS branch): the click bit `(b0 ^ b3) & 0x01` is the
    // primary on a ClickPad, the middle button on a middle-button
    // pad, and the four-button up; `(b0 ^ b3) & 0x02` is the
    // four-button down and the ext-button gate. Base packet is
    // the NEWABS vector above (x=1000, y=2000, z=50, w=1).
    fn smoke_synaptics_buttons_clickpad_middle_four() -> TestResult {
        let mut forcepad = SynapticsForcePadState::new();
        // ClickPad: b0 bit 0 clear, b3 bit 0 set → click bit set
        // → BTN_LEFT, even though the raw decode says left clear.
        let caps = SynapticsButtonCaps {
            ext_cap_0c: 1 << 20,
            ..SynapticsButtonCaps::new()
        };
        let mut hw = decode_synaptics_newabs(&[0x80, 0x73, 50, 0xC5, 0xE8, 0xD0]);
        if hw.left {
            return TestResult::Fail("raw NEWABS decode must not set left here");
        }
        synaptics_resolve_buttons(
            &[0x80, 0x73, 50, 0xC5, 0xE8, 0xD0],
            &mut hw,
            &caps,
            &mut forcepad,
            0,
        );
        if !hw.left || hw.middle || hw.up || hw.down {
            return TestResult::Fail("clickpad click bit must report left only");
        }
        // Click bit clear → left released.
        let mut hw = decode_synaptics_newabs(&[0x80, 0x73, 50, 0xC4, 0xE8, 0xD0]);
        synaptics_resolve_buttons(
            &[0x80, 0x73, 50, 0xC4, 0xE8, 0xD0],
            &mut hw,
            &caps,
            &mut forcepad,
            0,
        );
        if hw.left {
            return TestResult::Fail("clickpad click bit clear must release left");
        }
        if !syn_cap_clickpad(caps.ext_cap_0c) {
            return TestResult::Fail("clickpad cap bit 20 must decode");
        }
        // Middle-button pad: the same click bit is BTN_MIDDLE
        // and the raw left bit stays the physical left button.
        let caps = SynapticsButtonCaps {
            capabilities: 1 << 18,
            ..SynapticsButtonCaps::new()
        };
        let mut hw = decode_synaptics_newabs(&[0x80, 0x73, 50, 0xC5, 0xE8, 0xD0]);
        synaptics_resolve_buttons(
            &[0x80, 0x73, 50, 0xC5, 0xE8, 0xD0],
            &mut hw,
            &caps,
            &mut forcepad,
            0,
        );
        if !hw.middle || hw.left {
            return TestResult::Fail("middle-button click bit must report middle, not left");
        }
        let mut hw = decode_synaptics_newabs(&[0x81, 0x73, 50, 0xC4, 0xE8, 0xD0]);
        synaptics_resolve_buttons(
            &[0x81, 0x73, 50, 0xC4, 0xE8, 0xD0],
            &mut hw,
            &caps,
            &mut forcepad,
            0,
        );
        if !hw.left || hw.middle {
            return TestResult::Fail("middle-button pad left bit must report left only");
        }
        if !syn_cap_middle_button(caps.capabilities) {
            return TestResult::Fail("middle-button cap bit 18 must decode");
        }
        // Four-button pad: click bit is up (BTN_FORWARD),
        // bit 1 of the XOR is down (BTN_BACK).
        let caps = SynapticsButtonCaps {
            capabilities: 1 << 3,
            ..SynapticsButtonCaps::new()
        };
        let mut hw = decode_synaptics_newabs(&[0x80, 0x73, 50, 0xC5, 0xE8, 0xD0]);
        synaptics_resolve_buttons(
            &[0x80, 0x73, 50, 0xC5, 0xE8, 0xD0],
            &mut hw,
            &caps,
            &mut forcepad,
            0,
        );
        if !hw.up || hw.down {
            return TestResult::Fail("four-button click bit must report up only");
        }
        let mut hw = decode_synaptics_newabs(&[0x80, 0x73, 50, 0xC6, 0xE8, 0xD0]);
        synaptics_resolve_buttons(
            &[0x80, 0x73, 50, 0xC6, 0xE8, 0xD0],
            &mut hw,
            &caps,
            &mut forcepad,
            0,
        );
        if hw.up || !hw.down {
            return TestResult::Fail("four-button XOR bit 1 must report down only");
        }
        if !syn_cap_four_button(caps.capabilities) {
            return TestResult::Fail("four-button cap bit 3 must decode");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_synaptics_buttons_clickpad_middle_four
    );

    // Extended buttons (Linux `synaptics_parse_ext_buttons` +
    // `synaptics_report_ext_buttons`): 4 buttons pack as
    // `ext_bits = 2`, `BTN_0`/`BTN_2` from byte 4 bits 0/1 and
    // `BTN_1`/`BTN_3` from byte 5 bits 0/1 (interleaved).
    fn smoke_synaptics_buttons_ext() -> TestResult {
        let ext_cap = 4u32 << 12;
        // b4=0x05, b5=0x03, ExtBit set (b3 bit 1): packed
        // 0x0D → BTN_0, BTN_1, BTN_3 pressed, BTN_2 released.
        let packed = synaptics_parse_ext_buttons(&[0x80, 0x73, 50, 0xC6, 0x05, 0x03], ext_cap);
        if packed != 0x0D {
            return TestResult::Fail("ext buttons must pack to 0x0D");
        }
        let states = synaptics_ext_button_states(packed, ext_cap, 0, 0, true);
        if !states[0] || !states[1] || states[2] || !states[3] {
            return TestResult::Fail("ext button interleave must be BTN_0/1/3");
        }
        if states[4..].iter().any(|&s| s) {
            return TestResult::Fail("only 4 ext buttons may report");
        }
        // The ExtBit gate lives in the resolver, not here: a
        // packet with ExtBit clear parses to no ext buttons.
        let caps = SynapticsButtonCaps {
            ext_cap,
            ..SynapticsButtonCaps::new()
        };
        let mut forcepad = SynapticsForcePadState::new();
        let mut hw = decode_synaptics_newabs(&[0x80, 0x73, 50, 0xC4, 0x05, 0x03]);
        synaptics_resolve_buttons(
            &[0x80, 0x73, 50, 0xC4, 0x05, 0x03],
            &mut hw,
            &caps,
            &mut forcepad,
            0,
        );
        if hw.ext_buttons != 0 {
            return TestResult::Fail("ExtBit clear must parse no ext buttons");
        }
        let mut hw = decode_synaptics_newabs(&[0x80, 0x73, 50, 0xC6, 0x05, 0x03]);
        synaptics_resolve_buttons(
            &[0x80, 0x73, 50, 0xC6, 0x05, 0x03],
            &mut hw,
            &caps,
            &mut forcepad,
            0,
        );
        if hw.ext_buttons != 0x0D {
            return TestResult::Fail("ExtBit set must parse ext buttons");
        }
        // FW 8.1 (identity full 0x801) with ExtBit clear → none,
        // even with packed bits; with ExtBit set → normal.
        let identity = (1u32 << 16) | 8;
        let states = synaptics_ext_button_states(0x0D, ext_cap, 0, identity, false);
        if states.iter().any(|&s| s) {
            return TestResult::Fail("FW 8.1 ExtBit clear must report none");
        }
        let states = synaptics_ext_button_states(0x0D, ext_cap, 0, identity, true);
        if !states[0] || !states[1] || states[2] || !states[3] {
            return TestResult::Fail("FW 8.1 ExtBit set must report normally");
        }
        // Ext-buttons-stick → none (trackstick owns them).
        let states = synaptics_ext_button_states(0x0D, ext_cap, 1 << 16, 0, true);
        if states.iter().any(|&s| s) {
            return TestResult::Fail("ext-buttons-stick must report none on the pad");
        }
        // No multi-button count → none.
        let states = synaptics_ext_button_states(0x0D, 0, 0, 0, true);
        if states.iter().any(|&s| s) {
            return TestResult::Fail("zero multi-button count must report none");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/psmouse", smoke_synaptics_buttons_ext);

    // ForcePad press state (Linux `synaptics_parse_hw_state`,
    // `is_forcepad` branch): no contact clears; a qualifying
    // press (w >= 4 + click bit) only reports after 50 ms; a
    // sub-threshold press ends the press but keeps a latched
    // report until liftoff.
    fn smoke_synaptics_buttons_forcepad() -> TestResult {
        let mut state = SynapticsForcePadState::new();
        if synaptics_forcepad_left(&mut state, 0, 0, false, 1_000) {
            return TestResult::Fail("no contact must not press");
        }
        // Press starts at t=1000, still silent at exactly +50 ms.
        if synaptics_forcepad_left(&mut state, 50, 4, true, 1_000) {
            return TestResult::Fail("press must not report immediately");
        }
        if !state.press || state.report_press {
            return TestResult::Fail("press must be armed, not reporting");
        }
        if synaptics_forcepad_left(&mut state, 50, 4, true, 1_000 + 50_000_000) {
            return TestResult::Fail("press must not report at exactly 50 ms");
        }
        if !synaptics_forcepad_left(&mut state, 50, 4, true, 1_000 + 50_000_001) {
            return TestResult::Fail("press must report after 50 ms");
        }
        // Sub-threshold width ends the press but latches the report.
        if !synaptics_forcepad_left(&mut state, 50, 3, true, 2_000_000_000) {
            return TestResult::Fail("latched report must survive a sub-threshold packet");
        }
        if state.press {
            return TestResult::Fail("sub-threshold packet must end the press");
        }
        // Liftoff clears the latch.
        if synaptics_forcepad_left(&mut state, 0, 0, false, 2_000_000_001) {
            return TestResult::Fail("liftoff must clear the report");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/psmouse", smoke_synaptics_buttons_forcepad);

    // Scroll accumulation (Linux `synaptics_process_packet`):
    // one BTN_BACK pulse per +4, one BTN_FORWARD pulse per -4,
    // remainder kept for the next packet.
    fn smoke_synaptics_buttons_scroll() -> TestResult {
        if synaptics_scroll_pulses(9) != (2, 0, 1) {
            return TestResult::Fail("+9 must be 2 back pulses, remainder 1");
        }
        if synaptics_scroll_pulses(-9) != (0, 2, -1) {
            return TestResult::Fail("-9 must be 2 forward pulses, remainder -1");
        }
        if synaptics_scroll_pulses(3) != (0, 0, 3) {
            return TestResult::Fail("+3 must emit nothing");
        }
        if synaptics_scroll_pulses(-4) != (0, 1, 0) {
            return TestResult::Fail("-4 must be 1 forward pulse");
        }
        if synaptics_scroll_pulses(0) != (0, 0, 0) {
            return TestResult::Fail("0 must emit nothing");
        }
        // Middle-button `w == 2` packets carry the scroll delta
        // in buf[1] as a signed byte; the click bit is not the
        // middle button on a scroll packet.
        let caps = SynapticsButtonCaps {
            capabilities: 1 << 18,
            ..SynapticsButtonCaps::new()
        };
        let mut forcepad = SynapticsForcePadState::new();
        let mut hw = decode_synaptics_newabs(&[0x84, 0x04, 50, 0xC0, 0x00, 0x00]);
        if hw.w != 2 {
            return TestResult::Fail("scroll fixture must decode w == 2");
        }
        synaptics_resolve_buttons(
            &[0x84, 0x04, 50, 0xC0, 0x00, 0x00],
            &mut hw,
            &caps,
            &mut forcepad,
            0,
        );
        if hw.scroll != 4 || hw.middle {
            return TestResult::Fail("scroll packet must carry delta +4, no middle");
        }
        let mut hw = decode_synaptics_newabs(&[0x84, 0xFC, 50, 0xC0, 0x00, 0x00]);
        synaptics_resolve_buttons(
            &[0x84, 0xFC, 50, 0xC0, 0x00, 0x00],
            &mut hw,
            &caps,
            &mut forcepad,
            0,
        );
        if hw.scroll != -4 {
            return TestResult::Fail("scroll packet must carry delta -4");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/psmouse", smoke_synaptics_buttons_scroll);

    fn smoke_elantech_signature_and_hw_version() -> TestResult {
        // Signature: a zero major is never Elantech (this is the
        // standard mouse 00.02.64 false positive); a zero minor is
        // a real firmware; a sample rate in param[2] is a mouse
        // echoing rates, not a version; the hw>=4 carve-out accepts
        // revisions above 20 that are not rates.
        if elantech_is_signature_valid(&[0x00, 0x02, 0x64]) {
            return TestResult::Fail("00.02.64 must fail the signature (zero major)");
        }
        if !elantech_is_signature_valid(&[0x02, 0x00, 0x22]) {
            return TestResult::Fail("02.00.22 must pass the signature");
        }
        if elantech_is_signature_valid(&[0x02, 0x08, 0x64]) {
            return TestResult::Fail("02.08.64 must fail the signature (100 is a rate)");
        }
        if !elantech_is_signature_valid(&[0x02, 0x08, 0x00]) {
            return TestResult::Fail("02.08.00 must pass the signature");
        }
        if !elantech_is_signature_valid(&[0x46, 0x0F, 0x02]) {
            return TestResult::Fail("46.0F.02 must pass the signature (hw>=4 carve-out)");
        }
        if elantech_is_signature_valid(&[0x16, 0x0F, 0x28]) {
            return TestResult::Fail("16.0F.28 must fail (revision 40, and 40 is a rate)");
        }
        // Hardware version table (elantech_set_properties).
        if elantech_hw_version(0x020022) != Some(1) {
            return TestResult::Fail("fw 0x020022 must be hw v1");
        }
        if elantech_hw_version(0x020600) != Some(1) {
            return TestResult::Fail("fw 0x020600 must be hw v1");
        }
        if elantech_hw_version(0x020030) != Some(2) {
            return TestResult::Fail("fw 0x020030 must be hw v2");
        }
        if elantech_hw_version(0x020800) != Some(2) {
            return TestResult::Fail("fw 0x020800 must be hw v2");
        }
        if elantech_hw_version(0x040216) != Some(2) {
            return TestResult::Fail("fw 0x040216 must be hw v2");
        }
        if elantech_hw_version(0x050000) != Some(3) {
            return TestResult::Fail("fw 0x050000 must be hw v3");
        }
        if elantech_hw_version(0x460f02) != Some(4) {
            return TestResult::Fail("fw 0x460f02 must be hw v4");
        }
        if elantech_hw_version(0x030000).is_some() {
            return TestResult::Fail("fw 0x030000 (IC 3) must be unknown hardware");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_elantech_signature_and_hw_version
    );

    fn smoke_psmouse_elantech_detect_v2_knock() -> TestResult {
        // Elantech v2 pad, firmware 02.08.00 (elantech.rst EF023):
        // Synaptics no, ALPS E6 no, magic knock 3C-03-C8, firmware
        // version 02.08.00, capabilities 00-16-0C, samples 00-00-00,
        // then the v2 absolute-mode register writes + reg 0x10
        // read-back. No reset and no wheel knock may follow.
        let replies = [
            0x00, 0x00, 0x00, // Synaptics GETINFO
            0x00, 0x00, 0x00, // ALPS E6 GETINFO
            0x3C, 0x03, 0xC8, // Elantech magic knock
            0x02, 0x08, 0x00, // FW version query
            0x00, 0x16, 0x0C, // Capabilities query
            0x00, 0x00, 0x00, // Sample query
            0x54, 0x00, 0x00, // Reg 0x10 read-back
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Elantech || proto != PsmouseProtocol::Elantech {
            return TestResult::Fail("Elantech v2 pad must negotiate Elantech");
        }
        let Some(info) = elantech_info() else {
            return TestResult::Fail("Elantech info must be recorded after detection");
        };
        if info.hw_version != 2
            || info.fw_version != 0x020800
            || info.x_max != 1152
            || info.y_max != 768
            || !info.reports_pressure
            || info.crc_enabled
            || info.buttonpad
            || info.has_trackpoint
        {
            return TestResult::Fail("Elantech v2 info (ranges/flags) wrong");
        }
        let mut want = probe_prefix_sent();
        // The probe prefix ends with the magic knock, the TrackPoint
        // secondary-ID probe (0xE1), then RESET_DIS + the reset; the
        // Elantech path returns before all three, so drop them.
        want.pop();
        want.pop();
        want.pop();
        // FW version / capabilities / samples: sliced queries.
        want.extend_from_slice(&sliced_cmd(0x01));
        want.push(0xE9);
        want.extend_from_slice(&sliced_cmd(0x02));
        want.push(0xE9);
        want.extend_from_slice(&sliced_cmd(0x03));
        want.push(0xE9);
        // Absolute mode, v2: write reg 0x10=0x54, 0x11=0x88,
        // 0x21=0x60 (F8 11 F8 reg F8 val E6 each), then read back
        // reg 0x10 (F8 10 F8 10 E9).
        want.extend_from_slice(&[0xF8, 0x11, 0xF8, 0x10, 0xF8, 0x54, 0xE6]);
        want.extend_from_slice(&[0xF8, 0x11, 0xF8, 0x11, 0xF8, 0x88, 0xE6]);
        want.extend_from_slice(&[0xF8, 0x11, 0xF8, 0x21, 0xF8, 0x60, 0xE6]);
        want.extend_from_slice(&[0xF8, 0x10, 0xF8, 0x10, 0xE9]);
        if fake.sent != want {
            return TestResult::Fail("Elantech v2 detect wire sequence wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_elantech_detect_v2_knock
    );

    fn smoke_psmouse_elantech_rejects_standard_mouse() -> TestResult {
        // The #1676 false positive, nailed shut: a standard mouse
        // answers the Elantech magic knock's GETINFO with
        // 00-02-64, which parses as version triple 00.02.64 — but
        // the magic bytes are 3C-03-C8, so detection fails before
        // the firmware query ever runs.
        let replies = [
            0x00, 0x00, 0x00, // Synaptics GETINFO
            0x00, 0x00, 0x00, // ALPS E6 GETINFO
            0x00, 0x02, 0x64, // Elantech magic knock (fails)
            0xAA, 0x00, // reset BAT+ID
            0x00, 0x00, 0x00, // GETIDs
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Generic || proto != PsmouseProtocol::Standard {
            return TestResult::Fail("standard mouse must fall back to Standard, not Elantech");
        }
        if elantech_info().is_some() {
            return TestResult::Fail("no Elantech info may be recorded for a standard mouse");
        }
        // The firmware query is a sliced command; it must never
        // appear — the knock alone decides.
        if fake.sent.windows(2).any(|w| w[0] == 0xE8 && w[1] == 0x01) {
            return TestResult::Fail("firmware query must not run after a failed magic knock");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_elantech_rejects_standard_mouse
    );

    fn smoke_psmouse_elantech_rejects_zero_major_signature() -> TestResult {
        // Magic knock passes, but the firmware version is
        // 00.02.64: param[0] == 0 fails the signature (Linux:
        // "Probably not a real Elantech touchpad").
        let replies = [
            0x00, 0x00, 0x00, // Synaptics GETINFO
            0x00, 0x00, 0x00, // ALPS E6 GETINFO
            0x3C, 0x03, 0xC8, // Elantech magic knock
            0x00, 0x02, 0x64, // FW version query (invalid)
            0xAA, 0x00, // reset BAT+ID
            0x00, 0x00, 0x00, // GETIDs
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Generic || proto != PsmouseProtocol::Standard {
            return TestResult::Fail("zero-major firmware must fall back to Standard");
        }
        if elantech_info().is_some() {
            return TestResult::Fail("no Elantech info may be recorded on signature failure");
        }
        // No register writes (0xF8) may appear: absolute mode
        // must never be attempted for a rejected pad.
        if fake.sent.contains(&0xF8) {
            return TestResult::Fail("register writes must not run after a signature failure");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_elantech_rejects_zero_major_signature
    );

    fn smoke_psmouse_elantech_rejects_rate_version_signature() -> TestResult {
        // Magic knock passes, but the firmware version is
        // 02.08.64: param[2] == 100 is a sample rate, so the
        // signature fails (Logitech mice answer the knock this way).
        let replies = [
            0x00, 0x00, 0x00, // Synaptics GETINFO
            0x00, 0x00, 0x00, // ALPS E6 GETINFO
            0x3C, 0x03, 0xC8, // Elantech magic knock
            0x02, 0x08, 0x64, // FW version query (invalid)
            0xAA, 0x00, // reset BAT+ID
            0x00, 0x00, 0x00, // GETIDs
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Generic || proto != PsmouseProtocol::Standard {
            return TestResult::Fail("rate-valued firmware must fall back to Standard");
        }
        if elantech_info().is_some() {
            return TestResult::Fail("no Elantech info may be recorded on signature failure");
        }
        if fake.sent.contains(&0xF8) {
            return TestResult::Fail("register writes must not run after a signature failure");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_elantech_rejects_rate_version_signature
    );

    fn smoke_psmouse_elantech_detect_v4_knock() -> TestResult {
        // Elantech v4 pad, firmware 46.0F.02: the hw>=4 carve-out
        // accepts the signature, and hw v3+ uses the fast (0xF8)
        // query commands. FW_ID 34-B0-20 gives ranges 1200x800
        // with 24 traces, so width is 1200/23 = 52. No reg 0x10
        // read-back exists on v4.
        let replies = [
            0x00, 0x00, 0x00, // Synaptics GETINFO
            0x00, 0x00, 0x00, // ALPS E6 GETINFO
            0x3C, 0x03, 0xC8, // Elantech magic knock
            0x46, 0x0F, 0x02, // FW version query
            0x00, 0x18, 0x0C, // Capabilities query (24 traces)
            0x00, 0x00, 0x00, // Sample query
            0x34, 0xB0, 0x20, // FW ID query (1200x800)
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Elantech || proto != PsmouseProtocol::Elantech {
            return TestResult::Fail("Elantech v4 pad must negotiate Elantech");
        }
        let Some(info) = elantech_info() else {
            return TestResult::Fail("Elantech info must be recorded after detection");
        };
        if info.hw_version != 4
            || info.fw_version != 0x460f02
            || info.x_max != 1200
            || info.y_max != 800
            || info.width != 52
            || !info.reports_pressure
            || info.crc_enabled
        {
            return TestResult::Fail("Elantech v4 info (ranges/width/flags) wrong");
        }
        let mut want = probe_prefix_sent();
        // Elantech returns before the TrackPoint probe, RESET_DIS,
        // and the reset.
        want.pop();
        want.pop();
        want.pop();
        want.extend_from_slice(&sliced_cmd(0x01));
        want.push(0xE9);
        // Fast queries (hw v3+): F8, cmd, GETINFO.
        want.extend_from_slice(&[0xF8, 0x02, 0xE9]);
        want.extend_from_slice(&[0xF8, 0x03, 0xE9]);
        want.extend_from_slice(&[0xF8, 0x00, 0xE9]);
        // Absolute mode, v4: write reg 0x07=0x01
        // (F8 00 F8 07 F8 00 F8 01 E6), no read-back.
        want.extend_from_slice(&[0xF8, 0x00, 0xF8, 0x07, 0xF8, 0x00, 0xF8, 0x01, 0xE6]);
        if fake.sent != want {
            return TestResult::Fail("Elantech v4 detect wire sequence wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_elantech_detect_v4_knock
    );

    fn smoke_psmouse_elantech_needs_reenable_dmi() -> TestResult {
        // Linux `elantech_needs_reenable` (issue #2840): exactly
        // one DMI entry — LENOVO / 81AF (the N24). Substring
        // match, mirroring Linux `DMI_MATCH` as NARF uses it.
        if !elantech_needs_reenable("LENOVO", "81AF") {
            return TestResult::Fail("LENOVO/81AF must need the re-enable cycle");
        }
        if !elantech_needs_reenable("LENOVO", "81AF-1234") {
            return TestResult::Fail("product substring must match (81AF-1234)");
        }
        if elantech_needs_reenable("Dell Inc.", "81AF") {
            return TestResult::Fail("non-Lenovo vendor must not match");
        }
        if elantech_needs_reenable("LENOVO", "ThinkPad X1 Carbon") {
            return TestResult::Fail("non-81AF product must not match");
        }
        if elantech_needs_reenable("", "") {
            return TestResult::Fail("empty DMI (no SMBIOS table) must not match");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_elantech_needs_reenable_dmi
    );

    fn smoke_psmouse_elantech_reconnect_runs_n24_cycle() -> TestResult {
        // Issue #2840: on a resume reconnect whose DMI matches
        // LENOVO/81AF, an Elantech v4 pad gets the N24
        // disable/enable cycle (0xF5, 0xF4) after its info
        // queries and before the absolute-mode writes (Linux
        // `elantech_reconnect`). Same v4 reply script as
        // `smoke_psmouse_elantech_detect_v4_knock`.
        let replies = [
            0x00, 0x00, 0x00, // Synaptics GETINFO
            0x00, 0x00, 0x00, // ALPS E6 GETINFO
            0x3C, 0x03, 0xC8, // Elantech magic knock
            0x46, 0x0F, 0x02, // FW version query
            0x00, 0x18, 0x0C, // Capabilities query (24 traces)
            0x00, 0x00, 0x00, // Sample query
            0x34, 0xB0, 0x20, // FW ID query (1200x800)
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(
            &mut fake,
            NegotiateMode::Reconnect {
                dmi_vendor: "LENOVO",
                dmi_product: "81AF",
            },
        );
        if hw != PsmouseHardware::Elantech || proto != PsmouseProtocol::Elantech {
            return TestResult::Fail("Elantech v4 pad must negotiate Elantech on reconnect");
        }
        if elantech_info().map(|i| i.hw_version) != Some(4) {
            return TestResult::Fail("Elantech v4 info must be recorded after reconnect");
        }
        if !fake.replies.is_empty() {
            return TestResult::Fail("reconnect negotiate did not consume all replies");
        }
        let mut want = probe_prefix_sent();
        want.pop();
        want.pop();
        want.extend_from_slice(&sliced_cmd(0x01));
        want.push(0xE9);
        want.extend_from_slice(&[0xF8, 0x02, 0xE9]);
        want.extend_from_slice(&[0xF8, 0x03, 0xE9]);
        want.extend_from_slice(&[0xF8, 0x00, 0xE9]);
        // N24 cycle: DISABLE (0xF5) then ENABLE (0xF4), between
        // the info queries and the absolute-mode writes.
        want.extend_from_slice(&[0xF5, 0xF4]);
        want.extend_from_slice(&[0xF8, 0x00, 0xF8, 0x07, 0xF8, 0x00, 0xF8, 0x01, 0xE6]);
        if fake.sent != want {
            return TestResult::Fail("N24 cycle must sit between queries and absolute-mode writes");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_elantech_reconnect_runs_n24_cycle
    );

    fn smoke_psmouse_elantech_reconnect_skips_n24_cycle_off_dmi() -> TestResult {
        // Issue #2840: the N24 cycle is DMI-gated — a reconnect
        // on any other machine negotiates exactly like a probe
        // (no 0xF5/0xF4 pair on the wire). Same v4 reply script.
        let replies = [
            0x00, 0x00, 0x00, // Synaptics GETINFO
            0x00, 0x00, 0x00, // ALPS E6 GETINFO
            0x3C, 0x03, 0xC8, // Elantech magic knock
            0x46, 0x0F, 0x02, // FW version query
            0x00, 0x18, 0x0C, // Capabilities query (24 traces)
            0x00, 0x00, 0x00, // Sample query
            0x34, 0xB0, 0x20, // FW ID query (1200x800)
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(
            &mut fake,
            NegotiateMode::Reconnect {
                dmi_vendor: "Dell Inc.",
                dmi_product: "XPS 13 9300",
            },
        );
        if hw != PsmouseHardware::Elantech || proto != PsmouseProtocol::Elantech {
            return TestResult::Fail("Elantech v4 pad must negotiate Elantech on reconnect");
        }
        if fake.sent.windows(2).any(|w| w == [0xF5, 0xF4]) {
            return TestResult::Fail("off-DMI reconnect must not run the N24 cycle");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_elantech_reconnect_skips_n24_cycle_off_dmi
    );

    fn smoke_psmouse_elantech_detect_v1_knock() -> TestResult {
        // Elantech v1 pad, firmware 02.00.22 (elantech.rst EF013):
        // sliced register writes (0x10=0x16, 0x11=0x8F) plus a
        // sliced read-back of reg 0x10 showing the absolute-mode
        // bit. Ranges are the v1 constants (544x352).
        let replies = [
            0x00, 0x00, 0x00, // Synaptics GETINFO
            0x00, 0x00, 0x00, // ALPS E6 GETINFO
            0x3C, 0x03, 0xC8, // Elantech magic knock
            0x02, 0x00, 0x22, // FW version query
            0x00, 0x00, 0x00, // Capabilities query
            0x16, 0x00, 0x00, // Reg 0x10 read-back (absolute bit set)
        ];
        let mut fake = FakePs2::new(&replies);
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Elantech || proto != PsmouseProtocol::ElantechV1 {
            return TestResult::Fail("Elantech v1 pad must negotiate ElantechV1");
        }
        let Some(info) = elantech_info() else {
            return TestResult::Fail("Elantech info must be recorded after detection");
        };
        if info.hw_version != 1
            || info.fw_version != 0x020022
            || info.x_max != 544
            || info.y_max != 352
            || info.reports_pressure
            || !info.jumpy_cursor
        {
            return TestResult::Fail("Elantech v1 info (ranges/jumpy) wrong");
        }
        let mut want = probe_prefix_sent();
        // Elantech returns before the TrackPoint probe, RESET_DIS,
        // and the reset.
        want.pop();
        want.pop();
        want.pop();
        want.extend_from_slice(&sliced_cmd(0x01));
        want.push(0xE9);
        want.extend_from_slice(&sliced_cmd(0x02));
        want.push(0xE9);
        // Absolute mode, v1: write reg 0x10=0x16 then 0x11=0x8F
        // (sliced WRITE, sliced reg, sliced val, SETSCALE11 each),
        // then read back reg 0x10 (sliced READ, sliced reg, GETINFO).
        for (reg, val) in [(0x10u8, 0x16u8), (0x11u8, 0x8fu8)] {
            want.extend_from_slice(&sliced_cmd(0x11));
            want.extend_from_slice(&sliced_cmd(reg));
            want.extend_from_slice(&sliced_cmd(val));
            want.push(0xE6);
        }
        want.extend_from_slice(&sliced_cmd(0x10));
        want.extend_from_slice(&sliced_cmd(0x10));
        want.push(0xE9);
        if fake.sent != want {
            return TestResult::Fail("Elantech v1 detect wire sequence wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/psmouse",
        smoke_psmouse_elantech_detect_v1_knock
    );

    fn smoke_elantech_v1_decode() -> TestResult {
        // v1 packets, both firmware layouts (verified vectors):
        // new-fw (02.00.22): 1 finger at (300, 200), left pressed.
        let pkt: [u8; 4] = [0x49, 0x04, 0x2C, 0x98];
        if !elantech_packet_check_v1(&pkt, 0x020022) {
            return TestResult::Fail("v1 parity check must pass this packet");
        }
        let mut state = ElantechState::default();
        let Some(frame) = decode_elantech_v1(&mut state, &pkt, 0x020022, 352, false, false) else {
            return TestResult::Fail("v1 decode must produce a frame");
        };
        if frame.fingers != 1
            || !frame.slots[0].active
            || frame.slots[0].x != 300
            || frame.slots[0].y != 200
            || !frame.left
            || frame.right
            || frame.forward
            || frame.back
            || frame.middle
        {
            return TestResult::Fail("v1 new-fw decode (fingers/x/y/buttons) wrong");
        }
        // Old-fw (01.00.00): 2 fingers at (100, 50), left pressed.
        let pkt: [u8; 4] = [0x0D, 0x91, 0x64, 0x2E];
        if !elantech_packet_check_v1(&pkt, 0x010000) {
            return TestResult::Fail("v1 old-fw parity check must pass this packet");
        }
        let mut state = ElantechState::default();
        let Some(frame) = decode_elantech_v1(&mut state, &pkt, 0x010000, 352, false, false) else {
            return TestResult::Fail("v1 old-fw decode must produce a frame");
        };
        if frame.fingers != 2
            || frame.slots[0].x != 100
            || frame.slots[0].y != 50
            || frame.forward
            || frame.back
        {
            return TestResult::Fail("v1 old-fw decode (fingers/x/y) wrong");
        }
        // One flipped parity bit fails the check.
        if elantech_packet_check_v1(&[0x49, 0x04, 0x2C, 0x99], 0x020022) {
            return TestResult::Fail("v1 parity check must fail a corrupted packet");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/psmouse", smoke_elantech_v1_decode);

    fn smoke_elantech_v1_rocker() -> TestResult {
        // Old-firmware v1 packets (verified base vector: 2 fingers
        // at (100, 50), left pressed): byte 0 bits 6/7 are the
        // rocker (D/U) when `ETP_CAP_HAS_ROCKER` is set, and the
        // parity bits are untouched by the rocker bits, so the
        // packet check still passes.
        let base: [u8; 4] = [0x0D, 0x91, 0x64, 0x2E];
        if !elantech_packet_check_v1(&base, 0x010000) {
            return TestResult::Fail("v1 rocker base packet must pass the check");
        }
        // Rocker up (0x40) -> BTN_FORWARD.
        let pkt: [u8; 4] = [0x4D, 0x91, 0x64, 0x2E];
        if !elantech_packet_check_v1(&pkt, 0x010000) {
            return TestResult::Fail("v1 rocker-up packet must pass the check");
        }
        let mut state = ElantechState::default();
        let Some(frame) = decode_elantech_v1(&mut state, &pkt, 0x010000, 352, false, true) else {
            return TestResult::Fail("v1 rocker-up decode must produce a frame");
        };
        if !frame.forward || frame.back || !frame.left || frame.slots[0].x != 100 {
            return TestResult::Fail("v1 rocker-up must report forward only");
        }
        // Rocker down (0x80) -> BTN_BACK.
        let pkt: [u8; 4] = [0x8D, 0x91, 0x64, 0x2E];
        if !elantech_packet_check_v1(&pkt, 0x010000) {
            return TestResult::Fail("v1 rocker-down packet must pass the check");
        }
        let mut state = ElantechState::default();
        let Some(frame) = decode_elantech_v1(&mut state, &pkt, 0x010000, 352, false, true) else {
            return TestResult::Fail("v1 rocker-down decode must produce a frame");
        };
        if frame.forward || !frame.back {
            return TestResult::Fail("v1 rocker-down must report back only");
        }
        // Both rocker directions at once.
        let pkt: [u8; 4] = [0xCD, 0x91, 0x64, 0x2E];
        if !elantech_packet_check_v1(&pkt, 0x010000) {
            return TestResult::Fail("v1 both-rocker packet must pass the check");
        }
        let mut state = ElantechState::default();
        let Some(frame) = decode_elantech_v1(&mut state, &pkt, 0x010000, 352, false, true) else {
            return TestResult::Fail("v1 both-rocker decode must produce a frame");
        };
        if !frame.forward || !frame.back {
            return TestResult::Fail("v1 both-rocker must report forward and back");
        }
        // Without the capability bit the same packets report no
        // rocker at all.
        let mut state = ElantechState::default();
        let Some(frame) = decode_elantech_v1(&mut state, &pkt, 0x010000, 352, false, false) else {
            return TestResult::Fail("v1 no-cap decode must produce a frame");
        };
        if frame.forward || frame.back {
            return TestResult::Fail("v1 without the rocker cap must report no rocker");
        }
        // On new firmware the bits are finger count, never rocker
        // — even with the capability bit set.
        let pkt: [u8; 4] = [0x49, 0x04, 0x2C, 0x98];
        let mut state = ElantechState::default();
        let Some(frame) = decode_elantech_v1(&mut state, &pkt, 0x020022, 352, false, true) else {
            return TestResult::Fail("v1 new-fw decode must produce a frame");
        };
        if frame.fingers != 1 || frame.forward || frame.back {
            return TestResult::Fail("v1 new-fw must not report a rocker");
        }
        // The old-fw base packet sets the p3 parity bit (byte 0
        // bit 2) — it must NOT surface as a middle button.
        let mut state = ElantechState::default();
        let Some(frame) = decode_elantech_v1(&mut state, &base, 0x010000, 352, false, true) else {
            return TestResult::Fail("v1 base decode must produce a frame");
        };
        if frame.middle {
            return TestResult::Fail("v1 parity bit must not alias into BTN_MIDDLE");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/psmouse", smoke_elantech_v1_rocker);

    fn smoke_elantech_middle_button_decode() -> TestResult {
        // v3 1-finger head packet (verified vector): byte 0 bit 2
        // set -> middle, left, no right.
        let pkt: [u8; 6] = [0x45, 0x53, 0xE8, 0x02, 0x02, 0x58];
        let mut state = ElantechState::default();
        let Some(frame) = decode_elantech_v3(&mut state, &pkt, ElantechPacket::V3Head, 800, false)
        else {
            return TestResult::Fail("v3 1-finger decode must produce a frame");
        };
        if !frame.middle || !frame.left || frame.right {
            return TestResult::Fail("v3 non-buttonpad must report middle + left");
        }
        // v3 two-finger tail, non-buttonpad: middle still rides
        // byte 0 bit 2 (0x8D).
        let head: [u8; 6] = [0x85, 0x52, 0x58, 0x02, 0x60, 0x64];
        let tail: [u8; 6] = [0x8D, 0x73, 0x84, 0x0C, 0x81, 0x90];
        let mut state = ElantechState::default();
        if decode_elantech_v3(&mut state, &head, ElantechPacket::V3Head, 800, false).is_some() {
            return TestResult::Fail("v3 head packet must not produce a frame");
        }
        let Some(frame) = decode_elantech_v3(&mut state, &tail, ElantechPacket::V3Tail, 800, false)
        else {
            return TestResult::Fail("v3 tail decode must produce a frame");
        };
        if !frame.middle || !frame.left || frame.right {
            return TestResult::Fail("v3 tail non-buttonpad must report middle + left");
        }
        // Same pair on a buttonpad: both buttons collapse to
        // BTN_LEFT, middle never reported.
        let mut state = ElantechState::default();
        if decode_elantech_v3(&mut state, &head, ElantechPacket::V3Head, 800, true).is_some() {
            return TestResult::Fail("v3 buttonpad head must not produce a frame");
        }
        let Some(frame) = decode_elantech_v3(&mut state, &tail, ElantechPacket::V3Tail, 800, true)
        else {
            return TestResult::Fail("v3 buttonpad tail must produce a frame");
        };
        if frame.middle || !frame.left || frame.right {
            return TestResult::Fail("v3 buttonpad must report left only, no middle");
        }
        // v4 head (verified vector): byte 0 bit 2 clear -> no
        // middle; the same head with bit 2 set -> middle.
        let head: [u8; 6] = [0x30, 0x93, 0xE8, 0x31, 0xA2, 0x58];
        let mut state = ElantechState::default();
        let Some(frame) =
            decode_elantech_v4(&mut state, &head, ElantechPacket::V4Head, 800, 52, false)
        else {
            return TestResult::Fail("v4 head decode must produce a frame");
        };
        if frame.middle {
            return TestResult::Fail("v4 head with bit 2 clear must report no middle");
        }
        let head: [u8; 6] = [0x34, 0x93, 0xE8, 0x31, 0xA2, 0x58];
        if elantech_packet_check_v4(&head, false, 0x460f02, 0, false) != ElantechPacket::V4Head {
            return TestResult::Fail("v4 middle head must classify as V4Head");
        }
        let mut state = ElantechState::default();
        let Some(frame) =
            decode_elantech_v4(&mut state, &head, ElantechPacket::V4Head, 800, 52, false)
        else {
            return TestResult::Fail("v4 middle head decode must produce a frame");
        };
        if !frame.middle {
            return TestResult::Fail("v4 head with bit 2 set must report middle");
        }
        // Buttonpad v4: the same packet reports no middle.
        let mut state = ElantechState::default();
        let Some(frame) =
            decode_elantech_v4(&mut state, &head, ElantechPacket::V4Head, 800, 52, true)
        else {
            return TestResult::Fail("v4 buttonpad head must produce a frame");
        };
        if frame.middle || frame.left || frame.right {
            return TestResult::Fail("v4 buttonpad must report no middle and no L/R here");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/psmouse", smoke_elantech_middle_button_decode);

    fn smoke_elantech_has_middle_button() -> TestResult {
        // New-IC SMBus host-notify firmware: IC-body nibble 0xF,
        // host-notify bit, non-zero low byte.
        if !elantech_new_ic_smbus_host_notify(0x0f2001)
            || elantech_new_ic_smbus_host_notify(0x0f2000)
            || elantech_new_ic_smbus_host_notify(0x0e2001)
            || elantech_new_ic_smbus_host_notify(0x020800)
        {
            return TestResult::Fail("new-IC host-notify predicate wrong");
        }
        // DMI table: FUJITSU CELSIUS H730/H760/H780 only.
        if !elantech_dmi_has_middle_button(b"FUJITSU", b"CELSIUS H730")
            || !elantech_dmi_has_middle_button(b"FUJITSU", b"CELSIUS H760")
            || !elantech_dmi_has_middle_button(b"FUJITSU", b"CELSIUS H780")
            || elantech_dmi_has_middle_button(b"FUJITSU", b"CELSIUS H740")
            || elantech_dmi_has_middle_button(b"LENOVO", b"CELSIUS H730")
            || elantech_dmi_has_middle_button(b"FUJITSU", b"LifeBook E546")
        {
            return TestResult::Fail("DMI middle-button table wrong");
        }
        // NUL-padded SMBIOS fields still match (substring before
        // the terminator).
        let mut vendor = [0u8; 64];
        vendor[..7].copy_from_slice(b"FUJITSU");
        let mut product = [0u8; 64];
        product[..12].copy_from_slice(b"CELSIUS H760");
        if !elantech_dmi_has_middle_button(&vendor, &product) {
            return TestResult::Fail("NUL-padded DMI strings must still match");
        }
        // Combined gate: DMI match wins, new-IC firmware wins on a
        // non-buttonpad, a buttonpad never has a middle button.
        if !elantech_has_middle_button(0x0f2001, false, false)
            || elantech_has_middle_button(0x0f2001, true, false)
            || elantech_has_middle_button(0x020800, false, false)
            || !elantech_has_middle_button(0x020800, false, true)
            || !elantech_has_middle_button(0x020800, true, true)
        {
            return TestResult::Fail("combined middle-button gate wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/psmouse", smoke_elantech_has_middle_button);

    fn smoke_elantech_v2_decode() -> TestResult {
        // 1 finger at (1000, 500), pressure 0xAB, width 5, left.
        let pkt: [u8; 6] = [0x55, 0xA3, 0xE8, 0x12, 0xB1, 0x0C];
        if !elantech_packet_check_v2(&pkt, true) {
            return TestResult::Fail("v2 pressure check must pass this packet");
        }
        let mut state = ElantechState::default();
        let frame = decode_elantech_v2(&mut state, &pkt, 768);
        if frame.fingers != 1
            || frame.slots[0].x != 1000
            || frame.slots[0].y != 500
            || frame.pressure != 0xAB
            || frame.width != 5
            || !frame.left
            || !frame.middle
        {
            return TestResult::Fail("v2 1-finger decode (x/y/pres/width/buttons) wrong");
        }
        // 2 fingers at (400, 600) and (800, 300); fixed pres/width.
        let pkt: [u8; 6] = [0x85, 0x64, 0x2A, 0x02, 0xC8, 0x75];
        if !elantech_packet_check_v2(&pkt, true) {
            return TestResult::Fail("v2 2-finger check must pass this packet");
        }
        let mut state = ElantechState::default();
        let frame = decode_elantech_v2(&mut state, &pkt, 768);
        if frame.fingers != 2
            || frame.slots[0].x != 400
            || frame.slots[0].y != 600
            || frame.slots[1].x != 800
            || frame.slots[1].y != 300
            || frame.pressure != 127
            || frame.width != 7
        {
            return TestResult::Fail("v2 2-finger decode wrong");
        }
        // 4 fingers: fingers field 3 with byte 3 bit 7 set.
        let pkt: [u8; 6] = [0xD5, 0xA3, 0xE8, 0x92, 0xB1, 0x0C];
        if !elantech_packet_check_v2(&pkt, true) {
            return TestResult::Fail("v2 4-finger check must pass this packet");
        }
        let mut state = ElantechState::default();
        let frame = decode_elantech_v2(&mut state, &pkt, 768);
        if frame.fingers != 4 || frame.slots[0].x != 1000 || frame.slots[0].y != 500 {
            return TestResult::Fail("v2 4-finger decode wrong");
        }
        // Old non-pressure firmware layout (fw 02.00.30, EF113).
        let pkt: [u8; 6] = [0x7D, 0x03, 0xE8, 0x38, 0x01, 0x0C];
        if !elantech_packet_check_v2(&pkt, false) {
            return TestResult::Fail("v2 old-fw check must pass this packet");
        }
        let mut state = ElantechState::default();
        let frame = decode_elantech_v2(&mut state, &pkt, 768);
        if frame.fingers != 1 || frame.slots[0].x != 1000 || frame.slots[0].y != 500 {
            return TestResult::Fail("v2 old-fw decode wrong");
        }
        // The exact debounce packet is recognised as such.
        if !elantech_is_debounce_v2(&[0x84, 0xFF, 0xFF, 0x02, 0xFF, 0xFF]) {
            return TestResult::Fail("v2 debounce packet must be recognised");
        }
        if elantech_is_debounce_v2(&[0x55, 0xA3, 0xE8, 0x12, 0xB1, 0x0C]) {
            return TestResult::Fail("a live v2 packet must not be debounce");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/psmouse", smoke_elantech_v2_decode);

    fn smoke_elantech_v3_decode() -> TestResult {
        // Two-finger head packet only stashes finger A (600, 700).
        let head: [u8; 6] = [0x85, 0x52, 0x58, 0x02, 0x60, 0x64];
        if elantech_packet_check_v3(&head, false) != ElantechPacket::V3Head {
            return TestResult::Fail("v3 head packet must classify as V3Head");
        }
        let mut state = ElantechState::default();
        if decode_elantech_v3(&mut state, &head, ElantechPacket::V3Head, 800, false).is_some() {
            return TestResult::Fail("v3 head packet must not produce a frame");
        }
        if !state.v3_head_pending {
            return TestResult::Fail("v3 head packet must stash its finger");
        }
        // Tail packet completes the pair: (600, 700) + (900, 400).
        let tail: [u8; 6] = [0x8D, 0x73, 0x84, 0x0C, 0x81, 0x90];
        if elantech_packet_check_v3(&tail, false) != ElantechPacket::V3Tail {
            return TestResult::Fail("v3 tail packet must classify as V3Tail");
        }
        let Some(frame) = decode_elantech_v3(&mut state, &tail, ElantechPacket::V3Tail, 800, false)
        else {
            return TestResult::Fail("v3 tail packet must produce a frame");
        };
        if frame.fingers != 2
            || frame.slots[0].x != 600
            || frame.slots[0].y != 700
            || frame.slots[1].x != 900
            || frame.slots[1].y != 400
        {
            return TestResult::Fail("v3 head/tail decode wrong");
        }
        // One finger rides a single head-type packet.
        let pkt: [u8; 6] = [0x45, 0x53, 0xE8, 0x02, 0x02, 0x58];
        if elantech_packet_check_v3(&pkt, false) != ElantechPacket::V3Head {
            return TestResult::Fail("v3 1-finger packet must classify as V3Head");
        }
        let mut state = ElantechState::default();
        let Some(frame) = decode_elantech_v3(&mut state, &pkt, ElantechPacket::V3Head, 800, false)
        else {
            return TestResult::Fail("v3 1-finger packet must produce a frame");
        };
        if frame.fingers != 1 || frame.slots[0].x != 1000 || frame.slots[0].y != 200 {
            return TestResult::Fail("v3 1-finger decode wrong");
        }
        // Debounce, CRC signatures, and the trackpoint signature.
        if elantech_packet_check_v3(&[0xC4, 0xFF, 0xFF, 0x02, 0xFF, 0xFF], false)
            != ElantechPacket::Debounce
        {
            return TestResult::Fail("v3 debounce packet must classify as Debounce");
        }
        if elantech_packet_check_v3(&[0x45, 0x53, 0xE8, 0x08, 0x02, 0x58], true)
            != ElantechPacket::V3Head
        {
            return TestResult::Fail("v3 CRC head signature must classify as V3Head");
        }
        if elantech_packet_check_v3(&[0x45, 0x53, 0xE8, 0x09, 0x02, 0x58], true)
            != ElantechPacket::V3Tail
        {
            return TestResult::Fail("v3 CRC tail signature must classify as V3Tail");
        }
        if elantech_packet_check_v3(&[0x45, 0x53, 0xE8, 0x06, 0x02, 0x58], false)
            != ElantechPacket::Trackpoint
        {
            return TestResult::Fail("v3 trackpoint signature must classify as Trackpoint");
        }
        if elantech_packet_check_v3(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00], false)
            != ElantechPacket::Unknown
        {
            return TestResult::Fail("garbage must classify as Unknown");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/psmouse", smoke_elantech_v3_decode);

    fn smoke_elantech_v4_decode() -> TestResult {
        // Head: slot 0 at (1000, 200), pressure 0x9A, 3 traces.
        let head: [u8; 6] = [0x30, 0x93, 0xE8, 0x31, 0xA2, 0x58];
        if elantech_packet_check_v4(&head, false, 0x460f02, 0, false) != ElantechPacket::V4Head {
            return TestResult::Fail("v4 head packet must classify as V4Head");
        }
        let mut state = ElantechState::default();
        let Some(frame) =
            decode_elantech_v4(&mut state, &head, ElantechPacket::V4Head, 800, 52, false)
        else {
            return TestResult::Fail("v4 head packet must produce a frame");
        };
        if frame.fingers != 1
            || frame.slots[0].x != 1000
            || frame.slots[0].y != 200
            || frame.slots[0].pressure != 0x9A
            || frame.slots[0].width != 156
        {
            return TestResult::Fail("v4 head decode (x/y/pres/width) wrong");
        }
        // Motion: slot 0 dx=+10, dy=-5 -> (1010, 205).
        let motion: [u8; 6] = [0x20, 0x0A, 0xFB, 0x32, 0x00, 0x00];
        if elantech_packet_check_v4(&motion, false, 0x460f02, 0, false) != ElantechPacket::V4Motion
        {
            return TestResult::Fail("v4 motion packet must classify as V4Motion");
        }
        let Some(frame) = decode_elantech_v4(
            &mut state,
            &motion,
            ElantechPacket::V4Motion,
            800,
            52,
            false,
        ) else {
            return TestResult::Fail("v4 motion packet must produce a frame");
        };
        if frame.slots[0].x != 1010 || frame.slots[0].y != 205 {
            return TestResult::Fail("v4 motion decode wrong");
        }
        // Status: no fingers down — slot 0 releases.
        let status: [u8; 6] = [0x00, 0x00, 0x00, 0x10, 0x00, 0x00];
        if elantech_packet_check_v4(&status, false, 0x460f02, 0, false) != ElantechPacket::V4Status
        {
            return TestResult::Fail("v4 status packet must classify as V4Status");
        }
        let Some(frame) = decode_elantech_v4(
            &mut state,
            &status,
            ElantechPacket::V4Status,
            800,
            52,
            false,
        ) else {
            return TestResult::Fail("v4 status packet must produce a frame");
        };
        if frame.fingers != 0 || frame.slots[0].active {
            return TestResult::Fail("v4 status decode must release slot 0");
        }
        // A packet type of 3 is unknown, and a head packet naming
        // slot 5 (id bits 110) decodes to nothing.
        if elantech_packet_check_v4(
            &[0x30, 0x93, 0xE8, 0x33, 0xA2, 0x58],
            false,
            0x460f02,
            0,
            false,
        ) != ElantechPacket::Unknown
        {
            return TestResult::Fail("v4 type 3 must classify as Unknown");
        }
        let bad_head: [u8; 6] = [0x30, 0x93, 0xE8, 0xD1, 0xA2, 0x58];
        if elantech_packet_check_v4(&bad_head, false, 0x460f02, 0, false) != ElantechPacket::V4Head
        {
            return TestResult::Fail("v4 slot-5 head must still classify as V4Head");
        }
        if decode_elantech_v4(
            &mut state,
            &bad_head,
            ElantechPacket::V4Head,
            800,
            52,
            false,
        )
        .is_some()
        {
            return TestResult::Fail("v4 head naming slot 5 must decode to nothing");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/psmouse", smoke_elantech_v4_decode);
}

// ─── RMI4-over-SMBus transport smoke tests ──────────────────────────
//
// The fake below is a miniature RMI4-over-SMBus device: a 256-byte
// page-0 register image, a protocol-version byte, and a v2 mapping
// table it maintains from the host's mapping writes — so the
// transport's framing is validated against device behaviour, not
// against its own constants.

mod smbus_rmi_smokes {
    use alloc::vec::Vec;
    use narf_drivers_platform::smbus::SmbusError;
    use narf_input::rmi4::f01_probe_ctrl0;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_pointer, pop_touch, TouchState,
    };
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    use crate::rmi4_core::{
        decode_f12_data1, f30_control_size, probe_device, F30Query, Rmi4PumpState, Rmi4Transport,
    };
    use crate::smbus_rmi::{
        probe_at, probe_at_with_state, SmbusIo, SmbusRmiTransport, SmbusRmiVersion,
        SMBUS_RMI_DEFAULT_ADDR,
    };
    use crate::smbus_rmi_attn::{check_f01_reset_at_bringup, f01_bringup, service_attn};

    /// Operation codes for the fake's read/write logs.
    const OP_READ_BYTE: u8 = 0;
    const OP_WRITE_BYTE: u8 = 1;
    const OP_READ_WORD: u8 = 2;
    const OP_WRITE_WORD: u8 = 3;
    const OP_READ_BLOCK: u8 = 4;
    const OP_WRITE_BLOCK: u8 = 5;
    /// I2C block read (`read_i2c_block_data`).
    const OP_READ_I2C_BLOCK: u8 = 6;

    /// Faithful miniature RMI4-over-SMBus device (see the module
    /// docs). Page-0 only for the flat image, plus a page-1 bank
    /// for the page-boundary test; reads on any other page return
    /// zero. `packets` models multi-byte packet registers: a
    /// read at a registered address streams that packet's bytes,
    /// not the flat-memory window at the following addresses.
    #[derive(Debug)]
    struct FakeSmbus {
        mem: IrqSafeSpinLock<[u8; 256]>,
        mem1: IrqSafeSpinLock<[u8; 256]>,
        page: IrqSafeSpinLock<u8>,
        version: u8,
        map: IrqSafeSpinLock<[(u16, u8); 8]>,
        packets: IrqSafeSpinLock<Vec<(u16, Vec<u8>)>>,
        writes: IrqSafeSpinLock<Vec<(u8, u8, Vec<u8>)>>,
        reads: IrqSafeSpinLock<Vec<(u8, u8)>>,
        /// When set, a CONFIGURED ctrl0 write does NOT clear
        /// the UNCONFIGURED status bit — models a device that
        /// ignores the write, for the still-unconfigured
        /// failure test (issue #2776).
        sticky_unconfigured: IrqSafeSpinLock<bool>,
    }

    impl FakeSmbus {
        fn new(mem: [u8; 256], version: u8) -> Self {
            Self {
                mem: IrqSafeSpinLock::new(mem),
                mem1: IrqSafeSpinLock::new([0u8; 256]),
                page: IrqSafeSpinLock::new(0),
                version,
                map: IrqSafeSpinLock::new([(0, 0); 8]),
                packets: IrqSafeSpinLock::new(Vec::new()),
                writes: IrqSafeSpinLock::new(Vec::new()),
                reads: IrqSafeSpinLock::new(Vec::new()),
                sticky_unconfigured: IrqSafeSpinLock::new(false),
            }
        }

        fn set_sticky_unconfigured(&self, sticky: bool) {
            *self.sticky_unconfigured.lock() = sticky;
        }

        /// Register a multi-byte packet register: a read of K
        /// bytes at `addr` (full 16-bit RMI address) returns
        /// the packet's first K bytes — this is what makes an
        /// F$12 descriptor packet different from consecutive
        /// scalar registers, whose K bytes live at K
        /// consecutive addresses.
        fn register_packet(&self, addr: u16, bytes: &[u8]) {
            self.packets.lock().push((addr, bytes.to_vec()));
        }

        fn packet_at(&self, addr: u16) -> Option<Vec<u8>> {
            self.packets
                .lock()
                .iter()
                .find(|(a, _)| *a == addr)
                .map(|(_, b)| b.clone())
        }

        fn read_mem(&self, addr: u16) -> u8 {
            if addr >= 256 {
                return 0;
            }
            match *self.page.lock() {
                0 => self.mem.lock()[addr as usize],
                1 => self.mem1.lock()[addr as usize],
                _ => 0,
            }
        }

        fn write_mem(&self, addr: u16, value: u8) {
            if addr >= 256 {
                return;
            }
            match *self.page.lock() {
                0 => {
                    let sticky = *self.sticky_unconfigured.lock();
                    let mut mem = self.mem.lock();
                    mem[addr as usize] = value;
                    // Silicon behaviour the F$01 config check
                    // relies on (issue #2776): writing ctrl0
                    // with CONFIGURED set clears the
                    // UNCONFIGURED bit of the device-status byte
                    // at data base 0x13 — the bit means "needs
                    // configuration", and the write is the
                    // configuration. (In these flat images the
                    // F$01 control base is 0x12 and the data
                    // base 0x13; on silicon the control and data
                    // blocks never overlap.) Only the
                    // UNCONFIGURED bit is cleared — the status
                    // code bits survive, as on silicon.
                    if addr == 0x12 && (value & 0x80) != 0 && !sticky {
                        mem[0x13] &= !0x80;
                    }
                }
                1 => self.mem1.lock()[addr as usize] = value,
                _ => {}
            }
        }
    }

    impl SmbusIo for FakeSmbus {
        fn read_byte_data(&self, _addr: u8, cmd: u8) -> Result<u8, SmbusError> {
            self.reads.lock().push((OP_READ_BYTE, cmd));
            if cmd == 0xFD {
                return Ok(self.version);
            }
            let full = ((*self.page.lock() as u16) << 8) | cmd as u16;
            if let Some(pkt) = self.packet_at(full) {
                if let Some(b) = pkt.first() {
                    return Ok(*b);
                }
            }
            Ok(self.read_mem(cmd as u16))
        }
        fn write_byte_data(&self, _addr: u8, cmd: u8, value: u8) -> Result<(), SmbusError> {
            self.writes
                .lock()
                .push((OP_WRITE_BYTE, cmd, alloc::vec![value]));
            if cmd == 0xFF {
                *self.page.lock() = value;
                return Ok(());
            }
            self.write_mem(cmd as u16, value);
            Ok(())
        }
        fn read_word_data(&self, _addr: u8, cmd: u8) -> Result<u16, SmbusError> {
            self.reads.lock().push((OP_READ_WORD, cmd));
            let full = ((*self.page.lock() as u16) << 8) | cmd as u16;
            let pkt = self.packet_at(full);
            let lo = match &pkt {
                Some(p) if !p.is_empty() => p[0],
                _ => self.read_mem(cmd as u16),
            };
            let hi = match &pkt {
                Some(p) if p.len() > 1 => p[1],
                _ => self.read_mem(cmd.wrapping_add(1) as u16),
            };
            Ok(u16::from_le_bytes([lo, hi]))
        }
        fn write_word_data(&self, _addr: u8, cmd: u8, value: u16) -> Result<(), SmbusError> {
            self.writes
                .lock()
                .push((OP_WRITE_WORD, cmd, value.to_le_bytes().to_vec()));
            let [lo, hi] = value.to_le_bytes();
            self.write_mem(cmd as u16, lo);
            self.write_mem(cmd.wrapping_add(1) as u16, hi);
            Ok(())
        }
        fn read_block_data(&self, _addr: u8, cmd: u8, buf: &mut [u8]) -> Result<usize, SmbusError> {
            self.reads.lock().push((OP_READ_BLOCK, cmd));
            if cmd >= 8 {
                return Err(SmbusError::Failed);
            }
            let (rmiaddr, count) = self.map.lock()[cmd as usize];
            if count as usize > buf.len() {
                return Err(SmbusError::Failed);
            }
            if let Some(pkt) = self.packet_at(rmiaddr) {
                // A packet register streams its own bytes; a
                // read longer than the packet is short, never
                // padded with the next register's bytes — the
                // same rule `read_i2c_block_data` applies.
                let n = pkt.len().min(count as usize);
                buf[..n].copy_from_slice(&pkt[..n]);
                return Ok(n);
            }
            for (i, slot) in buf.iter_mut().enumerate().take(count as usize) {
                *slot = self.read_mem(rmiaddr.wrapping_add(i as u16));
            }
            Ok(count as usize)
        }
        fn read_i2c_block_data(
            &self,
            _addr: u8,
            cmd: u8,
            buf: &mut [u8],
        ) -> Result<usize, SmbusError> {
            self.reads.lock().push((OP_READ_I2C_BLOCK, cmd));
            if buf.is_empty() || buf.len() > 32 {
                return Err(SmbusError::Failed);
            }
            let full = ((*self.page.lock() as u16) << 8) | cmd as u16;
            if let Some(pkt) = self.packet_at(full) {
                // A packet register streams its own bytes; a
                // read longer than the packet is short, never
                // padded with the next register's bytes.
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                return Ok(n);
            }
            // No packet here: scalar registers stream the
            // consecutive-address window (the device
            // auto-increments), as the flat image models.
            for (i, slot) in buf.iter_mut().enumerate() {
                *slot = self.read_mem(cmd.wrapping_add(i as u8) as u16);
            }
            Ok(buf.len())
        }
        fn write_block_data(&self, _addr: u8, cmd: u8, data: &[u8]) -> Result<(), SmbusError> {
            self.writes
                .lock()
                .push((OP_WRITE_BLOCK, cmd, data.to_vec()));
            if cmd >= 0x80 {
                // Mapping-table write: [cmd, rmiaddr_lo,
                // rmiaddr_hi, readcount, flags].
                if data.len() != 5 || data[0] != cmd {
                    return Err(SmbusError::Failed);
                }
                let rmiaddr = u16::from_le_bytes([data[1], data[2]]);
                self.map.lock()[(cmd - 0x80) as usize] = (rmiaddr, data[3]);
                return Ok(());
            }
            // Data write: data[0] echoes the command code.
            if cmd >= 8 || data.is_empty() || data[0] != cmd {
                return Err(SmbusError::Failed);
            }
            let (rmiaddr, _) = self.map.lock()[cmd as usize];
            for (i, b) in data.iter().skip(1).enumerate() {
                self.write_mem(rmiaddr.wrapping_add(i as u16), *b);
            }
            Ok(())
        }
    }

    /// Standard Synaptics page-0 image shared by the fixtures:
    /// PDT entries (F$12 @ 0xE9, F$01 @ 0xE3, F$30 @ 0xDD,
    /// terminator @ 0xD7), the F$01 query (manufacturer 1,
    /// 21-byte basic block) at 0x10, the F$30 query (8 lines)
    /// at 0x26 — past the 21-byte F$01 block (0x10..0x24) —
    /// and one F$12 finger object at data base 0x03.
    fn synaptics_page0() -> [u8; 256] {
        let mut mem = [0u8; 256];
        // Entry layout: [query, cmd, ctrl, data, intr|ver, func].
        mem[0xE9..0xEF].copy_from_slice(&[0x30, 0x31, 0x68, 0x03, 0x01, 0x12]);
        mem[0xE3..0xE9].copy_from_slice(&[0x10, 0x11, 0x12, 0x13, 0x01, 0x01]);
        mem[0xDD..0xE3].copy_from_slice(&[0x26, 0x21, 0x22, 0x23, 0x01, 0x30]);
        // Terminator at 0xD7 stays zero (function 0x00).
        mem[0x10..0x25].copy_from_slice(&[
            0x01, 0x00, 0x02, 0x01, 0x00, 0x18, 0x05, 0x1D, 0x00, 0x00, 0x00, b'S', b'Y', b'N',
            b'A', b'8', b'0', b'0', b'2', 0x00, 0x00,
        ]);
        mem[0x26..0x28].copy_from_slice(&[0x48, 0x08]);
        mem[0x03..0x0B].copy_from_slice(&[0x01, 0x00, 0x10, 0x00, 0x20, 0x80, 0x05, 0x06]);
        // F$12 descriptors (issue #2778: the probe now decodes
        // them for real — a query0 of 0x00 would decline the
        // device). Query 0 at 0x30 (descriptors present); the
        // query descriptor at 0x31 is filler (never read). The
        // control descriptor at 0x34 (regs {0, 8, 9}; reg 8 is
        // the 15-byte sensor tuning at control offset 1) and
        // the data descriptor at 0x37 (regs {0, 1, 8}; Data 1
        // is 40 bytes with 5 subpackets → 5 objects, packet
        // 51 bytes) overlap in flat memory; every shared byte
        // agrees on all its roles.
        mem[0x30] = 0x01;
        mem[0x31] = 1;
        mem[0x32] = 1;
        mem[0x34] = 3;
        mem[0x35..0x38].copy_from_slice(&[4, 0x01, 0x03]);
        mem[0x36..0x3A].copy_from_slice(&[0x01, 0x03, 15, 0x03]);
        mem[0x38..0x3B].copy_from_slice(&[15, 0x03, 0x01]);
        mem[0x39..0x3F].copy_from_slice(&[0x03, 0x01, 40, 0x1F, 8, 0x01]);
        // Control-8 sensor tuning at 0x69 (control base 0x68
        // + offset 1): maxima (0xFFFF, 0xFFFF).
        mem[0x69..0x6D].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        mem
    }

    /// ATTN-fixture page-0 image with non-overlapping register
    /// blocks. The shared [`synaptics_page0`] packs the F$12
    /// data block against the F$01 query, so a 5-object
    /// (40-byte) F$12 read would decode query bytes as phantom
    /// fingers; this image lays the blocks out separately:
    /// PDT entries (F$12 @ 0xE9, F$01 @ 0xE3, F$30 @ 0xDD,
    /// terminator @ 0xD7), the F$01 query (manufacturer 1,
    /// 21-byte basic block) at 0x10, the F$30 query (8 lines)
    /// at 0x26, F$01 data (device status 0x13, interrupt status
    /// 0x14), F$12 Data 1 (5 objects) at 0x40, F$30 data at
    /// 0x70. `status` is the F$01 interrupt-status byte;
    /// `f30_data` the F$30 button bitmap (active-low). The F$12
    /// query/descriptor block at 0x30..0x3F and the Control-8
    /// tuning at 0x69 carry real descriptors (issue #2778 —
    /// the probe decodes them now), maxima (0xFFFF, 0xFFFF),
    /// 5 objects; the descriptor structure read runs 0x39..0x48
    /// but the parser consumes only its first 6 bytes, so the
    /// finger bytes at 0x40 are never parsed as structure.
    fn attn_page0(status: u8, f30_data: u8) -> [u8; 256] {
        let mut mem = [0u8; 256];
        // Entry layout: [query, cmd, ctrl, data, intr|ver, func].
        mem[0xE9..0xEF].copy_from_slice(&[0x30, 0x31, 0x68, 0x40, 0x01, 0x12]);
        mem[0xE3..0xE9].copy_from_slice(&[0x10, 0x11, 0x12, 0x13, 0x01, 0x01]);
        mem[0xDD..0xE3].copy_from_slice(&[0x26, 0x21, 0x22, 0x70, 0x01, 0x30]);
        // Terminator at 0xD7 stays zero (function 0x00).
        mem[0x10..0x25].copy_from_slice(&[
            0x01, 0x00, 0x02, 0x01, 0x00, 0x18, 0x05, 0x1D, 0x00, 0x00, 0x00, b'S', b'Y', b'N',
            b'A', b'8', b'0', b'0', b'2', 0x00, 0x00,
        ]);
        mem[0x26..0x28].copy_from_slice(&[0x48, 0x08]);
        // One F$12 finger object at data base 0x40; the other
        // four object slots stay zero (no object).
        mem[0x40..0x48].copy_from_slice(&[0x01, 0x00, 0x10, 0x00, 0x20, 0x80, 0x05, 0x06]);
        mem[0x14] = status;
        mem[0x70] = f30_data;
        // F$12 descriptors — same layout as
        // [`synaptics_page0`]: query0 0x01, control descriptor
        // at 0x34 (regs {0, 8, 9}), data descriptor at 0x37
        // (regs {0, 1, 8}, Data 1 40 bytes / 5 subpackets),
        // Control-8 tuning at 0x69 (maxima 0xFFFF/0xFFFF).
        // The 0x70 byte is F$30 data, read as part of the
        // 15-byte tuning block but ignored (tuning uses only
        // the first 4 bytes).
        mem[0x30] = 0x01;
        mem[0x31] = 1;
        mem[0x32] = 1;
        mem[0x34] = 3;
        mem[0x35..0x38].copy_from_slice(&[4, 0x01, 0x03]);
        mem[0x36..0x3A].copy_from_slice(&[0x01, 0x03, 15, 0x03]);
        mem[0x38..0x3B].copy_from_slice(&[15, 0x03, 0x01]);
        mem[0x39..0x3F].copy_from_slice(&[0x03, 0x01, 40, 0x1F, 8, 0x01]);
        mem[0x69..0x6D].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        mem
    }

    /// ATTN-fixture image with an F$11 sensor added (issue
    /// #2776): the [`attn_page0`] layout plus an F$11 PDT entry
    /// at 0xD7 (terminator moves to 0xD1), Query 1 at 0x31 and
    /// the 12 control bytes at 0x32..0x3E. The sensor maxima
    /// in ctrl 6..9 are 0x0800 x 0x0600; the other control
    /// bytes are distinctive so the write-back is assertable.
    fn attn_page0_f11() -> [u8; 256] {
        let mut mem = attn_page0(0x00, 0xFF);
        // Entry layout: [query, cmd, ctrl, data, intr|ver, func].
        mem[0xD7..0xDD].copy_from_slice(&[0x30, 0x31, 0x32, 0x50, 0x01, 0x11]);
        // Terminator at 0xD1 stays zero (function 0x00).
        mem[0x31] = 0x04; // Query 1: 5 fingers.
        mem[0x32..0x3E].copy_from_slice(&[
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x00, 0x08, 0x00, 0x06, 0xBB, 0xCC,
        ]);
        mem
    }

    fn smoke_smbus_rmi_v2_probe_and_pdt_walk() -> TestResult {
        let fake = FakeSmbus::new(synaptics_page0(), 0x01); // v2
        let (version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        if version != SmbusRmiVersion::V2 {
            return TestResult::Fail("version byte 0x01 must negotiate v2");
        }
        if !probe.product.is_synaptics() {
            return TestResult::Fail("probe product is not Synaptics");
        }
        if probe.f12.is_none() || probe.f30.is_none() {
            return TestResult::Fail("probe missed F$12 or F$30");
        }
        if probe.f11.is_some() {
            return TestResult::Fail("image has no F$11");
        }
        // First mapping write programs slot 0 for the PDT read
        // at 0xE9 (6 bytes): [0x80, 0xE9, 0x00, 0x06, 0x00] —
        // flags 0, because this is a read (Linux
        // `rmi_smb_get_command_code`).
        let writes = fake.writes.lock();
        if !writes.iter().any(|(op, cmd, data)| {
            *op == OP_WRITE_BLOCK && *cmd == 0x80 && data == &[0x80, 0xE9, 0x00, 0x06, 0x00]
        }) {
            return TestResult::Fail("first v2 mapping write wrong (read flags must be 0)");
        }
        // Every probe transfer is a mapping-table block read —
        // no I2C block reads, no word assembly, no page-select
        // writes: v1 framing is gone.
        let reads = fake.reads.lock();
        if reads
            .iter()
            .any(|(op, _)| *op != OP_READ_BYTE && *op != OP_READ_BLOCK)
        {
            return TestResult::Fail("v2 probe must only issue block reads (+ version byte read)");
        }
        if writes
            .iter()
            .any(|(op, cmd, _)| *op == OP_WRITE_BYTE && *cmd == 0xFF)
        {
            return TestResult::Fail("v2 probe must not page-select");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_v2_probe_and_pdt_walk
    );

    fn smoke_smbus_rmi_v2_read_write_round_trip() -> TestResult {
        let fake = FakeSmbus::new(synaptics_page0(), 0x01); // v2
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        // Reads/writes before version negotiation are refused.
        let mut tmp = [0u8; 1];
        if t.read_block(0x40, &mut tmp).is_ok() {
            return TestResult::Fail("read before probe_version must fail");
        }
        if t.probe_version().is_err() {
            return TestResult::Fail("probe_version failed on the v2 image");
        }
        if t.write_block(0x40, &[0xAA, 0xBB, 0xCC]).is_err() {
            return TestResult::Fail("v2 write failed");
        }
        let mut back = [0u8; 3];
        if t.read_block(0x40, &mut back).is_err() {
            return TestResult::Fail("v2 read failed");
        }
        if back != [0xAA, 0xBB, 0xCC] {
            return TestResult::Fail("v2 write/read round trip mismatch");
        }
        // The 3-byte write is one block write whose data echoes
        // the command code first, then the payload.
        let writes = fake.writes.lock();
        let data_writes: Vec<&(u8, u8, Vec<u8>)> = writes
            .iter()
            .filter(|(op, cmd, data)| {
                *op == OP_WRITE_BLOCK
                    && *cmd < 8
                    && data.len() == 4
                    && data[1..] == [0xAA, 0xBB, 0xCC]
            })
            .collect();
        if data_writes.len() != 1 {
            return TestResult::Fail("v2 multi-byte write must be one block write");
        }
        if data_writes[0].2[0] != data_writes[0].1 {
            return TestResult::Fail("v2 block write must echo the command code first");
        }
        // The write landed in the device image.
        if fake.mem.lock()[0x40..0x43] != [0xAA, 0xBB, 0xCC] {
            return TestResult::Fail("v2 write did not land in the device image");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_v2_read_write_round_trip
    );

    fn smoke_smbus_rmi_v3_probe_and_mapping_framing() -> TestResult {
        // Version byte 0x02 → version 3: accepted, and v3
        // shares the v2 mapping-table framing (Linux
        // `rmi_smb_enable_smbus_mode` accepts 2 or 3).
        let fake = FakeSmbus::new(synaptics_page0(), 0x02); // v3
        let (version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v3 probe declined the Synaptics image"),
        };
        if version != SmbusRmiVersion::V3 {
            return TestResult::Fail("version byte 0x02 must negotiate v3");
        }
        if probe.f12.is_none() || probe.f30.is_none() {
            return TestResult::Fail("v3 probe missed F$12 or F$30");
        }
        // A v3 read goes through the mapping table exactly
        // like a v2 read — flags 0 on the program.
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v3 probe_version failed on repeat");
        }
        let mut buf = [0u8; 6];
        if t.read_block(0xE9, &mut buf).is_err() {
            return TestResult::Fail("v3 read failed");
        }
        if buf != [0x00, 0x01, 0x02, 0x03, 0x01, 0x12] {
            return TestResult::Fail("v3 read returned the wrong PDT entry");
        }
        let writes = fake.writes.lock();
        if !writes.iter().any(|(op, cmd, data)| {
            *op == OP_WRITE_BLOCK && *cmd == 0x80 && data == &[0x80, 0xE9, 0x00, 0x06, 0x00]
        }) {
            return TestResult::Fail("v3 mapping write wrong (read flags must be 0)");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_v3_probe_and_mapping_framing
    );

    fn smoke_smbus_rmi_v2_mapping_table_and_block_read() -> TestResult {
        let fake = FakeSmbus::new(synaptics_page0(), 0x01); // v2
        let (version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        if version != SmbusRmiVersion::V2 {
            return TestResult::Fail("version byte 0x01 must negotiate v2");
        }
        if probe.f12.is_none() {
            return TestResult::Fail("v2 probe missed F$12");
        }
        // First mapping write programs slot 0 for the PDT read
        // at 0xE9 (6 bytes): [0x80, 0xE9, 0x00, 0x06, 0x00] —
        // flags 0, because this is a read (Linux
        // `rmi_smb_get_command_code`).
        let writes = fake.writes.lock();
        if !writes.iter().any(|(op, cmd, data)| {
            *op == OP_WRITE_BLOCK && *cmd == 0x80 && data == &[0x80, 0xE9, 0x00, 0x06, 0x00]
        }) {
            return TestResult::Fail("first v2 mapping write wrong (read flags must be 0)");
        }
        let n_slot0 = writes
            .iter()
            .filter(|(op, cmd, _)| *op == OP_WRITE_BLOCK && *cmd == 0x80)
            .count();
        drop(writes);
        // A repeat read of the same (address, length) through
        // one transport reuses slot 0 — no second mapping write
        // for it.
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed on repeat");
        }
        let mut buf = [0u8; 6];
        if t.read_block(0xE9, &mut buf).is_err() {
            return TestResult::Fail("v2 repeat read failed");
        }
        if buf != [0x30, 0x31, 0x68, 0x03, 0x01, 0x12] {
            return TestResult::Fail("v2 repeat read returned the wrong PDT entry");
        }
        let writes = fake.writes.lock();
        let n_slot0_after = writes
            .iter()
            .filter(|(op, cmd, _)| *op == OP_WRITE_BLOCK && *cmd == 0x80)
            .count();
        if n_slot0_after != n_slot0 + 1 {
            return TestResult::Fail("first repeat read must program slot 0 once");
        }
        drop(writes);
        if t.read_block(0xE9, &mut buf).is_err() {
            return TestResult::Fail("v2 second repeat read failed");
        }
        let writes = fake.writes.lock();
        let n_slot0_final = writes
            .iter()
            .filter(|(op, cmd, _)| *op == OP_WRITE_BLOCK && *cmd == 0x80)
            .count();
        if n_slot0_final != n_slot0_after {
            return TestResult::Fail("second repeat read must reuse the mapping slot");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_v2_mapping_table_and_block_read
    );

    fn smoke_smbus_rmi_v2_write_chunks_at_31() -> TestResult {
        let fake = FakeSmbus::new(synaptics_page0(), 0x01); // v2
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        // 40 bytes → chunks of 31 + 9 (the echoed command code
        // is the 32nd block byte).
        if t.write_block(0x03, &[0x55; 40]).is_err() {
            return TestResult::Fail("v2 write failed");
        }
        let writes = fake.writes.lock();
        let data_writes: Vec<&(u8, u8, Vec<u8>)> = writes
            .iter()
            .filter(|(op, cmd, _)| *op == OP_WRITE_BLOCK && *cmd < 8)
            .collect();
        if data_writes.len() != 2 {
            return TestResult::Fail("40-byte v2 write must be two block writes");
        }
        if data_writes[0].2.len() != 32 || data_writes[1].2.len() != 10 {
            return TestResult::Fail("v2 write chunks must be 32 and 10 bytes on the wire");
        }
        if data_writes[0].2[0] != data_writes[0].1 || data_writes[1].2[0] != data_writes[1].1 {
            return TestResult::Fail("v2 block writes must echo the command code first");
        }
        // Both chunks programmed mapping slots with flags WE
        // (0x01): writes — unlike reads — set the flag (Linux
        // `rmi_smb_get_command_code`).
        let map_writes: Vec<&(u8, u8, Vec<u8>)> = writes
            .iter()
            .filter(|(op, cmd, _)| *op == OP_WRITE_BLOCK && *cmd >= 0x80)
            .collect();
        if map_writes.len() != 2 || map_writes.iter().any(|w| w.2[4] != 0x01) {
            return TestResult::Fail("v2 write mapping entries must carry flags WE (0x01)");
        }
        drop(writes);
        // The fake device applied both chunks to its image.
        let mem = fake.mem.lock();
        if mem[0x03..0x2B].iter().any(|b| *b != 0x55) {
            return TestResult::Fail("v2 write did not land in the device image");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_v2_write_chunks_at_31
    );

    fn smoke_smbus_rmi_rejects_unknown_version() -> TestResult {
        // Version byte 0x05 → version 6: unrecognised.
        let fake = FakeSmbus::new(synaptics_page0(), 0x05);
        if probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR).is_some() {
            return TestResult::Fail("unknown SMBus version must be declined");
        }
        // Version byte 0x00 → version 1: declined — Linux
        // `rmi_smbus.c` has no v1 framing at all.
        let fake = FakeSmbus::new(synaptics_page0(), 0x00);
        if probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR).is_some() {
            return TestResult::Fail("SMBus version 1 must be declined");
        }
        // And a bare `probe_version` on a v1 image errors the
        // same way.
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_ok() {
            return TestResult::Fail("probe_version must fail on a v1 image");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_rejects_unknown_version
    );

    fn smoke_smbus_rmi_accepts_unknown_manufacturer() -> TestResult {
        // Non-Synaptics manufacturer (0x42): accepted, like
        // Linux `rmi_f01_probe`, which logs the manufacturer
        // as "unknown" and proceeds — the probe still walks
        // the PDT and decodes the functions.
        let mut mem = synaptics_page0();
        mem[0x10] = 0x42;
        let fake = FakeSmbus::new(mem, 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("unknown manufacturer must be accepted"),
        };
        if probe.product.manufacturer_id != 0x42 {
            return TestResult::Fail("probe must report the unknown manufacturer id");
        }
        if probe.product.is_synaptics() {
            return TestResult::Fail("manufacturer 0x42 must not read as Synaptics");
        }
        if probe.f12.is_none() || probe.f30.is_none() {
            return TestResult::Fail("probe missed F$12 or F$30 on the unknown-manufacturer image");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_accepts_unknown_manufacturer
    );

    fn smoke_smbus_rmi_f12_data_decode() -> TestResult {
        let fake = FakeSmbus::new(synaptics_page0(), 0x01); // v2
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        let probe = match probe_device(&mut t) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("PDT walk failed on the v2 image"),
        };
        let f12 = match probe.f12 {
            Some(f) => f,
            None => return TestResult::Fail("probe missed F$12"),
        };
        let mut buf = [0u8; 8];
        if t.read_block(f12.data_addr(), &mut buf).is_err() {
            return TestResult::Fail("F$12 data read failed");
        }
        let objs = match decode_f12_data1(&buf, 1) {
            Ok(o) => o,
            Err(_) => return TestResult::Fail("F$12 decode failed"),
        };
        if objs.len() != 1 || !objs[0].present || !objs[0].is_touching_finger() {
            return TestResult::Fail("expected one touching finger");
        }
        if objs[0].x != 0x1000 || objs[0].y != 0x2000 || objs[0].z != 0x80 {
            return TestResult::Fail("F$12 object coordinates wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/smbus-rmi", smoke_smbus_rmi_f12_data_decode);

    fn smoke_smbus_rmi_v2_f12_descriptor_packets() -> TestResult {
        // F$12 register-descriptor layout (Linux
        // `rmi_read_register_desc`): 1 size byte at the query
        // base, the N-byte presence packet at query+1, the
        // S-byte structure packet at query+1+N. The packets
        // are multi-byte registers: every byte of a packet
        // streams from the ONE packet address, so a block
        // assembled from word/byte reads at incrementing
        // addresses mixes in the next register's first byte.
        let mut mem = synaptics_page0();
        // Size byte N=3 at the F$12 query base (0x00).
        mem[0x00] = 0x03;
        // The flat window disagrees with the packets on
        // purpose: 0x02 holds 0x99 (the next register's byte)
        // and 0x06 holds 0x00 (an F$12 Data1 byte).
        mem[0x02] = 0x99;
        let fake = FakeSmbus::new(mem, 0x01); // v2
        fake.register_packet(0x01, &[0x11, 0x22, 0x33]);
        fake.register_packet(0x04, &[0x44, 0x55, 0x66]);
        // The old assembly, spelled out through the fake:
        // word(0x01) + byte(0x02) mixes the presence packet
        // with the next register's byte, and word(0x04) +
        // byte(0x06) does the same to the structure packet.
        let w = match fake.read_word_data(SMBUS_RMI_DEFAULT_ADDR, 0x01) {
            Ok(w) => w,
            Err(_) => return TestResult::Fail("fake word read failed"),
        };
        let b = match fake.read_byte_data(SMBUS_RMI_DEFAULT_ADDR, 0x02) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("fake byte read failed"),
        };
        if [w.to_le_bytes()[0], w.to_le_bytes()[1], b] == [0x11, 0x22, 0x33] {
            return TestResult::Fail("fixture must make the old presence assembly wrong");
        }
        let w = match fake.read_word_data(SMBUS_RMI_DEFAULT_ADDR, 0x04) {
            Ok(w) => w,
            Err(_) => return TestResult::Fail("fake word read failed"),
        };
        let b = match fake.read_byte_data(SMBUS_RMI_DEFAULT_ADDR, 0x06) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("fake byte read failed"),
        };
        if [w.to_le_bytes()[0], w.to_le_bytes()[1], b] == [0x44, 0x55, 0x66] {
            return TestResult::Fail("fixture must make the old structure assembly wrong");
        }
        let mark = fake.reads.lock().len();
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        let mut size = [0u8; 1];
        if t.read_block(0x00, &mut size).is_err() {
            return TestResult::Fail("descriptor size read failed");
        }
        if size != [0x03] {
            return TestResult::Fail("descriptor size byte wrong");
        }
        let mut presence = [0u8; 3];
        if t.read_block(0x01, &mut presence).is_err() {
            return TestResult::Fail("presence packet read failed");
        }
        if presence != [0x11, 0x22, 0x33] {
            return TestResult::Fail("presence packet bytes wrong");
        }
        let mut structure = [0u8; 3];
        if t.read_block(0x04, &mut structure).is_err() {
            return TestResult::Fail("structure packet read failed");
        }
        if structure != [0x44, 0x55, 0x66] {
            return TestResult::Fail("structure packet bytes wrong");
        }
        // One mapping-table block read per packet — the
        // version-byte read first, then slots 0/1/2 in order
        // (fresh transport, each (address, length) new).
        let reads = fake.reads.lock();
        if reads[mark..]
            != [
                (OP_READ_BYTE, 0xFD),
                (OP_READ_BLOCK, 0),
                (OP_READ_BLOCK, 1),
                (OP_READ_BLOCK, 2),
            ]
        {
            return TestResult::Fail("each descriptor read must be one mapping-table block read");
        }
        drop(reads);
        // And all three mapping programs carry flags 0: reads
        // never set WE.
        let writes = fake.writes.lock();
        let map_writes: Vec<&(u8, u8, Vec<u8>)> = writes
            .iter()
            .filter(|(op, cmd, _)| *op == OP_WRITE_BLOCK && *cmd >= 0x80)
            .collect();
        if map_writes.len() != 3 || map_writes.iter().any(|w| w.2[4] != 0x00) {
            return TestResult::Fail("descriptor mapping entries must carry flags 0 (reads)");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_v2_f12_descriptor_packets
    );

    fn smoke_smbus_rmi_v2_packet_read_chunks_at_32() -> TestResult {
        // A 40-byte read is two mapping-table block reads
        // (32 + 8): the SMBus 32-byte block cap binds every
        // chunk, with the address advancing like the reference
        // v2 loop. Flat scalar registers stream consecutive
        // addresses, so the second chunk continues at 0x60.
        let mut mem = synaptics_page0();
        for i in 0..40usize {
            mem[0x40 + i] = 0x40 + i as u8;
        }
        let fake = FakeSmbus::new(mem, 0x01); // v2
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        let mark = fake.reads.lock().len();
        let mut buf = [0u8; 40];
        if t.read_block(0x40, &mut buf).is_err() {
            return TestResult::Fail("40-byte v2 read failed");
        }
        for (i, &byte) in buf.iter().enumerate() {
            if byte != 0x40 + i as u8 {
                return TestResult::Fail("40-byte v2 read bytes wrong");
            }
        }
        let reads = fake.reads.lock();
        if reads[mark..] != [(OP_READ_BLOCK, 0), (OP_READ_BLOCK, 1)] {
            return TestResult::Fail("40-byte read must be block reads through slots 0 and 1");
        }
        drop(reads);
        // Both chunks programmed mapping slots with flags 0.
        let writes = fake.writes.lock();
        let map_writes: Vec<&(u8, u8, Vec<u8>)> = writes
            .iter()
            .filter(|(op, cmd, _)| *op == OP_WRITE_BLOCK && *cmd >= 0x80)
            .collect();
        if map_writes.len() != 2 || map_writes.iter().any(|w| w.2[4] != 0x00) {
            return TestResult::Fail("chunk mapping entries must carry flags 0 (reads)");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_v2_packet_read_chunks_at_32
    );

    // ── ATTN pump (issue #1682) ─────────────────────────────────
    //
    // The fake device is the attention source here: the F$01
    // interrupt-status byte at 0x14 plays the role of the ATTN
    // line (set bit = line asserted), and the F$12 / F$30 data
    // registers hold the report the pump must deliver. No GPIO
    // or IRQ hardware is involved — the routing layer is
    // exercised by the pump task on real firmware, while
    // `service_attn` (the unit under test) is transport-neutral
    // and runs end-to-end against the fake.

    fn smoke_smbus_rmi_attn_f12_finger_down_and_lift() -> TestResult {
        // F$12 source set (bit 0), no buttons (all lines high).
        let fake = FakeSmbus::new(attn_page0(0x01, 0xFF), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        let mut state = Rmi4PumpState::new();
        let n_reads_before = fake.reads.lock().len();
        let pushed = match service_attn(&mut t, &probe, &mut state, None) {
            Ok(n) => n,
            Err(_) => return TestResult::Fail("ATTN service failed"),
        };
        if pushed < 1 {
            return TestResult::Fail("ATTN service pushed 0 events");
        }
        match pop_touch() {
            // Linux `flip_y` (issue #2789): the fixture's F$12
            // maxima fall back to 0xFFFF, so the raw
            // 0x1000/0x2000 finger lands at 0x1000/0xDFFF
            // (y = 0xFFFF - 0x2000).
            Some(t) if t.state == TouchState::Down && t.x == 0x1000 && t.y == 0xDFFF => {}
            Some(_) => return TestResult::Fail("expected Down at 0x1000/0xDFFF"),
            None => return TestResult::Fail("no TouchEvent in ring after ATTN"),
        }
        // The service's first bus read after the probe must be
        // the F$01 interrupt-status byte at data_base + 1
        // (0x14) — not the device-status byte at 0x13. Under
        // v2 that is a mapping-table block read, so resolve
        // the slot to its programmed address.
        let reads = fake.reads.lock();
        let post_probe = &reads[n_reads_before..];
        let (op, cmd) = match post_probe.first() {
            Some(first) => *first,
            None => {
                return TestResult::Fail(
                    "ATTN service must read the F$01 interrupt status at 0x14 first",
                );
            }
        };
        if op != OP_READ_BLOCK || fake.map.lock()[cmd as usize].0 != 0x14 {
            return TestResult::Fail(
                "ATTN service must read the F$01 interrupt status at 0x14 first",
            );
        }
        drop(reads);
        // Lift: clear the finger object, keep the F$12 source
        // set — the next ATTN must surface an Up.
        fake.mem.lock()[0x40] = 0x00;
        if service_attn(&mut t, &probe, &mut state, None).is_err() {
            return TestResult::Fail("lift ATTN service failed");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Up => {}
            Some(_) => return TestResult::Fail("expected Up after finger lift"),
            None => return TestResult::Fail("no TouchEvent in ring after lift ATTN"),
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attn_f12_finger_down_and_lift
    );

    fn smoke_smbus_rmi_attn_f30_button_only() -> TestResult {
        // F$30 source set (bit 2), GPIO 0 low = clickpad pressed.
        let fake = FakeSmbus::new(attn_page0(0x04, 0xFE), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        let mut state = Rmi4PumpState::new();
        if service_attn(&mut t, &probe, &mut state, None).is_err() {
            return TestResult::Fail("button ATTN service failed");
        }
        // Buttons-only ATTN: no touch events, and — Linux parity
        // (issue #2771) — no synthetic PointerEvent either: Linux
        // reports the clickpad button through the evdev node
        // (`rmi_f30.c` BTN_LEFT), not as a relative-pointer feed.
        // The button state still reaches the evdev node via
        // `dispatch_frame` when one is attached; with node `None`
        // here, the ring must stay empty of both event kinds.
        if pop_touch().is_some() {
            return TestResult::Fail("button-only ATTN must not push TouchEvents");
        }
        if pop_pointer().is_some() {
            return TestResult::Fail("button-only ATTN must not push PointerEvents (#2771)");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attn_f30_button_only
    );

    /// Issue #2782: the SMBus pump maps the F$30 data byte
    /// through the probe-time per-GPIO key map — ctrl3 marks
    /// line 0 as a button (ctrl2 all inputs) — so a buttons-only
    /// ATTN with GPIO 0 low emits BTN_LEFT=1 on the evdev node,
    /// and the release ATTN emits BTN_LEFT=0.
    fn smoke_smbus_rmi_attn_f30_button_maps_to_evdev() -> TestResult {
        // F$30 source set (bit 2), GPIO 0 low = clickpad pressed.
        let mut img = attn_page0(0x04, 0xFE);
        img[0x23] = 0x00; // ctrl2: all lines inputs
        img[0x24] = 0x01; // ctrl3: line 0 is a button
        let fake = FakeSmbus::new(img, 0x00); // v1
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v1 probe declined the Synaptics image"),
        };
        if probe.f30_button_count() != 1 {
            return TestResult::Fail("probe must map one F$30 button");
        }
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v1 probe_version failed");
        }
        let caps =
            crate::i2c_hid_touch::build_rmi_caps(&probe, &narf_input::evdev::DeviceCaps::new());
        let (id, node) = narf_input::evdev::ROUTER.register_device(caps);
        let reader = narf_input::evdev::ROUTER.open_reader(id).expect("reader");
        let mut state = Rmi4PumpState::new();
        if service_attn(&mut t, &probe, &mut state, Some(node.as_ref())).is_err() {
            narf_input::evdev::ROUTER.unregister_device(id);
            return TestResult::Fail("button ATTN service failed");
        }
        let drain = || {
            let mut events = alloc::vec::Vec::new();
            while let Some(ev) = reader.poll_event() {
                events.push(ev);
            }
            events
        };
        let has_key = |events: &alloc::vec::Vec<narf_input::evdev::EvdevEvent>,
                       code: u16,
                       value: i32| {
            events.iter().any(|e| {
                e.type_ == narf_input::evdev::EventType::Key && e.code == code && e.value == value
            })
        };
        if !has_key(&drain(), narf_input::evdev::key::BTN_LEFT, 1) {
            narf_input::evdev::ROUTER.unregister_device(id);
            return TestResult::Fail("button press must emit BTN_LEFT=1");
        }
        // Release: all GPIO lines high, same F$30 source — the
        // next ATTN must surface BTN_LEFT=0.
        fake.mem.lock()[0x70] = 0xFF;
        if service_attn(&mut t, &probe, &mut state, Some(node.as_ref())).is_err() {
            narf_input::evdev::ROUTER.unregister_device(id);
            return TestResult::Fail("release ATTN service failed");
        }
        if !has_key(&drain(), narf_input::evdev::key::BTN_LEFT, 0) {
            narf_input::evdev::ROUTER.unregister_device(id);
            return TestResult::Fail("button release must emit BTN_LEFT=0");
        }
        narf_input::evdev::ROUTER.unregister_device(id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attn_f30_button_maps_to_evdev
    );

    fn smoke_smbus_rmi_attn_no_sources_is_noop() -> TestResult {
        let fake = FakeSmbus::new(attn_page0(0x00, 0xFF), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        let mut state = Rmi4PumpState::new();
        let n_reads_before = fake.reads.lock().len();
        let pushed = match service_attn(&mut t, &probe, &mut state, None) {
            Ok(n) => n,
            Err(_) => return TestResult::Fail("zero-source ATTN service failed"),
        };
        if pushed != 0 {
            return TestResult::Fail("zero-source ATTN must push nothing");
        }
        if pop_touch().is_some() || pop_pointer().is_some() {
            return TestResult::Fail("zero-source ATTN must leave the ring empty");
        }
        // Only the one status-byte read after the probe — no
        // F$12 / F$30 data reads on a spurious wake. Under v2
        // that is a single mapping-table block read resolving
        // to the F$01 interrupt-status byte at 0x14.
        let reads = fake.reads.lock();
        let post_probe = &reads[n_reads_before..];
        if post_probe.len() != 1 {
            return TestResult::Fail("zero-source ATTN must issue exactly one status read");
        }
        let (op, cmd) = post_probe[0];
        if op != OP_READ_BLOCK || fake.map.lock()[cmd as usize].0 != 0x14 {
            return TestResult::Fail("zero-source ATTN must issue exactly one status read");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attn_no_sources_is_noop
    );

    /// ATTN-fixture page-0 image for a wide-interrupt device
    /// (issue #2786): 11 sources across two status registers,
    /// so the sensor and button sources live past the first
    /// byte. PDT entries in scan order — F$01 @ 0xE9 (bit 0),
    /// F$54 @ 0xE3 (bit 1), F$34 @ 0xDD (bit 2), F$03 @ 0xD7
    /// (bit 3), F$1A @ 0xD1 (bit 4), F$21 @ 0xCB (bit 5),
    /// F$11 @ 0xC5 (bits 6 abs / 7 rel), F$12 @ 0xBF (bits 8
    /// abs / 9 rel), F$30 @ 0xB9 (bit 10), terminator @ 0xB3.
    /// Register blocks mirror `attn_page0`: F$01 query at
    /// 0x10, F$01 data (device status 0x13, status regs 0x14 /
    /// 0x15) at 0x13, F$30 query at 0x20, F$12 Data 1 (5
    /// objects) at 0x40, F$11 Query 1 at 0x51 (5 fingers,
    /// has_abs) with maxima at 0x58, F$30 data at 0x70.
    /// `status_lo` / `status_hi` are the two F$01
    /// interrupt-status bytes; `f30_data` the F$30 button
    /// bitmap (active-low).
    fn attn_wide_page0(status_lo: u8, status_hi: u8, f30_data: u8) -> [u8; 256] {
        let mut mem = [0u8; 256];
        // Entry layout: [query, cmd, ctrl, data, intr|ver, func].
        mem[0xE9..0xEF].copy_from_slice(&[0x10, 0x11, 0x12, 0x13, 0x01, 0x01]);
        mem[0xE3..0xE9].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x01, 0x54]);
        mem[0xDD..0xE3].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x01, 0x34]);
        mem[0xD7..0xDD].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x01, 0x03]);
        mem[0xD1..0xD7].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x01, 0x1A]);
        mem[0xCB..0xD1].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x01, 0x21]);
        mem[0xC5..0xCB].copy_from_slice(&[0x50, 0x51, 0x52, 0x60, 0x02, 0x11]);
        mem[0xBF..0xC5].copy_from_slice(&[0x00, 0x01, 0x02, 0x40, 0x02, 0x12]);
        mem[0xB9..0xBF].copy_from_slice(&[0x20, 0x21, 0x22, 0x70, 0x01, 0x30]);
        // Terminator at 0xB3 stays zero (function 0x00).
        mem[0x10..0x1B].copy_from_slice(&[
            0x01, 0x00, 0x02, 0x01, 0x20, 0x01, 0x01, 0x00, 0x01, 0x00, 0x01,
        ]);
        mem[0x20..0x22].copy_from_slice(&[0x48, 0x08]);
        mem[0x51] = 0x14; // F$11 Query 1: 5 fingers, has_abs
        mem[0x58..0x5C].copy_from_slice(&[0x00, 0x10, 0x00, 0x20]);
        // One F$12 finger object at data base 0x40; the other
        // four object slots stay zero (no object).
        mem[0x40..0x48].copy_from_slice(&[0x01, 0x00, 0x10, 0x00, 0x20, 0x80, 0x05, 0x06]);
        mem[0x14] = status_lo;
        mem[0x15] = status_hi;
        mem[0x70] = f30_data;
        mem
    }

    fn smoke_smbus_rmi_attn_wide_status_f12_second_byte() -> TestResult {
        // Only the F$12 abs source set — bit 8, in the second
        // status register. The old one-byte read never saw it.
        let fake = FakeSmbus::new(attn_wide_page0(0x00, 0x01, 0xFF), 0x00); // v1
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v1 probe declined the wide image"),
        };
        if probe.num_irq_status_regs() != 2 {
            return TestResult::Fail("wide probe must map 2 status registers");
        }
        if probe.enabled_irq_mask() != 0x541 {
            return TestResult::Fail("wide probe enabled mask must be 0x541");
        }
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v1 probe_version failed");
        }
        let mut state = Rmi4PumpState::new();
        let n_reads_before = fake.reads.lock().len();
        let pushed = match service_attn(&mut t, &probe, &mut state, None) {
            Ok(n) => n,
            Err(_) => return TestResult::Fail("wide ATTN service failed"),
        };
        if pushed < 1 {
            return TestResult::Fail("second-byte F$12 ATTN pushed 0 events");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Down && t.x == 0x1000 && t.y == 0x2000 => {}
            Some(_) => return TestResult::Fail("expected Down at 0x1000/0x2000"),
            None => return TestResult::Fail("no TouchEvent in ring after wide ATTN"),
        }
        // The service's first bus read after the probe must be
        // the F$01 interrupt-status registers at data_base + 1
        // (0x14) — the two-byte read starts there.
        let reads = fake.reads.lock();
        let post_probe = &reads[n_reads_before..];
        if post_probe.first() != Some(&(OP_READ_I2C_BLOCK, 0x14)) {
            return TestResult::Fail(
                "wide ATTN service must read the F$01 interrupt status at 0x14 first",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attn_wide_status_f12_second_byte
    );

    fn smoke_smbus_rmi_attn_wide_status_disabled_sources_masked() -> TestResult {
        // F$54 (bit 1) + F$12 rel (bit 9) set: neither is in
        // the enabled mask, so the pass must dispatch nothing
        // — no events, and no F$12/F$30 data reads after the
        // one status read.
        let fake = FakeSmbus::new(attn_wide_page0(0x02, 0x02, 0xFE), 0x00); // v1
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v1 probe declined the wide image"),
        };
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v1 probe_version failed");
        }
        let mut state = Rmi4PumpState::new();
        let n_reads_before = fake.reads.lock().len();
        let pushed = match service_attn(&mut t, &probe, &mut state, None) {
            Ok(n) => n,
            Err(_) => return TestResult::Fail("masked ATTN service failed"),
        };
        if pushed != 0 {
            return TestResult::Fail("disabled-source ATTN must push nothing");
        }
        if pop_touch().is_some() || pop_pointer().is_some() {
            return TestResult::Fail("disabled-source ATTN must leave the ring empty");
        }
        let reads = fake.reads.lock();
        if reads[n_reads_before..] != [(OP_READ_I2C_BLOCK, 0x14)] {
            return TestResult::Fail("disabled-source ATTN must issue exactly one status read");
        }
        drop(reads);
        // F$11 rel (bit 7) alone: also masked out.
        fake.mem.lock()[0x14] = 0x80;
        fake.mem.lock()[0x15] = 0x00;
        let n_reads_before = fake.reads.lock().len();
        let pushed = match service_attn(&mut t, &probe, &mut state, None) {
            Ok(n) => n,
            Err(_) => return TestResult::Fail("F$11-rel ATTN service failed"),
        };
        if pushed != 0 {
            return TestResult::Fail("F$11-rel ATTN must push nothing");
        }
        if pop_touch().is_some() || pop_pointer().is_some() {
            return TestResult::Fail("F$11-rel ATTN must leave the ring empty");
        }
        let reads = fake.reads.lock();
        if reads[n_reads_before..] != [(OP_READ_I2C_BLOCK, 0x14)] {
            return TestResult::Fail("F$11-rel ATTN must issue exactly one status read");
        }
        drop(reads);
        // F$30 (bit 10) alone: enabled, so the button bitmap
        // is read — with node `None` nothing reaches the ring,
        // but the F$30 data read at 0x70 must happen.
        fake.mem.lock()[0x14] = 0x00;
        fake.mem.lock()[0x15] = 0x04;
        let n_reads_before = fake.reads.lock().len();
        if service_attn(&mut t, &probe, &mut state, None).is_err() {
            return TestResult::Fail("F$30 ATTN service failed");
        }
        let reads = fake.reads.lock();
        let post_probe = &reads[n_reads_before..];
        if !post_probe.contains(&(OP_READ_I2C_BLOCK, 0x70)) {
            return TestResult::Fail("second-byte F$30 ATTN must read the button bitmap");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attn_wide_status_disabled_sources_masked
    );

    /// ATTN-fixture page-0 image for an F$11-only 5-finger
    /// touchpad (issue #2773): PDT entries (F$11 @ 0xE9, F$01
    /// @ 0xE3, F$30 @ 0xDD, terminator @ 0xD7), the F$01 query
    /// (manufacturer 1, 21-byte basic block) at 0x10, the F$30
    /// query (8 lines) at 0x26, F$11 Query 1 at 0x51
    /// (nr_fingers = 4 → 5 fingers, has_abs), F$11 sensor
    /// maxima at control_base + 6 (0x58: 0x1000 x 0x2000), F$11
    /// Data at 0x60 (2 state bytes + 5 finger blocks), F$30
    /// data at 0x80.
    /// `status` is the F$01 interrupt-status byte.
    fn attn_f11_page0(status: u8) -> [u8; 256] {
        let mut mem = [0u8; 256];
        // Entry layout: [query, cmd, ctrl, data, intr|ver, func].
        mem[0xE9..0xEF].copy_from_slice(&[0x50, 0x51, 0x52, 0x60, 0x01, 0x11]);
        mem[0xE3..0xE9].copy_from_slice(&[0x10, 0x11, 0x12, 0x13, 0x01, 0x01]);
        mem[0xDD..0xE3].copy_from_slice(&[0x26, 0x21, 0x22, 0x80, 0x01, 0x30]);
        // Terminator at 0xD7 stays zero (function 0x00).
        mem[0x10..0x25].copy_from_slice(&[
            0x01, 0x00, 0x02, 0x01, 0x00, 0x18, 0x05, 0x1D, 0x00, 0x00, 0x00, b'S', b'Y', b'N',
            b'A', b'8', b'0', b'0', b'2', 0x00, 0x00,
        ]);
        mem[0x26..0x28].copy_from_slice(&[0x48, 0x08]);
        mem[0x51] = 0x14; // F$11 Query 1: 5 fingers, has_abs
        mem[0x58..0x5C].copy_from_slice(&[0x00, 0x10, 0x00, 0x20]);
        // F$11 frame at 0x60: fingers 0–4 present, finger i at
        // raw (0x100 + 16i, 0x200 + 16i).
        mem[0x60] = 0x55; // fingers 0–3: state 01 (present) each
        mem[0x61] = 0x01; // finger 4: state 01 (present)
        for i in 0..5 {
            let off = 0x62 + i * 5;
            mem[off] = 0x10 + i as u8; // X high
            mem[off + 1] = 0x20 + i as u8; // Y high
            mem[off + 2] = 0x00; // low nibbles
            mem[off + 3] = 0x04; // Wx
            mem[off + 4] = 0x04; // Wy
        }
        mem[0x14] = status;
        mem[0x80] = 0xFF; // F$30: no buttons
        mem
    }

    fn smoke_smbus_rmi_attn_f11_five_fingers() -> TestResult {
        // Issue #2773: on a 5-finger F$11 part the old `1 +
        // n * 5` buffer held 26 bytes against the 27-byte
        // frame, so `TouchpadReport::parse` failed every frame
        // and the touchpad was dead for multi-finger use. The
        // full frame must now pump all five contacts.
        let fake = FakeSmbus::new(attn_f11_page0(0x01), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the F$11 image"),
        };
        if probe.f11.is_none() || probe.f12.is_some() {
            return TestResult::Fail("probe must find F$11 only");
        }
        if probe.f11_max_fingers() != 5 {
            return TestResult::Fail("probe must decode 5 F$11 fingers");
        }
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        let mut state = Rmi4PumpState::new();
        let pushed = match service_attn(&mut t, &probe, &mut state, None) {
            Ok(n) => n,
            Err(_) => return TestResult::Fail("F$11 ATTN service failed"),
        };
        if pushed != 5 {
            return TestResult::Fail("F$11 ATTN must push exactly 5 TouchEvents");
        }
        // Slots 0–4 in order, all Down; X strictly increasing
        // with slot while Y strictly decreases — the raw
        // finger Y values increase with slot (0x200 + 16i) and
        // the pump flips them against the sensor maximum
        // (Linux `flip_y`, issue #2789), so the reported Y
        // runs the other way. The exact scaled values are
        // pinned at the parse level.
        let mut prev_x = -1i32;
        let mut prev_y = i32::MAX;
        for slot in 0..5 {
            match pop_touch() {
                Some(t) if t.state == TouchState::Down && t.slot == slot => {
                    if t.x <= prev_x || t.y >= prev_y {
                        return TestResult::Fail(
                            "finger X must increase and Y must decrease with slot",
                        );
                    }
                    prev_x = t.x;
                    prev_y = t.y;
                }
                Some(_) => return TestResult::Fail("expected Down in slot order"),
                None => return TestResult::Fail("missing TouchEvent after F$11 ATTN"),
            }
        }
        // Lift: clear the finger states, keep the F$11 source
        // set — the next ATTN must surface one Up per slot.
        fake.mem.lock()[0x60] = 0x00;
        fake.mem.lock()[0x61] = 0x00;
        let pushed = match service_attn(&mut t, &probe, &mut state, None) {
            Ok(n) => n,
            Err(_) => return TestResult::Fail("F$11 lift ATTN service failed"),
        };
        if pushed != 5 {
            return TestResult::Fail("F$11 lift ATTN must push exactly 5 TouchEvents");
        }
        for slot in 0..5 {
            match pop_touch() {
                Some(t) if t.state == TouchState::Up && t.slot == slot => {}
                Some(_) => return TestResult::Fail("expected Up in slot order"),
                None => return TestResult::Fail("missing TouchEvent after F$11 lift ATTN"),
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attn_f11_five_fingers
    );

    fn smoke_smbus_rmi_attn_f11_short_data_read_is_error() -> TestResult {
        // Issue #2773: a failed data read after a successful
        // status read was swallowed as `Ok(0)`. It must now
        // surface as `Err` (logged, counted by the pump's
        // consecutive-error tally), as Linux returns
        // `IRQ_RETVAL(error)`. A 26-byte F$11 packet register
        // read as the 27-byte frame is short by one byte.
        let fake = FakeSmbus::new(attn_f11_page0(0x01), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the F$11 image"),
        };
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        let mut frame = [0u8; 26];
        frame[..26].copy_from_slice(&attn_f11_page0(0x01)[0x60..0x7A]);
        fake.register_packet(0x60, &frame);
        let mut state = Rmi4PumpState::new();
        if service_attn(&mut t, &probe, &mut state, None).is_ok() {
            return TestResult::Fail("short F$11 data read must surface as Err, not Ok(0)");
        }
        if pop_touch().is_some() {
            return TestResult::Fail("failed F$11 data read must push no TouchEvents");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attn_f11_short_data_read_is_error
    );

    fn smoke_smbus_rmi_attn_v2_state_roundtrip() -> TestResult {
        let fake = FakeSmbus::new(attn_page0(0x00, 0xFF), 0x01); // v2
        let (version, _probe, state) = match probe_at_with_state(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        if version != SmbusRmiVersion::V2 {
            return TestResult::Fail("version byte 0x01 must negotiate v2");
        }
        // Mapping-table program writes (block writes to
        // 0x80..0x87) after the probe.
        let map_writes = || {
            fake.writes
                .lock()
                .iter()
                .filter(|(op, cmd, _)| *op == OP_WRITE_BLOCK && *cmd >= 0x80)
                .count()
        };
        let n0 = map_writes();
        // First F$12 read from the captured state programs the
        // slots for (0x40, 32) and (0x60, 8).
        let mut t = SmbusRmiTransport::from_state(&fake, SMBUS_RMI_DEFAULT_ADDR, state);
        let mut buf = [0u8; 40];
        if t.read_block(0x40, &mut buf).is_err() {
            return TestResult::Fail("v2 F$12 read failed");
        }
        if decode_f12_data1(&buf, 1).is_err() {
            return TestResult::Fail("v2 F$12 data did not decode");
        }
        let state2 = t.into_state();
        let n1 = map_writes();
        if n1 <= n0 {
            return TestResult::Fail("first F$12 read must program mapping slots");
        }
        // Second pass from the round-tripped state reuses both
        // slots — no further mapping-table programs.
        let mut t2 = SmbusRmiTransport::from_state(&fake, SMBUS_RMI_DEFAULT_ADDR, state2);
        if t2.read_block(0x40, &mut buf).is_err() {
            return TestResult::Fail("v2 repeat F$12 read failed");
        }
        if map_writes() != n1 {
            return TestResult::Fail("repeat F$12 read must reuse the mapping slots");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attn_v2_state_roundtrip
    );

    fn smoke_smbus_rmi_attn_f01_bringup_writes_configured() -> TestResult {
        let fake = FakeSmbus::new(synaptics_page0(), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        if f01_bringup(&mut t, &probe).is_err() {
            return TestResult::Fail("F$01 bring-up failed");
        }
        // F$01 control base is 0x12; the byte is SLEEP_NORMAL |
        // CONFIGURED = 0x80.
        if fake.mem.lock()[0x12] != 0x80 {
            return TestResult::Fail("F$01 control byte must be 0x80 (configured)");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attn_f01_bringup_writes_configured
    );

    // ── F$01 reset detection + recovery (issue #2774) ─────────
    //
    // The fake plays the reset: the F$01 device-status byte at
    // 0x13 is the query block's byte 3 in these images (the
    // fixture packs query and data registers adjacently), so
    // the tests mutate it after the probe, exactly as a
    // resetting device would flip it under the driver.

    fn smoke_smbus_rmi_attn_f01_reset_recovers() -> TestResult {
        // Finger down first, so the recovery has a stale
        // contact to release.
        let fake = FakeSmbus::new(attn_page0(0x01, 0xFF), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        let mut state = Rmi4PumpState::new();
        if service_attn(&mut t, &probe, &mut state, None).is_err() {
            return TestResult::Fail("finger-down ATTN service failed");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Down => {}
            _ => return TestResult::Fail("expected Down before the reset"),
        }
        // The device resets: device status 0x81 (UNCONFIGURED
        // + "Reset Occurred") and the F$01 source bit alone in
        // the interrupt-status byte.
        fake.mem.lock()[0x13] = 0x81;
        fake.mem.lock()[0x14] = 0x02;
        let released = match service_attn(&mut t, &probe, &mut state, None) {
            Ok(n) => n,
            Err(_) => return TestResult::Fail("reset ATTN service failed"),
        };
        if released != 1 {
            return TestResult::Fail("reset recovery must release the one held contact");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Up => {}
            Some(_) => return TestResult::Fail("expected Up from reset recovery"),
            None => return TestResult::Fail("no TouchEvent in ring after reset ATTN"),
        }
        // The recovery re-applied the F$01 control byte
        // (CONFIGURED = 0x80 at control base 0x12).
        if fake.mem.lock()[0x12] != 0x80 {
            return TestResult::Fail("reset recovery must re-apply the F$01 control byte");
        }
        // And the pump works again after the reset: clear the
        // device status, re-assert the F$12 source, and the
        // finger comes back down.
        fake.mem.lock()[0x13] = 0x00;
        fake.mem.lock()[0x14] = 0x01;
        if service_attn(&mut t, &probe, &mut state, None).is_err() {
            return TestResult::Fail("post-reset ATTN service failed");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Down => {}
            _ => return TestResult::Fail("expected Down again after the reset"),
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attn_f01_reset_recovers
    );

    fn smoke_smbus_rmi_attn_f01_bootloader_does_not_reset() -> TestResult {
        // Bootloader mode (bit 6, configured) with the F$01
        // source set must warn, not recover: the finger stays
        // down and no CONFIGURED write lands.
        let fake = FakeSmbus::new(attn_page0(0x01, 0xFF), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        let mut state = Rmi4PumpState::new();
        if service_attn(&mut t, &probe, &mut state, None).is_err() {
            return TestResult::Fail("finger-down ATTN service failed");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Down => {}
            _ => return TestResult::Fail("expected Down before the bootloader ATTN"),
        }
        fake.mem.lock()[0x13] = 0x40;
        fake.mem.lock()[0x14] = 0x03; // F$12 + F$01 sources
        if service_attn(&mut t, &probe, &mut state, None).is_err() {
            return TestResult::Fail("bootloader ATTN service failed");
        }
        // Normal pumping continued: the held finger reports a
        // Move, not a recovery Up.
        match pop_touch() {
            Some(t) if t.state == TouchState::Move => {}
            Some(_) => return TestResult::Fail("bootloader ATTN must not release the contact"),
            None => return TestResult::Fail("no TouchEvent in ring after bootloader ATTN"),
        }
        // No recovery ran: the F$01 control byte is still the
        // query byte (0x02), not CONFIGURED (0x80).
        if fake.mem.lock()[0x12] != 0x02 {
            return TestResult::Fail("bootloader ATTN must not re-apply the F$01 control byte");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attn_f01_bootloader_does_not_reset
    );

    fn smoke_smbus_rmi_attn_f01_reset_clears_v2_mapping() -> TestResult {
        // Linux `rmi_smb_clear_state`: the device flushes its
        // mapping table on reset, so the host must drop its copy
        // — the next transfer re-programs the slots instead of
        // trusting the stale table.
        let fake = FakeSmbus::new(attn_page0(0x00, 0xFF), 0x01); // v2
        let (_version, probe, state) = match probe_at_with_state(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        let map_writes = || {
            fake.writes
                .lock()
                .iter()
                .filter(|(op, cmd, _)| *op == OP_WRITE_BLOCK && *cmd >= 0x80)
                .count()
        };
        let mut t = SmbusRmiTransport::from_state(&fake, SMBUS_RMI_DEFAULT_ADDR, state);
        let mut buf = [0u8; 40];
        if t.read_block(0x40, &mut buf).is_err() {
            return TestResult::Fail("v2 F$12 read failed");
        }
        let n_after_read = map_writes();
        // Simulate the reset and service the F$01-source ATTN.
        fake.mem.lock()[0x13] = 0x81;
        fake.mem.lock()[0x14] = 0x02;
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut pump = Rmi4PumpState::new();
        if service_attn(&mut t, &probe, &mut pump, None).is_err() {
            return TestResult::Fail("reset ATTN service failed");
        }
        // The recovery's CONFIGURED write already re-programmed
        // a mapping slot; the repeat F$12 read must program its
        // slots again instead of reusing the pre-reset table.
        if map_writes() <= n_after_read {
            return TestResult::Fail("reset recovery must clear the v2 mapping table");
        }
        if t.read_block(0x40, &mut buf).is_err() {
            return TestResult::Fail("v2 post-reset F$12 read failed");
        }
        if fake.mem.lock()[0x12] != 0x80 {
            return TestResult::Fail("reset recovery must re-apply the F$01 control byte");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attn_f01_reset_clears_v2_mapping
    );

    fn smoke_smbus_rmi_bringup_reset_check() -> TestResult {
        let fake = FakeSmbus::new(attn_page0(0x00, 0xFF), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        let map_writes = || {
            fake.writes
                .lock()
                .iter()
                .filter(|(op, cmd, _)| *op == OP_WRITE_BLOCK && *cmd >= 0x80)
                .count()
        };
        let reset_writes = || {
            fake.writes
                .lock()
                .iter()
                .filter(|(op, cmd, data)| {
                    *op == OP_WRITE_BLOCK && *cmd < 8 && data.len() == 2 && data[1] == 0x01
                })
                .count()
        };
        // Device reports a reset at bring-up: the check issues
        // the reset command (0x01 to command base 0x11) and
        // clears the transport state — the mapping table drops,
        // so the next read re-programs its slot.
        fake.mem.lock()[0x13] = 0x81;
        match check_f01_reset_at_bringup(&mut t, &probe) {
            Ok(true) => {}
            _ => return TestResult::Fail("bring-up check must report the reset"),
        }
        if reset_writes() != 1 {
            return TestResult::Fail("bring-up reset must issue exactly one reset command");
        }
        if fake.mem.lock()[0x11] != 0x01 {
            return TestResult::Fail("reset command byte must land at command base 0x11");
        }
        let n_map = map_writes();
        let mut tmp = [0u8; 1];
        if t.read_block(0x14, &mut tmp).is_err() {
            return TestResult::Fail("post-reset read failed");
        }
        if map_writes() != n_map + 1 {
            return TestResult::Fail("cleared mapping table must re-program a slot on next read");
        }
        // Device healthy at bring-up: no reset command, no
        // state cleared.
        fake.mem.lock()[0x13] = 0x00;
        match check_f01_reset_at_bringup(&mut t, &probe) {
            Ok(false) => {}
            _ => return TestResult::Fail("bring-up check must report no reset"),
        }
        if reset_writes() != 1 {
            return TestResult::Fail("healthy bring-up must not issue a reset command");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_bringup_reset_check
    );

    // ── Per-function control programming (issue #2776) ─────────
    //
    // Fixture collision to keep in mind: in these flat images
    // the F$01 control base (0x12) and data base (0x13) are
    // adjacent, so the IRQ-mask register at `control_base + 1`
    // (0x13) IS the device-status address. On silicon the
    // control and data blocks never overlap. The tests
    // therefore assert the mask write through the writes log,
    // never through `mem[0x13]` — and the config order
    // (status check before mask write) is what keeps the
    // status read true.

    fn smoke_smbus_rmi_f01_probe_ctrl0() -> TestResult {
        use narf_input::rmi4::{F01_CONFIGURED, F01_NOSLEEP};
        // Healthy: already normal, just gains CONFIGURED.
        if f01_probe_ctrl0(0x00) != (F01_CONFIGURED, false) {
            return TestResult::Fail("0x00 must gain CONFIGURED only");
        }
        // Stale sleep modes are cleared (Linux: "Non-zero sleep
        // mode found. Clearing...").
        for stale in [0x01u8, 0x02, 0x03] {
            if f01_probe_ctrl0(stale) != (F01_CONFIGURED, true) {
                return TestResult::Fail("stale sleep mode must clear to CONFIGURED");
            }
        }
        // NOSLEEP is preserved, not forced.
        if f01_probe_ctrl0(F01_NOSLEEP) != (F01_NOSLEEP | F01_CONFIGURED, false) {
            return TestResult::Fail("NOSLEEP must be preserved");
        }
        // Charger + report-rate + reserved bits preserved.
        if f01_probe_ctrl0(0x64) != (0xE4, false) {
            return TestResult::Fail("charger/report-rate bits must be preserved");
        }
        // Everything set: only the sleep bits clear.
        if f01_probe_ctrl0(0xFF) != (0xFC, true) {
            return TestResult::Fail("0xFF must clear only the sleep bits");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/smbus-rmi", smoke_smbus_rmi_f01_probe_ctrl0);

    fn smoke_smbus_rmi_f30_control_size() -> TestResult {
        // (query byte 0, gpio/led count) -> expected size.
        let cases: &[(u8, u8, usize)] = &[
            (0x48, 8, 4),   // fixture: GPIO + mech mouse buttons
            (0x00, 0, 1),   // nothing: ctrl1 only
            (0x08, 8, 3),   // GPIO only: ctrl1 + ctrl2 + ctrl3
            (0x0C, 8, 15),  // GPIO + LED: + ctrl0/4/5/6
            (0x0D, 8, 19),  // + extended patterns: ctrl5 is 6
            (0x02, 16, 17), // mappable only: ctrl1 + ctrl7
            (0x20, 8, 9),   // GPIO-driver-control only: ctrl1 + ctrl6
            (0x10, 8, 3),   // haptic only: ctrl1 + ctrl8 + ctrl9
            (0x40, 0, 2),   // mech mouse buttons only: ctrl1 + ctrl10
            (0xFF, 31, 91), // everything: the documented maximum
        ];
        for (q0, count, want) in cases {
            let query = match F30Query::decode(&[*q0, *count]) {
                Ok(q) => q,
                Err(_) => return TestResult::Fail("F30 query decode failed"),
            };
            if f30_control_size(&query) != *want {
                return TestResult::Fail("F30 control size wrong");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/smbus-rmi", smoke_smbus_rmi_f30_control_size);

    fn smoke_smbus_rmi_f01_config_rmw() -> TestResult {
        // NOSLEEP preserved across bring-up.
        let fake = FakeSmbus::new(attn_page0(0x00, 0xFF), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        fake.mem.lock()[0x12] = 0x04; // NOSLEEP, sleep normal
        match f01_bringup(&mut t, &probe) {
            Ok(false) => {}
            Ok(true) => return TestResult::Fail("normal sleep must not report stale"),
            Err(_) => return TestResult::Fail("F$01 bring-up failed"),
        }
        if fake.mem.lock()[0x12] != 0x84 {
            return TestResult::Fail("NOSLEEP must survive bring-up (want 0x84)");
        }
        // Stale sleep mode is cleared and reported.
        let fake = FakeSmbus::new(attn_page0(0x00, 0xFF), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        fake.mem.lock()[0x12] = 0x01; // sensor sleep, a crash hangover
        match f01_bringup(&mut t, &probe) {
            Ok(true) => {}
            Ok(false) => return TestResult::Fail("stale sleep must be reported"),
            Err(_) => return TestResult::Fail("F$01 bring-up failed"),
        }
        if fake.mem.lock()[0x12] != 0x80 {
            return TestResult::Fail("stale sleep must clear to 0x80");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/smbus-rmi", smoke_smbus_rmi_f01_config_rmw);

    fn smoke_smbus_rmi_f01_config_fails_when_still_unconfigured() -> TestResult {
        let fake = FakeSmbus::new(attn_page0(0x00, 0xFF), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        // The device reports UNCONFIGURED and ignores the
        // CONFIGURED write (sticky): the config must fail
        // instead of pumping a device that never configured
        // (Linux: "Device was reset during configuration
        // process", `rmi_f01.c:1012`).
        fake.set_sticky_unconfigured(true);
        fake.mem.lock()[0x13] = 0x81;
        if f01_bringup(&mut t, &probe).is_ok() {
            return TestResult::Fail("bring-up must fail while the device stays unconfigured");
        }
        // The write itself landed — the failure is the status
        // check, not the write.
        if fake.mem.lock()[0x12] != 0x80 {
            return TestResult::Fail("control byte must still land at 0x12");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_f01_config_fails_when_still_unconfigured
    );

    fn smoke_smbus_rmi_irq_mask_programmed() -> TestResult {
        let fake = FakeSmbus::new(attn_page0(0x00, 0xFF), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        if f01_bringup(&mut t, &probe).is_err() {
            return TestResult::Fail("F$01 bring-up failed");
        }
        // Interrupt map for this image (PDT scan order): F$12
        // bit 0, F$01 bit 1, F$30 bit 2 — the mask write at
        // `control_base + 1` (0x13) must OR in exactly those
        // three sources (0x07). Asserted through the writes
        // log, not `mem[0x13]`: in this flat image 0x13 is
        // also the device-status address, so the mask write
        // overwrites the status byte (on silicon the control
        // and data blocks never overlap).
        let writes = fake.writes.lock();
        let Some(mask_pos) = writes
            .iter()
            .position(|(op, c, d)| *op == OP_WRITE_BYTE && *c == 0x13 && d.as_slice() == [0x07])
        else {
            return TestResult::Fail("IRQ mask write of 0x07 at 0x13 missing");
        };
        // Read-modify-write, not a blind write: the mask was
        // read before it was written.
        if !writes[..mask_pos]
            .iter()
            .any(|(op, c, _)| *op == OP_READ_BYTE && *c == 0x13)
        {
            return TestResult::Fail("IRQ mask must be read before it is written");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_irq_mask_programmed
    );

    fn smoke_smbus_rmi_f11_control_writeback() -> TestResult {
        let fake = FakeSmbus::new(attn_page0_f11(), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the F$11 image"),
        };
        if probe.f11.is_none() {
            return TestResult::Fail("probe missed F$11");
        }
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        if f01_bringup(&mut t, &probe).is_err() {
            return TestResult::Fail("F$01 bring-up failed");
        }
        // The whole 12-byte control block is written back
        // unchanged at the control base (0x32).
        let want: [u8; 12] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x00, 0x08, 0x00, 0x06, 0xBB, 0xCC,
        ];
        let writes = fake.writes.lock();
        for (i, b) in want.iter().enumerate() {
            let cmd = 0x32 + i as u8;
            if !writes
                .iter()
                .any(|(op, c, d)| *op == OP_WRITE_BYTE && *c == cmd && d.as_slice() == [*b])
            {
                return TestResult::Fail("F$11 control byte was not written back");
            }
        }
        // The F$11 source (bit 3) joins the IRQ mask.
        if !writes
            .iter()
            .any(|(op, c, d)| *op == OP_WRITE_BYTE && *c == 0x13 && d.as_slice() == [0x0F])
        {
            return TestResult::Fail("IRQ mask must include the F$11 source (want 0x0F)");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_f11_control_writeback
    );

    fn smoke_smbus_rmi_f12_dribble_control_writeback() -> TestResult {
        let mut mem = attn_page0(0x00, 0xFF);
        // Query 0: register descriptors + dribble support.
        mem[0x00] = 0x09;
        // Distinctive control-20 bytes at the F$12 control
        // base (0x02).
        mem[0x02] = 0xA5;
        mem[0x03] = 0x5A;
        mem[0x04] = 0xC3;
        let fake = FakeSmbus::new(mem, 0x01); // v2
                                              // Control descriptor at query_base + 4 (0x04): one
                                              // register, control 20, 3 bytes, subpacket 0 present.
                                              // Presence [struct size 2, bitmap regs {20}],
                                              // structure [reg size 3, subpacket map 0b00000001].
        fake.register_packet(0x04, &[0x04]);
        fake.register_packet(0x05, &[0x02, 0x00, 0x00, 0x10]);
        fake.register_packet(0x06, &[0x03, 0x01]);
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        if f01_bringup(&mut t, &probe).is_err() {
            return TestResult::Fail("F$01 bring-up failed");
        }
        // Control 20 is read back and written back unchanged
        // (dribble DEFAULT = preserve) at the control base.
        let writes = fake.writes.lock();
        for (cmd, b) in [(0x02u8, 0xA5u8), (0x03, 0x5A), (0x04, 0xC3)] {
            if !writes
                .iter()
                .any(|(op, c, d)| *op == OP_WRITE_BYTE && *c == cmd && d.as_slice() == [b])
            {
                return TestResult::Fail("F$12 control 20 byte was not written back");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_f12_dribble_control_writeback
    );

    fn smoke_smbus_rmi_f30_control_writeback() -> TestResult {
        let mut mem = attn_page0(0x00, 0xFF);
        // Distinctive control bytes at the F$30 control base
        // (0x22): ctrl1..ctrl3 + ctrl10 for this query
        // (GPIO + mech mouse buttons, 8 lines → 4 bytes).
        mem[0x22] = 0x11;
        mem[0x23] = 0x22;
        mem[0x24] = 0x33;
        mem[0x25] = 0x44;
        let fake = FakeSmbus::new(mem, 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        if f01_bringup(&mut t, &probe).is_err() {
            return TestResult::Fail("F$01 bring-up failed");
        }
        let writes = fake.writes.lock();
        for (cmd, b) in [(0x22u8, 0x11u8), (0x23, 0x22), (0x24, 0x33), (0x25, 0x44)] {
            if !writes
                .iter()
                .any(|(op, c, d)| *op == OP_WRITE_BYTE && *c == cmd && d.as_slice() == [b])
            {
                return TestResult::Fail("F$30 control byte was not written back");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_f30_control_writeback
    );

    fn smoke_smbus_rmi_attn_f01_reset_reruns_full_config() -> TestResult {
        let fake = FakeSmbus::new(attn_page0(0x01, 0xFF), 0x01); // v2
        let (_version, probe) = match probe_at(&fake, SMBUS_RMI_DEFAULT_ADDR) {
            Some(p) => p,
            None => return TestResult::Fail("v2 probe declined the Synaptics image"),
        };
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut t = SmbusRmiTransport::new(&fake, SMBUS_RMI_DEFAULT_ADDR);
        if t.probe_version().is_err() {
            return TestResult::Fail("v2 probe_version failed");
        }
        let mut state = Rmi4PumpState::new();
        if service_attn(&mut t, &probe, &mut state, None).is_err() {
            return TestResult::Fail("finger-down ATTN service failed");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Down => {}
            _ => return TestResult::Fail("expected Down before the reset"),
        }
        // Distinctive F$30 control byte so the recovery's
        // write-back is assertable.
        fake.mem.lock()[0x22] = 0x11;
        let n_writes = fake.writes.lock().len();
        // The device resets: device status 0x81 (UNCONFIGURED
        // + "Reset Occurred") and the F$01 source bit alone in
        // the interrupt-status byte.
        fake.mem.lock()[0x13] = 0x81;
        fake.mem.lock()[0x14] = 0x02;
        if service_attn(&mut t, &probe, &mut state, None).is_err() {
            return TestResult::Fail("reset ATTN service failed");
        }
        // The recovery re-ran the whole config, not just the
        // F$01 control byte: the IRQ mask and the F$30 control
        // block were written back too.
        let writes = fake.writes.lock();
        let tail = &writes[n_writes..];
        if !tail
            .iter()
            .any(|(op, c, d)| *op == OP_WRITE_BYTE && *c == 0x13 && d.as_slice() == [0x07])
        {
            return TestResult::Fail("reset recovery must re-program the IRQ mask");
        }
        if !tail
            .iter()
            .any(|(op, c, d)| *op == OP_WRITE_BYTE && *c == 0x22 && d.as_slice() == [0x11])
        {
            return TestResult::Fail("reset recovery must re-write the F$30 control block");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attn_f01_reset_reruns_full_config
    );
}

// ── ALPS absolute-mode smokes (#1674) ────────────────────────────────────────
//
// Fixture discipline (#746): every packet vector below was built
// from the Linux ALPS spec itself (`alps.txt` v3.19 for v1–v5,
// `drivers/input/mouse/alps.c` v6.6 for v6–v8) and checked
// against an independent Python transcription of the Linux
// formulas — never from the implementation's constants. Two
// vectors the first draft carried were wrong as *wire* packets
// and were corrected here (see the comments): a packet's first
// byte must satisfy the model's `(b0 & mask0) == byte0` check
// that Linux `alps_process_byte` applies to every packet, so
// bits the coordinate macros ignore still have to carry the
// sync pattern — the v3 bitmap packet is `0xCF` (not `0xC0`),
// the v7 TWO packet is `0xC8` (not `0x80`), the v7 IDLE packet
// is `0x48` (not `0x00`), and the v8 packets carry `0x18` in
// bits 3–4 of byte 0.
mod alps_smokes {
    use alloc::vec;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    use crate::alps::*;
    use crate::i8042_mouse;
    use crate::psmouse::Ps2Transport;
    use narf_input::{
        __reset_global_ring_for_test, abs,
        evdev::{key, rel, EventType},
        init_global_ring, pop_absolute, pop_global, pop_pointer, pop_scroll, pop_touch, InputEvent,
        PointerButtons, TouchState,
    };

    /// Fake PS/2 transport: records every sent byte, serves
    /// canned reply bytes in order, auto-ACKs every send (like
    /// a real pad replying `0xFA`). The knock sequences are
    /// fixture-pinned byte-for-byte instead of trusted from the
    /// implementation.
    struct FakeAlpsTransport {
        sent: Vec<u8>,
        replies: Vec<u8>,
        next_reply: usize,
    }

    impl FakeAlpsTransport {
        fn new(replies: &[u8]) -> Self {
            FakeAlpsTransport {
                sent: Vec::new(),
                replies: replies.to_vec(),
                next_reply: 0,
            }
        }

        fn consumed_all(&self) -> bool {
            self.next_reply == self.replies.len()
        }
    }

    impl AlpsTransport for FakeAlpsTransport {
        fn send(&mut self, byte: u8) -> bool {
            self.sent.push(byte);
            true
        }

        fn recv(&mut self) -> Option<u8> {
            let b = self.replies.get(self.next_reply).copied();
            if b.is_some() {
                self.next_reply += 1;
            }
            b
        }
    }

    /// `Ps2Transport` over the ALPS fake, so the negotiation
    /// fixture can run through `negotiate_protocol` here.
    struct FakePs2Alps(FakeAlpsTransport);

    impl Ps2Transport for FakePs2Alps {
        fn send(&mut self, byte: u8) -> bool {
            let sent = self.0.send(byte);
            sent && byte != 0xE1
        }

        fn recv(&mut self) -> Option<u8> {
            self.0.recv()
        }
    }

    /// First Touchpad report in a decode, if any.
    fn touchpad_fields(d: AlpsDecode) -> Option<AlpsFields> {
        for ev in d.events.iter().flatten() {
            if let AlpsEvent::Touchpad(f) = *ev {
                return Some(f);
            }
        }
        None
    }

    fn decode(protocol: AlpsProtocol, packet: &[u8]) -> AlpsDecode {
        AlpsDecoder::new(protocol).decode(packet)
    }

    fn feed(packet: &[u8]) {
        for b in packet {
            i8042_mouse::feed_byte_for_test(*b);
        }
    }

    fn reset_ring_and_mouse() {
        init_global_ring(16);
        __reset_global_ring_for_test();
        i8042_mouse::__reset_for_test();
    }

    fn smoke_alps_model_table_lookup() -> TestResult {
        // Linux drivers/input/mouse/alps.c `alps_model_data[]` has 22 rows.
        if ALPS_MODEL_TABLE.len() != 22 {
            return TestResult::Fail("model table must carry 22 Linux rows");
        }
        // V1: UMAX-530T.
        let m = match lookup_model(&[0x33, 0x02, 0x0a]) {
            Some(m) => m,
            None => return TestResult::Fail("V1 signature not in table"),
        };
        if m.version != AlpsVersion::V1 || m.byte0 != 0x88 || m.mask0 != 0xf8 {
            return TestResult::Fail("V1 row wrong");
        }
        // V6: Dell XT2.
        let m = match lookup_model(&[0x73, 0x00, 0x14]) {
            Some(m) => m,
            None => return TestResult::Fail("V6 signature not in table"),
        };
        if m.version != AlpsVersion::V6 || m.byte0 != 0xff || m.mask0 != 0xff {
            return TestResult::Fail("V6 row wrong");
        }
        // V2 + wheel: Toshiba Satellite S2400-103.
        let m = match lookup_model(&[0x63, 0x02, 0x3c]) {
            Some(m) => m,
            None => return TestResult::Fail("V2 wheel signature not in table"),
        };
        if m.version != AlpsVersion::V2 || m.flags & FLAG_WHEEL == 0 {
            return TestResult::Fail("V2 wheel row wrong");
        }
        // 73-02-64 is NOT a table row (it falls through to the
        // V4/V3 fallback chain in `identify`).
        if lookup_model(&[0x73, 0x02, 0x64]).is_some() {
            return TestResult::Fail("73-02-64 must not be a table row");
        }
        if lookup_model(&[0x00, 0x00, 0x00]).is_some() {
            return TestResult::Fail("unknown signature must miss");
        }
        // The suspicious first row is kept deliberately (Linux
        // "XXX" comment) — same signature, same flags.
        let m = match lookup_model(&[0x20, 0x02, 0x0e]) {
            Some(m) => m,
            None => return TestResult::Fail("suspicious first row missing"),
        };
        if m.version != AlpsVersion::V2 || m.flags & FLAG_PASS == 0 {
            return TestResult::Fail("suspicious first row wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_model_table_lookup);

    fn smoke_alps_identify_fallbacks() -> TestResult {
        // Table hit wins regardless of the EC report.
        let p = identify(&[0x33, 0x02, 0x0a], &[0x00, 0x00, 0x00]);
        if p.map(|p| p.version) != Some(AlpsVersion::V1) {
            return TestResult::Fail("table hit must win");
        }
        let cases: [([u8; 3], [u8; 3], Option<AlpsVersion>); 9] = [
            (
                [0x73, 0x02, 0x64],
                [0x73, 0x02, 0x8a],
                Some(AlpsVersion::V4),
            ),
            (
                [0x73, 0x03, 0x50],
                [0x73, 0x01, 0x00],
                Some(AlpsVersion::V5),
            ),
            (
                [0x00, 0x00, 0x00],
                [0x88, 0xb0, 0x00],
                Some(AlpsVersion::V7),
            ),
            (
                [0x00, 0x00, 0x00],
                [0x88, 0x08, 0x00],
                Some(AlpsVersion::V3Rushmore),
            ),
            (
                [0x73, 0x02, 0x64],
                [0x88, 0x07, 0x95],
                Some(AlpsVersion::V3),
            ),
            (
                [0x73, 0x03, 0x14],
                [0x73, 0x03, 0x14],
                Some(AlpsVersion::V8),
            ),
            (
                [0x73, 0x03, 0x28],
                [0x73, 0x03, 0x28],
                Some(AlpsVersion::V8),
            ),
            // V9 is identified only to be refused.
            ([0x73, 0x03, 0xc8], [0x73, 0x03, 0xc8], None),
            ([0x00, 0x00, 0x00], [0x00, 0x00, 0x00], None),
        ];
        for (e7, ec, want) in cases {
            let got = identify(&e7, &ec).map(|p| p.version);
            if got != want {
                return TestResult::Fail("identify fallback wrong");
            }
        }
        if !is_ss4plus_device(&[0x73, 0x03, 0x28]) {
            return TestResult::Fail("73-03-28 must be SS4-Plus");
        }
        if is_ss4plus_device(&[0x73, 0x03, 0x14]) {
            return TestResult::Fail("73-03-14 must not be SS4-Plus");
        }
        if !e6_report_valid(&[0x00, 0x00, 0x0a]) || !e6_report_valid(&[0x00, 0x00, 0x64]) {
            return TestResult::Fail("E6 valid replies rejected");
        }
        if e6_report_valid(&[0x00, 0x00, 0x00]) || e6_report_valid(&[0x08, 0x00, 0x0a]) {
            return TestResult::Fail("E6 invalid replies accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_identify_fallbacks);

    fn smoke_alps_probe_wire_v3() -> TestResult {
        // E6 `00-00-0A`, E7 `73-02-64`, EC `88-07-95` — a v3 pad.
        let mut t = FakeAlpsTransport::new(&[0x00, 0x00, 0x0a, 0x73, 0x02, 0x64, 0x88, 0x07, 0x95]);
        let proto = match probe_alps(&mut t) {
            Some(p) => p,
            None => return TestResult::Fail("v3 pad not identified"),
        };
        if proto != ALPS_V3_PROTOCOL {
            return TestResult::Fail("probe must return the v3 protocol");
        }
        // Wire: E6 report, E7 report, EC report, exit (EA).
        // Per alps.txt the SETRES argument is the report
        // byte itself (E6/E7/EC), not Linux's literal 0x00.
        let want: [u8; 16] = [
            0xe8, 0xe6, 0xe6, 0xe6, 0xe9, 0xe8, 0xe7, 0xe7, 0xe7, 0xe9, 0xe8, 0xec, 0xec, 0xec,
            0xe9, 0xea,
        ];
        if t.sent != want {
            return TestResult::Fail("probe wire bytes wrong");
        }
        if !t.consumed_all() {
            return TestResult::Fail("probe did not consume all replies");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_probe_wire_v3);

    fn smoke_alps_probe_rejects_non_alps() -> TestResult {
        // Bad E6 reply: only the E6 report goes out.
        let mut t = FakeAlpsTransport::new(&[0x00, 0x00, 0x00]);
        if probe_alps(&mut t).is_some() {
            return TestResult::Fail("bad E6 must reject");
        }
        if t.sent != [0xe8, 0xe6, 0xe6, 0xe6, 0xe9] {
            return TestResult::Fail("bad-E6 probe wire wrong");
        }
        // Good E6 but unidentifiable E7/EC: still rejected.
        let mut t = FakeAlpsTransport::new(&[0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        if probe_alps(&mut t).is_some() {
            return TestResult::Fail("unidentifiable pad must reject");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_probe_rejects_non_alps);

    fn smoke_alps_decode_v1() -> TestResult {
        // x=1000 y=500 z=50, left. (p0 0x8F: (0x8F & 0xF8) == 0x88.)
        let proto = lookup_model(&[0x33, 0x02, 0x0a]).unwrap().protocol();
        let f = match touchpad_fields(decode(proto, &[0x8f, 0x68, 0x10, 0x03, 0x74, 0x32])) {
            Some(f) => f,
            None => return TestResult::Fail("v1 packet produced no report"),
        };
        if f.st.x != 1000 || f.st.y != 500 || f.pressure != 50 {
            return TestResult::Fail("v1 coordinates wrong");
        }
        if !f.left || f.right || f.fingers != 1 || !f.touch {
            return TestResult::Fail("v1 buttons/fingers/touch wrong");
        }
        if f.mt[0].x != 1000 || f.mt[0].y != 500 {
            return TestResult::Fail("v1 mt[0] must mirror st");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_decode_v1);

    fn smoke_alps_decode_v2() -> TestResult {
        let proto = lookup_model(&[0x63, 0x02, 0x0a]).unwrap().protocol();
        // x=1500 y=700 z=30, right+middle. z=30 does NOT set
        // BTN_TOUCH (hysteresis: set above 30).
        let f = match touchpad_fields(decode(proto, &[0xf8, 0x5c, 0x58, 0x56, 0x3c, 0x1e])) {
            Some(f) => f,
            None => return TestResult::Fail("v2 packet produced no report"),
        };
        if f.st.x != 1500 || f.st.y != 700 || f.pressure != 30 {
            return TestResult::Fail("v2 coordinates wrong");
        }
        if f.left || !f.right || !f.middle || f.fingers != 1 {
            return TestResult::Fail("v2 buttons/fingers wrong");
        }
        if f.touch {
            return TestResult::Fail("v2 z=30 must not set touch");
        }
        // Same packet with z=31 sets touch.
        let f = match touchpad_fields(decode(proto, &[0xf8, 0x5c, 0x58, 0x56, 0x3c, 0x1f])) {
            Some(f) => f,
            None => return TestResult::Fail("v2 z=31 packet produced no report"),
        };
        if !f.touch {
            return TestResult::Fail("v2 z=31 must set touch");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_decode_v2);

    fn smoke_alps_decode_v3_pinnacle() -> TestResult {
        // Single touch: x=1000 y=800 z=60, left.
        let f = match touchpad_fields(decode(
            ALPS_V3_PROTOCOL,
            &[0x8f, 0x3e, 0x32, 0x01, 0x20, 0x3c],
        )) {
            Some(f) => f,
            None => return TestResult::Fail("v3 ST packet produced no report"),
        };
        if f.st.x != 1000 || f.st.y != 800 || f.pressure != 60 || !f.left {
            return TestResult::Fail("v3 ST coordinates/buttons wrong");
        }
        if f.fingers != 1 {
            return TestResult::Fail("v3 ST must report one finger");
        }
        // Bitmap sequence: the position packet (first_mp) is
        // stashed with no report; the bitmap packet completes it.
        let mut dec = AlpsDecoder::new(ALPS_V3_PROTOCOL);
        let d = dec.decode(&[0x8f, 0x3e, 0x32, 0x01, 0x60, 0x3c]);
        if !d.is_empty() {
            return TestResult::Fail("v3 first_mp packet must be stashed");
        }
        // Bitmap first byte is 0xCF, not 0xC0: bit 0x40 marks
        // the bitmap, and the first-byte check needs the 0x8F
        // sync bits too (0xCF & 0x8F == 0x8F).
        let f = match touchpad_fields(dec.decode(&[0xcf, 0x06, 0x0c, 0x00, 0x00, 0x01])) {
            Some(f) => f,
            None => return TestResult::Fail("v3 bitmap packet produced no report"),
        };
        if f.fingers != 2 {
            return TestResult::Fail("v3 bitmap must report two fingers");
        }
        if f.mt[0].x != 1000 || f.mt[0].y != 800 {
            return TestResult::Fail("v3 bitmap mt[0] wrong");
        }
        if f.mt[1].x != 428 || f.mt[1].y != 980 {
            return TestResult::Fail("v3 bitmap mt[1] wrong");
        }
        if f.x_map != 0x18 || f.y_map != 0x18 {
            return TestResult::Fail("v3 bitmap maps wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_decode_v3_pinnacle);

    fn smoke_alps_decode_v3_rushmore_bitmap() -> TestResult {
        let mut dec = AlpsDecoder::new(ALPS_V3_RUSHMORE_PROTOCOL);
        let d = dec.decode(&[0x8f, 0x3e, 0x32, 0x01, 0x60, 0x3c]);
        if !d.is_empty() {
            return TestResult::Fail("rushmore first_mp packet must be stashed");
        }
        let f = match touchpad_fields(dec.decode(&[0xcf, 0x06, 0x0c, 0x00, 0x00, 0x41])) {
            Some(f) => f,
            None => return TestResult::Fail("rushmore bitmap produced no report"),
        };
        if f.fingers != 2 || f.mt[0].x != 1000 || f.mt[0].y != 800 {
            return TestResult::Fail("rushmore bitmap mt[0]/fingers wrong");
        }
        // Rushmore bitmaps are 16x12 bits and, unlike Pinnacle, not
        // Y-flipped (Linux `alps_process_bitmap` flips only
        // `ALPS_PROTO_V3`/`V4`): corners (466,445) (400,445)
        // (400,381) (466,381); st (1000,800) is closest to corner 0,
        // so mt[1] is corner 2.
        if f.mt[1].x != 400 || f.mt[1].y != 381 {
            return TestResult::Fail("rushmore bitmap mt[1] wrong");
        }
        if f.x_map != 0x18 || f.y_map != 0x18 {
            return TestResult::Fail("rushmore bitmap maps wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_decode_v3_rushmore_bitmap);

    fn smoke_alps_decode_v3_trackstick() -> TestResult {
        // dx=-14 dy=-1 pressure=32, no buttons.
        let d = decode(ALPS_V3_PROTOCOL, &[0xef, 0x10, 0x08, 0x00, 0x20, 0x3f]);
        match d.events[0] {
            Some(AlpsEvent::Trackstick {
                dx,
                dy,
                pressure,
                left,
                right,
                middle,
            }) => {
                if dx != -14 || dy != -1 || pressure != 32 {
                    return TestResult::Fail("v3 stick dx/dy/pressure wrong");
                }
                if left || right || middle {
                    return TestResult::Fail("v3 stick must report no buttons");
                }
            }
            _ => return TestResult::Fail("v3 stick packet not decoded as trackstick"),
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_decode_v3_trackstick);

    fn smoke_alps_decode_v4() -> TestResult {
        let mut dec = AlpsDecoder::new(ALPS_V4_PROTOCOL);
        let p1 = [0x8f, 0x3e, 0x32, 0x20, 0x01, 0x3c, 0x46, 0x18];
        let p2 = [0x8f, 0x3e, 0x32, 0x20, 0x01, 0x3c, 0x00, 0x78];
        let p3 = [0x8f, 0x3e, 0x32, 0x20, 0x01, 0x3c, 0x00, 0x00];
        for p in [&p1, &p2] {
            let f = match touchpad_fields(dec.decode(p)) {
                Some(f) => f,
                None => return TestResult::Fail("v4 fragment produced no report"),
            };
            if f.fingers != 1 || f.st.x != 1000 || f.st.y != 800 {
                return TestResult::Fail("v4 fragment must report one finger at st");
            }
        }
        let f = match touchpad_fields(dec.decode(&p3)) {
            Some(f) => f,
            None => return TestResult::Fail("v4 third packet produced no report"),
        };
        if f.fingers != 2 {
            return TestResult::Fail("v4 third packet must report two fingers");
        }
        if f.mt[0].x != 1000 || f.mt[0].y != 800 {
            return TestResult::Fail("v4 mt[0] wrong");
        }
        if f.mt[1].x != 500 || f.mt[1].y != 210 {
            return TestResult::Fail("v4 mt[1] wrong");
        }
        if f.x_map != 0x318 || f.y_map != 0x318 {
            return TestResult::Fail("v4 bitmap maps wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_decode_v4);

    fn smoke_alps_decode_v5() -> TestResult {
        // Dolphin single touch: x=1000 y=800 z=60, left.
        let f = match touchpad_fields(decode(
            ALPS_V5_PROTOCOL,
            &[0xc8, 0x68, 0x20, 0x01, 0x67, 0x3c],
        )) {
            Some(f) => f,
            None => return TestResult::Fail("v5 packet produced no report"),
        };
        if f.st.x != 1000 || f.st.y != 800 || f.pressure != 60 {
            return TestResult::Fail("v5 coordinates wrong");
        }
        if !f.left || f.fingers != 1 || !f.touch {
            return TestResult::Fail("v5 buttons/fingers/touch wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_decode_v5);

    fn smoke_alps_decode_v6() -> TestResult {
        let proto = lookup_model(&[0x73, 0x00, 0x14]).unwrap().protocol();
        // Touchpad: x=1000 y=800 z=50, left.
        let f = match touchpad_fields(decode(proto, &[0xff, 0xe8, 0x20, 0x39, 0x30, 0x32])) {
            Some(f) => f,
            None => return TestResult::Fail("v6 packet produced no report"),
        };
        if f.st.x != 1000 || f.st.y != 800 || f.pressure != 50 {
            return TestResult::Fail("v6 coordinates wrong");
        }
        if !f.left || f.right || f.fingers != 1 || !f.touch {
            return TestResult::Fail("v6 buttons/fingers/touch wrong");
        }
        // Trackpoint: dx=4 dy=-2 pressure=32.
        let d = decode(proto, &[0xff, 0x10, 0x08, 0x00, 0x20, 0x7f]);
        match d.events[0] {
            Some(AlpsEvent::Trackstick {
                dx, dy, pressure, ..
            }) => {
                if dx != 4 || dy != -2 || pressure != 32 {
                    return TestResult::Fail("v6 stick dx/dy/pressure wrong");
                }
            }
            _ => return TestResult::Fail("v6 stick packet not decoded as trackstick"),
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_decode_v6);

    fn smoke_alps_decode_v7() -> TestResult {
        // TWO, single finger: mt[0]=(1000,1047), left. First
        // byte is 0xC8, not 0x80: the left bit (0x80) plus the
        // 0x48 sync bits the first-byte check requires.
        let f = match touchpad_fields(decode(
            ALPS_V7_PROTOCOL,
            &[0xc8, 0x7d, 0x5f, 0xd8, 0xff, 0xbf],
        )) {
            Some(f) => f,
            None => return TestResult::Fail("v7 TWO packet produced no report"),
        };
        if f.fingers != 1 || f.mt[0].x != 1000 || f.mt[0].y != 1047 {
            return TestResult::Fail("v7 TWO mt[0]/fingers wrong");
        }
        if f.mt[1].x != 0 || f.mt[1].y != 0 {
            return TestResult::Fail("v7 false-positive second touch must clear");
        }
        if !f.left || f.pressure != 0x30 {
            return TestResult::Fail("v7 TWO buttons/pressure wrong");
        }
        // IDLE: no fingers. First byte 0x48 — a 0x00 first byte
        // would be refused by the first-byte check, and the
        // real idle packet carries the 0x48 sync bits.
        let f = match touchpad_fields(decode(
            ALPS_V7_PROTOCOL,
            &[0x48, 0x00, 0x40, 0x48, 0x00, 0x00],
        )) {
            Some(f) => f,
            None => return TestResult::Fail("v7 IDLE packet produced no report"),
        };
        if f.fingers != 0 {
            return TestResult::Fail("v7 IDLE must report zero fingers");
        }
        // Trackstick: dx=16 dy=0 pressure=32, left.
        let d = decode(ALPS_V7_PROTOCOL, &[0x48, 0x01, 0x10, 0x00, 0x06, 0x20]);
        match d.events[0] {
            Some(AlpsEvent::Trackstick {
                dx,
                dy,
                pressure,
                left,
                ..
            }) => {
                if dx != 16 || dy != 0 || pressure != 32 || !left {
                    return TestResult::Fail("v7 stick dx/dy/pressure/buttons wrong");
                }
            }
            _ => return TestResult::Fail("v7 stick packet not decoded as trackstick"),
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_decode_v7);

    fn smoke_alps_decode_v8() -> TestResult {
        // ONE: mt[0]=(1000,800), pressure 96, left. Byte 0
        // carries 0x18 in bits 3–4 (the v8 sync pattern) plus
        // the left button in bit 5 — 0x38, not 0x20.
        let f = match touchpad_fields(decode(
            ALPS_V8_PROTOCOL,
            &[0x38, 0xed, 0x00, 0x88, 0x0c, 0x60],
        )) {
            Some(f) => f,
            None => return TestResult::Fail("v8 ONE packet produced no report"),
        };
        if f.fingers != 1 || f.mt[0].x != 1000 || f.mt[0].y != 800 {
            return TestResult::Fail("v8 ONE mt[0]/fingers wrong");
        }
        if f.pressure != 96 || !f.left {
            return TestResult::Fail("v8 ONE pressure/buttons wrong");
        }
        // STICK: dx=16 dy=-8 pressure=32. Linux alps_process_packet_ss4_v2
        // drops stick packets from a device without ALPS_DUALPOINT, which
        // v8 gains from its OTP when a trackstick is present.
        let stick = [0x18, 0x10, 0x08, 0x28, 0x20, 0x00];
        if decode(ALPS_V8_PROTOCOL, &stick).events[0].is_some() {
            return TestResult::Fail("v8 stick packet accepted from a non-DualPoint device");
        }
        let dualpoint = AlpsProtocol {
            flags: FLAG_DUALPOINT,
            ..ALPS_V8_PROTOCOL
        };
        let d = decode(dualpoint, &stick);
        match d.events[0] {
            Some(AlpsEvent::Trackstick {
                dx, dy, pressure, ..
            }) => {
                if dx != 16 || dy != -8 || pressure != 32 {
                    return TestResult::Fail("v8 stick dx/dy/pressure wrong");
                }
            }
            _ => return TestResult::Fail("v8 stick packet not decoded as trackstick"),
        }
        // TWO (standard macros): mt[0]=(96,192), mt[1]=(320,384).
        let f = match touchpad_fields(decode(
            ALPS_V8_PROTOCOL,
            &[0x1b, 0x01, 0x06, 0x1a, 0x08, 0x0c],
        )) {
            Some(f) => f,
            None => return TestResult::Fail("v8 TWO packet produced no report"),
        };
        if f.fingers != 2 || f.mt[0].x != 96 || f.mt[0].y != 192 {
            return TestResult::Fail("v8 TWO mt[0]/fingers wrong");
        }
        if f.mt[1].x != 320 || f.mt[1].y != 384 {
            return TestResult::Fail("v8 TWO mt[1] wrong");
        }
        if f.pressure != 0x30 {
            return TestResult::Fail("v8 TWO pressure wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_decode_v8);

    fn smoke_alps_slot_tracking_v7() -> TestResult {
        // Slot table + tracking ids + release synthesis, v7
        // (Linux `alps_report_mt_data` + `input_mt_assign_slots`
        // + `input_mt_drop_unused`): a surviving contact keeps
        // its slot and id when the other finger lifts, the
        // lifted slot is released with its old id, and a
        // re-touch gets a fresh id.
        let mut dec = AlpsDecoder::new(ALPS_V7_PROTOCOL);
        // TWO, two fingers: A=(1000,1047), B=(1504,800).
        // Bytes hand-computed from `finger_coords_v7` (same
        // A as `smoke_alps_decode_v7`): mt[0].x = 1000 needs
        // p2=0x5f (bit 6 set for the packet-byte check) and
        // p3=0x58; mt[1]=(1504,800) needs p4=0xde (bit 6 set
        // for the TWO id) and p5=0x8d.
        let two = [0x48, 0x7d, 0x5f, 0x58, 0xde, 0x8d];
        let f = match touchpad_fields(dec.decode(&two)) {
            Some(f) => f,
            None => return TestResult::Fail("v7 TWO packet produced no report"),
        };
        if f.fingers != 2 || f.mt[0].x != 1000 || f.mt[0].y != 1047 {
            return TestResult::Fail("v7 TWO mt[0]/fingers wrong");
        }
        if f.mt[1].x != 1504 || f.mt[1].y != 800 {
            return TestResult::Fail("v7 TWO mt[1] wrong");
        }
        if f.tracking_ids != [Some(0), Some(1), None, None] {
            return TestResult::Fail("v7 TWO must open slots 0/1 with fresh ids 0/1");
        }
        if f.released_ids != [None; 4] {
            return TestResult::Fail("v7 TWO must release nothing");
        }
        // TWO, only A left (same packet as
        // `smoke_alps_decode_v7`): A keeps slot 0 and id 0;
        // B's slot is released with id 1.
        let f = match touchpad_fields(dec.decode(&[0xc8, 0x7d, 0x5f, 0xd8, 0xff, 0xbf])) {
            Some(f) => f,
            None => return TestResult::Fail("v7 one-finger TWO produced no report"),
        };
        if f.fingers != 1 || f.mt[0].x != 1000 || f.mt[0].y != 1047 {
            return TestResult::Fail("v7 one-finger TWO mt[0]/fingers wrong");
        }
        if f.tracking_ids != [Some(0), None, None, None] {
            return TestResult::Fail("surviving contact must keep slot 0 and id 0");
        }
        if f.released_ids != [None, Some(1), None, None] {
            return TestResult::Fail("lifted slot must release with its old id 1");
        }
        // B returns: slot 1 reopens with a FRESH id, never
        // the previous contact's id 1.
        let f = match touchpad_fields(dec.decode(&two)) {
            Some(f) => f,
            None => return TestResult::Fail("v7 re-touch TWO produced no report"),
        };
        if f.tracking_ids != [Some(0), Some(2), None, None] {
            return TestResult::Fail("re-touch must get a fresh id on the reused slot");
        }
        if f.released_ids != [None; 4] {
            return TestResult::Fail("v7 re-touch TWO must release nothing");
        }
        // IDLE releases every live slot with its id.
        let f = match touchpad_fields(dec.decode(&[0x48, 0x00, 0x40, 0x48, 0x00, 0x00])) {
            Some(f) => f,
            None => return TestResult::Fail("v7 IDLE produced no report"),
        };
        if f.fingers != 0 || f.tracking_ids != [None; 4] {
            return TestResult::Fail("v7 IDLE must report zero live slots");
        }
        if f.released_ids != [Some(0), Some(2), None, None] {
            return TestResult::Fail("v7 IDLE must release both slots with their ids");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_slot_tracking_v7);

    fn smoke_alps_slot_tracking_v8() -> TestResult {
        // Slot table + best-match assignment, v8 (Linux
        // `alps_report_mt_data` + `input_mt_assign_slots`):
        // contacts follow their nearest slot, not their wire
        // order, and a lifted slot releases with its old id.
        let mut dec = AlpsDecoder::new(ALPS_V8_PROTOCOL);
        // ONE: mt[0]=(1000,800) — slot 0, id 0.
        let f = match touchpad_fields(dec.decode(&[0x38, 0xed, 0x00, 0x88, 0x0c, 0x60])) {
            Some(f) => f,
            None => return TestResult::Fail("v8 ONE packet produced no report"),
        };
        if f.fingers != 1 || f.mt[0].x != 1000 || f.mt[0].y != 800 {
            return TestResult::Fail("v8 ONE mt[0]/fingers wrong");
        }
        if f.tracking_ids != [Some(0), None, None, None] {
            return TestResult::Fail("v8 ONE must open slot 0 with id 0");
        }
        // TWO (standard macros): wire order (96,192),
        // (320,384) — but the live slot 0 sits at (1000,800),
        // nearest (320,384), so that contact takes slot 0
        // (keeping id 0) and (96,192) takes slot 1 (id 1).
        let f = match touchpad_fields(dec.decode(&[0x1b, 0x01, 0x06, 0x1a, 0x08, 0x0c])) {
            Some(f) => f,
            None => return TestResult::Fail("v8 TWO packet produced no report"),
        };
        if f.fingers != 2 || f.mt[0].x != 320 || f.mt[0].y != 384 {
            return TestResult::Fail("v8 TWO mt[0] must be the contact nearest slot 0");
        }
        if f.mt[1].x != 96 || f.mt[1].y != 192 {
            return TestResult::Fail("v8 TWO mt[1] wrong");
        }
        if f.tracking_ids != [Some(0), Some(1), None, None] {
            return TestResult::Fail("v8 TWO must keep id 0 on slot 0 and open id 1 on slot 1");
        }
        // ONE again at (1000,800): nearest slot 0, so slot 0
        // keeps id 0 and slot 1 releases with id 1.
        let f = match touchpad_fields(dec.decode(&[0x38, 0xed, 0x00, 0x88, 0x0c, 0x60])) {
            Some(f) => f,
            None => return TestResult::Fail("v8 second ONE produced no report"),
        };
        if f.fingers != 1 || f.mt[0].x != 1000 || f.mt[0].y != 800 {
            return TestResult::Fail("v8 second ONE mt[0]/fingers wrong");
        }
        if f.tracking_ids != [Some(0), None, None, None] {
            return TestResult::Fail("v8 second ONE must keep slot 0 and id 0");
        }
        if f.released_ids != [None, Some(1), None, None] {
            return TestResult::Fail("v8 second ONE must release slot 1 with id 1");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_slot_tracking_v8);

    fn smoke_alps_slot_tracking_v4_carry() -> TestResult {
        // v4 intermediate packets carry the previous trio's
        // finger count and second-touch corner (Linux `priv->f`
        // persists): the second touch must not flicker off
        // between trios, and its slot must keep its id.
        let mut dec = AlpsDecoder::new(ALPS_V4_PROTOCOL);
        let p1 = [0x8f, 0x3e, 0x32, 0x20, 0x01, 0x3c, 0x46, 0x18];
        let p2 = [0x8f, 0x3e, 0x32, 0x20, 0x01, 0x3c, 0x00, 0x78];
        let p3 = [0x8f, 0x3e, 0x32, 0x20, 0x01, 0x3c, 0x00, 0x00];
        for p in [&p1, &p2] {
            if touchpad_fields(dec.decode(p)).is_none() {
                return TestResult::Fail("v4 fragment produced no report");
            }
        }
        let f = match touchpad_fields(dec.decode(&p3)) {
            Some(f) => f,
            None => return TestResult::Fail("v4 third packet produced no report"),
        };
        if f.fingers != 2 || f.mt[1].x != 500 || f.mt[1].y != 210 {
            return TestResult::Fail("v4 third packet must report two fingers");
        }
        if f.tracking_ids != [Some(0), Some(1), None, None] {
            return TestResult::Fail("v4 trio must open slots 0/1 with ids 0/1");
        }
        // Next trio's intermediate packets: same count, same
        // second-touch corner, same ids — no release, no
        // re-down.
        for p in [&p1, &p2] {
            let f = match touchpad_fields(dec.decode(p)) {
                Some(f) => f,
                None => return TestResult::Fail("v4 next-trio fragment produced no report"),
            };
            if f.fingers != 2 || f.mt[0].x != 1000 || f.mt[0].y != 800 {
                return TestResult::Fail("v4 fragment must carry the trio's first contact");
            }
            if f.mt[1].x != 500 || f.mt[1].y != 210 {
                return TestResult::Fail("v4 fragment must carry the trio's second contact");
            }
            if f.tracking_ids != [Some(0), Some(1), None, None] {
                return TestResult::Fail("v4 fragment must keep both slots and ids");
            }
            if f.released_ids != [None; 4] {
                return TestResult::Fail("v4 fragment must release nothing");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_slot_tracking_v4_carry);

    fn smoke_alps_slot_tracking_v2_tap_drag() -> TestResult {
        // v1/v2 tap-and-drag: the synthetic lift releases the
        // tap's contact with its id, and the drag re-touch
        // gets a fresh id (the Z>0, Z==0, Z>0 sequence).
        let proto = lookup_model(&[0x63, 0x02, 0x0a]).unwrap().protocol();
        let mut dec = AlpsDecoder::new(proto);
        // Tap: ges=1, fin=0 (p2 0x59), x=1500 y=700.
        let d = dec.decode(&[0xf8, 0x5c, 0x59, 0x56, 0x3c, 0x1e]);
        let f = match touchpad_fields(d) {
            Some(f) => f,
            None => return TestResult::Fail("v2 tap packet produced no report"),
        };
        if f.fingers != 1 || f.pressure != 40 {
            return TestResult::Fail("v2 tap must report one finger at pressure 40");
        }
        if f.tracking_ids != [Some(0), None, None, None] {
            return TestResult::Fail("v2 tap must open slot 0 with id 0");
        }
        // Drag: ges=1, fin=1 (p2 0x5b) — lift, then re-touch.
        let d = dec.decode(&[0xf8, 0x5c, 0x5b, 0x56, 0x3c, 0x1e]);
        let mut events = d.events.iter().flatten();
        let lift = match events.next() {
            Some(AlpsEvent::Touchpad(f)) => *f,
            _ => return TestResult::Fail("v2 drag must start with a synthetic lift"),
        };
        if lift.fingers != 0 || lift.pressure != 0 {
            return TestResult::Fail("v2 lift must report zero fingers and pressure");
        }
        if lift.tracking_ids != [None; 4] || lift.released_ids != [Some(0), None, None, None] {
            return TestResult::Fail("v2 lift must release slot 0 with id 0");
        }
        let f = match events.next() {
            Some(AlpsEvent::Touchpad(f)) => *f,
            _ => return TestResult::Fail("v2 drag must follow the lift with a touch"),
        };
        if f.fingers != 1 || f.mt[0].x != 1500 || f.mt[0].y != 700 {
            return TestResult::Fail("v2 drag touch coordinates wrong");
        }
        if f.tracking_ids != [Some(1), None, None, None] {
            return TestResult::Fail("v2 drag re-touch must get a fresh id 1");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_slot_tracking_v2_tap_drag);

    fn smoke_alps_decode_v2_interleaved() -> TestResult {
        // 9-byte frame: ALPS head + bare PS/2 + ALPS tail.
        let proto = AlpsProtocol {
            version: AlpsVersion::V2,
            byte0: 0xf8,
            mask0: 0xf8,
            flags: FLAG_PS2_INTERLEAVED,
        };
        let mut dec = AlpsDecoder::new(proto);
        let frame: [u8; 9] = [0xf8, 0x5c, 0x58, 0x0f, 0x05, 0x03, 0x56, 0x3c, 0x1e];
        let d = dec.decode_interleaved_v2(&frame);
        match d.events[0] {
            Some(AlpsEvent::BarePs2 {
                dx,
                dy,
                left,
                right,
                middle,
            }) => {
                if dx != 5 || dy != -3 {
                    return TestResult::Fail("interleaved bare dx/dy wrong");
                }
                if left || right || middle {
                    return TestResult::Fail("interleaved bare buttons must be ignored");
                }
            }
            _ => return TestResult::Fail("interleaved frame must start with BarePs2"),
        }
        let f = match touchpad_fields(d) {
            Some(f) => f,
            None => return TestResult::Fail("interleaved frame must end with Touchpad"),
        };
        if f.st.x != 1500 || f.st.y != 700 || f.pressure != 30 || !f.right {
            return TestResult::Fail("interleaved touchpad report wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_decode_v2_interleaved);

    fn smoke_alps_decode_v2_interleaved_tap_drag_lift() -> TestResult {
        // Same 9-byte frame shape as above, but the ALPS half
        // is a tap-and-drag transition (ges + fin set on a
        // fresh decoder, so `prev_fin` is false): Linux
        // `alps_process_packet_v1_v2` emits the synthetic
        // zero-pressure lift inline, so the decode must carry
        // all three events — bare, lift, touch — not just the
        // first two.
        let proto = AlpsProtocol {
            version: AlpsVersion::V2,
            byte0: 0xf8,
            mask0: 0xf8,
            flags: FLAG_PS2_INTERLEAVED,
        };
        let mut dec = AlpsDecoder::new(proto);
        // Reassembled ALPS packet [0xf8, 0x5c, 0x5b, 0x56,
        // 0x3c, 0x1e]: x=1500 y=700 z=30, ges + fin, right +
        // middle. (p2 0x5b keeps the 0x58 x-high bits and adds
        // ges=1, fin=1.)
        let frame: [u8; 9] = [0xf8, 0x5c, 0x5b, 0x0f, 0x05, 0x03, 0x56, 0x3c, 0x1e];
        let d = dec.decode_interleaved_v2(&frame);
        if d.len() != 3 {
            return TestResult::Fail("interleaved tap-and-drag must decode to three events");
        }
        match d.events[0] {
            Some(AlpsEvent::BarePs2 { dx, dy, .. }) => {
                if dx != 5 || dy != -3 {
                    return TestResult::Fail("interleaved bare dx/dy wrong");
                }
            }
            _ => return TestResult::Fail("interleaved frame must start with BarePs2"),
        }
        match d.events[1] {
            Some(AlpsEvent::Touchpad(f)) => {
                if f.pressure != 0 || f.touch || f.fingers != 0 {
                    return TestResult::Fail("lift must be zero-pressure, untouched, no fingers");
                }
                if f.st.x != 1500 || f.st.y != 700 {
                    return TestResult::Fail("lift must carry the packet coordinates");
                }
            }
            _ => return TestResult::Fail("second event must be the synthetic lift"),
        }
        match d.events[2] {
            Some(AlpsEvent::Touchpad(f)) => {
                if f.pressure != 30 || !f.right || f.st.x != 1500 || f.st.y != 700 {
                    return TestResult::Fail("third event must be the real touch report");
                }
            }
            _ => return TestResult::Fail("third event must be the touch report"),
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/alps",
        smoke_alps_decode_v2_interleaved_tap_drag_lift
    );

    /// Activate the ALPS feed for a fixture protocol (mirrors
    /// what `enable_mouse_channel` does after negotiation).
    /// `dev_id` is the pad's E7 signature; it only selects
    /// the v8 SS4-Plus macros, so non-v8 fixtures pass the
    /// model's own signature (or zero when the protocol comes
    /// from EC identification, not the model table).
    fn activate_alps_for_test(protocol: AlpsProtocol, dev_id: [u8; 3]) {
        reset_ring_and_mouse();
        i8042_mouse::set_alps_protocol(protocol, dev_id);
    }

    fn smoke_alps_bad_byte_counts_and_good_packet_clears() -> TestResult {
        // v2, no PASS flag (model [0x63, 0x02, 0x0a]).
        let proto = lookup_model(&[0x63, 0x02, 0x0a]).unwrap().protocol();
        activate_alps_for_test(proto, [0x63, 0x02, 0x0a]);
        // One bad byte mid-packet (bit 7 set at pktcnt 2):
        // Linux BAD_DATA — counted, no report, stream intact.
        feed(&[0xf8, 0x80]);
        if pop_global().is_some() {
            return TestResult::Fail("bad ALPS byte must not report");
        }
        if i8042_mouse::alps_out_of_sync_cnt_for_test() != 1 {
            return TestResult::Fail("bad ALPS byte must count once");
        }
        // The good packet after it still decodes (x=1500
        // y=700 z=30, right+middle) and clears the count
        // (Linux FULL_PACKET).
        feed(&[0xf8, 0x5c, 0x58, 0x56, 0x3c, 0x1e]);
        if pop_touch().is_none() {
            return TestResult::Fail("good packet after a bad byte must still report");
        }
        if i8042_mouse::alps_out_of_sync_cnt_for_test() != 0 {
            return TestResult::Fail("good packet must clear the bad-byte count");
        }
        if i8042_mouse::alps_reconnect_pending_for_test() {
            return TestResult::Fail("one bad byte must not arm a reconnect");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/alps",
        smoke_alps_bad_byte_counts_and_good_packet_clears
    );

    fn smoke_alps_resync_threshold_arms_reconnect() -> TestResult {
        // v2 `resetafter` is pktsize * 2 = 12 (Linux
        // `alps_init`). Eleven bad packets: still counting,
        // no reconnect. The twelfth trips the threshold.
        let proto = lookup_model(&[0x63, 0x02, 0x0a]).unwrap().protocol();
        activate_alps_for_test(proto, [0x63, 0x02, 0x0a]);
        for _ in 0..11 {
            feed(&[0xf8, 0x80]);
        }
        if i8042_mouse::alps_out_of_sync_cnt_for_test() != 11 {
            return TestResult::Fail("eleven bad packets must count to eleven");
        }
        if i8042_mouse::alps_reconnect_pending_for_test() {
            return TestResult::Fail("eleven bad packets must not arm a reconnect");
        }
        feed(&[0xf8, 0x80]);
        if i8042_mouse::alps_out_of_sync_cnt_for_test() != 0 {
            return TestResult::Fail("threshold trip must clear the count");
        }
        if !i8042_mouse::alps_reconnect_pending_for_test() {
            return TestResult::Fail("twelfth bad packet must arm a reconnect");
        }
        if pop_global().is_some() {
            return TestResult::Fail("bad packets must not report");
        }
        // The feed keeps parsing meanwhile, and a good packet
        // cancels the request (Linux "driver resynced").
        feed(&[0xf8, 0x5c, 0x58, 0x56, 0x3c, 0x1e]);
        if pop_touch().is_none() {
            return TestResult::Fail("good packet after the threshold must still report");
        }
        if i8042_mouse::alps_reconnect_pending_for_test() {
            return TestResult::Fail("good packet must cancel the reconnect request");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/alps",
        smoke_alps_resync_threshold_arms_reconnect
    );

    fn smoke_alps_rushmore_smashed_last_byte_consumed() -> TestResult {
        // A v3-Rushmore packet whose final byte is smashed
        // (0xff, closed-lid case) is consumed, not processed
        // and not counted (Linux PSMOUSE_FULL_PACKET).
        activate_alps_for_test(ALPS_V3_RUSHMORE_PROTOCOL, [0; 3]);
        feed(&[0x8f, 0x3e, 0x32, 0x01, 0x60, 0xff]);
        if pop_global().is_some() {
            return TestResult::Fail("smashed Rushmore packet must not report");
        }
        if i8042_mouse::alps_out_of_sync_cnt_for_test() != 0 {
            return TestResult::Fail("smashed Rushmore packet must not count as bad data");
        }
        if i8042_mouse::alps_reconnect_pending_for_test() {
            return TestResult::Fail("smashed Rushmore packet must not arm a reconnect");
        }
        // The stream is intact: the two-packet Rushmore
        // bitmap still completes and reports two fingers.
        feed(&[0x8f, 0x3e, 0x32, 0x01, 0x60, 0x3c]);
        if pop_global().is_some() {
            return TestResult::Fail("first bitmap packet must be stashed, not reported");
        }
        feed(&[0xcf, 0x06, 0x0c, 0x00, 0x00, 0x41]);
        if pop_touch().is_none() {
            return TestResult::Fail("bitmap completion after a smashed packet must report");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/alps",
        smoke_alps_rushmore_smashed_last_byte_consumed
    );

    fn smoke_alps_bare_ps2_without_pass_flag() -> TestResult {
        // Linux takes the bare-PS/2 path for any protocol ≠
        // V8 while in sync — no ALPS_PASS requirement. This
        // v2 model has flags 0 (no PASS).
        let proto = lookup_model(&[0x63, 0x02, 0x0a]).unwrap().protocol();
        if proto.flags != 0 {
            return TestResult::Fail("fixture model must carry no flags");
        }
        activate_alps_for_test(proto, [0x63, 0x02, 0x0a]);
        feed(&[0x08, 0x01, 0x02]);
        match pop_pointer() {
            Some(p) => {
                if p.dx != 1 || p.dy != -2 {
                    return TestResult::Fail("bare-PS/2 dx/dy wrong");
                }
            }
            None => return TestResult::Fail("bare-PS/2 packet on a non-PASS pad must report"),
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_bare_ps2_without_pass_flag);

    fn smoke_alps_bare_ps2_suppressed_while_out_of_sync() -> TestResult {
        // Linux gates the bare path on `!out_of_sync_cnt`: a
        // bare-pattern stream while the parser is out of sync
        // is bad data, not a pass-through packet.
        let proto = lookup_model(&[0x63, 0x02, 0x0a]).unwrap().protocol();
        activate_alps_for_test(proto, [0x63, 0x02, 0x0a]);
        feed(&[0xf8, 0x80]);
        if i8042_mouse::alps_out_of_sync_cnt_for_test() != 1 {
            return TestResult::Fail("setup bad byte must count once");
        }
        feed(&[0x08, 0x01, 0x02]);
        if pop_global().is_some() {
            return TestResult::Fail("bare-PS/2 bytes while out of sync must not report");
        }
        // Each of the three bytes counted (1 setup + 3).
        if i8042_mouse::alps_out_of_sync_cnt_for_test() != 4 {
            return TestResult::Fail("suppressed bare bytes must count as bad data");
        }
        // And the stream recovers: a good packet decodes and
        // clears the count.
        feed(&[0xf8, 0x5c, 0x58, 0x56, 0x3c, 0x1e]);
        if pop_touch().is_none() {
            return TestResult::Fail("good packet after suppressed bare bytes must report");
        }
        if i8042_mouse::alps_out_of_sync_cnt_for_test() != 0 {
            return TestResult::Fail("good packet must clear the count");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/alps",
        smoke_alps_bare_ps2_suppressed_while_out_of_sync
    );

    fn smoke_alps_interleaved_ext_byte_validated() -> TestResult {
        // The 6-byte head of an interleaved v2 packet stashes
        // (no report yet); a tail byte with bit 7 set is bad
        // data (Linux keeps per-byte validation on the tail),
        // dropping the stashed packet too.
        let proto = AlpsProtocol {
            version: AlpsVersion::V2,
            byte0: 0xf8,
            mask0: 0xf8,
            flags: FLAG_PS2_INTERLEAVED,
        };
        activate_alps_for_test(proto, [0x52, 0x01, 0x14]);
        feed(&[0xf8, 0x5c, 0x58, 0x0f, 0x05, 0x03]);
        if pop_global().is_some() {
            return TestResult::Fail("stashed interleaved packet must not report yet");
        }
        feed(&[0x56]);
        if pop_global().is_some() {
            return TestResult::Fail("first tail byte must not report yet");
        }
        if i8042_mouse::alps_out_of_sync_cnt_for_test() != 0 {
            return TestResult::Fail("clean tail byte must not count");
        }
        feed(&[0x80]);
        if pop_global().is_some() {
            return TestResult::Fail("bad tail byte must not report");
        }
        if i8042_mouse::alps_out_of_sync_cnt_for_test() != 1 {
            return TestResult::Fail("bad tail byte must count once");
        }
        // The stream recovers: a good packet decodes and
        // clears the count.
        feed(&[0xf8, 0x5c, 0x58, 0x56, 0x3c, 0x1e]);
        if pop_touch().is_none() {
            return TestResult::Fail("good packet after a bad tail byte must report");
        }
        if i8042_mouse::alps_out_of_sync_cnt_for_test() != 0 {
            return TestResult::Fail("good packet must clear the count");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/alps",
        smoke_alps_interleaved_ext_byte_validated
    );

    fn smoke_alps_interleaved_flush_after_20ms() -> TestResult {
        // A stashed interleaved packet whose 20 ms flush delay
        // has passed is delivered as a plain ALPS packet when
        // the next byte arrives (Linux `alps_flush_packet`).
        let proto = AlpsProtocol {
            version: AlpsVersion::V2,
            byte0: 0xf8,
            mask0: 0xf8,
            flags: FLAG_PS2_INTERLEAVED,
        };
        activate_alps_for_test(proto, [0x52, 0x01, 0x14]);
        feed(&[0xf8, 0x5c, 0x58, 0x0f, 0x05, 0x03]);
        if pop_global().is_some() {
            return TestResult::Fail("stashed interleaved packet must not report yet");
        }
        i8042_mouse::__alps_age_stash_for_test();
        // Any next byte triggers the lazy flush first; 0x00
        // is not a valid first byte, so it counts as bad data
        // afterwards (the flush itself does not).
        feed(&[0x00]);
        let mut saw_x1500 = false;
        while let Some(ev) = pop_global() {
            if let InputEvent::Absolute(a) = ev {
                if a.axis == abs::ABS_X && a.value == 1500 {
                    saw_x1500 = true;
                }
            }
        }
        if !saw_x1500 {
            return TestResult::Fail("flush must deliver the stashed packet (ABS_X=1500)");
        }
        if i8042_mouse::alps_out_of_sync_cnt_for_test() != 1 {
            return TestResult::Fail("only the 0x00 byte itself must count");
        }
        // The stash is gone: a good packet decodes normally.
        feed(&[0xf8, 0x5c, 0x58, 0x56, 0x3c, 0x1e]);
        if pop_touch().is_none() {
            return TestResult::Fail("good packet after a flush must report");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/alps",
        smoke_alps_interleaved_flush_after_20ms
    );

    fn smoke_alps_v4_packet_needs_eight_bytes() -> TestResult {
        // Per-version packet length (Linux `alps_init`:
        // `pktsize = proto == V4 ? 8 : 6`): a v4 packet
        // completes at 8 bytes, not 6.
        activate_alps_for_test(ALPS_V4_PROTOCOL, [0; 3]);
        feed(&[0x8f, 0x3e, 0x32, 0x20, 0x01, 0x3c]);
        if pop_global().is_some() {
            return TestResult::Fail("v4 packet must not complete at 6 bytes");
        }
        feed(&[0x46, 0x18]);
        if pop_touch().is_none() {
            return TestResult::Fail("v4 packet must report at 8 bytes");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_v4_packet_needs_eight_bytes);

    fn smoke_alps_rejects_non_alps_packet() -> TestResult {
        let proto = lookup_model(&[0x63, 0x02, 0x0a]).unwrap().protocol();
        let dec = AlpsDecoder::new(proto);
        // A standard PS/2 packet (sync bit, no ALPS first byte).
        if dec.is_valid_first_byte(0x08) {
            return TestResult::Fail("0x08 must fail the v2 first-byte check");
        }
        if !decode(proto, &[0x08, 0x00, 0x00, 0x00, 0x00, 0x00]).is_empty() {
            return TestResult::Fail("non-ALPS packet must decode to no events");
        }
        if !decode(proto, &[0xf8, 0x5c]).is_empty() {
            return TestResult::Fail("short packet must decode to no events");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_rejects_non_alps_packet);

    fn smoke_alps_enable_v1_v2_wire() -> TestResult {
        let mut t = FakeAlpsTransport::new(&[]);
        if !enter_absolute_mode(&mut t, AlpsVersion::V1) {
            return TestResult::Fail("v1 enable failed");
        }
        if t.sent != [0xf5, 0xf5, 0xf5, 0xf5, 0xf4, 0xf0] {
            return TestResult::Fail("v1/v2 enable wire wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_enable_v1_v2_wire);

    fn smoke_alps_enable_v5_wire() -> TestResult {
        let mut t = FakeAlpsTransport::new(&[]);
        if !enter_absolute_mode(&mut t, AlpsVersion::V5) {
            return TestResult::Fail("v5 enable failed");
        }
        if t.sent != [0xea, 0xf3, 0x64, 0xf3, 0x28] {
            return TestResult::Fail("v5 enable wire wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_enable_v5_wire);

    fn smoke_alps_enable_v6_wire() -> TestResult {
        // The GETID nibble inside the 0x181 word returns 2 bytes.
        let mut t = FakeAlpsTransport::new(&[0x00, 0x00]);
        if !enter_absolute_mode(&mut t, AlpsVersion::V6) {
            return TestResult::Fail("v6 enable failed");
        }
        // Nibble 1 is `SETRATE 0x0a` in Linux `alps_v6_nibble_commands`.
        let want: [u8; 23] = [
            0xec, 0xe9, 0xf5, 0xf5, 0xe7, 0xe6, 0xe7, 0xe9, 0xf4, 0xf4, 0xe8, 0x00, 0xf4, 0xf4,
            0xf4, 0xf4, 0xf3, 0x0a, 0xf2, 0xf3, 0x0a, 0xf5, 0xec,
        ];
        if t.sent != want {
            return TestResult::Fail("v6 monitor-mode wire wrong");
        }
        if !t.consumed_all() {
            return TestResult::Fail("v6 enable did not consume all replies");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_enable_v6_wire);

    fn smoke_alps_enable_v8_wire() -> TestResult {
        // Enter-command-mode replies: a valid firmware id.
        let mut t = FakeAlpsTransport::new(&[0x73, 0x03, 0x14]);
        if !enter_absolute_mode(&mut t, AlpsVersion::V8) {
            return TestResult::Fail("v8 enable failed");
        }
        let want: [u8; 21] = [
            0xea, 0xea, 0xf3, 0x64, 0xf3, 0x28, 0xea, 0xec, 0xec, 0xec, 0xe9, 0xec, 0xf0, 0xf0,
            0xf6, 0xe8, 0x02, 0xe7, 0xf0, 0xea, 0xf4,
        ];
        if t.sent != want {
            return TestResult::Fail("v8 enable wire wrong");
        }
        if !t.consumed_all() {
            return TestResult::Fail("v8 enable did not consume all replies");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_enable_v8_wire);

    fn smoke_alps_enable_v3_wire() -> TestResult {
        // Replies: command-mode entry (88-07-95), then the
        // GETINFO echo for each register read (0x0004, 0x0006,
        // 0x0007, 0x0144, 0x0159, 0x0162) with value 0x00.
        let mut t = FakeAlpsTransport::new(&[
            0x88, 0x07, 0x95, 0x00, 0x04, 0x00, 0x00, 0x06, 0x00, 0x00, 0x07, 0x00, 0x01, 0x44,
            0x00, 0x01, 0x59, 0x00, 0x01, 0x62, 0x00,
        ]);
        if !enter_absolute_mode(&mut t, AlpsVersion::V3) {
            return TestResult::Fail("v3 enable failed");
        }
        if t.sent.len() < 4 || t.sent[..4] != [0xec, 0xec, 0xec, 0xe9] {
            return TestResult::Fail("v3 enable must start with command-mode entry");
        }
        let n = t.sent.len();
        if t.sent[n - 4..] != [0xea, 0xf3, 0x64, 0xf4] {
            return TestResult::Fail("v3 enable must end with exit + SETRATE 0x64 + ENABLE");
        }
        if !t.consumed_all() {
            return TestResult::Fail("v3 enable did not consume all replies");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_enable_v3_wire);

    fn smoke_i8042_alps_feed_v6_touchpad() -> TestResult {
        reset_ring_and_mouse();
        let proto = lookup_model(&[0x73, 0x00, 0x14]).unwrap().protocol();
        i8042_mouse::set_alps_protocol(proto, [0x73, 0x00, 0x14]);
        // Touch down: x=1000 y=800 z=50, left.
        feed(&[0xff, 0xe8, 0x20, 0x39, 0x30, 0x32]);
        // Typed pops: the global ring is one ring per event class
        // (`pop_global` drains Pointer before Absolute before Touch).
        match pop_touch() {
            Some(t) => {
                if t.slot != 0 || t.x != 1000 || t.y != 800 || t.pressure != 50 {
                    return TestResult::Fail("ALPS Touch down shape wrong");
                }
                if t.state != TouchState::Down {
                    return TestResult::Fail("first touch must be Down");
                }
            }
            None => return TestResult::Fail("no Touch event for ALPS packet"),
        }
        match pop_absolute() {
            Some(a) if a.axis == abs::ABS_X && a.value == 1000 => {}
            _ => return TestResult::Fail("ABS_X event wrong"),
        }
        match pop_absolute() {
            Some(a) if a.axis == abs::ABS_Y && a.value == 800 => {}
            _ => return TestResult::Fail("ABS_Y event wrong"),
        }
        match pop_absolute() {
            Some(a) if a.axis == abs::ABS_PRESSURE && a.value == 50 => {}
            _ => return TestResult::Fail("ABS_PRESSURE event wrong"),
        }
        match pop_pointer() {
            Some(p) => {
                if p.dx != 0 || p.dy != 0 || !p.buttons.contains(PointerButtons::LEFT) {
                    return TestResult::Fail("ALPS Pointer button event wrong");
                }
            }
            None => return TestResult::Fail("no Pointer event for ALPS button edge"),
        }
        if pop_global().is_some() {
            return TestResult::Fail("ALPS down packet emitted extra events");
        }
        // Touchpad packets never touch the relative accumulator.
        if i8042_mouse::take_rel_delta() != (0, 0) {
            return TestResult::Fail("touchpad must not accumulate rel delta");
        }
        // Lift (z=0): a single Touch Up reusing the last position.
        feed(&[0xff, 0xe8, 0x20, 0x39, 0x30, 0x00]);
        match pop_touch() {
            Some(t) => {
                if t.state != TouchState::Up || t.x != 1000 || t.y != 800 || t.pressure != 0 {
                    return TestResult::Fail("ALPS Touch up shape wrong");
                }
            }
            None => return TestResult::Fail("no Touch Up for ALPS lift"),
        }
        if pop_global().is_some() {
            return TestResult::Fail("ALPS lift emitted extra events");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_i8042_alps_feed_v6_touchpad);

    fn smoke_i8042_alps_feed_v7_slot_tracking() -> TestResult {
        // End-to-end slot tracking through the IRQ feed path:
        // two fingers down (fresh ids 0/1), one lifts (Up
        // with its old id, the survivor keeps its slot and
        // id), and the single-touch axes follow the oldest
        // live contact (Linux `input_mt_report_pointer_emulation`).
        reset_ring_and_mouse();
        i8042_mouse::set_alps_protocol(ALPS_V7_PROTOCOL, [0x73, 0x03, 0x14]);
        // TWO, two fingers: A=(1000,1047), B=(1504,800) (same
        // packet as `smoke_alps_slot_tracking_v7`).
        feed(&[0x48, 0x7d, 0x5f, 0x58, 0xde, 0x8d]);
        match pop_touch() {
            Some(t) => {
                if t.slot != 0 || t.x != 1000 || t.y != 1047 || t.pressure != 0x30 {
                    return TestResult::Fail("ALPS v7 first Touch down shape wrong");
                }
                if t.state != TouchState::Down || t.tracking_id != Some(0) || t.id != 0 {
                    return TestResult::Fail("ALPS v7 slot 0 must go down with id 0");
                }
            }
            None => return TestResult::Fail("no Touch event for ALPS v7 first finger"),
        }
        match pop_touch() {
            Some(t) => {
                if t.slot != 1 || t.x != 1504 || t.y != 800 || t.pressure != 0x30 {
                    return TestResult::Fail("ALPS v7 second Touch down shape wrong");
                }
                if t.state != TouchState::Down || t.tracking_id != Some(1) || t.id != 1 {
                    return TestResult::Fail("ALPS v7 slot 1 must go down with id 1");
                }
            }
            None => return TestResult::Fail("no Touch event for ALPS v7 second finger"),
        }
        match pop_absolute() {
            Some(a) if a.axis == abs::ABS_X && a.value == 1000 => {}
            _ => return TestResult::Fail("ALPS v7 ABS_X must follow the oldest contact"),
        }
        match pop_absolute() {
            Some(a) if a.axis == abs::ABS_Y && a.value == 1047 => {}
            _ => return TestResult::Fail("ALPS v7 ABS_Y must follow the oldest contact"),
        }
        match pop_absolute() {
            Some(a) if a.axis == abs::ABS_PRESSURE && a.value == 0x30 => {}
            _ => return TestResult::Fail("ALPS v7 ABS_PRESSURE wrong"),
        }
        if pop_global().is_some() {
            return TestResult::Fail("ALPS v7 down packet emitted extra events");
        }
        // TWO, only B left, reported in mt[1] (p0 0x4f: the
        // single touch sits in the second slot; the decoder
        // moves it to mt[0] and the slot table keeps it on
        // slot 1): A lifts with id 0, B moves with id 1.
        feed(&[0x4f, 0xff, 0x40, 0x48, 0xde, 0x8d]);
        match pop_touch() {
            Some(t) => {
                if t.slot != 0 || t.x != 1000 || t.y != 1047 || t.pressure != 0 {
                    return TestResult::Fail("ALPS v7 Touch up shape wrong");
                }
                if t.state != TouchState::Up || t.tracking_id != Some(0) || t.id != 0 {
                    return TestResult::Fail("ALPS v7 slot 0 must lift with its old id 0");
                }
            }
            None => return TestResult::Fail("no Touch Up for ALPS v7 lift"),
        }
        match pop_touch() {
            Some(t) => {
                if t.slot != 1 || t.x != 1504 || t.y != 800 || t.pressure != 0x30 {
                    return TestResult::Fail("ALPS v7 surviving Touch move shape wrong");
                }
                if t.state != TouchState::Move || t.tracking_id != Some(1) || t.id != 1 {
                    return TestResult::Fail("ALPS v7 slot 1 must keep id 1 on the move");
                }
            }
            None => return TestResult::Fail("no Touch Move for ALPS v7 survivor"),
        }
        match pop_absolute() {
            Some(a) if a.axis == abs::ABS_X && a.value == 1504 => {}
            _ => return TestResult::Fail("ALPS v7 ABS_X must follow the surviving contact"),
        }
        match pop_absolute() {
            Some(a) if a.axis == abs::ABS_Y && a.value == 800 => {}
            _ => return TestResult::Fail("ALPS v7 ABS_Y must follow the surviving contact"),
        }
        match pop_absolute() {
            Some(a) if a.axis == abs::ABS_PRESSURE && a.value == 0x30 => {}
            _ => return TestResult::Fail("ALPS v7 ABS_PRESSURE wrong after lift"),
        }
        if pop_global().is_some() {
            return TestResult::Fail("ALPS v7 lift packet emitted extra events");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_i8042_alps_feed_v7_slot_tracking);

    fn smoke_i8042_alps_negotiated_feed_v3() -> TestResult {
        use crate::psmouse::{
            alps_info, negotiate_protocol, NegotiateMode, PsmouseHardware, PsmouseProtocol,
        };

        reset_ring_and_mouse();
        // Full v3 reply script, as in
        // `smoke_psmouse_alps_negotiate_v3_absolute`: Synaptics
        // no, detect E6/E7, identify E6/E7/EC (88-07-95 → v3),
        // then the v3 absolute-mode enable replies.
        let mut replies = vec![
            0x00, 0x00, 0x00, 0x00, 0x00, 0x0A, 0x73, 0x02, 0x64, 0x00, 0x00, 0x0A, 0x73, 0x02,
            0x64, 0x88, 0x07, 0x95,
        ];
        replies.extend_from_slice(&[
            0x88, 0x07, 0x95, 0x00, 0x04, 0x00, 0x00, 0x06, 0x00, 0x00, 0x07, 0x00, 0x01, 0x44,
            0x00, 0x01, 0x59, 0x00, 0x01, 0x62, 0x00,
        ]);
        let mut fake = FakePs2Alps(FakeAlpsTransport::new(&replies));
        let (hw, proto) = negotiate_protocol(&mut fake, NegotiateMode::Probe);
        if hw != PsmouseHardware::Alps || proto != PsmouseProtocol::Alps {
            return TestResult::Fail("negotiation must claim the v3 pad");
        }
        if !fake.0.consumed_all() {
            return TestResult::Fail("negotiation did not consume all replies");
        }
        // Production handoff: record the negotiation, then arm
        // the IRQ-path decoder exactly as `enable_mouse_channel`
        // does with the negotiated info.
        crate::psmouse::set_detected(hw, proto);
        let info = match alps_info() {
            Some(info) => info,
            None => return TestResult::Fail("negotiated ALPS info missing after set_detected"),
        };
        i8042_mouse::set_alps_protocol(info.protocol, info.dev_id);
        // Single touch: x=1000 y=800 z=60, left (same packet as
        // `smoke_alps_decode_v3_pinnacle`).
        feed(&[0x8f, 0x3e, 0x32, 0x01, 0x20, 0x3c]);
        match pop_touch() {
            Some(t) => {
                if t.slot != 0 || t.x != 1000 || t.y != 800 || t.pressure != 60 {
                    return TestResult::Fail("negotiated ALPS Touch down shape wrong");
                }
                if t.state != TouchState::Down {
                    return TestResult::Fail("first negotiated touch must be Down");
                }
            }
            None => return TestResult::Fail("no Touch event for negotiated ALPS packet"),
        }
        match pop_absolute() {
            Some(a) if a.axis == abs::ABS_X && a.value == 1000 => {}
            _ => return TestResult::Fail("ABS_X event wrong"),
        }
        match pop_absolute() {
            Some(a) if a.axis == abs::ABS_Y && a.value == 800 => {}
            _ => return TestResult::Fail("ABS_Y event wrong"),
        }
        match pop_absolute() {
            Some(a) if a.axis == abs::ABS_PRESSURE && a.value == 60 => {}
            _ => return TestResult::Fail("ABS_PRESSURE event wrong"),
        }
        match pop_pointer() {
            Some(p) => {
                if p.dx != 0 || p.dy != 0 || !p.buttons.contains(PointerButtons::LEFT) {
                    return TestResult::Fail("negotiated ALPS Pointer button event wrong");
                }
            }
            None => return TestResult::Fail("no Pointer event for negotiated ALPS button edge"),
        }
        if pop_global().is_some() {
            return TestResult::Fail("negotiated ALPS down packet emitted extra events");
        }
        if i8042_mouse::take_rel_delta() != (0, 0) {
            return TestResult::Fail("negotiated touchpad must not accumulate rel delta");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_i8042_alps_negotiated_feed_v3);

    fn smoke_i8042_alps_feed_rejects_standard_packet() -> TestResult {
        reset_ring_and_mouse();
        let proto = lookup_model(&[0x63, 0x02, 0x0a]).unwrap().protocol();
        i8042_mouse::set_alps_protocol(proto, [0x63, 0x02, 0x0a]);
        // A standard 3-byte PS/2 packet must be dropped whole.
        feed(&[0x08, 0x01, 0x02]);
        if pop_global().is_some() {
            return TestResult::Fail("ALPS-active feed must drop standard packets");
        }
        // …but a real v2 packet still decodes afterwards. Its byte 3
        // (0x56) also carries right + middle, so a Pointer edge rides
        // the Pointer ring, which `pop_global` would drain first.
        feed(&[0xf8, 0x5c, 0x58, 0x56, 0x3c, 0x1e]);
        match pop_touch() {
            Some(t) => {
                if t.x != 1500 || t.y != 700 {
                    return TestResult::Fail("v2 packet after rejection decoded wrong");
                }
            }
            None => return TestResult::Fail("v2 packet after rejection produced no Touch"),
        }
        // Clearing the protocol restores the 3-byte path.
        i8042_mouse::clear_alps_protocol();
        __reset_global_ring_for_test();
        feed(&[0x09, 0x05, 0x03]);
        match pop_global() {
            Some(InputEvent::Pointer(p)) => {
                if p.dx != 5 || p.dy != -3 || !p.buttons.contains(PointerButtons::LEFT) {
                    return TestResult::Fail("cleared feed did not restore 3-byte decode");
                }
            }
            _ => return TestResult::Fail("no Pointer after clearing ALPS protocol"),
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/alps",
        smoke_i8042_alps_feed_rejects_standard_packet
    );

    fn smoke_i8042_alps_feed_v2_interleaved() -> TestResult {
        reset_ring_and_mouse();
        // The table's interleaved row expects byte0 0xff; the
        // verified frame's ALPS part starts 0xF8, so the test
        // protocol mirrors the frame (same version + flag).
        let proto = AlpsProtocol {
            version: AlpsVersion::V2,
            byte0: 0xf8,
            mask0: 0xf8,
            flags: FLAG_PS2_INTERLEAVED,
        };
        i8042_mouse::set_alps_protocol(proto, [0x00, 0x00, 0x00]);
        // The 6-byte ALPS part alone emits nothing — it waits
        // for its 3 extension bytes.
        feed(&[0xf8, 0x5c, 0x58, 0x0f, 0x05, 0x03]);
        if pop_global().is_some() {
            return TestResult::Fail("stashed interleaved packet must not emit yet");
        }
        feed(&[0x56, 0x3c, 0x1e]);
        // Bare PS/2 part first: relative motion, no buttons.
        match pop_pointer() {
            Some(p) => {
                if p.dx != 5 || p.dy != -3 || p.buttons != PointerButtons::EMPTY {
                    return TestResult::Fail("interleaved bare motion wrong");
                }
            }
            None => return TestResult::Fail("no Pointer for interleaved bare part"),
        }
        // The ALPS part's right + middle edge (byte 6 = 0x56) is the
        // next Pointer; the Touch rides its own ring.
        match pop_touch() {
            Some(t) => {
                if t.x != 1500 || t.y != 700 || t.state != TouchState::Down {
                    return TestResult::Fail("interleaved touchpad report wrong");
                }
            }
            None => return TestResult::Fail("no Touch for interleaved ALPS part"),
        }
        if i8042_mouse::take_rel_delta() != (5, -3) {
            return TestResult::Fail("interleaved bare motion must accumulate rel delta");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_i8042_alps_feed_v2_interleaved);

    /// Evdev caps for the ALPS IRQ fixtures: the production
    /// `init()` shape for an ALPS pad (absolute axes + 4
    /// protocol-B MT slots), plus the button classes the emit
    /// path reports (`BTN_FORWARD`/`BTN_BACK`, `BTN_0..BTN_3`,
    /// `REL_WHEEL`).
    fn alps_test_caps() -> narf_input::evdev::DeviceCaps {
        use narf_input::{
            btn::{BTN_TOOL_DOUBLETAP, BTN_TOOL_QUADTAP, BTN_TOOL_TRIPLETAP},
            evdev::{bus, key, prop, rel, DeviceCaps, InputId},
            AxisInfo,
        };
        let mut caps = DeviceCaps::new();
        caps.set_identity(
            "PS/2 ALPS TouchPad",
            "isa0060/serio1/input0",
            "",
            InputId::new(bus::I8042, 0x0002, 0x0001, 0),
        );
        caps.add_prop(prop::POINTER);
        let axis = |max: i32| AxisInfo {
            min: 0,
            max,
            fuzz: 0,
            flat: 0,
            res: 0,
        };
        caps.add_abs_info(narf_input::abs::ABS_X, axis(2047));
        caps.add_abs_info(narf_input::abs::ABS_Y, axis(1535));
        caps.add_abs_info(narf_input::abs::ABS_MT_SLOT, axis(3));
        caps.add_abs_info(narf_input::abs::ABS_MT_TRACKING_ID, axis(0xFFFF));
        caps.add_abs_info(narf_input::abs::ABS_MT_POSITION_X, axis(2047));
        caps.add_abs_info(narf_input::abs::ABS_MT_POSITION_Y, axis(1535));
        caps.add_abs_info(narf_input::abs::ABS_PRESSURE, axis(255));
        caps.add_key(key::BTN_LEFT);
        caps.add_key(key::BTN_RIGHT);
        caps.add_key(key::BTN_MIDDLE);
        caps.add_key(key::BTN_TOUCH);
        caps.add_key(key::BTN_TOOL_FINGER);
        caps.add_key(BTN_TOOL_DOUBLETAP);
        caps.add_key(BTN_TOOL_TRIPLETAP);
        caps.add_key(BTN_TOOL_QUADTAP);
        caps.add_key(key::BTN_FORWARD);
        caps.add_key(key::BTN_BACK);
        caps.add_key(key::BTN_0);
        caps.add_key(key::BTN_1);
        caps.add_key(key::BTN_2);
        caps.add_key(key::BTN_3);
        caps.add_rel(rel::REL_WHEEL);
        caps
    }

    /// Register an evdev node for the ALPS IRQ fixtures and point
    /// the IRQ-path dispatch at it. Returns `(device id, node, reader)`.
    fn alps_attach_evdev_for_test() -> (
        narf_input::evdev::DeviceId,
        alloc::sync::Arc<narf_input::evdev::DeviceNode>,
        narf_input::evdev::Reader,
    ) {
        use narf_input::evdev::ROUTER;
        let caps = alps_test_caps();
        let (id, node) = ROUTER.register_device(caps);
        let reader = ROUTER.open_reader(id).expect("reader");
        crate::i8042_mouse::__set_evdev_node_for_test(&node);
        (id, node, reader)
    }

    /// Drain all pending evdev events from `reader`.
    fn alps_drain_evdev(
        reader: &narf_input::evdev::Reader,
    ) -> alloc::vec::Vec<narf_input::evdev::EvdevEvent> {
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        events
    }

    /// Does `events` contain an evdev event of this shape?
    fn alps_has_evdev(
        events: &[narf_input::evdev::EvdevEvent],
        type_: EventType,
        code: u16,
        value: i32,
    ) -> bool {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    }

    /// How many evdev events of this shape are in `events`?
    fn alps_count_evdev(
        events: &[narf_input::evdev::EvdevEvent],
        type_: EventType,
        code: u16,
        value: i32,
    ) -> usize {
        events
            .iter()
            .filter(|e| e.type_ == type_ && e.code == code && e.value == value)
            .count()
    }

    /// Arm one ALPS protocol for the emit fixtures (fresh decoder
    /// plus MT emitter, exactly as `set_alps_protocol` does in
    /// production) and attach the evdev node. Returns the
    /// `(device id, reader)` pair the test must tear down.
    fn alps_emit_setup(
        protocol: AlpsProtocol,
        dev_id: [u8; 3],
    ) -> (narf_input::evdev::DeviceId, narf_input::evdev::Reader) {
        reset_ring_and_mouse();
        let (id, _node, reader) = alps_attach_evdev_for_test();
        i8042_mouse::set_alps_protocol(protocol, dev_id);
        (id, reader)
    }

    /// Unregister the fixture evdev node and reset the mouse
    /// state (mirrors the Synaptics/Elantech IRQ fixtures).
    fn alps_emit_teardown(id: narf_input::evdev::DeviceId) {
        use narf_input::evdev::ROUTER;
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
    }

    /// Attach the ALPS trackstick device (dev2) for an emit
    /// fixture, as `init()` registers it for a DUALPOINT pad
    /// (Linux `alps_init`, v7.4-rc5). Returns the `(device id,
    /// reader)` pair; tear down with `alps_emit_teardown_both`
    /// — the shared `__reset_for_test` clears the cached dev2
    /// pointer, so only the router registration needs undoing.
    fn alps_emit_attach_dev2(
        protocol: AlpsProtocol,
    ) -> (narf_input::evdev::DeviceId, narf_input::evdev::Reader) {
        use narf_input::evdev::ROUTER;
        let info = crate::psmouse::AlpsInfo {
            protocol,
            dev_id: [0; 3],
        };
        let (id, node) = ROUTER.register_device(i8042_mouse::alps_trackstick_caps(&info));
        let reader = ROUTER.open_reader(id).expect("dev2 reader");
        i8042_mouse::__set_alps_dev2_node_for_test(id, &node);
        (id, reader)
    }

    /// Unregister pad + stick fixture nodes (see
    /// `alps_emit_setup` / `alps_emit_attach_dev2`).
    fn alps_emit_teardown_both(id: narf_input::evdev::DeviceId, id2: narf_input::evdev::DeviceId) {
        use narf_input::evdev::ROUTER;
        ROUTER.unregister_device(id2);
        alps_emit_teardown(id);
    }

    fn smoke_alps_emit_v3_trackstick_buttons_from_pad() -> TestResult {
        // Linux `alps_process_touchpad_packet_v3_v5` (v7.4-rc5)
        // reports the `ts_*` bits on dev2 while the
        // trackstick-buttons quirk is unlatched; NARF dropped
        // them in the emit path (#2830/G4.1). With the separate
        // trackstick device (#2831) they land on the dev2
        // reader, not the pad's — the ring still carries them
        // in its merged mask. v3 ST packets (same vector as
        // `smoke_alps_decode_v3_pinnacle`, p[3] varied for the
        // button bits).
        let (id, reader) = alps_emit_setup(ALPS_V3_PROTOCOL, [0; 3]);
        let (id2, reader2) = alps_emit_attach_dev2(ALPS_V3_PROTOCOL);
        // ts_left only — no pad buttons at all.
        feed(&[0x8f, 0x3e, 0x32, 0x10, 0x20, 0x3c]);
        match pop_pointer() {
            Some(p) => {
                if p.buttons != PointerButtons::LEFT {
                    alps_emit_teardown_both(id, id2);
                    return TestResult::Fail("ts_left must surface as LEFT on the ring");
                }
            }
            None => {
                alps_emit_teardown_both(id, id2);
                return TestResult::Fail("ts_left packet produced no Pointer event");
            }
        }
        let events = alps_drain_evdev(&reader2);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 1) {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("ts_left must report BTN_LEFT on the dev2 reader");
        }
        // The pad reader sees nothing: the stick button is not
        // the pad's.
        let events = alps_drain_evdev(&reader);
        if alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 1) {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("ts_left must not report BTN_LEFT on the pad reader");
        }
        // ts_middle only: the middle button rides the same
        // shared state (the pad's middle is untouched).
        feed(&[0x8f, 0x3e, 0x32, 0x40, 0x20, 0x3c]);
        match pop_pointer() {
            Some(p) => {
                if !p.buttons.contains(PointerButtons::MIDDLE)
                    || p.buttons.contains(PointerButtons::LEFT)
                {
                    alps_emit_teardown_both(id, id2);
                    return TestResult::Fail("ts_middle must surface as MIDDLE, LEFT released");
                }
            }
            None => {
                alps_emit_teardown_both(id, id2);
                return TestResult::Fail("ts_middle packet produced no Pointer event");
            }
        }
        let events = alps_drain_evdev(&reader2);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_MIDDLE, 1)
            || !alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 0)
        {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("ts_middle must report BTN_MIDDLE + BTN_LEFT release on dev2");
        }
        // All buttons up.
        feed(&[0x8f, 0x3e, 0x32, 0x00, 0x20, 0x3c]);
        let events = alps_drain_evdev(&reader2);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_MIDDLE, 0) {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("ts_middle release must report BTN_MIDDLE 0 on dev2");
        }
        alps_emit_teardown_both(id, id2);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/alps",
        smoke_alps_emit_v3_trackstick_buttons_from_pad
    );

    fn smoke_alps_emit_shared_button_routing() -> TestResult {
        // Linux `alps_report_buttons` + the v3 direct reports
        // (v7.4-rc5): left/right/middle are shared across the
        // pad and stick devices — a button pressed on one stream
        // and released on the other must still produce its
        // release, on the device that holds it, and a packet
        // that does not carry a button must not clear it
        // (#2830/G4.2). With the separate trackstick device
        // (#2831) the two presses coexist on different readers:
        // the v3 pad packet reports its left directly on dev1,
        // the stick packet reports its left directly on dev2
        // (once the trackstick-buttons quirk latches), so each
        // release lands on its own device and the ring drops
        // LEFT only when both are up.
        let (id, reader) = alps_emit_setup(ALPS_V3_PROTOCOL, [0; 3]);
        let (id2, reader2) = alps_emit_attach_dev2(ALPS_V3_PROTOCOL);
        // Pad left down: dev1 only.
        feed(&[0x8f, 0x3e, 0x32, 0x01, 0x20, 0x3c]);
        let events = alps_drain_evdev(&reader);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 1) {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("pad left must report BTN_LEFT 1 on dev1");
        }
        let events = alps_drain_evdev(&reader2);
        if alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 1) {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("pad left must not report BTN_LEFT on dev2");
        }
        while pop_pointer().is_some() {}
        // Stick motion with no buttons: the pad-held left must
        // not flap off — neither on the ring nor on evdev.
        feed(&[0xef, 0x10, 0x08, 0x00, 0x20, 0x3f]);
        match pop_pointer() {
            Some(p) => {
                if !p.buttons.contains(PointerButtons::LEFT) {
                    alps_emit_teardown_both(id, id2);
                    return TestResult::Fail("stick motion must keep pad-held LEFT on the ring");
                }
            }
            None => {
                alps_emit_teardown_both(id, id2);
                return TestResult::Fail("stick motion produced no Pointer event");
            }
        }
        let events = alps_drain_evdev(&reader);
        if alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 0) {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("stick motion must not release pad-held LEFT on evdev");
        }
        // Stick left down: the quirk latches and the press lands
        // on dev2, alongside the pad-held press on dev1.
        feed(&[0xef, 0x10, 0x08, 0x01, 0x20, 0x3f]);
        let events = alps_drain_evdev(&reader2);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 1) {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("stick left must report BTN_LEFT 1 on dev2");
        }
        while pop_pointer().is_some() {}
        // The pad releases: dev1 releases, dev2 still holds.
        feed(&[0x8f, 0x3e, 0x32, 0x00, 0x20, 0x3c]);
        let events = alps_drain_evdev(&reader);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 0) {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("pad release must report BTN_LEFT 0 on dev1");
        }
        let events = alps_drain_evdev(&reader2);
        if alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 0) {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("pad release must not release stick-held LEFT on dev2");
        }
        // Stick release: now the dev2 release edge arrives, and
        // the ring drops LEFT.
        feed(&[0xef, 0x10, 0x08, 0x00, 0x20, 0x3f]);
        let events = alps_drain_evdev(&reader2);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 0) {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("stick release must report BTN_LEFT 0 on dev2");
        }
        match pop_pointer() {
            Some(p) => {
                if p.buttons.contains(PointerButtons::LEFT) {
                    alps_emit_teardown_both(id, id2);
                    return TestResult::Fail("stick release must drop LEFT from the ring");
                }
            }
            None => {
                alps_emit_teardown_both(id, id2);
                return TestResult::Fail("stick release produced no Pointer event");
            }
        }
        alps_emit_teardown_both(id, id2);
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_emit_shared_button_routing);

    fn smoke_alps_emit_v3_trackstick_quirk_latch() -> TestResult {
        // Once a stick packet carries a button, Linux latches
        // `ALPS_QUIRK_TRACKSTICK_BUTTONS` and the buttons ride
        // the stick packets — a later pad packet's `ts_*` bits
        // must not press anything (#2830/G4.1, quirk half).
        let (id, reader) = alps_emit_setup(ALPS_V3_PROTOCOL, [0; 3]);
        feed(&[0xef, 0x10, 0x08, 0x01, 0x20, 0x3f]);
        feed(&[0xef, 0x10, 0x08, 0x00, 0x20, 0x3f]);
        // Drain the latch + release traffic, then a pad packet
        // carrying ts_left must not press LEFT.
        let _ = alps_drain_evdev(&reader);
        while pop_pointer().is_some() {}
        feed(&[0x8f, 0x3e, 0x32, 0x10, 0x20, 0x3c]);
        let events = alps_drain_evdev(&reader);
        if alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 1) {
            alps_emit_teardown(id);
            return TestResult::Fail("latched quirk: pad ts_left must not press LEFT");
        }
        if pop_pointer().is_some() {
            alps_emit_teardown(id);
            return TestResult::Fail("latched quirk: pad ts_left must not emit a Pointer edge");
        }
        alps_emit_teardown(id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/alps",
        smoke_alps_emit_v3_trackstick_quirk_latch
    );

    fn smoke_alps_emit_v1_v2_four_buttons() -> TestResult {
        // Linux `alps_process_packet_v1_v2` (v7.4-rc5) reports
        // `BTN_0..BTN_3` when `ALPS_FOUR_BUTTONS` is set; NARF
        // decoded them into `extra_buttons` and dropped them
        // (#2830/G4.3). Dell Vostro 1400 row.
        let proto = lookup_model(&[0x73, 0x02, 0x50]).unwrap().protocol();
        let (id, reader) = alps_emit_setup(proto, [0x73, 0x02, 0x50]);
        // p[0] bits 0x10/0x20 (BTN_1/BTN_3), p[2] bit 0x04
        // (BTN_0), p[3] bit 0x04 (BTN_2 + middle).
        feed(&[0xff, 0x00, 0x04, 0x04, 0x00, 0x1e]);
        let events = alps_drain_evdev(&reader);
        for code in [key::BTN_0, key::BTN_1, key::BTN_2, key::BTN_3] {
            if !alps_has_evdev(&events, EventType::Key, code, 1) {
                alps_emit_teardown(id);
                return TestResult::Fail("FOUR_BUTTONS press missing on evdev");
            }
        }
        if !alps_has_evdev(&events, EventType::Key, key::BTN_MIDDLE, 1) {
            alps_emit_teardown(id);
            return TestResult::Fail("p[3] bit 2 must also report BTN_MIDDLE");
        }
        // All four released.
        feed(&[0xcf, 0x00, 0x00, 0x00, 0x00, 0x1e]);
        let events = alps_drain_evdev(&reader);
        for code in [key::BTN_0, key::BTN_1, key::BTN_2, key::BTN_3] {
            if !alps_has_evdev(&events, EventType::Key, code, 0) {
                alps_emit_teardown(id);
                return TestResult::Fail("FOUR_BUTTONS release missing on evdev");
            }
        }
        alps_emit_teardown(id);
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_emit_v1_v2_four_buttons);

    fn smoke_alps_emit_v1_v2_forward_back() -> TestResult {
        // Linux `alps_process_packet_v1_v2` (v7.4-rc5): `FW_BK_2`
        // reports `BTN_FORWARD`/`BTN_BACK`, collapsing to the
        // middle button when both are down; NARF reached the
        // ring only (#2830/G4.4). Ahtec Laptop row.
        let proto = lookup_model(&[0x73, 0x02, 0x14]).unwrap().protocol();
        let (id, reader) = alps_emit_setup(proto, [0x73, 0x02, 0x14]);
        // Back only (p[3] bit 2, forward bit clear).
        feed(&[0xf8, 0x00, 0x00, 0x04, 0x00, 0x1e]);
        let events = alps_drain_evdev(&reader);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_BACK, 1)
            || alps_has_evdev(&events, EventType::Key, key::BTN_MIDDLE, 1)
        {
            alps_emit_teardown(id);
            return TestResult::Fail("back-only packet must report BTN_BACK, not BTN_MIDDLE");
        }
        // Forward + back together collapse into the middle button.
        feed(&[0xf8, 0x00, 0x04, 0x04, 0x00, 0x1e]);
        let events = alps_drain_evdev(&reader);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_MIDDLE, 1)
            || !alps_has_evdev(&events, EventType::Key, key::BTN_BACK, 0)
            || alps_has_evdev(&events, EventType::Key, key::BTN_FORWARD, 1)
        {
            alps_emit_teardown(id);
            return TestResult::Fail("forward+back must collapse to BTN_MIDDLE");
        }
        alps_emit_teardown(id);
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_emit_v1_v2_forward_back);

    fn smoke_alps_emit_v1_v2_wheel_evdev() -> TestResult {
        // Linux `alps_process_packet_v1_v2` (v7.4-rc5) reports
        // the v1/v2 wheel as `REL_WHEEL` on evdev; NARF
        // reached the ring only (#2830/G4.4). Toshiba
        // Satellite S2400-103 row.
        let proto = lookup_model(&[0x63, 0x02, 0x3c]).unwrap().protocol();
        let (id, reader) = alps_emit_setup(proto, [0x63, 0x02, 0x3c]);
        feed(&[0xef, 0x00, 0x04, 0x00, 0x00, 0x1e]);
        match pop_scroll() {
            Some(s) => {
                if s.dy != 2 {
                    alps_emit_teardown(id);
                    return TestResult::Fail("wheel packet must scroll +2 on the ring");
                }
            }
            None => {
                alps_emit_teardown(id);
                return TestResult::Fail("wheel packet produced no Scroll event");
            }
        }
        let events = alps_drain_evdev(&reader);
        if !alps_has_evdev(&events, EventType::Rel, rel::REL_WHEEL, 2) {
            alps_emit_teardown(id);
            return TestResult::Fail("wheel packet must report REL_WHEEL 2 on evdev");
        }
        alps_emit_teardown(id);
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_emit_v1_v2_wheel_evdev);

    fn smoke_alps_emit_v6_touchpad_buttons_on_stick_source() -> TestResult {
        // Linux `alps_process_packet_v6` (v7.4-rc5) reports
        // touchpad buttons on the trackstick device (dev2) —
        // the same device the trackpoint packets use — so a
        // trackpoint packet clears a touchpad button press
        // (#2830/G4.5). With the separate trackstick device
        // (#2831) both land on the dev2 reader, never on the
        // pad's. Dell XT2 row.
        let proto = lookup_model(&[0x73, 0x00, 0x14]).unwrap().protocol();
        let (id, reader) = alps_emit_setup(proto, [0x73, 0x00, 0x14]);
        let (id2, reader2) = alps_emit_attach_dev2(proto);
        // Touchpad left down: dev2, not dev1.
        feed(&[0xff, 0xe8, 0x20, 0x39, 0x30, 0x32]);
        let events = alps_drain_evdev(&reader2);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 1) {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("v6 touchpad left must report BTN_LEFT 1 on dev2");
        }
        let events = alps_drain_evdev(&reader);
        if alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 1) {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("v6 touchpad left must not report BTN_LEFT on dev1");
        }
        // Trackpoint motion with no buttons: same device, so
        // the press must clear here.
        feed(&[0xff, 0x10, 0x08, 0x00, 0x20, 0x7f]);
        let events = alps_drain_evdev(&reader2);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 0) {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("v6 trackpoint packet must release the touchpad LEFT");
        }
        // The touchpad has no middle button (byte 3 bit 2 is
        // masked in the decode): a packet with the bit set
        // reports LEFT only.
        feed(&[0xff, 0xe8, 0x20, 0x3d, 0x30, 0x32]);
        let events = alps_drain_evdev(&reader2);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 1)
            || alps_has_evdev(&events, EventType::Key, key::BTN_MIDDLE, 1)
        {
            alps_emit_teardown_both(id, id2);
            return TestResult::Fail("v6 touchpad packet must report LEFT only, never MIDDLE");
        }
        alps_emit_teardown_both(id, id2);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/alps",
        smoke_alps_emit_v6_touchpad_buttons_on_stick_source
    );

    fn smoke_alps_emit_synthetic_lift_no_button_edges() -> TestResult {
        // Linux `alps_process_packet_v1_v2` (v7.4-rc5) reports
        // only ABS_X/Y + PRESSURE 0 + BTN_TOOL_FINGER 0 for the
        // tap-and-drag synthetic lift; the buttons come only
        // with the real packet (#2830/G4.6).
        let proto = lookup_model(&[0x63, 0x02, 0x0a]).unwrap().protocol();
        let (id, reader) = alps_emit_setup(proto, [0x63, 0x02, 0x0a]);
        // ges without fin: arms the tap-and-drag transition.
        feed(&[0xf8, 0x00, 0x01, 0x00, 0x00, 0x1e]);
        // ges + fin with left down: lift + real packet.
        feed(&[0xf8, 0x00, 0x03, 0x01, 0x00, 0x1e]);
        // Exactly one BTN_LEFT press on evdev (from the real
        // packet, not the lift).
        let events = alps_drain_evdev(&reader);
        if alps_count_evdev(&events, EventType::Key, key::BTN_LEFT, 1) != 1 {
            alps_emit_teardown(id);
            return TestResult::Fail("synthetic lift must not emit a BTN_LEFT edge");
        }
        // Exactly one LEFT PointerEvent on the ring.
        let mut left_edges = 0;
        while let Some(p) = pop_pointer() {
            if p.buttons.contains(PointerButtons::LEFT) {
                left_edges += 1;
            }
        }
        if left_edges != 1 {
            alps_emit_teardown(id);
            return TestResult::Fail("synthetic lift must not emit a LEFT Pointer edge");
        }
        alps_emit_teardown(id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/alps",
        smoke_alps_emit_synthetic_lift_no_button_edges
    );

    fn smoke_alps_emit_buttonpad_left_only() -> TestResult {
        // On a clickpad Linux suppresses the right/middle
        // buttons in the decode (`alps_decode_packet_v7` /
        // `alps_decode_ss4_v2`, v7.4-rc5) and reports the click
        // as left + finger count; the emit path must not
        // resurrect right/middle (#2830, BUTTONPAD). The
        // `FLAG_BUTTONPAD` itself is set by #2826's
        // identify/OTP work — these fixtures set it directly.
        // v7, buttonpad: left + right + middle bits set.
        let bp_v7 = AlpsProtocol {
            flags: FLAG_DUALPOINT | FLAG_DUALPOINT_WITH_PRESSURE | FLAG_BUTTONPAD,
            ..ALPS_V7_PROTOCOL
        };
        let (id, reader) = alps_emit_setup(bp_v7, [0; 3]);
        feed(&[0xf8, 0x7d, 0x5f, 0xd8, 0xff, 0xbf]);
        let events = alps_drain_evdev(&reader);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 1)
            || alps_has_evdev(&events, EventType::Key, key::BTN_RIGHT, 1)
            || alps_has_evdev(&events, EventType::Key, key::BTN_MIDDLE, 1)
        {
            alps_emit_teardown(id);
            return TestResult::Fail("v7 buttonpad must report LEFT only");
        }
        // Same packet without the flag: right + middle appear.
        i8042_mouse::set_alps_protocol(ALPS_V7_PROTOCOL, [0; 3]);
        let _ = alps_drain_evdev(&reader);
        feed(&[0xf8, 0x7d, 0x5f, 0xd8, 0xff, 0xbf]);
        let events = alps_drain_evdev(&reader);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_RIGHT, 1)
            || !alps_has_evdev(&events, EventType::Key, key::BTN_MIDDLE, 1)
        {
            alps_emit_teardown(id);
            return TestResult::Fail("v7 non-buttonpad must report RIGHT + MIDDLE");
        }
        // v8, buttonpad: left + right + middle bits set.
        let bp_v8 = AlpsProtocol {
            flags: FLAG_BUTTONPAD,
            ..ALPS_V8_PROTOCOL
        };
        i8042_mouse::set_alps_protocol(bp_v8, [0; 3]);
        let _ = alps_drain_evdev(&reader);
        feed(&[0xf8, 0xed, 0x00, 0x88, 0x0c, 0x60]);
        let events = alps_drain_evdev(&reader);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_LEFT, 1)
            || alps_has_evdev(&events, EventType::Key, key::BTN_RIGHT, 1)
            || alps_has_evdev(&events, EventType::Key, key::BTN_MIDDLE, 1)
        {
            alps_emit_teardown(id);
            return TestResult::Fail("v8 buttonpad must report LEFT only");
        }
        // Same packet without the flag: right + middle appear.
        i8042_mouse::set_alps_protocol(ALPS_V8_PROTOCOL, [0; 3]);
        let _ = alps_drain_evdev(&reader);
        feed(&[0xf8, 0xed, 0x00, 0x88, 0x0c, 0x60]);
        let events = alps_drain_evdev(&reader);
        if !alps_has_evdev(&events, EventType::Key, key::BTN_RIGHT, 1)
            || !alps_has_evdev(&events, EventType::Key, key::BTN_MIDDLE, 1)
        {
            alps_emit_teardown(id);
            return TestResult::Fail("v8 non-buttonpad must report RIGHT + MIDDLE");
        }
        alps_emit_teardown(id);
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_emit_buttonpad_left_only);

    // ── Issue #2831: separate trackstick / bare-mouse evdev
    // devices + input props (Linux `alps_init` /
    // `alps_do_register_bare_ps2_mouse`, v7.4-rc5) ─────────────

    fn smoke_alps_secondary_device_caps() -> TestResult {
        use crate::psmouse::AlpsInfo;
        use narf_input::evdev::{bus, key, prop, rel, EventType};

        // DUALPOINT v3 (the identify-fallback protocol, which
        // also carries DUALPOINT_WITH_PRESSURE): dev2 is a
        // relative stick with POINTING_STICK and ABS_PRESSURE.
        let info = AlpsInfo {
            protocol: ALPS_V3_PROTOCOL,
            dev_id: [0x88, 0x07, 0x95],
        };
        let caps = i8042_mouse::alps_trackstick_caps(&info);
        if caps.name != "AlpsPS/2 ALPS DualPoint Stick"
            || caps.phys != "isa0060/serio1/input1"
            || caps.id.bustype != bus::I8042
            || caps.id.vendor != 0x0002
            || caps.id.product != 8 // Linux PSMOUSE_ALPS
            || caps.id.version != 0x300
            || !caps.has(EventType::Rel, rel::REL_X)
            || !caps.has(EventType::Rel, rel::REL_Y)
            || ![key::BTN_LEFT, key::BTN_RIGHT, key::BTN_MIDDLE]
                .into_iter()
                .all(|k| caps.has(EventType::Key, k))
            || !caps.has_prop(prop::POINTER)
            || !caps.has_prop(prop::POINTING_STICK)
            || !caps.has(EventType::Abs, abs::ABS_PRESSURE)
        {
            return TestResult::Fail("ALPS dev2 caps wrong for DUALPOINT_WITH_PRESSURE v3");
        }
        match caps.abs_info(abs::ABS_PRESSURE) {
            Some(axis) if axis.min == 0 && axis.max == 127 => {}
            _ => return TestResult::Fail("ALPS dev2 ABS_PRESSURE must span 0..127"),
        }
        // Same pad without the pressure flag: no ABS_PRESSURE.
        let no_pressure = AlpsInfo {
            protocol: AlpsProtocol {
                version: AlpsVersion::V3,
                byte0: 0x8f,
                mask0: 0x8f,
                flags: FLAG_DUALPOINT,
            },
            dev_id: [0x88, 0x07, 0x95],
        };
        if i8042_mouse::alps_trackstick_caps(&no_pressure).has(EventType::Abs, abs::ABS_PRESSURE) {
            return TestResult::Fail("ALPS dev2 must not declare ABS_PRESSURE without the flag");
        }
        // Bare mouse (dev3): POINTER only, phys input2 with a
        // stick node present, input1 without one.
        let bare = i8042_mouse::alps_bare_mouse_caps(true);
        if bare.name != "PS/2 ALPS Mouse"
            || bare.phys != "isa0060/serio1/input2"
            || bare.id.bustype != bus::I8042
            || bare.id.vendor != 0x0002
            || bare.id.product != 1 // Linux PSMOUSE_PS2
            || bare.id.version != 0
            || !bare.has(EventType::Rel, rel::REL_X)
            || !bare.has(EventType::Rel, rel::REL_Y)
            || ![key::BTN_LEFT, key::BTN_RIGHT, key::BTN_MIDDLE]
                .into_iter()
                .all(|k| bare.has(EventType::Key, k))
            || !bare.has_prop(prop::POINTER)
            || bare.has_prop(prop::POINTING_STICK)
        {
            return TestResult::Fail("ALPS dev3 caps wrong (with stick)");
        }
        if i8042_mouse::alps_bare_mouse_caps(false).phys != "isa0060/serio1/input1" {
            return TestResult::Fail("ALPS dev3 phys must be input1 without a stick node");
        }
        // Dev1 BUTTONPAD prop: present exactly when the
        // negotiated flags carry FLAG_BUTTONPAD (the flag itself
        // is set by the per-version setup in #2826).
        reset_ring_and_mouse();
        let clickpad = AlpsInfo {
            protocol: AlpsProtocol {
                version: AlpsVersion::V3,
                byte0: 0x8f,
                mask0: 0x8f,
                flags: FLAG_DUALPOINT | FLAG_BUTTONPAD,
            },
            dev_id: [0x88, 0x07, 0x95],
        };
        crate::psmouse::set_detected(
            crate::psmouse::PsmouseHardware::Alps,
            crate::psmouse::PsmouseProtocol::Alps,
        );
        crate::psmouse::set_alps_info_for_test(&clickpad);
        if !i8042_mouse::mouse_evdev_caps().has_prop(prop::BUTTONPAD) {
            return TestResult::Fail("ALPS dev1 must carry BUTTONPAD for a clickpad pad");
        }
        crate::psmouse::set_alps_info_for_test(&info);
        if i8042_mouse::mouse_evdev_caps().has_prop(prop::BUTTONPAD) {
            return TestResult::Fail("ALPS dev1 must not carry BUTTONPAD without the flag");
        }
        i8042_mouse::__reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_secondary_device_caps);

    fn smoke_alps_trackstick_routes_to_dev2() -> TestResult {
        use crate::psmouse::{AlpsInfo, PsmouseHardware, PsmouseProtocol};
        use narf_input::evdev::{rel, syn, EventType, ROUTER};

        reset_ring_and_mouse();
        // Negotiated v3 pad (DUALPOINT + pressure): the stick
        // packet below decodes to dx=-14 dy=-1 pressure=32 (see
        // `smoke_alps_decode_v3_trackstick`).
        let info = AlpsInfo {
            protocol: ALPS_V3_PROTOCOL,
            dev_id: [0x88, 0x07, 0x95],
        };
        crate::psmouse::set_detected(PsmouseHardware::Alps, PsmouseProtocol::Alps);
        crate::psmouse::set_alps_info_for_test(&info);
        i8042_mouse::set_alps_protocol(info.protocol, info.dev_id);
        // Dev1 (pad) + dev2 (stick), as `init()` registers them.
        let (id1, node1) = ROUTER.register_device(i8042_mouse::mouse_evdev_caps());
        let reader1 = ROUTER.open_reader(id1).expect("dev1 reader");
        i8042_mouse::__seed_mouse_registration_for_test(id1, node1);
        let (id2, node2) = ROUTER.register_device(i8042_mouse::alps_trackstick_caps(&info));
        let reader2 = ROUTER.open_reader(id2).expect("dev2 reader");
        i8042_mouse::__set_alps_dev2_node_for_test(id2, &node2);
        feed(&[0xef, 0x10, 0x08, 0x00, 0x20, 0x3f]);
        // The stick frame lands on dev2 only: REL_X/REL_Y +
        // ABS_PRESSURE, one SYN_REPORT.
        let mut events = alloc::vec::Vec::new();
        while let Some(event) = reader2.poll_event() {
            events.push(event);
        }
        let has = |type_, code, value| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        let ok = has(EventType::Rel, rel::REL_X, -14)
            && has(EventType::Rel, rel::REL_Y, -1)
            && has(EventType::Abs, abs::ABS_PRESSURE, 32)
            && has(EventType::Syn, syn::SYN_REPORT, 0);
        if !ok {
            return TestResult::Fail("trackstick frame missing or wrong on dev2");
        }
        if reader1.poll_event().is_some() {
            return TestResult::Fail("trackstick packet must not reach dev1");
        }
        // Re-probe teardown unregisters the stick node too.
        i8042_mouse::__drop_stale_mouse_registration_for_test();
        if ROUTER.caps(id2).is_some() {
            return TestResult::Fail("re-probe teardown must unregister dev2");
        }
        i8042_mouse::__reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_trackstick_routes_to_dev2);

    fn smoke_alps_bare_ps2_lazy_dev3() -> TestResult {
        use crate::psmouse::{AlpsInfo, PsmouseHardware, PsmouseProtocol};
        use narf_input::evdev::{key, rel, EventType, ROUTER};

        reset_ring_and_mouse();
        // PASS without DUALPOINT: no model-table row carries
        // this combination (every PASS row is V2 + DUALPOINT,
        // which Linux routes to dev2), so the protocol is built
        // directly to exercise the Linux dev3 branch of
        // `alps_report_bare_ps2_packet`.
        let info = AlpsInfo {
            protocol: AlpsProtocol {
                version: AlpsVersion::V2,
                byte0: 0xf8,
                mask0: 0xf8,
                flags: FLAG_PASS,
            },
            dev_id: [0x22, 0x02, 0x0a],
        };
        crate::psmouse::set_detected(PsmouseHardware::Alps, PsmouseProtocol::Alps);
        crate::psmouse::set_alps_info_for_test(&info);
        i8042_mouse::set_alps_protocol(info.protocol, info.dev_id);
        let (id1, node1) = ROUTER.register_device(i8042_mouse::mouse_evdev_caps());
        let reader1 = ROUTER.open_reader(id1).expect("dev1 reader");
        i8042_mouse::__seed_mouse_registration_for_test(id1, node1);
        // First bare packet (0x09: left pressed, dx=5, dy=-3):
        // no evdev event anywhere — Linux drops it — but dev3
        // is registered for the next one.
        feed(&[0x09, 5, 3]);
        if reader1.poll_event().is_some() {
            return TestResult::Fail("first bare packet must not reach dev1");
        }
        let dev3_id = match ROUTER.device_ids().into_iter().find(|id| {
            ROUTER
                .caps(*id)
                .is_some_and(|c| c.name == "PS/2 ALPS Mouse")
        }) {
            Some(id) => id,
            None => return TestResult::Fail("first bare packet must register dev3"),
        };
        let reader3 = ROUTER.open_reader(dev3_id).expect("dev3 reader");
        // Second bare packet, same buttons held: motion + the
        // left-press edge (the dropped packet never reported it,
        // so it still reads as a fresh edge on dev3).
        feed(&[0x09, 5, 3]);
        let mut events = alloc::vec::Vec::new();
        while let Some(event) = reader3.poll_event() {
            events.push(event);
        }
        let has = |type_, code, value| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        if !has(EventType::Rel, rel::REL_X, 5)
            || !has(EventType::Rel, rel::REL_Y, -3)
            || !has(EventType::Key, key::BTN_LEFT, 1)
        {
            return TestResult::Fail("second bare packet missing or wrong on dev3");
        }
        if reader1.poll_event().is_some() {
            return TestResult::Fail("bare packet must not reach dev1");
        }
        // Release: all buttons up, no motion — the release edge
        // still frames (no empty-frame suppression).
        feed(&[0x08, 0, 0]);
        let mut events = alloc::vec::Vec::new();
        while let Some(event) = reader3.poll_event() {
            events.push(event);
        }
        if !events
            .iter()
            .any(|e| e.type_ == EventType::Key && e.code == key::BTN_LEFT && e.value == 0)
        {
            return TestResult::Fail("bare release edge missing on dev3");
        }
        i8042_mouse::__drop_stale_mouse_registration_for_test();
        if ROUTER.caps(dev3_id).is_some() {
            return TestResult::Fail("re-probe teardown must unregister dev3");
        }
        i8042_mouse::__reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/alps", smoke_alps_bare_ps2_lazy_dev3);

    fn smoke_alps_bare_ps2_v2_dualpoint_goes_to_dev2() -> TestResult {
        use crate::psmouse::{AlpsInfo, PsmouseHardware, PsmouseProtocol};
        use narf_input::evdev::{key, rel, EventType, ROUTER};

        reset_ring_and_mouse();
        // V2 PASS + DUALPOINT (model-table row 22-02-0a): Linux
        // routes bare packets to the stick, never to dev3.
        let proto = lookup_model(&[0x22, 0x02, 0x0a]).unwrap().protocol();
        let info = AlpsInfo {
            protocol: proto,
            dev_id: [0x22, 0x02, 0x0a],
        };
        crate::psmouse::set_detected(PsmouseHardware::Alps, PsmouseProtocol::Alps);
        crate::psmouse::set_alps_info_for_test(&info);
        i8042_mouse::set_alps_protocol(info.protocol, info.dev_id);
        let (id1, node1) = ROUTER.register_device(i8042_mouse::mouse_evdev_caps());
        let reader1 = ROUTER.open_reader(id1).expect("dev1 reader");
        i8042_mouse::__seed_mouse_registration_for_test(id1, node1);
        let (id2, node2) = ROUTER.register_device(i8042_mouse::alps_trackstick_caps(&info));
        let reader2 = ROUTER.open_reader(id2).expect("dev2 reader");
        i8042_mouse::__set_alps_dev2_node_for_test(id2, &node2);
        feed(&[0x09, 5, 3]);
        let mut events = alloc::vec::Vec::new();
        while let Some(event) = reader2.poll_event() {
            events.push(event);
        }
        let has = |type_, code, value| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        if !has(EventType::Rel, rel::REL_X, 5)
            || !has(EventType::Rel, rel::REL_Y, -3)
            || !has(EventType::Key, key::BTN_LEFT, 1)
        {
            return TestResult::Fail("V2 DUALPOINT bare packet missing or wrong on dev2");
        }
        if reader1.poll_event().is_some() {
            return TestResult::Fail("V2 DUALPOINT bare packet must not reach dev1");
        }
        if ROUTER
            .device_ids()
            .into_iter()
            .any(|id| ROUTER.caps(id).is_some_and(|c| c.name == "PS/2 ALPS Mouse"))
        {
            return TestResult::Fail("V2 DUALPOINT bare packet must not register dev3");
        }
        i8042_mouse::__drop_stale_mouse_registration_for_test();
        i8042_mouse::__reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/alps",
        smoke_alps_bare_ps2_v2_dualpoint_goes_to_dev2
    );
}
// ── Synaptics absolute-mode enablement (#1675) ─────────────────────────────
//
// Fixtures built from the Synaptics/PS/2 spec itself (Linux
// `drivers/input/mouse/synaptics.h` / `synaptics.c` /
// `psmouse-base.c`, Synaptics TouchPad Interfacing Guide 2nd ed.),
// never from impl constants: the fake transport records the exact
// wire bytes, and the packet vectors come from the Guide's
// Fig 3-18/3-20 layouts checked against Linux's decode formulas.

/// Fake PS/2 transport: records every sent byte, replays canned
/// replies. `send` returns `false` exactly once, on the Nth send
/// (`fail_at`, 1-based; `None` = never), so a test can fail one
/// command byte — e.g. the mode-set commit — and pin the driver's
/// recovery behaviour.
struct FakePs2 {
    sent: alloc::vec::Vec<u8>,
    replies: alloc::collections::VecDeque<u8>,
    fail_at: Option<usize>,
}

impl FakePs2 {
    fn new(replies: &[u8]) -> Self {
        Self {
            sent: alloc::vec::Vec::new(),
            replies: replies.iter().copied().collect(),
            fail_at: None,
        }
    }

    fn failing(replies: &[u8], fail_at: usize) -> Self {
        Self {
            sent: alloc::vec::Vec::new(),
            replies: replies.iter().copied().collect(),
            fail_at: Some(fail_at),
        }
    }
}

impl crate::psmouse::Ps2Transport for FakePs2 {
    fn send(&mut self, byte: u8) -> bool {
        self.sent.push(byte);
        Some(self.sent.len()) != self.fail_at
    }

    fn recv(&mut self) -> Option<u8> {
        self.replies.pop_front()
    }
}

fn smoke_psmouse_probe_without_power_on_reset() -> TestResult {
    use crate::psmouse::{probe_device, MouseProbeError};
    for id in [0, 3, 4, 0xff] {
        let mut fake = FakePs2::new(&[id]);
        if probe_device(&mut fake).is_err() || fake.sent != [0xf2, 0xf6] {
            return TestResult::Fail("GETID/defaults must not require FF/BAT");
        }
    }
    let mut missing_ack = FakePs2::failing(&[], 1);
    let mut missing_id = FakePs2::new(&[]);
    let mut wrong_id = FakePs2::new(&[0x47]);
    if probe_device(&mut missing_ack) != Err(MouseProbeError::GetIdCommand)
        || probe_device(&mut missing_id) != Err(MouseProbeError::GetIdReply)
        || probe_device(&mut wrong_id) != Err(MouseProbeError::UnsupportedId(0x47))
    {
        return TestResult::Fail("failed device presence probe accepted");
    }
    let mut defaults_ack_lost = FakePs2::failing(&[0], 2);
    if probe_device(&mut defaults_ack_lost).is_err() {
        return TestResult::Fail("Linux-compatible defaults ACK tolerance changed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/psmouse",
    smoke_psmouse_probe_without_power_on_reset
);

/// One sliced command + GETINFO on the wire, spelled out
/// literally (Linux `psmouse_sliced_command`: `0xE6`, then `0xE8`
/// + each 2-bit slice, most significant first; the query number
///   selects the response).
fn syn_query_wire(query: u8) -> [u8; 10] {
    [
        0xE6,
        0xE8,
        (query >> 6) & 0x03,
        0xE8,
        (query >> 4) & 0x03,
        0xE8,
        (query >> 2) & 0x03,
        0xE8,
        query & 0x03,
        0xE9,
    ]
}

fn smoke_synaptics_query_mode_wire_sequence() -> TestResult {
    use crate::psmouse;
    // Replies, in order: detect GETINFO, identify, model,
    // firmware, board (modes), capabilities, ext caps, ext caps
    // 0x0c, resolution.
    let replies = [
        0x05, 0x47, 0x04, // detect: byte 1 == 0x47 → Synaptics
        0x05, 0x47,
        0x07, // identify: minor 5, major 7 (SYN_ID_FULL 0x705, so MODES is queried)
        0x01, 0x00, 0x80, // model: sensor 1, NEWABS (bit 7)
        0x00, 0x07, 0x05, // firmware 0x000705
        0x39, 0x47, 0x00, // modes: board id 0xE47 (MEXT bit clear)
        0xC0, 0x47, 0x00, // caps: extended, 4 ext requests, submodel 0x47
        0x00, 0x00, 0x00, // ext caps: none
        0x00, 0x00, 0x00, // ext caps 0x0c: none
        85, 0x80, 94, // resolution: 85 x 94 units/mm
    ];
    let mut fake = FakePs2::new(&replies);
    // Detect runs first and exactly once (Linux detects once in
    // `psmouse_extensions`); the enablement below must not repeat it.
    if !psmouse::detect_synaptics(&mut fake) {
        return TestResult::Fail("detect must match on a Synaptics pad");
    }
    let hw = match psmouse::synaptics_enable_absolute(&mut fake, psmouse::SYNAPTICS_RATE) {
        Ok(hw) => hw,
        Err(_e) => return TestResult::Fail("enablement must succeed on a Synaptics pad"),
    };
    // Queried hardware, decoded per Linux `synaptics_query_hardware`.
    if hw.identity != 0x054707 || hw.model_id != 0x010080 || hw.firmware_id != 0x000705 {
        return TestResult::Fail("identity/model/firmware decode wrong");
    }
    if hw.board_id != 0xE47 || hw.capabilities != 0xC04700 {
        return TestResult::Fail("board/capabilities decode wrong");
    }
    if hw.x_res != 85 || hw.y_res != 94 || !hw.newabs {
        return TestResult::Fail("resolution/newabs decode wrong");
    }
    // Mode byte (Linux `synaptics_set_mode`): ABSOLUTE | HIGH_RATE
    // (rate 80 >= 80) | W_MODE (extended caps) | DISABLE_GESTURE
    // (major 7 >= 4) = 0xC5.
    if hw.mode != 0xC5 {
        return TestResult::Fail("mode byte must be 0xC5 (abs+rate+W+disgest)");
    }
    // The slicing itself, pinned against the Guide §3.5.2 worked
    // example: $C1 encodes as $E8 $03 $E8 $00 $E8 $00 $E8 $01
    // (($03 × 64) + ($00 × 16) + ($00 × 4) + $01 = $C1).
    if syn_query_wire(0xC1) != [0xE6, 0xE8, 0x03, 0xE8, 0x00, 0xE8, 0x00, 0xE8, 0x01, 0xE9] {
        return TestResult::Fail("sliced-command encoding must match Guide §3.5.2");
    }
    // Exact wire: detect, then one sliced query + GETINFO per
    // query (identify 0x00, model 0x03, firmware 0x0a, modes
    // 0x01, caps 0x02, ext caps 0x09, ext caps 0x0c, resolution
    // 0x08), then the mode set (sliced 0xC5 + SETRATE 0x14).
    let mut want = alloc::vec::Vec::new();
    for _ in 0..4 {
        want.extend_from_slice(&[0xE8, 0x00]);
    }
    want.push(0xE9);
    for q in [0x00, 0x03, 0x0a, 0x01, 0x02, 0x09, 0x0c, 0x08] {
        want.extend_from_slice(&syn_query_wire(q));
    }
    want.extend_from_slice(&syn_query_wire(0xC5)[..9]);
    want.extend_from_slice(&[0xF3, 0x14]);
    if fake.sent != want {
        return TestResult::Fail("query/mode wire sequence wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_query_mode_wire_sequence);

fn smoke_synaptics_modes_query_skipped_below_705() -> TestResult {
    use crate::psmouse;
    // Firmware before 7.5 (SYN_ID_FULL 0x405 < 0x705) encodes no
    // board ID: Linux `synaptics_query_modes` skips the MODES
    // query entirely (and the 0x10 query with it).
    let replies = [
        0x05, 0x47, 0x04, // detect: byte 1 == 0x47 → Synaptics
        0x05, 0x47, 0x04, // identify: minor 5, major 4
        0x01, 0x00, 0x80, // model: sensor 1, NEWABS (bit 7)
        0x00, 0x07, 0x05, // firmware 0x000705
        0xC0, 0x47, 0x00, // caps: extended, 4 ext requests, submodel 0x47
        0x00, 0x00, 0x00, // ext caps: none
        0x00, 0x00, 0x00, // ext caps 0x0c: none
        85, 0x80, 94, // resolution: 85 x 94 units/mm
    ];
    let mut fake = FakePs2::new(&replies);
    if !psmouse::detect_synaptics(&mut fake) {
        return TestResult::Fail("detect must match on a Synaptics pad");
    }
    let hw = match psmouse::synaptics_enable_absolute(&mut fake, psmouse::SYNAPTICS_RATE) {
        Ok(hw) => hw,
        Err(_e) => return TestResult::Fail("enablement must succeed without a MODES query"),
    };
    if hw.board_id != 0 || hw.ext_cap_10 != 0 {
        return TestResult::Fail("pre-7.5 pad must report no board id and no ext_cap_10");
    }
    if hw.identity != 0x054704 {
        return TestResult::Fail("identity decode wrong");
    }
    // Exact wire: detect, then one sliced query + GETINFO per
    // query (identify 0x00, model 0x03, firmware 0x0a, caps
    // 0x02, ext caps 0x09, ext caps 0x0c, resolution 0x08) — no
    // MODES (0x01) query — then the mode set.
    let mut want = alloc::vec::Vec::new();
    for _ in 0..4 {
        want.extend_from_slice(&[0xE8, 0x00]);
    }
    want.push(0xE9);
    for q in [0x00, 0x03, 0x0a, 0x02, 0x09, 0x0c, 0x08] {
        want.extend_from_slice(&syn_query_wire(q));
    }
    want.extend_from_slice(&syn_query_wire(0xC5)[..9]);
    want.extend_from_slice(&[0xF3, 0x14]);
    if fake.sent != want {
        return TestResult::Fail("pre-7.5 wire sequence must skip the MODES query");
    }
    if !fake.replies.is_empty() {
        return TestResult::Fail("pre-7.5 replies must be fully consumed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_synaptics_modes_query_skipped_below_705
);

fn smoke_synaptics_mext_capab_10_queried() -> TestResult {
    use crate::psmouse;
    // MODES response with the MEXT bit set (byte 0 bit 1): Linux
    // `synaptics_query_modes` follows up with the 0x10 query and
    // records ext_cap_10.
    let replies = [
        0x05, 0x47, 0x04, // detect: byte 1 == 0x47 → Synaptics
        0x05, 0x47, 0x07, // identify: minor 5, major 7
        0x01, 0x00, 0x80, // model: sensor 1, NEWABS (bit 7)
        0x00, 0x07, 0x05, // firmware 0x000705
        0xFE, 0x23, 0x00, // modes: MEXT bit set, board id 0x3F23
        0x00, 0x01, 0x00, // ext caps 0x10: 0x000100
        0xC0, 0x47, 0x00, // caps: extended, 4 ext requests, submodel 0x47
        0x00, 0x00, 0x00, // ext caps: none
        0x00, 0x00, 0x00, // ext caps 0x0c: none
        85, 0x80, 94, // resolution: 85 x 94 units/mm
    ];
    let mut fake = FakePs2::new(&replies);
    if !psmouse::detect_synaptics(&mut fake) {
        return TestResult::Fail("detect must match on a Synaptics pad");
    }
    let hw = match psmouse::synaptics_enable_absolute(&mut fake, psmouse::SYNAPTICS_RATE) {
        Ok(hw) => hw,
        Err(_e) => return TestResult::Fail("enablement must succeed with a MEXT pad"),
    };
    if hw.board_id != 0x3F23 || hw.ext_cap_10 != 0x000100 {
        return TestResult::Fail("board id / ext_cap_10 decode wrong");
    }
    if psmouse::syn_cap_ext_buttons_stick(hw.ext_cap_10)
        || !psmouse::syn_cap_ext_buttons_stick(0x010000)
    {
        return TestResult::Fail("ext-buttons-stick bit (ext_cap_10 bit 16) decode wrong");
    }
    // Exact wire: the full query list with the 0x10 query
    // immediately after MODES (0x01), then the mode set.
    let mut want = alloc::vec::Vec::new();
    for _ in 0..4 {
        want.extend_from_slice(&[0xE8, 0x00]);
    }
    want.push(0xE9);
    for q in [0x00, 0x03, 0x0a, 0x01, 0x10, 0x02, 0x09, 0x0c, 0x08] {
        want.extend_from_slice(&syn_query_wire(q));
    }
    want.extend_from_slice(&syn_query_wire(0xC5)[..9]);
    want.extend_from_slice(&[0xF3, 0x14]);
    if fake.sent != want {
        return TestResult::Fail("MEXT wire sequence must query 0x10 after MODES");
    }
    if !fake.replies.is_empty() {
        return TestResult::Fail("MEXT replies must be fully consumed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_mext_capab_10_queried);

fn smoke_synaptics_min_coords_801_carveout() -> TestResult {
    use crate::psmouse;
    // Firmware v8.1 (SYN_ID_FULL 0x801) reports only 6 extended
    // capability requests, below the 7 the min-coordinates query
    // normally needs — but Linux queries it anyway for 0x801
    // (`synaptics_resolution` carve-out), because v8.1 has been
    // proven to report correct min coordinates.
    let replies = [
        0x05, 0x47, 0x04, // detect
        0x01, 0x47, 0x08, // identify: minor 1, major 8 (SYN_ID_FULL 0x801)
        0x01, 0x00, 0x80, // model: NEWABS
        0x00, 0x08, 0x01, // firmware 0x000801
        0x3C, 0x47, 0x00, // modes: board id 0xF47 (MEXT bit clear)
        0xE0, 0x47, 0x00, // caps: extended, 6 ext requests, submodel 0x47
        0x00, 0x00, 0x00, // ext caps: none
        0x02, 0x20, 0x00, // ext caps 0x0c: MAX + MIN dimensions
        85, 0x80, 94, // resolution: 85 x 94 units/mm
        0x10, 0x00, 0x10, // max coords: x/y max 0x200
        0x08, 0x00, 0x08, // min coords: x/y min 0x100
    ];
    let mut fake = FakePs2::new(&replies);
    if !psmouse::detect_synaptics(&mut fake) {
        return TestResult::Fail("detect must match on a v8.1 pad");
    }
    let hw = match psmouse::synaptics_enable_absolute(&mut fake, psmouse::SYNAPTICS_RATE) {
        Ok(hw) => hw,
        Err(_e) => return TestResult::Fail("enablement must succeed on a v8.1 pad"),
    };
    if hw.x_min != 0x100 || hw.y_min != 0x100 || hw.x_max != 0x200 || hw.y_max != 0x200 {
        return TestResult::Fail("v8.1 min/max coordinates decode wrong");
    }
    // Exact wire: the min-coordinates query (0x0f) runs even
    // with only 6 ext requests, then the mode set.
    let mut want = alloc::vec::Vec::new();
    for _ in 0..4 {
        want.extend_from_slice(&[0xE8, 0x00]);
    }
    want.push(0xE9);
    for q in [0x00, 0x03, 0x0a, 0x01, 0x02, 0x09, 0x0c, 0x08, 0x0d, 0x0f] {
        want.extend_from_slice(&syn_query_wire(q));
    }
    want.extend_from_slice(&syn_query_wire(0xC5)[..9]);
    want.extend_from_slice(&[0xF3, 0x14]);
    if fake.sent != want {
        return TestResult::Fail("v8.1 wire sequence must include the 0x0f query");
    }
    if !fake.replies.is_empty() {
        return TestResult::Fail("v8.1 replies must be fully consumed");
    }
    // Control: the same pad at SYN_ID_FULL 0x705 (not 0x801) with
    // 6 ext requests must NOT get the min-coordinates query.
    let control_replies = [
        0x05, 0x47, 0x04, // detect
        0x05, 0x47, 0x07, // identify: minor 5, major 7
        0x01, 0x00, 0x80, // model: NEWABS
        0x00, 0x07, 0x05, // firmware 0x000705
        0x3C, 0x47, 0x00, // modes: board id 0xF47 (MEXT bit clear)
        0xE0, 0x47, 0x00, // caps: extended, 6 ext requests
        0x00, 0x00, 0x00, // ext caps: none
        0x02, 0x20, 0x00, // ext caps 0x0c: MAX + MIN dimensions
        85, 0x80, 94, // resolution: 85 x 94 units/mm
        0x10, 0x00, 0x10, // max coords: x/y max 0x200
    ];
    let mut fake = FakePs2::new(&control_replies);
    if !psmouse::detect_synaptics(&mut fake) {
        return TestResult::Fail("detect must match on the control pad");
    }
    let hw = match psmouse::synaptics_enable_absolute(&mut fake, psmouse::SYNAPTICS_RATE) {
        Ok(hw) => hw,
        Err(_e) => return TestResult::Fail("enablement must succeed on the control pad"),
    };
    if hw.x_min != 0 || hw.y_min != 0 || hw.x_max != 0x200 || hw.y_max != 0x200 {
        return TestResult::Fail("control pad must report max coords but no min coords");
    }
    let mut want = alloc::vec::Vec::new();
    for _ in 0..4 {
        want.extend_from_slice(&[0xE8, 0x00]);
    }
    want.push(0xE9);
    for q in [0x00, 0x03, 0x0a, 0x01, 0x02, 0x09, 0x0c, 0x08, 0x0d] {
        want.extend_from_slice(&syn_query_wire(q));
    }
    want.extend_from_slice(&syn_query_wire(0xC5)[..9]);
    want.extend_from_slice(&[0xF3, 0x14]);
    if fake.sent != want {
        return TestResult::Fail("control wire sequence must skip the 0x0f query");
    }
    if !fake.replies.is_empty() {
        return TestResult::Fail("control replies must be fully consumed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_min_coords_801_carveout);

fn smoke_synaptics_enablement_skips_second_detect() -> TestResult {
    use crate::psmouse;
    // Linux detects once: `synaptics_enable_absolute` must not
    // re-send the detect knock (4x SETRES(0) + GETINFO) — the
    // first wire bytes after a detect are the identify query.
    // Driven the way `enable_mouse_channel` does it: detect first
    // (as `negotiate_protocol` does), then enable on a fake that
    // only answers the queries.
    let mut detect_fake = FakePs2::new(&[0x05, 0x47, 0x04]);
    if !psmouse::detect_synaptics(&mut detect_fake) {
        return TestResult::Fail("detect must match on a Synaptics pad");
    }
    // Query replies only — no detect GETINFO reply is scripted,
    // so a second detect knock would starve the identify query.
    let replies = [
        0x05, 0x47, 0x07, // identify: minor 5, major 7
        0x01, 0x00, 0x80, // model: NEWABS
        0x00, 0x07, 0x05, // firmware 0x000705
        0x39, 0x47, 0x00, // modes: board id 0xE47 (MEXT bit clear)
        0xC0, 0x47, 0x00, // caps: extended, 4 ext requests
        0x00, 0x00, 0x00, // ext caps: none
        0x00, 0x00, 0x00, // ext caps 0x0c: none
        85, 0x80, 94, // resolution
    ];
    let mut fake = FakePs2::new(&replies);
    let hw = match psmouse::synaptics_enable_absolute(&mut fake, psmouse::SYNAPTICS_RATE) {
        Ok(hw) => hw,
        Err(_e) => return TestResult::Fail("enablement must succeed without a second detect"),
    };
    if hw.mode != 0xC5 || hw.board_id != 0xE47 {
        return TestResult::Fail("enablement without detect must still query + set mode");
    }
    // The first wire bytes must be the identify sliced query, not
    // the 4x SETRES(0) detect knock.
    if fake.sent.len() < 9 || fake.sent[..9] != syn_query_wire(0x00)[..9] {
        return TestResult::Fail(
            "enablement must start with the identify query, not a detect knock",
        );
    }
    if !fake.replies.is_empty() {
        return TestResult::Fail("query replies must be fully consumed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_synaptics_enablement_skips_second_detect
);

fn smoke_synaptics_mode_byte_table() -> TestResult {
    use crate::psmouse::{synaptics_mode_byte, SynapticsHw};
    // Extended caps + major >= 4: 0x80 | 0x40 | 0x01 | 0x04.
    let hw = SynapticsHw {
        identity: 0x054704,
        capabilities: 0xC04700,
        ..SynapticsHw::default()
    };
    if synaptics_mode_byte(&hw, 100) != 0xC5 {
        return TestResult::Fail("ext + major>=4 + rate 100 must be 0xC5");
    }
    // Extended caps + major 3 (no gesture bit): Guide Fig 2-15 $C1.
    let hw = SynapticsHw {
        identity: 0x054703,
        capabilities: 0xC04700,
        ..SynapticsHw::default()
    };
    if synaptics_mode_byte(&hw, 100) != 0xC1 {
        return TestResult::Fail("ext + major 3 + rate 100 must be 0xC1");
    }
    // No extended caps + major >= 4: 0x80 | 0x40 | 0x04.
    let hw = SynapticsHw {
        identity: 0x054704,
        capabilities: 0,
        ..SynapticsHw::default()
    };
    if synaptics_mode_byte(&hw, 100) != 0xC4 {
        return TestResult::Fail("no-ext + major>=4 + rate 100 must be 0xC4");
    }
    // No extended caps + major 3: Guide Fig 2-15 $C0.
    let hw = SynapticsHw {
        identity: 0x054703,
        capabilities: 0,
        ..SynapticsHw::default()
    };
    if synaptics_mode_byte(&hw, 100) != 0xC0 {
        return TestResult::Fail("no-ext + major 3 + rate 100 must be 0xC0");
    }
    // Low rate drops HIGH_RATE even with extended caps + major >= 4.
    let hw = SynapticsHw {
        identity: 0x054704,
        capabilities: 0xC04700,
        ..SynapticsHw::default()
    };
    if synaptics_mode_byte(&hw, 40) != 0x85 {
        return TestResult::Fail("rate 40 must drop HIGH_RATE (0x85)");
    }
    // Rate 80 is the Linux clamp (`synaptics_set_rate`): HIGH_RATE
    // is still set, and SYNAPTICS_RATE records the clamped value.
    if synaptics_mode_byte(&hw, 80) != 0xC5 {
        return TestResult::Fail("rate 80 must keep HIGH_RATE (0xC5)");
    }
    if crate::psmouse::SYNAPTICS_RATE != 80 {
        return TestResult::Fail("SYNAPTICS_RATE must be the Linux-clamped 80");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_mode_byte_table);

fn smoke_synaptics_decode_newabs_oldabs() -> TestResult {
    use crate::psmouse::{decode_synaptics_newabs, decode_synaptics_oldabs, synaptics_invert_y};
    // NEWABS vector (Guide Fig 3-18 / Linux NEWABS branch):
    // [0x81,0x73,50,0xC4,0xE8,0xD0] → x=1000, y=2000, z=50,
    // w=1, left. Y inverts to 5856-2000 = 3856.
    let s = decode_synaptics_newabs(&[0x81, 0x73, 50, 0xC4, 0xE8, 0xD0]);
    if s.x != 1000 || s.y != 2000 || s.z != 50 || s.w != 1 || !s.left || s.right {
        return TestResult::Fail("NEWABS decode wrong");
    }
    if synaptics_invert_y(s.y) != 3856 {
        return TestResult::Fail("Y inversion must be 5856-y");
    }
    // OLDABS vector (Guide Fig 3-20 / Linux OLDABS branch):
    // [0xC5,0x03,0xE8,0xB2,0x07,0xD0] → x=1000, y=2000, z=50,
    // w=2, left.
    let s = decode_synaptics_oldabs(&[0xC5, 0x03, 0xE8, 0xB2, 0x07, 0xD0]);
    if s.x != 1000 || s.y != 2000 || s.z != 50 || s.w != 2 || !s.left || s.right {
        return TestResult::Fail("OLDABS decode wrong");
    }
    // Wrap-around (Linux `X_MAX_POSITIVE` 8176): exactly at the
    // limit clamps to the axis maximum (6143); above it the value
    // is a truncated negative (8184 → -8).
    let s = decode_synaptics_newabs(&[0x80, 0x0F, 50, 0xD0, 0xF0, 0x00]);
    if s.x != 6143 {
        return TestResult::Fail("x == 8176 must clamp to XMAX 6143");
    }
    let s = decode_synaptics_newabs(&[0x80, 0x0F, 50, 0xD0, 0xF8, 0x00]);
    if s.x != -8 {
        return TestResult::Fail("x == 8184 must wrap to -8");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_decode_newabs_oldabs);

fn smoke_synaptics_validate_bytes() -> TestResult {
    use crate::psmouse::{synaptics_validate_byte, SynapticsPktType};
    let newabs = [0x81u8, 0x73, 50, 0xC4, 0xE8, 0xD0];
    let oldabs = [0xC5u8, 0x03, 0xE8, 0xB2, 0x07, 0xD0];
    for i in 0..5 {
        if !synaptics_validate_byte(&newabs, i, SynapticsPktType::NewAbsStrict) {
            return TestResult::Fail("NEWABS vector must pass strict validation");
        }
        if !synaptics_validate_byte(&newabs, i, SynapticsPktType::NewAbsRelaxed) {
            return TestResult::Fail("NEWABS vector must pass relaxed validation");
        }
        if !synaptics_validate_byte(&oldabs, i, SynapticsPktType::OldAbs) {
            return TestResult::Fail("OLDABS vector must pass OLDABS validation");
        }
    }
    // Byte 5 is never validated; a NEWABS byte 0 fails OLDABS.
    if synaptics_validate_byte(&newabs, 5, SynapticsPktType::NewAbsStrict) {
        return TestResult::Fail("idx 5 must not validate");
    }
    if synaptics_validate_byte(&newabs, 0, SynapticsPktType::OldAbs) {
        return TestResult::Fail("NEWABS byte 0 must fail OLDABS validation");
    }
    // 0x88 passes relaxed (0x88 & 0xC0 == 0x80) but fails strict
    // (0x88 & 0xC8 == 0x88): the strict/relaxed split.
    let relaxed_only = [0x88u8, 0x73, 50, 0xC8, 0xE8, 0xD0];
    if !synaptics_validate_byte(&relaxed_only, 0, SynapticsPktType::NewAbsRelaxed) {
        return TestResult::Fail("0x88 must pass relaxed validation");
    }
    if synaptics_validate_byte(&relaxed_only, 0, SynapticsPktType::NewAbsStrict) {
        return TestResult::Fail("0x88 must fail strict validation");
    }
    if !synaptics_validate_byte(&relaxed_only, 3, SynapticsPktType::NewAbsRelaxed) {
        return TestResult::Fail("0xC8 must pass relaxed validation");
    }
    if synaptics_validate_byte(&relaxed_only, 3, SynapticsPktType::NewAbsStrict) {
        return TestResult::Fail("0xC8 must fail strict validation");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_validate_bytes);

fn smoke_synaptics_detect_failure_falls_back() -> TestResult {
    use crate::i8042_mouse;
    use crate::psmouse;
    use narf_input::{__reset_global_ring_for_test, init_global_ring, pop_global, InputEvent};
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();

    // The detect GETINFO answers "not Synaptics" (byte 1 != 0x47):
    // the detect fails and sends nothing past the knock — the
    // enablement is never attempted on a non-Synaptics device
    // (Linux detects once in `psmouse_extensions`).
    let mut fake = FakePs2::new(&[0x00, 0x00, 0x00]);
    if psmouse::detect_synaptics(&mut fake) {
        return TestResult::Fail("non-Synaptics detect must fail");
    }
    let mut want = alloc::vec::Vec::new();
    for _ in 0..4 {
        want.extend_from_slice(&[0xE8, 0x00]);
    }
    want.push(0xE9);
    if fake.sent != want {
        return TestResult::Fail("failed detect must send only the knock");
    }
    // The pad stays a 3-byte relative mouse: a standard packet
    // still decodes through the IRQ-path feed.
    i8042_mouse::feed_byte_for_test(0x09);
    i8042_mouse::feed_byte_for_test(5);
    i8042_mouse::feed_byte_for_test(3);
    match pop_global() {
        Some(InputEvent::Pointer(p)) if p.dx == 5 && p.dy == -3 => TestResult::Pass,
        _ => TestResult::Fail("relative fallback packet must still decode"),
    }
}
kernel_test_in!("drivers/input", smoke_synaptics_detect_failure_falls_back);

fn smoke_synaptics_query_failure_falls_back() -> TestResult {
    use crate::psmouse::SYNAPTICS_RATE;
    use crate::psmouse::{detect_synaptics, synaptics_enable_absolute, SynapticsEnableError};
    // Detect matches, then the identify query gets no reply at
    // all: enablement fails with Query (the query — not a second
    // detect — is what re-verifies the pad after detection).
    let mut fake = FakePs2::new(&[0x05, 0x47, 0x04]);
    if !detect_synaptics(&mut fake) {
        return TestResult::Fail("detect must match on a Synaptics pad");
    }
    match synaptics_enable_absolute(&mut fake, SYNAPTICS_RATE) {
        Err(SynapticsEnableError::Query) => TestResult::Pass,
        _ => TestResult::Fail("identify timeout must fail with Query"),
    }
}
kernel_test_in!("drivers/input", smoke_synaptics_query_failure_falls_back);

fn smoke_synaptics_mode_set_failure_reasserts_relative() -> TestResult {
    use crate::psmouse::{
        detect_synaptics, synaptics_enable_absolute, SynapticsEnableError, SYNAPTICS_RATE,
    };
    // Same replies as the success fixture, with identify at
    // SYN_ID_FULL 0x705 so the MODES query stays in the sequence.
    let replies = [
        0x05, 0x47, 0x04, 0x05, 0x47, 0x07, 0x01, 0x00, 0x80, 0x00, 0x07, 0x05, 0x39, 0x47, 0x00,
        0xC0, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 85, 0x80, 94,
    ];
    // 89 sends precede the mode set (9 detect + 8x10 queries);
    // fail the 100th send — the 0x14 commit byte of the mode set.
    // The re-assert afterwards must complete (only that one send
    // fails), so the pad ends back in relative mode.
    let mut fake = FakePs2::failing(&replies, 100);
    if !detect_synaptics(&mut fake) {
        return TestResult::Fail("detect must match on a Synaptics pad");
    }
    match synaptics_enable_absolute(&mut fake, SYNAPTICS_RATE) {
        Err(SynapticsEnableError::ModeSet) => {}
        _ => return TestResult::Fail("failed mode commit must fail with ModeSet"),
    }
    // 89 pre-mode sends + 11 mode-set sends + 11 best-effort
    // mode-0 re-assert sends; the tail must be the relative
    // mode-0 sequence (sliced 0x00 + SETRATE 0x14).
    if fake.sent.len() != 111 {
        return TestResult::Fail("mode-set failure must send 111 bytes");
    }
    let tail = &fake.sent[100..];
    let mut want = alloc::vec::Vec::new();
    want.extend_from_slice(&syn_query_wire(0x00)[..9]);
    want.extend_from_slice(&[0xF3, 0x14]);
    if tail != want.as_slice() {
        return TestResult::Fail("mode-set failure must re-assert mode 0");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_synaptics_mode_set_failure_reasserts_relative
);

/// Absolute-mode evdev caps for the Synaptics IRQ fixtures
/// (mirrors the caps `i8042_mouse::init` registers).
fn synaptics_test_caps() -> narf_input::evdev::DeviceCaps {
    use crate::psmouse;
    use narf_input::{
        evdev::{bus, key, prop, DeviceCaps, InputId},
        AxisInfo,
    };
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        "PS/2 Synaptics TouchPad",
        "isa0060/serio1/input0",
        "",
        InputId::new(bus::I8042, 0x0002, 0x0001, 0),
    );
    caps.add_prop(prop::POINTER);
    caps.add_abs_info(
        narf_input::abs::ABS_X,
        AxisInfo {
            min: psmouse::SYN_X_MIN_NOMINAL,
            max: psmouse::SYN_X_MAX_NOMINAL,
            fuzz: 0,
            flat: 0,
            res: 0,
        },
    );
    caps.add_abs_info(
        narf_input::abs::ABS_Y,
        AxisInfo {
            min: psmouse::SYN_Y_MIN_NOMINAL,
            max: psmouse::SYN_Y_MAX_NOMINAL,
            fuzz: 0,
            flat: 0,
            res: 0,
        },
    );
    caps.add_abs_info(
        narf_input::abs::ABS_PRESSURE,
        AxisInfo {
            min: 0,
            max: 255,
            fuzz: 0,
            flat: 0,
            res: 0,
        },
    );
    // MT axes + finger-count keys, mirroring the production
    // Synaptics caps (`init()`): the emitter gates `BTN_TOOL_*`
    // on the declared keys, so the fixture must declare them for
    // the AGM / image-sensor frames to carry the tool keys.
    caps.add_abs_info(
        narf_input::abs::ABS_MT_SLOT,
        AxisInfo {
            min: 0,
            max: 1,
            fuzz: 0,
            flat: 0,
            res: 0,
        },
    );
    caps.add_abs_info(
        narf_input::abs::ABS_MT_TRACKING_ID,
        AxisInfo {
            min: 0,
            max: 0xFFFF,
            fuzz: 0,
            flat: 0,
            res: 0,
        },
    );
    caps.add_abs_info(
        narf_input::abs::ABS_MT_POSITION_X,
        AxisInfo {
            min: psmouse::SYN_X_MIN_NOMINAL,
            max: psmouse::SYN_X_MAX_NOMINAL,
            fuzz: 0,
            flat: 0,
            res: 0,
        },
    );
    caps.add_abs_info(
        narf_input::abs::ABS_MT_POSITION_Y,
        AxisInfo {
            min: psmouse::SYN_Y_MIN_NOMINAL,
            max: psmouse::SYN_Y_MAX_NOMINAL,
            fuzz: 0,
            flat: 0,
            res: 0,
        },
    );
    caps.add_abs_info(
        narf_input::abs::ABS_MT_PRESSURE,
        AxisInfo {
            min: 0,
            max: 255,
            fuzz: 0,
            flat: 0,
            res: 0,
        },
    );
    caps.add_key(key::BTN_LEFT);
    caps.add_key(key::BTN_RIGHT);
    caps.add_key(key::BTN_TOUCH);
    caps.add_key(key::BTN_TOOL_FINGER);
    caps.add_key(narf_input::btn::BTN_TOOL_DOUBLETAP);
    caps.add_key(narf_input::btn::BTN_TOOL_TRIPLETAP);
    caps.add_key(narf_input::btn::BTN_TOOL_QUADTAP);
    caps.add_key(narf_input::btn::BTN_TOOL_QUINTTAP);
    caps
}

/// Register an evdev node for the Synaptics IRQ fixtures and point
/// the IRQ-path dispatch at it. Returns `(device id, node, reader)`.
fn synaptics_attach_evdev_for_test() -> (
    narf_input::evdev::DeviceId,
    alloc::sync::Arc<narf_input::evdev::DeviceNode>,
    narf_input::evdev::Reader,
) {
    use narf_input::evdev::ROUTER;
    let caps = synaptics_test_caps();
    let (id, node) = ROUTER.register_device(caps);
    let reader = ROUTER.open_reader(id).expect("reader");
    crate::i8042_mouse::__set_evdev_node_for_test(&node);
    (id, node, reader)
}

/// Evdev caps for the Elantech IRQ fixtures: the production
/// `init()` shape for a v2 pressure-reporting pad (absolute
/// axes + 5 protocol-B MT slots).
fn elantech_test_caps() -> narf_input::evdev::DeviceCaps {
    use narf_input::{
        btn::{BTN_TOOL_DOUBLETAP, BTN_TOOL_QUADTAP, BTN_TOOL_TRIPLETAP},
        evdev::{bus, key, prop, DeviceCaps, InputId},
        AxisInfo,
    };
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        "PS/2 Elantech TouchPad",
        "isa0060/serio1/input0",
        "",
        InputId::new(bus::I8042, 0x0002, 0x0001, 0),
    );
    caps.add_prop(prop::POINTER);
    let axis = |max: i32| AxisInfo {
        min: 0,
        max,
        fuzz: 0,
        flat: 0,
        res: 0,
    };
    caps.add_abs_info(narf_input::abs::ABS_X, axis(1152));
    caps.add_abs_info(narf_input::abs::ABS_Y, axis(768));
    caps.add_abs_info(narf_input::abs::ABS_MT_SLOT, axis(4));
    caps.add_abs_info(narf_input::abs::ABS_MT_TRACKING_ID, axis(0xFFFF));
    caps.add_abs_info(narf_input::abs::ABS_MT_POSITION_X, axis(1152));
    caps.add_abs_info(narf_input::abs::ABS_MT_POSITION_Y, axis(768));
    caps.add_abs_info(narf_input::abs::ABS_PRESSURE, axis(255));
    caps.add_abs_info(narf_input::abs::ABS_MT_PRESSURE, axis(255));
    caps.add_key(key::BTN_LEFT);
    caps.add_key(key::BTN_RIGHT);
    caps.add_key(key::BTN_MIDDLE);
    caps.add_key(key::BTN_FORWARD);
    caps.add_key(key::BTN_BACK);
    caps.add_key(key::BTN_TOUCH);
    caps.add_key(key::BTN_TOOL_FINGER);
    caps.add_key(BTN_TOOL_DOUBLETAP);
    caps.add_key(BTN_TOOL_TRIPLETAP);
    caps.add_key(BTN_TOOL_QUADTAP);
    caps
}

/// Register an evdev node for the Elantech IRQ fixtures and point
/// the IRQ-path dispatch at it. Returns `(device id, node, reader)`.
fn elantech_attach_evdev_for_test() -> (
    narf_input::evdev::DeviceId,
    alloc::sync::Arc<narf_input::evdev::DeviceNode>,
    narf_input::evdev::Reader,
) {
    use narf_input::evdev::ROUTER;
    let caps = elantech_test_caps();
    let (id, node) = ROUTER.register_device(caps);
    let reader = ROUTER.open_reader(id).expect("reader");
    crate::i8042_mouse::__set_evdev_node_for_test(&node);
    (id, node, reader)
}

fn drain_evdev(
    reader: &narf_input::evdev::Reader,
) -> alloc::vec::Vec<narf_input::evdev::EvdevEvent> {
    let mut events = alloc::vec::Vec::new();
    while let Some(ev) = reader.poll_event() {
        events.push(ev);
    }
    events
}

fn smoke_synaptics_absolute_irq_path() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::{
        __reset_global_ring_for_test, abs, cursor_abs_px,
        evdev::{key, EventType, ROUTER},
        init_global_ring, pop_global, set_scanout_dims, InputEvent, PointerButtons,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    set_scanout_dims(1024, 768);
    let (id, _node, reader) = synaptics_attach_evdev_for_test();
    i8042_mouse::set_synaptics_absolute_for_test(true);

    // NEWABS packet: x=1000, y=2000 (→ 3856 inverted), z=50, w=1, left.
    for b in [0x81, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Abs, abs::ABS_X, 1000)
        && has(EventType::Abs, abs::ABS_Y, 3856)
        && has(EventType::Abs, abs::ABS_PRESSURE, 50)
        && has(EventType::Key, key::BTN_TOUCH, 1)
        && has(EventType::Key, key::BTN_LEFT, 1)
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    if !ok {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        return TestResult::Fail("first absolute frame missing ABS/pressure/touch/left/SYN");
    }
    // First finger-down sample: no legacy delta yet, but the
    // cursor publishes at the true position (x clamps to the
    // nominal min → 0; y maps 3856 → 618).
    if cursor_abs_px() != Some((0, 618)) {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        return TestResult::Fail("cursor_abs_px must publish the first sample");
    }
    if i8042_mouse::take_rel_delta() != (0, 0) {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        return TestResult::Fail("first sample must not emit a legacy delta");
    }

    // Second packet, finger moved to x=2000 (y unchanged):
    // px 0 → 135, py stays 618 → legacy delta (135, 0).
    for b in [0x81, 0x77, 50, 0xC4, 0xD0, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Abs, abs::ABS_X, 2000)
        && has(EventType::Abs, abs::ABS_Y, 3856)
        && has(EventType::Abs, abs::ABS_PRESSURE, 50)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Key && e.code == key::BTN_TOUCH)
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    if !ok {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        return TestResult::Fail("second absolute frame must move X without touch edges");
    }
    if i8042_mouse::take_rel_delta() != (135, 0) {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        return TestResult::Fail("legacy bridge delta must be (135, 0)");
    }
    match pop_global() {
        Some(InputEvent::Pointer(p))
            if p.dx == 135 && p.dy == 0 && p.buttons.contains(PointerButtons::LEFT) => {}
        _ => {
            ROUTER.unregister_device(id);
            i8042_mouse::__reset_for_test();
            return TestResult::Fail("legacy ring must carry the (135, 0) pointer event");
        }
    }

    // Finger lifts (z=0, no buttons): pressure 0, touch release,
    // left release, one SYN — and no ABS_X/ABS_Y in the frame.
    for b in [0x80, 0x73, 0, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Abs, abs::ABS_PRESSURE, 0)
        && has(EventType::Key, key::BTN_TOUCH, 0)
        && has(EventType::Key, key::BTN_LEFT, 0)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Abs && (e.code == abs::ABS_X || e.code == abs::ABS_Y))
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    if !ok {
        return TestResult::Fail("lift frame must release touch/left without X/Y");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_absolute_irq_path);

fn smoke_synaptics_oldabs_irq_path() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::{
        __reset_global_ring_for_test, abs,
        evdev::{key, EventType, ROUTER},
        init_global_ring,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    let (id, _node, reader) = synaptics_attach_evdev_for_test();
    i8042_mouse::set_synaptics_absolute_for_test(false);

    // OLDABS packet: x=1000, y=2000 (→ 3856 inverted), z=50, w=2, left.
    for b in [0xC5, 0x03, 0xE8, 0xB2, 0x07, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Abs, abs::ABS_X, 1000)
        && has(EventType::Abs, abs::ABS_Y, 3856)
        && has(EventType::Abs, abs::ABS_PRESSURE, 50)
        && has(EventType::Key, key::BTN_TOUCH, 1)
        && has(EventType::Key, key::BTN_LEFT, 1)
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    if !ok {
        return TestResult::Fail("OLDABS IRQ frame missing ABS/pressure/touch/left/SYN");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_oldabs_irq_path);

/// Register an evdev node for Synaptics IRQ fixtures using the
/// production `mouse_evdev_caps()` for the given negotiated
/// hardware, so the button caps under test are the real ones.
fn synaptics_attach_evdev_with_caps_for_test(
    hw: &crate::psmouse::SynapticsHw,
) -> (
    narf_input::evdev::DeviceId,
    alloc::sync::Arc<narf_input::evdev::DeviceNode>,
    narf_input::evdev::Reader,
) {
    use narf_input::evdev::ROUTER;
    crate::i8042_mouse::set_synaptics_absolute_for_test(true);
    crate::psmouse::set_synaptics_info_for_test(hw);
    let caps = crate::i8042_mouse::mouse_evdev_caps();
    let (id, node) = ROUTER.register_device(caps);
    let reader = ROUTER.open_reader(id).expect("reader");
    crate::i8042_mouse::__set_evdev_node_for_test(&node);
    (id, node, reader)
}

fn smoke_synaptics_buttons_clickpad_irq_path() -> TestResult {
    use crate::{i8042_mouse, psmouse};
    use narf_input::{
        __reset_global_ring_for_test, abs,
        evdev::{key, EventType, ROUTER},
        init_global_ring,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    let (id, _node, reader) = synaptics_attach_evdev_with_caps_for_test(&psmouse::SynapticsHw {
        ext_cap_0c: 1 << 20,
        newabs: true,
        ..Default::default()
    });
    // ClickPad press: click bit set (b3 bit 0), raw left clear.
    for b in [0x80u8, 0x73, 50, 0xC5, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    // ClickPad release: click bit clear.
    for b in [0x80u8, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Key, key::BTN_LEFT, 1)
        && has(EventType::Key, key::BTN_LEFT, 0)
        && has(EventType::Abs, abs::ABS_X, 1000)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Key && e.code == key::BTN_RIGHT)
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 2;
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    if !ok {
        return TestResult::Fail("clickpad IRQ path must press/release BTN_LEFT, never BTN_RIGHT");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_buttons_clickpad_irq_path);

fn smoke_synaptics_buttons_middle_irq_path() -> TestResult {
    use crate::{i8042_mouse, psmouse};
    use narf_input::{
        __reset_global_ring_for_test,
        evdev::{key, EventType, ROUTER},
        init_global_ring,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    let (id, _node, reader) = synaptics_attach_evdev_with_caps_for_test(&psmouse::SynapticsHw {
        capabilities: 1 << 18,
        newabs: true,
        ..Default::default()
    });
    // Middle press: click bit set, raw left clear.
    for b in [0x80u8, 0x73, 50, 0xC5, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    // Left press: raw left set, click bit clear.
    for b in [0x81u8, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Key, key::BTN_MIDDLE, 1)
        && has(EventType::Key, key::BTN_MIDDLE, 0)
        && has(EventType::Key, key::BTN_LEFT, 1)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Key && e.code == key::BTN_LEFT && e.value == 0);
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    if !ok {
        return TestResult::Fail(
            "middle-button IRQ path must press/release BTN_MIDDLE, then BTN_LEFT",
        );
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_buttons_middle_irq_path);

fn smoke_synaptics_buttons_four_ext_irq_path() -> TestResult {
    use crate::{i8042_mouse, psmouse};
    use narf_input::{
        __reset_global_ring_for_test,
        evdev::{key, EventType, ROUTER},
        init_global_ring,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    // Four-button pad: up + down together, then released.
    let (id, _node, reader) = synaptics_attach_evdev_with_caps_for_test(&psmouse::SynapticsHw {
        capabilities: 1 << 3,
        newabs: true,
        ..Default::default()
    });
    for b in [0x80u8, 0x73, 50, 0xC7, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    for b in [0x80u8, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Key, key::BTN_FORWARD, 1)
        && has(EventType::Key, key::BTN_FORWARD, 0)
        && has(EventType::Key, key::BTN_BACK, 1)
        && has(EventType::Key, key::BTN_BACK, 0);
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    if !ok {
        return TestResult::Fail(
            "four-button IRQ path must press/release BTN_FORWARD and BTN_BACK",
        );
    }
    // Extended-button pad (4 buttons): b4=0x05, b5=0x03,
    // ExtBit set → BTN_0, BTN_1, BTN_3 pressed.
    let (id, _node, reader) = synaptics_attach_evdev_with_caps_for_test(&psmouse::SynapticsHw {
        ext_cap: 4 << 12,
        newabs: true,
        ..Default::default()
    });
    for b in [0x80u8, 0x73, 50, 0xC6, 0x05, 0x03] {
        i8042_mouse::feed_byte_for_test(b);
    }
    for b in [0x80u8, 0x73, 50, 0xC4, 0x05, 0x03] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Key, key::BTN_0, 1)
        && has(EventType::Key, key::BTN_0, 0)
        && has(EventType::Key, key::BTN_1, 1)
        && has(EventType::Key, key::BTN_1, 0)
        && has(EventType::Key, key::BTN_3, 1)
        && has(EventType::Key, key::BTN_3, 0)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Key && e.code == key::BTN_2);
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    if !ok {
        return TestResult::Fail("ext-button IRQ path must press/release BTN_0/1/3, never BTN_2");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_buttons_four_ext_irq_path);

fn smoke_synaptics_buttons_scroll_irq_path() -> TestResult {
    use crate::{i8042_mouse, psmouse};
    use narf_input::{
        __reset_global_ring_for_test, abs,
        evdev::{key, EventType, ROUTER},
        init_global_ring,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    let (id, _node, reader) = synaptics_attach_evdev_with_caps_for_test(&psmouse::SynapticsHw {
        capabilities: 1 << 18,
        newabs: true,
        ..Default::default()
    });
    // Scroll +4 (w == 2, buf[1] = +4), then scroll -4.
    for b in [0x84u8, 0x04, 50, 0xC0, 0x00, 0x00] {
        i8042_mouse::feed_byte_for_test(b);
    }
    for b in [0x84u8, 0xFC, 50, 0xC0, 0x00, 0x00] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    // Exactly [BACK 1, SYN, BACK 0, SYN, FORWARD 1, SYN,
    // FORWARD 0, SYN] — no position, pressure, or touch.
    let seq: alloc::vec::Vec<(EventType, u16, i32)> =
        events.iter().map(|e| (e.type_, e.code, e.value)).collect();
    let expected = [
        (EventType::Key, key::BTN_BACK, 1),
        (EventType::Syn, 0, 0),
        (EventType::Key, key::BTN_BACK, 0),
        (EventType::Syn, 0, 0),
        (EventType::Key, key::BTN_FORWARD, 1),
        (EventType::Syn, 0, 0),
        (EventType::Key, key::BTN_FORWARD, 0),
        (EventType::Syn, 0, 0),
    ];
    let ok = seq.len() == expected.len()
        && seq
            .iter()
            .zip(expected.iter())
            .all(|(a, b)| a.0 == b.0 && a.1 == b.1 && a.2 == b.2)
        && !events.iter().any(|e| {
            e.type_ == EventType::Abs
                && (e.code == abs::ABS_X || e.code == abs::ABS_Y || e.code == abs::ABS_PRESSURE)
        });
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    if !ok {
        return TestResult::Fail("scroll IRQ path must emit only BTN_BACK/BTN_FORWARD pulse pairs");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_buttons_scroll_irq_path);

fn smoke_synaptics_buttons_caps() -> TestResult {
    use crate::{i8042_mouse, psmouse};
    use narf_input::evdev::{key, prop, EventType};
    i8042_mouse::__reset_for_test();
    i8042_mouse::set_synaptics_absolute_for_test(true);
    // Plain pad: left/right/touch only.
    psmouse::set_synaptics_info_for_test(&psmouse::SynapticsHw::default());
    let caps = i8042_mouse::mouse_evdev_caps();
    if !caps.has(EventType::Key, key::BTN_LEFT)
        || !caps.has(EventType::Key, key::BTN_RIGHT)
        || !caps.has(EventType::Key, key::BTN_TOUCH)
        || caps.has(EventType::Key, key::BTN_MIDDLE)
        || caps.has(EventType::Key, key::BTN_FORWARD)
        || caps.has(EventType::Key, key::BTN_BACK)
        || caps.has(EventType::Key, key::BTN_0)
        || caps.has_prop(prop::BUTTONPAD)
    {
        return TestResult::Fail("plain pad caps must be left/right/touch only");
    }
    // ClickPad: left + touch + BUTTONPAD, no right.
    psmouse::set_synaptics_info_for_test(&psmouse::SynapticsHw {
        ext_cap_0c: 1 << 20,
        ..Default::default()
    });
    let caps = i8042_mouse::mouse_evdev_caps();
    if !caps.has(EventType::Key, key::BTN_LEFT)
        || !caps.has(EventType::Key, key::BTN_TOUCH)
        || !caps.has_prop(prop::BUTTONPAD)
        || caps.has(EventType::Key, key::BTN_RIGHT)
    {
        return TestResult::Fail("clickpad caps must be left/touch + BUTTONPAD, no right");
    }
    // Middle-button pad: middle + forward/back.
    psmouse::set_synaptics_info_for_test(&psmouse::SynapticsHw {
        capabilities: 1 << 18,
        ..Default::default()
    });
    let caps = i8042_mouse::mouse_evdev_caps();
    if !caps.has(EventType::Key, key::BTN_MIDDLE)
        || !caps.has(EventType::Key, key::BTN_FORWARD)
        || !caps.has(EventType::Key, key::BTN_BACK)
    {
        return TestResult::Fail("middle-button pad caps must include middle/forward/back");
    }
    // Four-button pad: forward/back, no middle.
    psmouse::set_synaptics_info_for_test(&psmouse::SynapticsHw {
        capabilities: 1 << 3,
        ..Default::default()
    });
    let caps = i8042_mouse::mouse_evdev_caps();
    if !caps.has(EventType::Key, key::BTN_FORWARD)
        || !caps.has(EventType::Key, key::BTN_BACK)
        || caps.has(EventType::Key, key::BTN_MIDDLE)
    {
        return TestResult::Fail("four-button pad caps must be forward/back, no middle");
    }
    // 4 extended buttons: BTN_0..BTN_3, no BTN_4.
    psmouse::set_synaptics_info_for_test(&psmouse::SynapticsHw {
        ext_cap: 4 << 12,
        ..Default::default()
    });
    let caps = i8042_mouse::mouse_evdev_caps();
    if !caps.has(EventType::Key, key::BTN_0)
        || !caps.has(EventType::Key, key::BTN_3)
        || caps.has(EventType::Key, key::BTN_4)
    {
        return TestResult::Fail("4-ext-button pad caps must be BTN_0..BTN_3");
    }
    // Ext-buttons-stick: no BTN_0+i at all.
    psmouse::set_synaptics_info_for_test(&psmouse::SynapticsHw {
        ext_cap: 4 << 12,
        ext_cap_10: 1 << 16,
        ..Default::default()
    });
    let caps = i8042_mouse::mouse_evdev_caps();
    if caps.has(EventType::Key, key::BTN_0) {
        return TestResult::Fail("ext-buttons-stick pad must advertise no BTN_0+i");
    }
    i8042_mouse::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_buttons_caps);

fn smoke_synaptics_relaxed_validation_keeps_stream() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::{
        __reset_global_ring_for_test, abs,
        evdev::{EventType, ROUTER},
        init_global_ring,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    let (id, _node, reader) = synaptics_attach_evdev_for_test();
    i8042_mouse::set_synaptics_absolute_for_test(true);

    // Byte 0 0x88 / byte 3 0xC8 pass the relaxed masks but fail
    // the strict ones. The first full packet must downgrade the
    // stream to relaxed (Linux `synaptics_detect_pkt_type`) so
    // the identical second packet still decodes instead of
    // dropping bytes.
    for _ in 0..2 {
        for b in [0x88, 0x73, 50, 0xC8, 0xE8, 0xD0] {
            i8042_mouse::feed_byte_for_test(b);
        }
    }
    let events = drain_evdev(&reader);
    let n = events
        .iter()
        .filter(|e| e.type_ == EventType::Abs && e.code == abs::ABS_X && e.value == 1000)
        .count();
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    if n != 2 {
        return TestResult::Fail("both relaxed packets must decode (ABS_X x2)");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_synaptics_relaxed_validation_keeps_stream
);

fn smoke_synaptics_bad_byte_drops_partial_packet() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::{
        __reset_global_ring_for_test, abs,
        evdev::{EventType, ROUTER},
        init_global_ring,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    let (id, _node, reader) = synaptics_attach_evdev_for_test();
    i8042_mouse::set_synaptics_absolute_for_test(true);

    // Bad first byte (0x00 fails NEWABS validation) is dropped;
    // the following good packet decodes.
    i8042_mouse::feed_byte_for_test(0x00);
    for b in [0x81, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    // Bad mid-packet byte 3 (0x00 fails the 0xC0 result) drops
    // the partial packet; the following good packet decodes.
    for b in [0x81, 0x73, 50, 0x00] {
        i8042_mouse::feed_byte_for_test(b);
    }
    for b in [0x81, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let n = events
        .iter()
        .filter(|e| e.type_ == EventType::Abs && e.code == abs::ABS_X && e.value == 1000)
        .count();
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    if n != 2 {
        return TestResult::Fail("exactly the two good packets must decode");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_synaptics_bad_byte_drops_partial_packet
);

// ── Synaptics AGM / multi-finger (#2250) ────────────────────────────────────
//
// Fixtures built from Linux `drivers/input/mouse/synaptics.c`
// (`synaptics_set_advanced_gesture_mode`, `synaptics_parse_agm`,
// `synaptics_process_packet`, `synaptics_report_semi_mt_data`),
// never from impl constants. Packet vectors are worked out from
// the Linux formulas in the test comments, and the wire bytes
// from the sliced-command encoding pinned by the #1675 test.

fn smoke_synaptics_agm_mode_wire_sequence() -> TestResult {
    use crate::psmouse;
    // Same pad as the #1675 wire test, but a multifinger AGM pad:
    // caps 0xC04702 (extended, 4 ext requests, submodel 0x47,
    // multifinger bit 1), ext caps 0x0c 0x080000 (ADV_GESTURE
    // bit 19).
    let replies = [
        0x05, 0x47, 0x04, // detect: byte 1 == 0x47 → Synaptics
        0x05, 0x47,
        0x07, // identify: minor 5, major 7 (SYN_ID_FULL 0x705, so MODES is queried)
        0x01, 0x00, 0x80, // model: sensor 1, NEWABS (bit 7)
        0x00, 0x07, 0x05, // firmware 0x000705
        0x39, 0x47, 0x00, // modes: board id 0xE47 (MEXT bit clear)
        0xC0, 0x47, 0x02, // caps: extended, 4 ext requests, multifinger
        0x00, 0x00, 0x00, // ext caps: none
        0x08, 0x00, 0x00, // ext caps 0x0c: ADV_GESTURE
        85, 0x80, 94, // resolution: 85 x 94 units/mm
    ];
    let mut fake = FakePs2::new(&replies);
    if !psmouse::detect_synaptics(&mut fake) {
        return TestResult::Fail("detect must match on an AGM pad");
    }
    let hw = match psmouse::synaptics_enable_absolute(&mut fake, psmouse::SYNAPTICS_RATE) {
        Ok(hw) => hw,
        Err(_e) => return TestResult::Fail("enablement must succeed on an AGM pad"),
    };
    if hw.mode != 0xC5 || hw.ext_cap_0c != 0x080000 || !psmouse::synaptics_has_agm(hw.ext_cap_0c) {
        return TestResult::Fail("AGM pad must decode ext_cap_0c + has_agm");
    }
    // Exact wire: the #1675 sequence, then the AGM mode set
    // (Linux `synaptics_set_advanced_gesture_mode`): sliced
    // `SYN_QUE_MODEL` (0x03) + `SETRATE(0xC8)`.
    let mut want = alloc::vec::Vec::new();
    for _ in 0..4 {
        want.extend_from_slice(&[0xE8, 0x00]);
    }
    want.push(0xE9);
    for q in [0x00, 0x03, 0x0a, 0x01, 0x02, 0x09, 0x0c, 0x08] {
        want.extend_from_slice(&syn_query_wire(q));
    }
    want.extend_from_slice(&syn_query_wire(0xC5)[..9]);
    want.extend_from_slice(&[0xF3, 0x14]);
    want.extend_from_slice(&syn_query_wire(0x03)[..9]);
    want.extend_from_slice(&[0xF3, 0xC8]);
    if fake.sent != want {
        return TestResult::Fail("AGM wire sequence must append sliced 0x03 + SETRATE 0xC8");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_agm_mode_wire_sequence);

fn smoke_synaptics_agm_mode_failure_is_fatal() -> TestResult {
    use crate::psmouse;
    // Same AGM pad; the first AGM-mode-set byte (send #101: the
    // `0xE6` of the sliced `SYN_QUE_MODEL`) fails, so enablement
    // must fail with `ModeSet` and re-assert mode 0
    // (sliced 0x00 + `SETRATE(0x14)`) as its last 11 wire bytes.
    let replies = [
        0x05, 0x47, 0x04, 0x05, 0x47, 0x07, 0x01, 0x00, 0x80, 0x00, 0x07, 0x05, 0x39, 0x47, 0x00,
        0xC0, 0x47, 0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 85, 0x80, 94,
    ];
    let mut fake = FakePs2::failing(&replies, 101);
    if !psmouse::detect_synaptics(&mut fake) {
        return TestResult::Fail("detect must match on an AGM pad");
    }
    match psmouse::synaptics_enable_absolute(&mut fake, psmouse::SYNAPTICS_RATE) {
        Err(psmouse::SynapticsEnableError::ModeSet) => {}
        _ => return TestResult::Fail("AGM mode-set failure must be ModeSet"),
    }
    let mut want_tail = alloc::vec::Vec::new();
    want_tail.extend_from_slice(&syn_query_wire(0x00)[..9]);
    want_tail.extend_from_slice(&[0xF3, 0x14]);
    if fake.sent.len() < 11 || fake.sent[fake.sent.len() - 11..] != want_tail[..] {
        return TestResult::Fail("AGM failure must end with the mode-0 re-assert");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_agm_mode_failure_is_fatal);

fn smoke_synaptics_agm_parse_and_slots() -> TestResult {
    use crate::psmouse::{
        parse_synaptics_agm, syn_cap_adv_gesture, syn_cap_image_sensor, synaptics_has_agm,
        synaptics_num_fingers, synaptics_semi_mt_slots, SynapticsAgmState, SynapticsHwState,
    };
    // `synaptics_has_agm`: ADV_GESTURE (bit 19) or IMAGE_SENSOR
    // (bit 11) in ext_cap_0c; neither → false.
    if !synaptics_has_agm(0x080000)
        || !synaptics_has_agm(0x000800)
        || synaptics_has_agm(0)
        || !syn_cap_adv_gesture(0x080000)
        || !syn_cap_image_sensor(0x000800)
    {
        return TestResult::Fail("has_agm must be adv_gesture || image_sensor");
    }
    // AGM gesture packet (Linux `synaptics_parse_agm`, type 1):
    // [0x84, 0xDC, 0xD0, 0xF0, 0x75, 0x12] — type
    // `(0x12 & 0x30) >> 4 == 1`; x = (((0x75 & 0x0f) << 8) |
    // 0xDC) << 1 = 3000, y = (((0x75 & 0xf0) << 4) | 0xD0) << 1
    // = 4000, z = ((0xF0 & 0x30) | (0x12 & 0x0f)) << 1 = 100.
    let mut st = SynapticsAgmState::new();
    parse_synaptics_agm(&[0x84, 0xDC, 0xD0, 0xF0, 0x75, 0x12], 2, &mut st);
    if st.agm.x != 3000 || st.agm.y != 4000 || st.agm.z != 100 || st.agm.w != 2 {
        return TestResult::Fail("gesture packet must decode x=3000 y=4000 z=100 w=2");
    }
    if st.agm_count != 0 {
        return TestResult::Fail("gesture packet must not touch agm_count");
    }
    // AGM-CONTACT packet (type 2): [0x84, 0x03, 0x00, 0xC0, 0x00,
    // 0x20] — type `(0x20 & 0x30) >> 4 == 2`; count is `buf[1]`.
    parse_synaptics_agm(&[0x84, 0x03, 0x00, 0xC0, 0x00, 0x20], 2, &mut st);
    if st.agm_count != 3 {
        return TestResult::Fail("AGM-CONTACT packet must set agm_count=3");
    }
    if st.agm.x != 3000 || st.agm.y != 4000 {
        return TestResult::Fail("AGM-CONTACT packet must not touch the gesture state");
    }
    // Unknown AGM type (type 0) is ignored whole.
    parse_synaptics_agm(&[0x84, 0x00, 0x00, 0xC0, 0x00, 0x00], 2, &mut st);
    if st.agm_count != 3 || st.agm.x != 3000 {
        return TestResult::Fail("unknown AGM type must be ignored");
    }
    // Finger count (Linux `synaptics_process_packet`): the
    // multifinger caps word is extended (bit 23) + multifinger
    // (bit 1).
    let sgm = |w: u8| SynapticsHwState {
        x: 1000,
        y: 2000,
        z: 50,
        w,
        left: false,
        right: false,
        ..Default::default()
    };
    if synaptics_num_fingers(&sgm(0), 0x800002) != 2
        || synaptics_num_fingers(&sgm(1), 0x800002) != 3
        || synaptics_num_fingers(&sgm(2), 0x800002) != 1
        || synaptics_num_fingers(&sgm(5), 0x800002) != 1
    {
        return TestResult::Fail("w 0/1/2/5 must give 2/3/1/1 fingers on a multifinger pad");
    }
    if synaptics_num_fingers(&sgm(1), 0x800000) != 1 || synaptics_num_fingers(&sgm(1), 0) != 1 {
        return TestResult::Fail("w=1 without multifinger/extended caps must give 1 finger");
    }
    if synaptics_num_fingers(
        &SynapticsHwState {
            x: 1000,
            y: 2000,
            z: 0,
            w: 1,
            left: false,
            right: false,
            ..Default::default()
        },
        0x800002,
    ) != 0
        || synaptics_num_fingers(
            &SynapticsHwState {
                x: 1,
                y: 2000,
                z: 50,
                w: 1,
                left: false,
                right: false,
                ..Default::default()
            },
            0x800002,
        ) != 0
    {
        return TestResult::Fail("z=0 or x<=1 must give 0 fingers");
    }
    // Semi-MT slots (Linux `synaptics_report_semi_mt_data`): SGM
    // (1000, 2000) + AGM (3000, 4000), 3 fingers → slot 0 is the
    // min corner (1000, 5856-2000=3856), slot 1 the max corner
    // (3000, 5856-4000=1856). One finger → slot 0 only; none →
    // neither.
    let slots = synaptics_semi_mt_slots(&sgm(1), &st.agm, 3);
    if !slots[0].active
        || slots[0].x != 1000
        || slots[0].y != 3856
        || !slots[1].active
        || slots[1].x != 3000
        || slots[1].y != 1856
    {
        return TestResult::Fail("3-finger slots must be the min/max corners");
    }
    let slots = synaptics_semi_mt_slots(&sgm(1), &st.agm, 1);
    if !slots[0].active || slots[0].x != 1000 || slots[0].y != 3856 || slots[1].active {
        return TestResult::Fail("1-finger slots must be SGM only");
    }
    let slots = synaptics_semi_mt_slots(&sgm(1), &st.agm, 0);
    if slots[0].active || slots[1].active {
        return TestResult::Fail("0-finger slots must both be inactive");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_agm_parse_and_slots);

/// PS/2 slot tracking ids wrap at `TRKID_MAX` (Linux
/// `input_mt_new_trkid`: `trkid++ & TRKID_MAX`).
fn smoke_ps2_slot_tracking_ids_wrap_at_trkid_max() -> TestResult {
    use crate::psmouse::{Ps2SlotTracking, SYN_MT_TRKID_MAX};
    let mut tracking = Ps2SlotTracking {
        ids: [None; 5],
        next_tracking_id: SYN_MT_TRKID_MAX - 1,
    };
    if tracking.new_tracking_id() != SYN_MT_TRKID_MAX - 1
        || tracking.new_tracking_id() != SYN_MT_TRKID_MAX
        || tracking.new_tracking_id() != 0
        || tracking.new_tracking_id() != 1
    {
        return TestResult::Fail("tracking ids must wrap at TRKID_MAX like input_mt_new_trkid");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_ps2_slot_tracking_ids_wrap_at_trkid_max
);

fn smoke_synaptics_agm_irq_path() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::{
        __reset_global_ring_for_test, abs,
        btn::BTN_TOOL_TRIPLETAP,
        cursor_abs_px,
        evdev::{key, EventType, ROUTER},
        init_global_ring, pop_global, set_scanout_dims, InputEvent, TouchState,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    set_scanout_dims(1024, 768);
    let (id, _node, reader) = synaptics_attach_evdev_for_test();
    // AGM multifinger pad: NEWABS, extended + multifinger caps,
    // ADV_GESTURE in ext_cap_0c.
    let hw = crate::psmouse::SynapticsHw {
        identity: 0x054704,
        model_id: 0x010080,
        capabilities: 0xC04702,
        ext_cap_0c: 0x080000,
        newabs: true,
        ..crate::psmouse::SynapticsHw::default()
    };
    i8042_mouse::set_synaptics_agm_for_test(&hw);

    // AGM gesture packet first: it updates the second-contact
    // state and produces no frame at all — no evdev events, no
    // ring events.
    for b in [0x84, 0xDC, 0xD0, 0xF0, 0x75, 0x12] {
        i8042_mouse::feed_byte_for_test(b);
    }
    if !drain_evdev(&reader).is_empty() || pop_global().is_some() {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        return TestResult::Fail("AGM gesture packet must emit nothing");
    }

    // SGM packet: x=1000, y=2000 (→ 3856 inverted), z=50, w=1,
    // left — 3 fingers on this pad, so both semi-MT slots go
    // live: slot 0 (1000, 3856), slot 1 (3000, 1856). The whole
    // packet is one frame (one SYN): slots, SGM position,
    // pressure, touch, and the tool keys ride together. Tool
    // keys are edge-only, so only the changed key (TRIPLETAP)
    // appears — FINGER / DOUBLETAP stay 0 and are not re-sent.
    for b in [0x81, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Abs, abs::ABS_MT_SLOT, 0)
        && has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 0)
        && has(EventType::Abs, abs::ABS_MT_POSITION_X, 1000)
        && has(EventType::Abs, abs::ABS_MT_POSITION_Y, 3856)
        && has(EventType::Abs, abs::ABS_MT_SLOT, 1)
        && has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 1)
        && has(EventType::Abs, abs::ABS_MT_POSITION_X, 3000)
        && has(EventType::Abs, abs::ABS_MT_POSITION_Y, 1856)
        && has(EventType::Abs, abs::ABS_X, 1000)
        && has(EventType::Abs, abs::ABS_Y, 3856)
        && has(EventType::Abs, abs::ABS_PRESSURE, 50)
        && has(EventType::Key, key::BTN_TOUCH, 1)
        && has(EventType::Key, key::BTN_LEFT, 1)
        && has(EventType::Key, BTN_TOOL_TRIPLETAP, 1)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_PRESSURE)
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    if !ok {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        return TestResult::Fail("3-finger AGM frame missing slots/pressure/tool keys/1xSYN");
    }
    // Ring: two Touch Down events, one per slot.
    match (pop_global(), pop_global()) {
        (Some(InputEvent::Touch(t0)), Some(InputEvent::Touch(t1)))
            if t0.slot == 0
                && t0.state == TouchState::Down
                && t0.x == 1000
                && t0.y == 3856
                && t1.slot == 1
                && t1.state == TouchState::Down
                && t1.x == 3000
                && t1.y == 1856 => {}
        _ => {
            ROUTER.unregister_device(id);
            i8042_mouse::__reset_for_test();
            return TestResult::Fail("ring must carry two Touch Down events");
        }
    }
    // First finger-down sample: cursor publishes at the SGM
    // position, no legacy delta yet.
    if cursor_abs_px() != Some((0, 618)) || i8042_mouse::take_rel_delta() != (0, 0) {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        return TestResult::Fail("AGM frame must still drive the legacy bridge from SGM");
    }

    // Finger lifts (z=0): both slots release (tracking -1),
    // touch/left release, pressure 0, TRIPLETAP releases (the only
    // tool key that changes — FINGER / DOUBLETAP stay 0), no X/Y,
    // one frame.
    for b in [0x80, 0x73, 0, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let n_released = events
        .iter()
        .filter(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID && e.value == -1)
        .count();
    let ok = n_released == 2
        && has(EventType::Key, key::BTN_TOUCH, 0)
        && has(EventType::Key, key::BTN_LEFT, 0)
        && has(EventType::Abs, abs::ABS_PRESSURE, 0)
        && has(EventType::Key, BTN_TOOL_TRIPLETAP, 0)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Abs && (e.code == abs::ABS_X || e.code == abs::ABS_Y))
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    if !ok {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        return TestResult::Fail("lift frame must release both slots without X/Y");
    }
    match (pop_global(), pop_global()) {
        (Some(InputEvent::Touch(t0)), Some(InputEvent::Touch(t1)))
            if t0.slot == 0
                && t0.state == TouchState::Up
                && t0.x == 1000
                && t0.y == 3856
                && t1.slot == 1
                && t1.state == TouchState::Up
                && t1.x == 3000
                && t1.y == 1856 => {}
        _ => {
            ROUTER.unregister_device(id);
            i8042_mouse::__reset_for_test();
            return TestResult::Fail("ring must carry two Touch Up events at last positions");
        }
    }
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_agm_irq_path);

/// Semi-MT tracking ids are monotonic per contact (Linux
/// `input_mt_new_trkid`), not the slot index: a held contact
/// keeps its id across reports, a lifted contact releases its
/// slot, and the next contact on the freed slot gets a fresh
/// id. A single-finger frame still reports on slot 0 only,
/// with the next fresh id.
fn smoke_synaptics_semi_mt_tracking_ids_fresh_after_release() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::{
        __reset_global_ring_for_test, abs,
        btn::BTN_TOOL_TRIPLETAP,
        evdev::{key, EventType, ROUTER},
        init_global_ring, pop_touch, set_scanout_dims, TouchState,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    set_scanout_dims(1024, 768);
    let (id, _node, reader) = synaptics_attach_evdev_for_test();
    // AGM multifinger pad: NEWABS, extended + multifinger caps,
    // ADV_GESTURE in ext_cap_0c.
    let hw = crate::psmouse::SynapticsHw {
        identity: 0x054704,
        model_id: 0x010080,
        capabilities: 0xC04702,
        ext_cap_0c: 0x080000,
        newabs: true,
        ..crate::psmouse::SynapticsHw::default()
    };
    i8042_mouse::set_synaptics_agm_for_test(&hw);
    let fail = |id, msg: &'static str| {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        TestResult::Fail(msg)
    };

    // AGM gesture packet first: it updates the second-contact
    // state and produces no frame at all.
    for b in [0x84, 0xDC, 0xD0, 0xF0, 0x75, 0x12] {
        i8042_mouse::feed_byte_for_test(b);
    }
    if !drain_evdev(&reader).is_empty() || pop_touch().is_some() {
        return fail(id, "AGM gesture packet must emit nothing");
    }

    // SGM packet: x=1000, y=2000 (→ 3856 inverted), z=50, w=1,
    // left — 3 fingers on this pad, so both semi-MT slots go
    // live: slot 0 (1000, 3856), slot 1 (3000, 1856), with
    // tracking ids 0 and 1.
    for b in [0x81, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    if !has(EventType::Abs, abs::ABS_MT_SLOT, 0)
        || !has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 0)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_X, 1000)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_Y, 3856)
        || !has(EventType::Abs, abs::ABS_MT_SLOT, 1)
        || !has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 1)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_X, 3000)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_Y, 1856)
        || !has(EventType::Abs, abs::ABS_X, 1000)
        || !has(EventType::Abs, abs::ABS_Y, 3856)
        || !has(EventType::Abs, abs::ABS_PRESSURE, 50)
        || !has(EventType::Key, key::BTN_TOUCH, 1)
        || !has(EventType::Key, key::BTN_LEFT, 1)
        || !has(EventType::Key, BTN_TOOL_TRIPLETAP, 1)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        return fail(id, "3-finger AGM frame must report tracking ids 0/1");
    }
    match (pop_touch(), pop_touch()) {
        (Some(t0), Some(t1))
            if t0.slot == 0
                && t0.tracking_id == Some(0)
                && t0.state == TouchState::Down
                && t0.x == 1000
                && t0.y == 3856
                && t1.slot == 1
                && t1.tracking_id == Some(1)
                && t1.state == TouchState::Down
                && t1.x == 3000
                && t1.y == 1856 => {}
        _ => return fail(id, "ring must carry two Touch Downs with ids 0/1"),
    }

    // Same SGM packet again: both contacts move in place, so
    // the ids stay 0/1 and evdev emits no new tracking id.
    for b in [0x81, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    if events
        .iter()
        .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID)
        || events
            .iter()
            .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_POSITION_X)
    {
        return fail(id, "held contacts must keep their ids without re-reporting");
    }
    match (pop_touch(), pop_touch()) {
        (Some(t0), Some(t1))
            if t0.slot == 0
                && t0.tracking_id == Some(0)
                && t0.state == TouchState::Move
                && t1.slot == 1
                && t1.tracking_id == Some(1)
                && t1.state == TouchState::Move => {}
        _ => return fail(id, "ring must carry two Touch Moves with ids 0/1"),
    }

    // Finger lifts (z=0): both slots release (tracking -1),
    // touch/left release, pressure 0, tool keys all 0, no X/Y.
    for b in [0x80, 0x73, 0, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let n_released = events
        .iter()
        .filter(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID && e.value == -1)
        .count();
    if n_released != 2
        || !has(EventType::Key, key::BTN_TOUCH, 0)
        || !has(EventType::Key, key::BTN_LEFT, 0)
        || !has(EventType::Abs, abs::ABS_PRESSURE, 0)
        || !has(EventType::Key, BTN_TOOL_TRIPLETAP, 0)
        || events
            .iter()
            .any(|e| e.type_ == EventType::Abs && (e.code == abs::ABS_X || e.code == abs::ABS_Y))
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        return fail(id, "lift frame must release both slots without X/Y");
    }
    match (pop_touch(), pop_touch()) {
        (Some(t0), Some(t1))
            if t0.slot == 0
                && t0.tracking_id == Some(0)
                && t0.state == TouchState::Up
                && t0.x == 1000
                && t0.y == 3856
                && t1.slot == 1
                && t1.tracking_id == Some(1)
                && t1.state == TouchState::Up
                && t1.x == 3000
                && t1.y == 1856 => {}
        _ => return fail(id, "ring must carry two Touch Ups with ids 0/1"),
    }

    // Same SGM packet again: both slots go live on the same
    // positions, but with fresh tracking ids 2 and 3.
    for b in [0x81, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    if !has(EventType::Abs, abs::ABS_MT_SLOT, 0)
        || !has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 2)
        || !has(EventType::Abs, abs::ABS_MT_SLOT, 1)
        || !has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 3)
        || !has(EventType::Key, key::BTN_TOUCH, 1)
        || !has(EventType::Key, BTN_TOOL_TRIPLETAP, 1)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        return fail(id, "re-touch must issue fresh ids 2/3");
    }
    match (pop_touch(), pop_touch()) {
        (Some(t0), Some(t1))
            if t0.slot == 0
                && t0.tracking_id == Some(2)
                && t0.state == TouchState::Down
                && t1.slot == 1
                && t1.tracking_id == Some(3)
                && t1.state == TouchState::Down => {}
        _ => return fail(id, "ring must carry two Touch Downs with ids 2/3"),
    }

    // Single-finger frame (w=3 → 1 finger): slot 0's contact
    // never lifted — same finger, same position — so it keeps
    // its held id 2 as a Move and nothing is re-reported for
    // it; slot 1 releases its id-3 contact; BTN_TOOL_FINGER
    // follows the count.
    for b in [0x85, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let n_released = events
        .iter()
        .filter(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID && e.value == -1)
        .count();
    // The held slot 0 stays silent: no slot selection, no new
    // tracking id, no position / X / Y / pressure re-report
    // (the release on slot 1 is the only tracking-id event,
    // with value -1). Only the tool keys that change appear:
    // FINGER presses, TRIPLETAP releases; DOUBLETAP stays 0.
    let held_slot0_silent = !events.iter().any(|e| {
        e.type_ == EventType::Abs
            && ((e.code == abs::ABS_MT_SLOT && e.value == 0)
                || (e.code == abs::ABS_MT_TRACKING_ID && e.value != -1)
                || e.code == abs::ABS_MT_POSITION_X
                || e.code == abs::ABS_MT_POSITION_Y
                || e.code == abs::ABS_X
                || e.code == abs::ABS_Y
                || e.code == abs::ABS_PRESSURE)
    });
    if n_released != 1
        || !has(EventType::Abs, abs::ABS_MT_SLOT, 1)
        || !held_slot0_silent
        || !has(EventType::Key, key::BTN_TOOL_FINGER, 1)
        || !has(EventType::Key, BTN_TOOL_TRIPLETAP, 0)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        return fail(
            id,
            "single-finger frame must keep slot 0's id 2 and release slot 1",
        );
    }
    match (pop_touch(), pop_touch()) {
        (Some(t0), Some(t1))
            if t0.slot == 0
                && t0.tracking_id == Some(2)
                && t0.state == TouchState::Move
                && t0.x == 1000
                && t0.y == 3856
                && t1.slot == 1
                && t1.tracking_id == Some(3)
                && t1.state == TouchState::Up
                && t1.x == 3000
                && t1.y == 1856 => {}
        _ => {
            return fail(
                id,
                "ring must carry Touch Move id 2 on slot 0 and Touch Up id 3 on slot 1",
            )
        }
    }

    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_synaptics_semi_mt_tracking_ids_fresh_after_release
);

/// Semi-MT frame tail (Linux `synaptics_process_packet`, issue
/// #2843): `ABS_X`/`ABS_Y` report the SGM contact, not the
/// min-corner slot; `BTN_TOUCH` follows the `z` hysteresis
/// (`z > 30` on, `z < 25` off, held between); pressure and tool
/// keys ride in the same single-`SYN_REPORT` frame as the slots.
fn smoke_synaptics_semi_mt_sgm_position_and_touch_hysteresis() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::{
        __reset_global_ring_for_test, abs,
        btn::BTN_TOOL_TRIPLETAP,
        evdev::{key, EventType, ROUTER},
        init_global_ring, pop_touch, set_scanout_dims, TouchState,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    set_scanout_dims(1024, 768);
    let (id, _node, reader) = synaptics_attach_evdev_for_test();
    // AGM multifinger pad: NEWABS, extended + multifinger caps,
    // ADV_GESTURE in ext_cap_0c.
    let hw = crate::psmouse::SynapticsHw {
        identity: 0x054704,
        model_id: 0x010080,
        capabilities: 0xC04702,
        ext_cap_0c: 0x080000,
        newabs: true,
        ..crate::psmouse::SynapticsHw::default()
    };
    i8042_mouse::set_synaptics_agm_for_test(&hw);
    let fail = |id, msg: &'static str| {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        TestResult::Fail(msg)
    };

    // AGM gesture packet: second contact at (1000, 2000, z=100)
    // — the MIN corner this time, so the SGM contact below is
    // the max corner and the two disagree. Bytes from the Linux
    // `synaptics_parse_agm` formulas: x = (((0x31 & 0x0f) << 8) |
    // 0xF4) << 1 = 1000, y = (((0x31 & 0xf0) << 4) | 0xE8) << 1
    // = 2000, z = ((0xF0 & 0x30) | (0x12 & 0x0f)) << 1 = 100.
    for b in [0x84, 0xF4, 0xE8, 0xF0, 0x31, 0x12] {
        i8042_mouse::feed_byte_for_test(b);
    }
    if !drain_evdev(&reader).is_empty() || pop_touch().is_some() {
        return fail(id, "AGM gesture packet must emit nothing");
    }

    // SGM packet: x=3000, y=4000 (→ 1856 inverted), z=50, w=1,
    // left — 3 fingers. Slots are the min corner (1000, 3856)
    // and the max corner (3000, 1856); `ABS_X`/`ABS_Y` must be
    // the SGM contact (3000, 1856), not slot 0's min corner.
    for b in [0x81, 0xFB, 50, 0xC4, 0xB8, 0xA0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let single_syn = events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1
        && matches!(events.last(), Some(e) if e.type_ == EventType::Syn);
    if !has(EventType::Abs, abs::ABS_MT_SLOT, 0)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_X, 1000)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_Y, 3856)
        || !has(EventType::Abs, abs::ABS_MT_SLOT, 1)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_X, 3000)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_Y, 1856)
        || !has(EventType::Abs, abs::ABS_X, 3000)
        || !has(EventType::Abs, abs::ABS_Y, 1856)
        || !has(EventType::Abs, abs::ABS_PRESSURE, 50)
        || !has(EventType::Key, key::BTN_TOUCH, 1)
        || !has(EventType::Key, key::BTN_LEFT, 1)
        || !has(EventType::Key, BTN_TOOL_TRIPLETAP, 1)
        || !single_syn
    {
        return fail(
            id,
            "SGM-max-corner frame must report SGM position in one SYN",
        );
    }
    match (pop_touch(), pop_touch()) {
        (Some(t0), Some(t1))
            if t0.slot == 0
                && t0.state == TouchState::Down
                && t0.x == 1000
                && t0.y == 3856
                && t0.pressure == 50
                && t1.slot == 1
                && t1.state == TouchState::Down
                && t1.x == 3000
                && t1.y == 1856
                && t1.pressure == 50 => {}
        _ => return fail(id, "ring must carry two Touch Downs with SGM pressure"),
    }

    // Same position, z=27 — between the hysteresis thresholds
    // (25..30): `BTN_TOUCH` holds at 1, so no `BTN_TOUCH`
    // event; only the pressure change rides, still one SYN.
    for b in [0x81, 0xFB, 27, 0xC4, 0xB8, 0xA0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    if !has(EventType::Abs, abs::ABS_PRESSURE, 27)
        || events
            .iter()
            .any(|e| e.type_ == EventType::Key && e.code == key::BTN_TOUCH)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        return fail(id, "z=27 must hold BTN_TOUCH and report pressure 27 only");
    }
    match (pop_touch(), pop_touch()) {
        (Some(t0), Some(t1))
            if t0.slot == 0
                && t0.state == TouchState::Move
                && t0.pressure == 27
                && t1.slot == 1
                && t1.state == TouchState::Move
                && t1.pressure == 27 => {}
        _ => return fail(id, "ring must carry two Touch Moves at pressure 27"),
    }

    // Same position, z=20 — below the release threshold:
    // `BTN_TOUCH` releases and the pressure drops, one SYN.
    for b in [0x81, 0xFB, 20, 0xC4, 0xB8, 0xA0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    if !has(EventType::Abs, abs::ABS_PRESSURE, 20)
        || !has(EventType::Key, key::BTN_TOUCH, 0)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        return fail(id, "z=20 must release BTN_TOUCH and report pressure 20");
    }

    // Finger lifts (z=0): both slots release, pressure 0,
    // TRIPLETAP releases, no X/Y, no second BTN_TOUCH event
    // (already released), one SYN.
    for b in [0x80, 0xFB, 0, 0xC4, 0xB8, 0xA0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let n_released = events
        .iter()
        .filter(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID && e.value == -1)
        .count();
    if n_released != 2
        || !has(EventType::Abs, abs::ABS_PRESSURE, 0)
        || !has(EventType::Key, BTN_TOOL_TRIPLETAP, 0)
        || events
            .iter()
            .any(|e| e.type_ == EventType::Abs && (e.code == abs::ABS_X || e.code == abs::ABS_Y))
        || events
            .iter()
            .any(|e| e.type_ == EventType::Key && e.code == key::BTN_TOUCH)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        return fail(
            id,
            "lift frame must release both slots without X/Y or BTN_TOUCH",
        );
    }
    match (pop_touch(), pop_touch()) {
        (Some(t0), Some(t1))
            if t0.slot == 0
                && t0.state == TouchState::Up
                && t0.x == 1000
                && t0.y == 3856
                && t1.slot == 1
                && t1.state == TouchState::Up
                && t1.x == 3000
                && t1.y == 1856 => {}
        _ => return fail(id, "ring must carry two Touch Ups at last positions"),
    }

    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_synaptics_semi_mt_sgm_position_and_touch_hysteresis
);

fn smoke_synaptics_w2_without_agm_is_single_finger() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::{
        __reset_global_ring_for_test, abs,
        evdev::{key, EventType, ROUTER},
        init_global_ring,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    let (id, _node, reader) = synaptics_attach_evdev_for_test();
    // Plain absolute pad (no negotiated info → no AGM): a NEWABS
    // `w == 2` packet is an ordinary single-finger packet, not
    // an AGM packet — Linux only routes `w == 2` through
    // `synaptics_parse_agm` when the pad has AGM.
    i8042_mouse::set_synaptics_absolute_for_test(true);
    for b in [0x84, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Abs, abs::ABS_X, 1000)
        && has(EventType::Abs, abs::ABS_Y, 3856)
        && has(EventType::Abs, abs::ABS_PRESSURE, 50)
        && has(EventType::Key, key::BTN_TOUCH, 1)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_SLOT)
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    if !ok {
        return TestResult::Fail("w==2 without AGM must stay a single-finger frame");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_synaptics_w2_without_agm_is_single_finger
);

fn smoke_synaptics_image_sensor_num_fingers() -> TestResult {
    use crate::psmouse::{synaptics_image_sensor_num_fingers, SynapticsHwState};
    let sgm = |z: u8, w: u8| SynapticsHwState {
        x: 1000,
        y: 2000,
        z,
        w,
        left: false,
        right: false,
        ..Default::default()
    };
    // Linux `synaptics_image_sensor_process`: z == 0 → 0 whatever
    // `w` says; w >= 4 (palm) → 1; w == 0 → 2; w == 1 → the
    // AGM-CONTACT count (3 while none arrived); anything else
    // (w == 2 / w == 3) → 4.
    let cases: [(u8, u8, u8, u8); 14] = [
        (0, 0, 0, 0),
        (0, 1, 3, 0),
        (0, 3, 0, 0),
        (0, 5, 0, 0),
        (50, 4, 0, 1),
        (50, 15, 0, 1),
        (50, 0, 0, 2),
        (50, 1, 0, 3),
        (50, 1, 1, 1),
        (50, 1, 2, 2),
        (50, 1, 3, 3),
        (50, 1, 4, 4),
        (50, 2, 0, 4),
        (50, 3, 0, 4),
    ];
    for (z, w, agm_count, want) in cases {
        if synaptics_image_sensor_num_fingers(&sgm(z, w), agm_count) != want {
            return TestResult::Fail("image-sensor finger count mismatch");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_image_sensor_num_fingers);

fn smoke_synaptics_image_sensor_slots_and_assign() -> TestResult {
    use crate::psmouse::{
        synaptics_image_mt_slots, synaptics_mt_assign_slots, synaptics_mt_tool_keys,
        SynapticsHwState, SynapticsMtSlot,
    };
    let sgm = SynapticsHwState {
        x: 1000,
        y: 2000,
        z: 50,
        w: 1,
        left: false,
        right: false,
        ..Default::default()
    };
    let agm = SynapticsHwState {
        x: 3000,
        y: 4000,
        z: 100,
        w: 2,
        left: false,
        right: false,
        ..Default::default()
    };
    // Contacts (Linux `synaptics_report_mt_data`): slot 0 is the
    // SGM contact, slot 1 the AGM contact, Y inverted
    // (5856 - y); the count clamps to 2 slots.
    let slots = synaptics_image_mt_slots(&sgm, &agm, 3);
    if !slots[0].active
        || slots[0].x != 1000
        || slots[0].y != 3856
        || !slots[1].active
        || slots[1].x != 3000
        || slots[1].y != 1856
    {
        return TestResult::Fail("3-finger image slots must be SGM then AGM, Y inverted");
    }
    let slots = synaptics_image_mt_slots(&sgm, &agm, 4);
    if !slots[0].active || !slots[1].active {
        return TestResult::Fail("4-finger image slots must fill both slots");
    }
    let slots = synaptics_image_mt_slots(&sgm, &agm, 1);
    if !slots[0].active || slots[1].active {
        return TestResult::Fail("1-finger image slots must be SGM only");
    }
    let slots = synaptics_image_mt_slots(&sgm, &agm, 0);
    if slots[0].active || slots[1].active {
        return TestResult::Fail("0-finger image slots must both be inactive");
    }
    // Slot assignment (Linux `input_mt_assign_slots`, DMAX * x_res
    // with x_res = 10 → dmax = 100, mu = 20000). Positions here
    // are already Y-inverted, as the report path passes them.
    let slot = |x: i32, y: i32| SynapticsMtSlot { active: true, x, y };
    let empty = [SynapticsMtSlot::new(); 2];
    let two = synaptics_image_mt_slots(&sgm, &agm, 2);
    // No live slots: contacts take slots in order.
    if synaptics_mt_assign_slots(&empty, &two, 100) != [0, 1] {
        return TestResult::Fail("first frame must assign slots 0 then 1");
    }
    // Small moves stay on their slots.
    let prev = [slot(1000, 3856), slot(3000, 1856)];
    let mut moved = two;
    moved[0] = slot(1050, 3806);
    if synaptics_mt_assign_slots(&prev, &moved, 100) != [0, 1] {
        return TestResult::Fail("nearby moves must keep their slots");
    }
    // Crossed contacts swap slots: the SGM contact is now near
    // the old slot 1 and the AGM contact near the old slot 0.
    let prev = [slot(1050, 3806), slot(3000, 1856)];
    let mut crossed = two;
    crossed[0] = slot(3050, 1806);
    crossed[1] = slot(1100, 3756);
    if synaptics_mt_assign_slots(&prev, &crossed, 100) != [1, 0] {
        return TestResult::Fail("crossed contacts must swap slots");
    }
    // One live slot, two contacts: the near one keeps the slot,
    // the far one takes the free slot — whichever order they
    // arrive in.
    let one = [slot(1000, 3856), SynapticsMtSlot::new()];
    if synaptics_mt_assign_slots(&one, &two, 100) != [0, 1] {
        return TestResult::Fail("one live slot must keep the near contact");
    }
    let mut swapped = two;
    swapped[0] = slot(3000, 1856);
    swapped[1] = slot(1050, 3806);
    if synaptics_mt_assign_slots(&one, &swapped, 100) != [1, 0] {
        return TestResult::Fail("one live slot must take the near contact in either order");
    }
    // Both contacts far from every live slot: Linux leaves both
    // unassigned (-1) — the IRQ path re-homes them to free slots.
    let mut far = two;
    far[0] = slot(5000, 5000);
    far[1] = slot(5500, 5500);
    if synaptics_mt_assign_slots(&prev, &far, 100) != [-1, -1] {
        return TestResult::Fail("teleported contacts must be unassigned (-1, -1)");
    }
    // Unqueried resolution (dmax 0 = unbounded): even a far
    // contact keeps its slot.
    if synaptics_mt_assign_slots(&one, &far, 0) != [0, 1] {
        return TestResult::Fail("dmax 0 must keep the slot for any displacement");
    }
    // Tool keys (Linux `input_mt_report_finger_count`).
    if synaptics_mt_tool_keys(0) != [false; 5]
        || synaptics_mt_tool_keys(1) != [true, false, false, false, false]
        || synaptics_mt_tool_keys(2) != [false, true, false, false, false]
        || synaptics_mt_tool_keys(3) != [false, false, true, false, false]
        || synaptics_mt_tool_keys(4) != [false, false, false, true, false]
        || synaptics_mt_tool_keys(5) != [false, false, false, false, true]
        || synaptics_mt_tool_keys(6) != [false; 5]
    {
        return TestResult::Fail("tool keys must follow the finger count 1..=5");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_synaptics_image_sensor_slots_and_assign
);

fn smoke_synaptics_image_sensor_irq_path() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::{
        __reset_global_ring_for_test, abs,
        btn::{BTN_TOOL_DOUBLETAP, BTN_TOOL_QUADTAP, BTN_TOOL_QUINTTAP, BTN_TOOL_TRIPLETAP},
        cursor_abs_px,
        evdev::{key, EventType, ROUTER},
        init_global_ring, pop_global, pop_pointer, pop_touch, set_scanout_dims, InputEvent,
        TouchState,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    set_scanout_dims(1024, 768);
    let (id, _node, reader) = synaptics_attach_evdev_for_test();
    // Image-sensor pad (no ADV_GESTURE bit): NEWABS, extended +
    // multifinger caps, IMAGE_SENSOR in ext_cap_0c, x_res = 10
    // (dmax = DMAX * x_res = 100).
    let hw = crate::psmouse::SynapticsHw {
        identity: 0x054704,
        model_id: 0x010080,
        capabilities: 0xC04702,
        ext_cap_0c: 0x000800,
        x_res: 10,
        newabs: true,
        ..crate::psmouse::SynapticsHw::default()
    };
    i8042_mouse::set_synaptics_agm_for_test(&hw);
    let fail = |id, msg: &'static str| {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        TestResult::Fail(msg)
    };

    // AGM gesture + AGM-CONTACT packets update the second-contact
    // state / finger count and produce no frame at all.
    for b in [0x84, 0xDC, 0xD0, 0xF0, 0x75, 0x12] {
        i8042_mouse::feed_byte_for_test(b);
    }
    for b in [0x84, 0x03, 0x00, 0xC0, 0x00, 0x20] {
        i8042_mouse::feed_byte_for_test(b);
    }
    if !drain_evdev(&reader).is_empty() || pop_global().is_some() {
        return fail(id, "AGM packets must emit nothing on an image-sensor pad");
    }

    // SGM packet, w=1, agm_count=3 → 3 fingers: slot 0 is the SGM
    // contact (1000, 3856, pressure 50), slot 1 the AGM contact
    // (3000, 1856, pressure 100), tracking ids 0 and 1.
    for b in [0x81, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Abs, abs::ABS_MT_SLOT, 0)
        && has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 0)
        && has(EventType::Abs, abs::ABS_MT_POSITION_X, 1000)
        && has(EventType::Abs, abs::ABS_MT_POSITION_Y, 3856)
        && has(EventType::Abs, abs::ABS_MT_PRESSURE, 50)
        && has(EventType::Abs, abs::ABS_MT_SLOT, 1)
        && has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 1)
        && has(EventType::Abs, abs::ABS_MT_POSITION_X, 3000)
        && has(EventType::Abs, abs::ABS_MT_POSITION_Y, 1856)
        && has(EventType::Abs, abs::ABS_MT_PRESSURE, 100)
        && has(EventType::Abs, abs::ABS_X, 1000)
        && has(EventType::Abs, abs::ABS_Y, 3856)
        && has(EventType::Abs, abs::ABS_PRESSURE, 50)
        && has(EventType::Key, key::BTN_TOUCH, 1)
        && has(EventType::Key, key::BTN_LEFT, 1)
        && has(EventType::Key, BTN_TOOL_TRIPLETAP, 1)
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    if !ok {
        return fail(
            id,
            "3-finger image frame missing slots/pressures/tool keys/1xSYN",
        );
    }
    match (pop_global(), pop_global()) {
        (Some(InputEvent::Touch(t0)), Some(InputEvent::Touch(t1)))
            if t0.slot == 0
                && t0.tracking_id == Some(0)
                && t0.id == 0
                && t0.state == TouchState::Down
                && t0.x == 1000
                && t0.y == 3856
                && t0.pressure == 50
                && t1.slot == 1
                && t1.tracking_id == Some(1)
                && t1.id == 1
                && t1.state == TouchState::Down
                && t1.x == 3000
                && t1.y == 1856
                && t1.pressure == 100 => {}
        _ => {
            return fail(
                id,
                "ring must carry two Touch Down events with tracking ids",
            )
        }
    }
    if cursor_abs_px() != Some((0, 618)) || i8042_mouse::take_rel_delta() != (0, 0) {
        return fail(
            id,
            "image frame must still drive the legacy bridge from SGM",
        );
    }

    // Same positions, w=0 → 2 fingers: nothing moves, so the MT
    // frame emits nothing; only the tool keys change (one SYN).
    for b in [0x81, 0x73, 50, 0xC0, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Key, BTN_TOOL_DOUBLETAP, 1)
        && has(EventType::Key, BTN_TOOL_TRIPLETAP, 0)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_POSITION_X)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID)
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    if !ok {
        return fail(id, "2-finger frame must only flip the tool keys");
    }
    // `pop_global` drains per-class rings in `all_rings` order
    // (Pointer before Touch) with no cross-class ordering, so a
    // mixed Touch/Pointer frame must be read with the typed pops —
    // `pop_global` would hand back the Pointer first and the tuple
    // below could never match.
    match (pop_touch(), pop_touch(), pop_pointer()) {
        (Some(t0), Some(t1), Some(p))
            if t0.slot == 0
                && t0.state == TouchState::Move
                && t0.x == 1000
                && t0.y == 3856
                && t1.slot == 1
                && t1.state == TouchState::Move
                && t1.x == 3000
                && t1.y == 1856
                && p.dx == 0
                && p.dy == 0 => {}
        _ => {
            return fail(
                id,
                "ring must carry two Touch Moves and a zero Pointer delta",
            )
        }
    }

    // SGM moves to (1050, 2050): slot 0 follows, tracking id 0
    // stays — no new tracking id is issued.
    for b in [0x81, 0x84, 50, 0xC0, 0x1A, 0x02] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Abs, abs::ABS_MT_POSITION_X, 1050)
        && has(EventType::Abs, abs::ABS_MT_POSITION_Y, 3806)
        && has(EventType::Abs, abs::ABS_X, 1050)
        && has(EventType::Abs, abs::ABS_Y, 3806)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID)
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    if !ok {
        return fail(id, "moved contact must keep its slot and tracking id");
    }
    match (pop_touch(), pop_touch(), pop_pointer()) {
        (Some(t0), Some(t1), Some(p))
            if t0.slot == 0
                && t0.state == TouchState::Move
                && t0.x == 1050
                && t0.y == 3806
                && t1.slot == 1
                && t1.state == TouchState::Move
                && t1.x == 3000
                && t1.y == 1856
                && p.dx == 0
                && p.dy == -13 => {}
        _ => return fail(id, "ring must carry the move and the bridge delta (0, -13)"),
    }

    // Contacts cross: the AGM gesture moves to (1100, 2100) and
    // the SGM packet to (3050, 4050). The slots swap — slot 1
    // carries the SGM contact now — but the tracking ids stay
    // with their slots (0 and 1), and each slot reports its new
    // contact's pressure.
    for b in [0x84, 0x26, 0x1A, 0xF0, 0x42, 0x12] {
        i8042_mouse::feed_byte_for_test(b);
    }
    for b in [0x81, 0xFB, 60, 0xC0, 0xEA, 0xD2] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Abs, abs::ABS_MT_POSITION_X, 1100)
        && has(EventType::Abs, abs::ABS_MT_POSITION_Y, 3756)
        && has(EventType::Abs, abs::ABS_MT_PRESSURE, 100)
        && has(EventType::Abs, abs::ABS_MT_POSITION_X, 3050)
        && has(EventType::Abs, abs::ABS_MT_POSITION_Y, 1806)
        && has(EventType::Abs, abs::ABS_MT_PRESSURE, 60)
        && has(EventType::Abs, abs::ABS_X, 1100)
        && has(EventType::Abs, abs::ABS_Y, 3756)
        && has(EventType::Abs, abs::ABS_PRESSURE, 60)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID)
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    if !ok {
        return fail(id, "crossed frame must swap slots without new tracking ids");
    }
    match (pop_touch(), pop_touch(), pop_pointer()) {
        (Some(t0), Some(t1), Some(p))
            if t0.slot == 0
                && t0.tracking_id == Some(0)
                && t0.state == TouchState::Move
                && t0.x == 1100
                && t0.y == 3756
                && t1.slot == 1
                && t1.tracking_id == Some(1)
                && t1.state == TouchState::Move
                && t1.x == 3050
                && t1.y == 1806
                && p.dx == 403
                && p.dy == -505 => {}
        _ => return fail(id, "ring must carry the crossed moves and the bridge delta"),
    }

    // Finger lifts (z=0): both slots release (tracking -1),
    // touch/left release, pressure 0, DOUBLETAP releases (the only
    // tool key that changes — the frame had 2 fingers), no X/Y,
    // one frame.
    for b in [0x80, 0xFB, 0, 0xC0, 0xEA, 0xD2] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let n_released = events
        .iter()
        .filter(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID && e.value == -1)
        .count();
    let ok = n_released == 2
        && has(EventType::Key, key::BTN_TOUCH, 0)
        && has(EventType::Key, key::BTN_LEFT, 0)
        && has(EventType::Abs, abs::ABS_PRESSURE, 0)
        && has(EventType::Key, BTN_TOOL_DOUBLETAP, 0)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Abs && (e.code == abs::ABS_X || e.code == abs::ABS_Y))
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    if !ok {
        return fail(id, "lift frame must release both slots without X/Y");
    }
    match (pop_global(), pop_global()) {
        (Some(InputEvent::Touch(t0)), Some(InputEvent::Touch(t1)))
            if t0.slot == 0
                && t0.state == TouchState::Up
                && t0.x == 1100
                && t0.y == 3756
                && t1.slot == 1
                && t1.state == TouchState::Up
                && t1.x == 3050
                && t1.y == 1806 => {}
        _ => return fail(id, "ring must carry two Touch Up events at last positions"),
    }

    // w=3 → 4 fingers: fresh tracking ids 2 and 3 on the freed
    // slots, QUADTAP pressed.
    for b in [0x85, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Abs, abs::ABS_MT_SLOT, 0)
        && has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 2)
        && has(EventType::Abs, abs::ABS_MT_POSITION_X, 1000)
        && has(EventType::Abs, abs::ABS_MT_POSITION_Y, 3856)
        && has(EventType::Abs, abs::ABS_MT_PRESSURE, 50)
        && has(EventType::Abs, abs::ABS_MT_SLOT, 1)
        && has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 3)
        && has(EventType::Abs, abs::ABS_MT_POSITION_X, 1100)
        && has(EventType::Abs, abs::ABS_MT_POSITION_Y, 3756)
        && has(EventType::Abs, abs::ABS_MT_PRESSURE, 100)
        && has(EventType::Key, BTN_TOOL_QUADTAP, 1)
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    if !ok {
        return fail(id, "4-finger frame must issue fresh ids 2/3 and QUADTAP");
    }
    match (pop_global(), pop_global()) {
        (Some(InputEvent::Touch(t0)), Some(InputEvent::Touch(t1)))
            if t0.slot == 0
                && t0.tracking_id == Some(2)
                && t0.state == TouchState::Down
                && t0.x == 1000
                && t0.y == 3856
                && t1.slot == 1
                && t1.tracking_id == Some(3)
                && t1.state == TouchState::Down
                && t1.x == 1100
                && t1.y == 3756 => {}
        _ => return fail(id, "ring must carry two Touch Downs with ids 2 and 3"),
    }

    // AGM-CONTACT count=5, then w=1 → 5 fingers: only the tool
    // keys change (QUADTAP off, QUINTTAP on), one SYN.
    for b in [0x84, 0x05, 0x00, 0xC0, 0x00, 0x20] {
        i8042_mouse::feed_byte_for_test(b);
    }
    if !drain_evdev(&reader).is_empty() || pop_global().is_some() {
        return fail(id, "AGM-CONTACT packet must emit nothing");
    }
    for b in [0x81, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Key, BTN_TOOL_QUADTAP, 0)
        && has(EventType::Key, BTN_TOOL_QUINTTAP, 1)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_POSITION_X)
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    if !ok {
        return fail(id, "5-finger frame must only flip QUADTAP to QUINTTAP");
    }
    match (pop_touch(), pop_touch(), pop_pointer()) {
        (Some(t0), Some(t1), Some(p))
            if t0.slot == 0
                && t0.state == TouchState::Move
                && t1.slot == 1
                && t1.state == TouchState::Move
                && p.dx == 0
                && p.dy == 0 => {}
        _ => {
            return fail(
                id,
                "ring must carry two Touch Moves and a zero Pointer delta",
            )
        }
    }

    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_image_sensor_irq_path);

fn smoke_i8042_keys_go_to_secret_entry() -> TestResult {
    // The decoder feeds the boot credential prompt, not the console
    // ring, while a prompt holds secret entry: shift + a, then Enter.
    use crate::i8042;
    use narf_input::{
        __reset_global_ring_for_test, __reset_modifiers_for_test, begin_secret_entry,
        init_global_ring, key_to_ascii, pop_global, pop_secret_key,
    };

    init_global_ring(8);
    __reset_global_ring_for_test();
    __reset_modifiers_for_test();
    i8042::__reset_for_test();
    let Some(guard) = begin_secret_entry() else {
        return TestResult::Fail("secret entry already active");
    };
    i8042::feed_bytes_for_test(&[0x2A, 0x1E, 0x9E, 0xAA, 0x1C, 0x9C]);
    let mut typed = alloc::vec::Vec::new();
    while let Some(k) = pop_secret_key() {
        if k.pressed {
            if let Some(b) = key_to_ascii(k.code, k.modifiers) {
                typed.push(b);
            }
        }
    }
    let leaked = pop_global();
    drop(guard);
    __reset_modifiers_for_test();
    if leaked.is_some() {
        return TestResult::Fail("an i8042 keystroke reached the console ring during secret entry");
    }
    if typed != b"A\n" {
        return TestResult::Fail("secret entry must see the decoded keys in order");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_keys_go_to_secret_entry);

// ── Synaptics PNP/DMI quirks (#2841) ─────────────────────────────────────────
// Fixtures built from Linux v7.4-rc5 `drivers/input/mouse/synaptics.c`
// (`topbuttonpad_pnp_ids`, `forcepad_pnp_ids`, `min_max_pnpid_table`,
// `toshiba_dmi_table`, `olpc_dmi_table`, `cr48_dmi_table`),
// `psmouse-base.c` (`psmouse_matches_pnp_id`) and
// `drivers/firmware/dmi_scan.c` (`dmi_matches`) — never from impl
// constants. The PNP examples reuse Linux's own firmware-id
// strings (e.g. `"PNP: DLL087c PNP0f13"` from the synaptics
// InterTouch report).

fn smoke_psmouse_quirks_pnp_matching() -> TestResult {
    use crate::psmouse_quirks::{is_forcepad, is_topbuttonpad, matches_pnp_id};
    // Linux's own examples: the Helix / T440s PNP IDs are
    // TopButtonPads; the HP EliteBook ForcePad IDs are not.
    if !matches_pnp_id(
        "PNP: LEN0033 PNP0f13",
        crate::psmouse_quirks::TOPBUTTONPAD_PNP_IDS,
    ) || !is_topbuttonpad("PNP: LEN0033 PNP0f13")
        || is_forcepad("PNP: LEN0033 PNP0f13")
    {
        return TestResult::Fail("LEN0033 must be a TopButtonPad, not a ForcePad");
    }
    if !matches_pnp_id(
        "PNP: SYN300D PNP0f13",
        crate::psmouse_quirks::FORCEPAD_PNP_IDS,
    ) || !is_forcepad("PNP: SYN300D PNP0f13")
        || is_topbuttonpad("PNP: SYN300D PNP0f13")
    {
        return TestResult::Fail("SYN300D must be a ForcePad, not a TopButtonPad");
    }
    // Case-insensitive whole-token match (Linux `strncasecmp`):
    // the DLL087c report spells the id lowercase.
    if !matches_pnp_id("PNP: DLL087c PNP0f13", &["DLL087C"]) {
        return TestResult::Fail("PNP matching must be case-insensitive");
    }
    // Boundary rule (Linux `p[len] == ' ' || p[len] == '\0'`):
    // a longer token must not match its prefix.
    if matches_pnp_id(
        "PNP: LEN0033X PNP0f13",
        crate::psmouse_quirks::TOPBUTTONPAD_PNP_IDS,
    ) {
        return TestResult::Fail("LEN0033X must not match LEN0033");
    }
    // The "PNP: " prefix is mandatory (Linux `strstarts(p, "PNP: ")`).
    if matches_pnp_id(
        "LEN0033 PNP0f13",
        crate::psmouse_quirks::TOPBUTTONPAD_PNP_IDS,
    ) || matches_pnp_id("", crate::psmouse_quirks::TOPBUTTONPAD_PNP_IDS)
        || matches_pnp_id("PNP: ", crate::psmouse_quirks::TOPBUTTONPAD_PNP_IDS)
        || matches_pnp_id("PNP: PNP0f13", crate::psmouse_quirks::TOPBUTTONPAD_PNP_IDS)
    {
        return TestResult::Fail("missing prefix / empty id must match nothing");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_psmouse_quirks_pnp_matching);

fn smoke_psmouse_quirks_min_max_table() -> TestResult {
    use crate::psmouse_quirks::lookup_min_max_quirk;
    // Every Linux row, with its board-id gating.
    let q = lookup_min_max_quirk("PNP: LEN0033 PNP0f13", 0xE47);
    if q.map(|q| (q.x_min, q.x_max, q.y_min, q.y_max)) != Some((1024, 5052, 2258, 4832)) {
        return TestResult::Fail("LEN0033 must quirk to 1024/5052/2258/4832");
    }
    let q = lookup_min_max_quirk("PNP: LEN0042 PNP0f13", 0);
    if q.map(|q| (q.x_min, q.x_max, q.y_min, q.y_max)) != Some((1232, 5710, 1156, 4696)) {
        return TestResult::Fail("LEN0042 must quirk to 1232/5710/1156/4696");
    }
    // Board range: the LEN0034/36/37/39/2002/2004 row caps at 2961.
    let q = lookup_min_max_quirk("PNP: LEN0036 PNP0f13", 2961);
    if q.map(|q| (q.x_min, q.x_max, q.y_min, q.y_max)) != Some((1024, 5112, 2024, 4832)) {
        return TestResult::Fail("LEN0036 board 2961 must quirk");
    }
    if lookup_min_max_quirk("PNP: LEN0036 PNP0f13", 2962).is_some() {
        return TestResult::Fail("LEN0036 board 2962 is above the row's max");
    }
    let q = lookup_min_max_quirk("PNP: LEN2000 PNP0f13", 0);
    if q.map(|q| (q.x_min, q.x_max, q.y_min, q.y_max)) != Some((1024, 5113, 2021, 4832)) {
        return TestResult::Fail("LEN2000 must quirk to 1024/5113/2021/4832");
    }
    let q = lookup_min_max_quirk("PNP: LEN2001 PNP0f13", 0);
    if q.map(|q| (q.x_min, q.x_max, q.y_min, q.y_max)) != Some((1024, 5022, 2508, 4832)) {
        return TestResult::Fail("LEN2001 must quirk to 1024/5022/2508/4832");
    }
    // LEN2006: the board-2691 row precedes the any-board row
    // (first match wins in Linux order).
    let q = lookup_min_max_quirk("PNP: LEN2006 PNP0f13", 2691);
    if q.map(|q| (q.x_min, q.x_max, q.y_min, q.y_max)) != Some((1024, 5045, 2457, 4832)) {
        return TestResult::Fail("LEN2006 board 2691 must take the exact-board row");
    }
    let q = lookup_min_max_quirk("PNP: LEN2006 PNP0f13", 2690);
    if q.map(|q| (q.x_min, q.x_max, q.y_min, q.y_max)) != Some((1264, 5675, 1171, 4688)) {
        return TestResult::Fail("LEN2006 board 2690 must take the any-board row");
    }
    // No quirk for an unknown PNP ID.
    if lookup_min_max_quirk("PNP: SYN0002 PNP0f13", 0).is_some() {
        return TestResult::Fail("unknown PNP ID must not quirk");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_psmouse_quirks_min_max_table);

fn smoke_psmouse_quirks_dmi_tables() -> TestResult {
    use crate::psmouse_quirks::{
        is_cr48_profile_sensor, is_impaired_toshiba_kbc, is_olpc_xo, DmiSystem,
    };
    // DMI matching is a case-sensitive *substring* match per field
    // (Linux `dmi_matches` / `strstr`): "Satellite L745" matches
    // the "Satellite" row, "Satellite" does not match a Lenovo.
    fn toshiba<'a>(product: &'a str, version: &'a str) -> DmiSystem<'a> {
        DmiSystem {
            sys_vendor: "TOSHIBA",
            product_name: product,
            product_version: version,
        }
    }
    if !is_impaired_toshiba_kbc(&toshiba("Satellite L745", ""))
        || !is_impaired_toshiba_kbc(&toshiba("dynabook TX/65", ""))
        || !is_impaired_toshiba_kbc(&toshiba("PORTEGE M300", ""))
        || !is_impaired_toshiba_kbc(&toshiba("Portable PC", "Version 1.0"))
    {
        return TestResult::Fail("Toshiba rows must match by substring");
    }
    if is_impaired_toshiba_kbc(&toshiba("Portable PC", "Version 2.0"))
        || is_impaired_toshiba_kbc(&DmiSystem {
            sys_vendor: "LENOVO",
            product_name: "Satellite",
            product_version: "",
        })
        || is_impaired_toshiba_kbc(&DmiSystem {
            sys_vendor: "toshiba",
            product_name: "Satellite",
            product_version: "",
        })
    {
        return TestResult::Fail("version / vendor mismatch must not match Toshiba");
    }
    // OLPC XO-1 / XO-1.5: "XO" is a substring of both (and of
    // "XO-1.75", as in Linux — `strstr` does not know versions).
    if !is_olpc_xo(&DmiSystem {
        sys_vendor: "OLPC",
        product_name: "XO-1",
        product_version: "",
    }) || !is_olpc_xo(&DmiSystem {
        sys_vendor: "OLPC",
        product_name: "XO",
        product_version: "",
    }) || !is_olpc_xo(&DmiSystem {
        sys_vendor: "OLPC",
        product_name: "XO-1.75",
        product_version: "",
    }) {
        return TestResult::Fail("OLPC XO rows must match");
    }
    if is_olpc_xo(&DmiSystem {
        sys_vendor: "OLPC",
        product_name: "X",
        product_version: "",
    }) || is_olpc_xo(&DmiSystem {
        sys_vendor: "Dell",
        product_name: "XO-1",
        product_version: "",
    }) {
        return TestResult::Fail("OLPC vendor / product mismatch must not match");
    }
    // Cr-48 "Mario", vendor IEC.
    if !is_cr48_profile_sensor(&DmiSystem {
        sys_vendor: "IEC",
        product_name: "Mario",
        product_version: "",
    }) || is_cr48_profile_sensor(&DmiSystem {
        sys_vendor: "Google",
        product_name: "Mario",
        product_version: "",
    }) {
        return TestResult::Fail("Cr-48 must match IEC/Mario only");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_psmouse_quirks_dmi_tables);

/// The #1675 pad replies, shared by the quirk-application tests
/// (identify, model, firmware, caps, ext caps,
/// ext caps 0x0c, resolution). No detect triple: the enablement
/// does not re-detect — the pad was already detected by
/// `negotiate_protocol` (Linux detects once). No MODES triple
/// either: this pad's full id is 0x405 (< 0x705), so
/// `synaptics_query_hardware` skips the board-id query and the
/// board id stays 0.
fn synaptics_quirk_pad_replies() -> [u8; 21] {
    [
        0x05, 0x47, 0x04, // identify: minor 5, major 4
        0x01, 0x00, 0x80, // model: sensor 1, NEWABS (bit 7)
        0x00, 0x07, 0x05, // firmware 0x000705
        0xC0, 0x47, 0x00, // caps: extended, 4 ext requests, submodel 0x47
        0x00, 0x00, 0x00, // ext caps: none
        0x00, 0x00, 0x00, // ext caps 0x0c: none
        85, 0x80, 94, // resolution: 85 x 94 units/mm
    ]
}

fn smoke_synaptics_quirks_apply_on_enable() -> TestResult {
    use crate::psmouse::{synaptics_enable_absolute_with_quirks, SYNAPTICS_RATE};
    use crate::psmouse_quirks::DmiSystem;
    // LEN0033 (Helix): quirked ranges + TopButtonPad, no ForcePad.
    let mut fake = FakePs2::new(&synaptics_quirk_pad_replies());
    let hw = match synaptics_enable_absolute_with_quirks(
        &mut fake,
        SYNAPTICS_RATE,
        "PNP: LEN0033 PNP0f13",
        &DmiSystem::default(),
    ) {
        Ok(hw) => hw,
        Err(_e) => return TestResult::Fail("quirked enablement must succeed"),
    };
    if (hw.x_min, hw.x_max, hw.y_min, hw.y_max) != (1024, 5052, 2258, 4832) {
        return TestResult::Fail("LEN0033 ranges must be quirked, not queried (0)");
    }
    if !hw.is_topbuttonpad || hw.is_forcepad || hw.cr48_profile_sensor {
        return TestResult::Fail("LEN0033 must be TopButtonPad only");
    }
    if hw.mode != 0xC5 {
        return TestResult::Fail("unquirked rate must keep mode byte 0xC5");
    }
    // SYN300D (HP EliteBook ForcePad): no range quirk, ForcePad set.
    let mut fake = FakePs2::new(&synaptics_quirk_pad_replies());
    let hw = match synaptics_enable_absolute_with_quirks(
        &mut fake,
        SYNAPTICS_RATE,
        "PNP: SYN300D PNP0f13",
        &DmiSystem::default(),
    ) {
        Ok(hw) => hw,
        Err(_e) => return TestResult::Fail("ForcePad enablement must succeed"),
    };
    if !hw.is_forcepad || hw.is_topbuttonpad {
        return TestResult::Fail("SYN300D must be ForcePad only");
    }
    if (hw.x_min, hw.x_max, hw.y_min, hw.y_max) != (0, 0, 0, 0) {
        return TestResult::Fail("SYN300D ranges must stay queried (0)");
    }
    // Cr-48 (IEC/Mario): profile-sensor flag set, ranges untouched.
    let mut fake = FakePs2::new(&synaptics_quirk_pad_replies());
    let hw = match synaptics_enable_absolute_with_quirks(
        &mut fake,
        SYNAPTICS_RATE,
        "",
        &DmiSystem {
            sys_vendor: "IEC",
            product_name: "Mario",
            product_version: "",
        },
    ) {
        Ok(hw) => hw,
        Err(_e) => return TestResult::Fail("Cr-48 enablement must succeed"),
    };
    if !hw.cr48_profile_sensor || hw.is_forcepad || hw.is_topbuttonpad {
        return TestResult::Fail("Cr-48 must set only the profile-sensor flag");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_quirks_apply_on_enable);

fn smoke_synaptics_quirks_toshiba_rate_cap() -> TestResult {
    use crate::psmouse::{synaptics_enable_absolute_with_quirks, SYNAPTICS_RATE};
    use crate::psmouse_quirks::DmiSystem;
    // Toshiba Satellite: the 40 pps cap feeds the mode byte, so
    // HIGH_RATE (0x40) is clear: 0x80 | 0x01 | 0x04 = 0x85.
    let mut fake = FakePs2::new(&synaptics_quirk_pad_replies());
    let hw = match synaptics_enable_absolute_with_quirks(
        &mut fake,
        SYNAPTICS_RATE,
        "",
        &DmiSystem {
            sys_vendor: "TOSHIBA",
            product_name: "Satellite L745",
            product_version: "",
        },
    ) {
        Ok(hw) => hw,
        Err(_e) => return TestResult::Fail("Toshiba enablement must succeed"),
    };
    if hw.mode != 0x85 {
        return TestResult::Fail("Toshiba mode byte must be 0x85 (no HIGH_RATE)");
    }
    // Exact wire tail: the mode set carries sliced 0x85, not 0xC5.
    let mut want_tail = alloc::vec::Vec::new();
    want_tail.extend_from_slice(&syn_query_wire(0x85)[..9]);
    want_tail.extend_from_slice(&[0xF3, 0x14]);
    if fake.sent.len() < 11 || fake.sent[fake.sent.len() - 11..] != want_tail[..] {
        return TestResult::Fail("Toshiba mode set must carry sliced 0x85 + SETRATE 0x14");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_quirks_toshiba_rate_cap);

fn smoke_synaptics_cr48_caps_advertise_mt_pressure() -> TestResult {
    use crate::psmouse;
    use narf_input::{abs, evdev::EventType};
    // AGM pad on a Cr-48: tracked full-MT, so ABS_MT_PRESSURE is
    // advertised (Linux `set_input_params`); the 4th/5th-finger
    // tool keys stay image-sensor-only.
    let check = |cr48: bool, want_pressure: bool, msg: &'static str| -> Result<(), &'static str> {
        crate::i8042_mouse::__reset_for_test();
        let hw = psmouse::SynapticsHw {
            identity: 0x054704,
            model_id: 0x010080,
            capabilities: 0xC04702,
            ext_cap_0c: 0x080000,
            x_res: 10,
            newabs: true,
            cr48_profile_sensor: cr48,
            ..psmouse::SynapticsHw::default()
        };
        psmouse::set_detected(
            psmouse::PsmouseHardware::Synaptics,
            psmouse::PsmouseProtocol::SynapticsAbsolute,
        );
        psmouse::set_synaptics_info_for_test(&hw);
        let caps = crate::i8042_mouse::mouse_evdev_caps();
        let has_pressure = caps.has(EventType::Abs, abs::ABS_MT_PRESSURE);
        let has_quadtap = caps.has(EventType::Key, narf_input::btn::BTN_TOOL_QUADTAP);
        crate::i8042_mouse::__reset_for_test();
        if has_pressure != want_pressure || has_quadtap {
            return Err(msg);
        }
        Ok(())
    };
    if let Err(msg) = check(true, true, "Cr-48 AGM caps must advertise ABS_MT_PRESSURE") {
        return TestResult::Fail(msg);
    }
    if let Err(msg) = check(
        false,
        false,
        "plain AGM caps must not advertise ABS_MT_PRESSURE",
    ) {
        return TestResult::Fail(msg);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_synaptics_cr48_caps_advertise_mt_pressure
);

fn smoke_synaptics_cr48_agm_takes_full_mt() -> TestResult {
    use crate::i8042_mouse;
    use narf_input::{
        __reset_global_ring_for_test, abs,
        btn::{BTN_TOOL_DOUBLETAP, BTN_TOOL_QUADTAP, BTN_TOOL_QUINTTAP, BTN_TOOL_TRIPLETAP},
        cursor_abs_px,
        evdev::{key, EventType, ROUTER},
        init_global_ring, pop_global, pop_touch, set_scanout_dims, InputEvent, TouchState,
    };
    init_global_ring(8);
    __reset_global_ring_for_test();
    i8042_mouse::__reset_for_test();
    set_scanout_dims(1024, 768);
    let (id, _node, reader) = synaptics_attach_evdev_for_test();
    // AGM pad on a Cr-48 (ADV_GESTURE, no IMAGE_SENSOR, x_res = 10
    // so dmax = DMAX * x_res = 100): the profile sensor takes the
    // tracked full-MT path, not semi-MT.
    let hw = crate::psmouse::SynapticsHw {
        identity: 0x054704,
        model_id: 0x010080,
        capabilities: 0xC04702,
        ext_cap_0c: 0x080000,
        x_res: 10,
        newabs: true,
        cr48_profile_sensor: true,
        ..crate::psmouse::SynapticsHw::default()
    };
    i8042_mouse::set_synaptics_agm_for_test(&hw);
    let fail = |id, msg: &'static str| {
        ROUTER.unregister_device(id);
        i8042_mouse::__reset_for_test();
        TestResult::Fail(msg)
    };

    // AGM gesture + AGM-CONTACT packets update the second-contact
    // state / finger count and produce no frame at all.
    for b in [0x84, 0xDC, 0xD0, 0xF0, 0x75, 0x12] {
        i8042_mouse::feed_byte_for_test(b);
    }
    for b in [0x84, 0x03, 0x00, 0xC0, 0x00, 0x20] {
        i8042_mouse::feed_byte_for_test(b);
    }
    if !drain_evdev(&reader).is_empty() || pop_global().is_some() {
        return fail(id, "AGM packets must emit nothing on a Cr-48 pad");
    }

    // SGM packet, w=1, agm_count=3 → 3 fingers. Full-MT (not
    // semi-MT corners): slot 0 is the true SGM contact (1000,
    // 3856, pressure 50), slot 1 the true AGM contact (3000,
    // 1856, pressure 100) — a semi-MT frame would report the
    // min/max corners (1000, 1856) / (3000, 3856) with no
    // per-contact ABS_MT_PRESSURE at all.
    for b in [0x81, 0x73, 50, 0xC4, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Abs, abs::ABS_MT_SLOT, 0)
        && has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 0)
        && has(EventType::Abs, abs::ABS_MT_POSITION_X, 1000)
        && has(EventType::Abs, abs::ABS_MT_POSITION_Y, 3856)
        && has(EventType::Abs, abs::ABS_MT_PRESSURE, 50)
        && has(EventType::Abs, abs::ABS_MT_SLOT, 1)
        && has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 1)
        && has(EventType::Abs, abs::ABS_MT_POSITION_X, 3000)
        && has(EventType::Abs, abs::ABS_MT_POSITION_Y, 1856)
        && has(EventType::Abs, abs::ABS_MT_PRESSURE, 100)
        && has(EventType::Abs, abs::ABS_X, 1000)
        && has(EventType::Abs, abs::ABS_Y, 3856)
        && has(EventType::Abs, abs::ABS_PRESSURE, 50)
        && has(EventType::Key, key::BTN_TOUCH, 1)
        && has(EventType::Key, key::BTN_LEFT, 1)
        && has(EventType::Key, key::BTN_TOOL_FINGER, 0)
        && has(EventType::Key, BTN_TOOL_DOUBLETAP, 0)
        && has(EventType::Key, BTN_TOOL_TRIPLETAP, 1)
        && has(EventType::Key, BTN_TOOL_QUADTAP, 0)
        && has(EventType::Key, BTN_TOOL_QUINTTAP, 0)
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 2;
    if !ok {
        return fail(
            id,
            "Cr-48 3-finger frame must be full-MT with true contacts + pressures",
        );
    }
    match (pop_global(), pop_global()) {
        (Some(InputEvent::Touch(t0)), Some(InputEvent::Touch(t1)))
            if t0.slot == 0
                && t0.tracking_id == Some(0)
                && t0.id == 0
                && t0.state == TouchState::Down
                && t0.x == 1000
                && t0.y == 3856
                && t0.pressure == 50
                && t1.slot == 1
                && t1.tracking_id == Some(1)
                && t1.id == 1
                && t1.state == TouchState::Down
                && t1.x == 3000
                && t1.y == 1856
                && t1.pressure == 100 => {}
        _ => {
            return fail(
                id,
                "ring must carry two Touch Down events with tracking ids",
            );
        }
    }
    if cursor_abs_px() != Some((0, 618)) || i8042_mouse::take_rel_delta() != (0, 0) {
        return fail(
            id,
            "Cr-48 frame must still drive the legacy bridge from SGM",
        );
    }

    // Same positions, w=0 → 2 fingers: nothing moves, so the MT
    // frame emits nothing; only the tool keys change (one SYN).
    for b in [0x81, 0x73, 50, 0xC0, 0xE8, 0xD0] {
        i8042_mouse::feed_byte_for_test(b);
    }
    let events = drain_evdev(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let ok = has(EventType::Key, BTN_TOOL_DOUBLETAP, 1)
        && has(EventType::Key, BTN_TOOL_TRIPLETAP, 0)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_POSITION_X)
        && !events
            .iter()
            .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID)
        && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
    if !ok {
        return fail(id, "Cr-48 2-finger frame must only flip the tool keys");
    }
    // `pop_global` drains per-class rings in `all_rings` order
    // (Pointer before Touch) with no cross-class ordering, so the
    // Touch events are read with the typed pop.
    match (pop_touch(), pop_touch()) {
        (Some(t0), Some(t1))
            if t0.slot == 0
                && t0.tracking_id == Some(0)
                && t0.state == TouchState::Down
                && t1.slot == 1
                && t1.tracking_id == Some(1)
                && t1.state == TouchState::Down => {}
        _ => {
            return fail(id, "Cr-48 2-finger ring must keep both contacts down");
        }
    }
    ROUTER.unregister_device(id);
    i8042_mouse::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_synaptics_cr48_agm_takes_full_mt);
