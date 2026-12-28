// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-crate smoke tests for `narf-input`.
//!
//! Tests register via `narf_kernel_test::kernel_test_in!` so the
//! runner groups output under the `"input"` subsystem.

use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_evdev_lifecycle_observer_can_query_router() -> TestResult {
    use crate::evdev::{DeviceCaps, DeviceChange, DeviceId, Router};
    use core::sync::atomic::{AtomicU8, Ordering};
    static OBSERVED: AtomicU8 = AtomicU8::new(0);
    fn observe(router: &Router, id: DeviceId, change: DeviceChange) {
        let present = router.caps(id).is_some() && router.device_ids().contains(&id);
        let bit = match (change, present) {
            (DeviceChange::Added, true) => 1,
            (DeviceChange::Removed, false) => 2,
            _ => 4,
        };
        OBSERVED.fetch_or(bit, Ordering::Relaxed);
    }
    OBSERVED.store(0, Ordering::Relaxed);
    let router = Router::new();
    router.set_device_change_hook(observe);
    let (id, node) = router.register_device(DeviceCaps::default());
    if OBSERVED.load(Ordering::Relaxed) != 1 || !node.is_alive() {
        return TestResult::Fail("registration observer cannot query the inserted device");
    }
    router.unregister_device(id);
    router.unregister_device(id);
    if OBSERVED.load(Ordering::Relaxed) != 3 || node.is_alive() {
        return TestResult::Fail("removal observer ran before cleanup or for an absent device");
    }
    TestResult::Pass
}
kernel_test_in!(
    "input/evdev",
    smoke_evdev_lifecycle_observer_can_query_router
);

/// Tracker #3723: the input core tracks current key/switch/
/// sound/abs/MT-slot state for EVIOCGKEY/GSW/GSND/GABS/
/// GMTSLOTS — a held key, closed lid, live contact and axis
/// value must read back, and releases must clear them.
fn smoke_evdev_device_state_tracks_events() -> TestResult {
    use crate::evdev::{DeviceCaps, EvdevEvent, EventType, Router};
    let router = Router::new();
    let mut caps = DeviceCaps::new();
    caps.add_key(30); // KEY_A
    caps.add_sw(crate::sw::SW_LID);
    caps.add_abs_info(
        crate::abs::ABS_MT_SLOT,
        crate::AxisInfo {
            min: 0,
            max: 4,
            fuzz: 0,
            flat: 0,
            res: 0,
        },
    );
    if !caps.has(EventType::Sw, crate::sw::SW_LID) {
        return TestResult::Fail("add_sw must declare EV_SW cap");
    }
    let (id, node) = router.register_device(caps);
    let ev = |type_, code, value| EvdevEvent {
        time: 0,
        type_,
        code,
        value,
    };
    node.dispatch(ev(EventType::Key, 30, 1));
    node.dispatch(ev(EventType::Key, 30, 2)); // autorepeat: still held
    node.dispatch(ev(EventType::Sw, crate::sw::SW_LID, 1));
    node.dispatch(ev(EventType::Abs, crate::abs::ABS_X, 1234));
    node.dispatch(ev(EventType::Abs, crate::abs::ABS_MT_SLOT, 2));
    node.dispatch(ev(EventType::Abs, crate::abs::ABS_MT_TRACKING_ID, 77));
    node.dispatch(ev(EventType::Abs, crate::abs::ABS_MT_POSITION_X, 500));
    let st = match router.device_state(id) {
        Some(st) => st,
        None => return TestResult::Fail("device_state missing"),
    };
    if !st.key.get(30) || !st.sw.get(crate::sw::SW_LID) {
        return TestResult::Fail("held key / closed lid must read back");
    }
    if st.abs[crate::abs::ABS_X as usize] != 1234 {
        return TestResult::Fail("ABS_X value must read back");
    }
    match st.mt_slot_values(crate::abs::ABS_MT_TRACKING_ID, 5) {
        Some(v) if v == [-1, -1, 77, -1, -1] => {}
        _ => return TestResult::Fail("MT tracking ids per slot wrong"),
    }
    match st.mt_slot_values(crate::abs::ABS_MT_POSITION_X, 5) {
        Some(v) if v[2] == 500 => {}
        _ => return TestResult::Fail("MT position per slot wrong"),
    }
    if st.mt_slot_values(crate::abs::ABS_X, 5).is_some() {
        return TestResult::Fail("non-MT axis must refuse GMTSLOTS");
    }
    node.dispatch(ev(EventType::Key, 30, 0));
    node.dispatch(ev(EventType::Sw, crate::sw::SW_LID, 0));
    node.dispatch(ev(EventType::Abs, crate::abs::ABS_MT_TRACKING_ID, -1));
    let st = node.device_state();
    if st.key.get(30) || st.sw.get(crate::sw::SW_LID) {
        return TestResult::Fail("release/open must clear state");
    }
    match st.mt_slot_values(crate::abs::ABS_MT_TRACKING_ID, 5) {
        Some(v) if v.iter().all(|t| *t == -1) => {}
        _ => return TestResult::Fail("contact release must clear tracking id"),
    }
    router.unregister_device(id);
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_evdev_device_state_tracks_events);

fn smoke_input_ring_push_pop_round_trip() -> TestResult {
    use crate::{EventRing, InputEvent, KeyCode, KeyEvent, Modifiers};
    let r = EventRing::new(4);
    if !r.push(InputEvent::Key(KeyEvent {
        code: KeyCode::A,
        pressed: true,
        modifiers: Modifiers::EMPTY,
    })) {
        return TestResult::Fail("push reported drop on empty ring");
    }
    let popped = match r.pop() {
        Some(e) => e,
        None => return TestResult::Fail("pop empty"),
    };
    if let InputEvent::Key(k) = popped {
        if k.code != KeyCode::A || !k.pressed {
            return TestResult::Fail("popped event mismatch");
        }
    } else {
        return TestResult::Fail("wrong variant");
    }
    if r.pop().is_some() {
        return TestResult::Fail("pop should now be empty");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_ring_push_pop_round_trip);

/// `dispatch_pointer_to_node` must emit relative motion AND button
/// transitions in a single evdev frame (one `SYN_REPORT`). Regression for
/// the PS/2 mouse only forwarding motion to evdev — clicks never reached
/// the compositor because the button `EV_KEY` events were dropped.
fn smoke_input_evdev_pointer_frame_carries_button() -> TestResult {
    use crate::evdev::{dispatch_pointer_to_node, key, rel, DeviceCaps, EventType, ROUTER};

    let mut caps = DeviceCaps::new();
    caps.add_rel(rel::REL_X);
    caps.add_rel(rel::REL_Y);
    caps.add_key(key::BTN_LEFT);
    let (id, node) = ROUTER.register_device(caps);
    let reader = match ROUTER.open_reader(id) {
        Some(r) => r,
        None => return TestResult::Fail("open_reader failed"),
    };

    // One packet: move (5, -3) with the left button going down.
    dispatch_pointer_to_node(&node, 5, -3, &[(key::BTN_LEFT, true)]);

    // Expect: REL_X=5, REL_Y=-3, KEY BTN_LEFT=1, then SYN_REPORT.
    let mut saw_relx = false;
    let mut saw_rely = false;
    let mut saw_btn = false;
    let mut saw_syn = false;
    while let Some(ev) = reader.poll_event() {
        match ev.type_ {
            EventType::Rel if ev.code == rel::REL_X && ev.value == 5 => saw_relx = true,
            EventType::Rel if ev.code == rel::REL_Y && ev.value == -3 => saw_rely = true,
            EventType::Key if ev.code == key::BTN_LEFT && ev.value == 1 => saw_btn = true,
            EventType::Syn => saw_syn = true,
            _ => {}
        }
    }
    ROUTER.unregister_device(id);

    if !saw_relx || !saw_rely {
        return TestResult::Fail("motion REL_X/REL_Y missing from pointer frame");
    }
    if !saw_btn {
        return TestResult::Fail("button BTN_LEFT press missing from pointer frame");
    }
    if !saw_syn {
        return TestResult::Fail("SYN_REPORT frame terminator missing");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_evdev_pointer_frame_carries_button);

fn smoke_input_evdev_abs_pointer_frame_is_absolute() -> TestResult {
    use crate::evdev::{dispatch_abs_pointer_to_node, key, DeviceCaps, EventType, ROUTER};
    use crate::{abs, AxisInfo};

    // An absolute pointer (virtio-tablet): ABS_X/ABS_Y with a range + buttons,
    // and crucially NO relative axes.
    let range = AxisInfo {
        min: 0,
        max: 0x7FFF,
        fuzz: 0,
        flat: 0,
        res: 0,
    };
    let mut caps = DeviceCaps::new();
    caps.add_abs_info(abs::ABS_X, range);
    caps.add_abs_info(abs::ABS_Y, range);
    caps.add_key(key::BTN_LEFT);
    // The range must round-trip so EVIOCGABS can report it (libinput drops an
    // absolute axis with an empty range).
    if caps.abs_info(abs::ABS_X).map(|a| a.max) != Some(0x7FFF) {
        return TestResult::Fail("abs_info range did not round-trip through DeviceCaps");
    }
    if caps.relbit.get(crate::evdev::rel::REL_X) {
        return TestResult::Fail("absolute pointer must not advertise REL_X");
    }

    let (id, node) = ROUTER.register_device(caps);
    let reader = match ROUTER.open_reader(id) {
        Some(r) => r,
        None => return TestResult::Fail("open_reader failed"),
    };

    // One frame: absolute position (16000, 12000) with the left button down.
    dispatch_abs_pointer_to_node(&node, 16000, 12000, true, &[(key::BTN_LEFT, true)]);

    let mut saw_absx = false;
    let mut saw_absy = false;
    let mut saw_btn = false;
    let mut saw_syn = false;
    let mut saw_rel = false;
    while let Some(ev) = reader.poll_event() {
        match ev.type_ {
            EventType::Abs if ev.code == abs::ABS_X && ev.value == 16000 => saw_absx = true,
            EventType::Abs if ev.code == abs::ABS_Y && ev.value == 12000 => saw_absy = true,
            EventType::Key if ev.code == key::BTN_LEFT && ev.value == 1 => saw_btn = true,
            EventType::Rel => saw_rel = true,
            EventType::Syn => saw_syn = true,
            _ => {}
        }
    }
    ROUTER.unregister_device(id);

    if saw_rel {
        return TestResult::Fail("absolute pointer frame must not emit EV_REL");
    }
    if !saw_absx || !saw_absy {
        return TestResult::Fail("absolute ABS_X/ABS_Y position missing from frame");
    }
    if !saw_btn {
        return TestResult::Fail("button BTN_LEFT press missing from absolute frame");
    }
    if !saw_syn {
        return TestResult::Fail("SYN_REPORT frame terminator missing");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_evdev_abs_pointer_frame_is_absolute);

fn smoke_input_ring_overflow_drops_oldest() -> TestResult {
    use crate::{EventRing, InputEvent, KeyCode, KeyEvent, Modifiers};
    let r = EventRing::new(2);
    let ev = |c: KeyCode| {
        InputEvent::Key(KeyEvent {
            code: c,
            pressed: true,
            modifiers: Modifiers::EMPTY,
        })
    };
    let _ = r.push(ev(KeyCode::A));
    let _ = r.push(ev(KeyCode::B));
    // Capacity reached; this push drops A.
    let clean = r.push(ev(KeyCode::C));
    if clean {
        return TestResult::Fail("third push reported clean on full ring");
    }
    if r.dropped() != 1 {
        return TestResult::Fail("dropped counter not bumped");
    }
    // Remaining events must be B, C in order.
    if let Some(InputEvent::Key(k)) = r.pop() {
        if k.code != KeyCode::B {
            return TestResult::Fail("expected B first after drop");
        }
    } else {
        return TestResult::Fail("ring unexpectedly empty");
    }
    if let Some(InputEvent::Key(k)) = r.pop() {
        if k.code != KeyCode::C {
            return TestResult::Fail("expected C second");
        }
    } else {
        return TestResult::Fail("ring unexpectedly empty");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_ring_overflow_drops_oldest);

fn smoke_input_from_evdev_covers_standard_codes() -> TestResult {
    use crate::KeyCode;
    // Spot-check the boundary cases that hand-coded ranges trip on:
    // 0/1 (Reserved/Escape), 70/71 (last contiguous / first keypad
    // gap), 84 (Linux gap → must be Unknown not UB), 86 (the 102nd key),
    // 87/88 (F11/F12), 100/101 (RightAlt yes, 101=KEY_LINEFEED no), 127 (Menu),
    // 0x110 (BTN_LEFT, not a KeyCode → Unknown).
    let cases: &[(u16, KeyCode)] = &[
        (0, KeyCode::Reserved),
        (1, KeyCode::Escape),
        (30, KeyCode::A),
        (42, KeyCode::LeftShift),
        (70, KeyCode::ScrollLock),
        (71, KeyCode::Kp7),
        (83, KeyCode::KpDot),
        (84, KeyCode::Unknown),
        (86, KeyCode::Key102nd),
        (87, KeyCode::F11),
        (88, KeyCode::F12),
        (89, KeyCode::Ro),
        (100, KeyCode::RightAlt),
        (101, KeyCode::Unknown),
        (102, KeyCode::Home),
        (111, KeyCode::Delete),
        (124, KeyCode::Yen),
        (125, KeyCode::LeftMeta),
        (127, KeyCode::Menu),
        (183, KeyCode::F13),
        (194, KeyCode::F24),
        (0x110, KeyCode::Unknown),
        (0xFFFF, KeyCode::Unknown),
    ];
    for &(code, expected) in cases {
        let got = KeyCode::from_evdev(code);
        if got != expected {
            return TestResult::Fail("from_evdev mapping mismatch");
        }
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_from_evdev_covers_standard_codes);

fn smoke_input_apply_modifiers_shift_press_release() -> TestResult {
    use crate::{apply_modifiers, KeyCode, Modifiers};
    let empty = Modifiers::EMPTY;
    let after_press = apply_modifiers(KeyCode::LeftShift, true, empty);
    if !after_press.contains(Modifiers::SHIFT) {
        return TestResult::Fail("shift press should set SHIFT");
    }
    let after_release = apply_modifiers(KeyCode::LeftShift, false, after_press);
    if after_release.contains(Modifiers::SHIFT) {
        return TestResult::Fail("shift release should clear SHIFT");
    }
    // CapsLock: toggles on press, no-op on release.
    let after_caps_press = apply_modifiers(KeyCode::CapsLock, true, empty);
    if !after_caps_press.contains(Modifiers::CAPS_LOCK) {
        return TestResult::Fail("capslock press should set CAPS_LOCK");
    }
    let after_caps_release = apply_modifiers(KeyCode::CapsLock, false, after_caps_press);
    if !after_caps_release.contains(Modifiers::CAPS_LOCK) {
        return TestResult::Fail("capslock release must not clear CAPS_LOCK");
    }
    // Non-modifier passes through unchanged.
    let after_letter = apply_modifiers(KeyCode::A, true, after_caps_press);
    if after_letter != after_caps_press {
        return TestResult::Fail("non-modifier press shouldn't alter modifier state");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_apply_modifiers_shift_press_release);

fn smoke_input_push_key_stamps_live_modifiers() -> TestResult {
    use crate::{
        __reset_modifiers_for_test, init_global_ring, pop_key, push_key, KeyCode, Modifiers,
    };
    init_global_ring(8);
    __reset_modifiers_for_test();
    // Drain anything stale.
    while pop_key().is_some() {}
    // Press LeftShift, then press A. The A event must carry SHIFT.
    let _ = push_key(KeyCode::LeftShift, true);
    let _ = push_key(KeyCode::A, true);
    let _ = push_key(KeyCode::A, false);
    let _ = push_key(KeyCode::LeftShift, false);
    let _shift_press = pop_key();
    let a_press = match pop_key() {
        Some(k) => k,
        None => return TestResult::Fail("A press not in ring"),
    };
    if a_press.code != KeyCode::A || !a_press.pressed {
        return TestResult::Fail("A press shape wrong");
    }
    if !a_press.modifiers.contains(Modifiers::SHIFT) {
        return TestResult::Fail("A press should carry SHIFT modifier");
    }
    let _a_release = pop_key();
    let shift_release = match pop_key() {
        Some(k) => k,
        None => return TestResult::Fail("Shift release not in ring"),
    };
    if shift_release.modifiers.contains(Modifiers::SHIFT) {
        return TestResult::Fail("Shift release should not carry SHIFT");
    }
    __reset_modifiers_for_test();
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_push_key_stamps_live_modifiers);

fn smoke_input_modifier_is_held_by_both_keys() -> TestResult {
    use crate::{
        __reset_modifiers_for_test, current_modifiers, update_modifiers, KeyCode, Modifiers,
    };
    __reset_modifiers_for_test();
    for (left, right, modifier) in [
        (KeyCode::LeftShift, KeyCode::RightShift, Modifiers::SHIFT),
        (KeyCode::LeftCtrl, KeyCode::RightCtrl, Modifiers::CTRL),
        (KeyCode::LeftAlt, KeyCode::RightAlt, Modifiers::ALT),
        (KeyCode::LeftMeta, KeyCode::RightMeta, Modifiers::META),
    ] {
        let both = update_modifiers(left, true) | update_modifiers(right, true);
        let one = update_modifiers(left, false);
        let none = update_modifiers(right, false);
        if both != modifier
            || one != modifier
            || none != Modifiers::EMPTY
            || current_modifiers() != Modifiers::EMPTY
        {
            __reset_modifiers_for_test();
            return TestResult::Fail("a modifier is not held until both of its keys are up");
        }
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_modifier_is_held_by_both_keys);

fn smoke_input_kind_default_domain() -> TestResult {
    use narf_drivers::BoundKind;
    if BoundKind::Input.default_domain() != 6 {
        return TestResult::Fail("Input domain != 6");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_kind_default_domain);

// ── RMI4 codec smokes ──────────────────────────────────────────────

fn smoke_rmi4_pdt_entry_round_trip() -> TestResult {
    use crate::rmi4::{PdtEntry, F11_2D_TOUCHPAD};
    // PDT entry: query/cmd/ctl/data bases at 0x40/0x41/0x42/0x43,
    // interrupt source count = 1, version = 0, function number = 0x11.
    let buf = [0x40, 0x41, 0x42, 0x43, 0x01, F11_2D_TOUCHPAD];
    let entry = PdtEntry::decode(&buf, 2)
        .expect("decode")
        .expect("non-terminal");
    if entry.function_number != F11_2D_TOUCHPAD {
        return TestResult::Fail("function number mismatch");
    }
    if entry.interrupt_source_count != 1 {
        return TestResult::Fail("IRQ source count lives in low 3 bits");
    }
    if entry.query_base != 0x40 || entry.data_base != 0x43 {
        return TestResult::Fail("base register layout lost");
    }
    if entry.page != 2 {
        return TestResult::Fail("decode must record the page it scanned");
    }
    // Page-qualified addresses: base registers are page-relative
    // (Linux `pdt->page_start + base`).
    if entry.query_addr() != 0x0240 || entry.data_addr() != 0x0243 {
        return TestResult::Fail("page-qualified address wrong");
    }
    TestResult::Pass
}
kernel_test_in!("input/rmi4", smoke_rmi4_pdt_entry_round_trip);

fn smoke_rmi4_pdt_terminator_short_circuits() -> TestResult {
    use crate::rmi4::PdtEntry;
    // Function number 0x00 = end-of-table.
    let buf = [0u8; 6];
    match PdtEntry::decode(&buf, 0).expect("decode") {
        None => TestResult::Pass,
        Some(_) => TestResult::Fail("function-number 0x00 must terminate the walk"),
    }
}
kernel_test_in!("input/rmi4", smoke_rmi4_pdt_terminator_short_circuits);

fn smoke_rmi4_pdt_ff_terminates_like_zero() -> TestResult {
    use crate::rmi4::PdtEntry;
    // Function number 0xFF = end-of-table too (Linux
    // `RMI4_END_OF_PDT`, `rmi_driver.h:36`) — the old code
    // skipped 0xFF slots and kept walking, registering
    // functions Linux never sees (issue #2777).
    let buf = [0x40, 0x41, 0x42, 0x43, 0x01, 0xFF];
    match PdtEntry::decode(&buf, 0).expect("decode") {
        None => TestResult::Pass,
        Some(_) => TestResult::Fail("function-number 0xFF must terminate the walk"),
    }
}
kernel_test_in!("input/rmi4", smoke_rmi4_pdt_ff_terminates_like_zero);

fn smoke_rmi4_f01_device_status_decode() -> TestResult {
    use crate::rmi4::F01DeviceStatus;
    // Unconfigured (bit 7) + status code 0x05 (Configuration CRC Failure).
    let s = F01DeviceStatus::decode(0x80 | 0x05);
    if s.status_code != 0x05 {
        return TestResult::Fail("status code lives in low nibble");
    }
    if !s.unconfigured {
        return TestResult::Fail("unconfigured bit lost");
    }
    if s.flash_programming_mode {
        return TestResult::Fail("flash-programming bit shouldn't be set");
    }
    TestResult::Pass
}
kernel_test_in!("input/rmi4", smoke_rmi4_f01_device_status_decode);

fn smoke_rmi4_f01_device_status_reset_and_fault() -> TestResult {
    use crate::rmi4::F01DeviceStatus;
    // Issue #2774: the reset trigger is UNCONFIGURED (bit 7,
    // Linux `rmi_f01_attention`) or status code 1 ("Reset
    // Occurred"); the hard-fault codes (2, 4–7) are observed,
    // not recovered.
    if !F01DeviceStatus::decode(0x80).reset_detected() {
        return TestResult::Fail("unconfigured alone must trigger reset recovery");
    }
    if !F01DeviceStatus::decode(0x81).reset_detected() {
        return TestResult::Fail("unconfigured + code 1 must trigger reset recovery");
    }
    if !F01DeviceStatus::decode(0x01).reset_detected() {
        return TestResult::Fail("code 1 alone must trigger reset recovery");
    }
    if F01DeviceStatus::decode(0x00).reset_detected() {
        return TestResult::Fail("code 0 configured must not trigger reset recovery");
    }
    if F01DeviceStatus::decode(0x40).reset_detected() {
        return TestResult::Fail("bootloader mode alone must not trigger reset recovery");
    }
    for code in [0x02u8, 0x04, 0x05, 0x06, 0x07] {
        let s = F01DeviceStatus::decode(code);
        if s.reset_detected() {
            return TestResult::Fail("fault codes must not trigger reset recovery");
        }
        if !s.status_is_fault() {
            return TestResult::Fail("fault codes must classify as faults");
        }
    }
    if F01DeviceStatus::decode(0x00).status_is_fault()
        || F01DeviceStatus::decode(0x01).status_is_fault()
    {
        return TestResult::Fail("OK / reset-occurred must not classify as faults");
    }
    TestResult::Pass
}
kernel_test_in!("input/rmi4", smoke_rmi4_f01_device_status_reset_and_fault);

fn smoke_rmi4_f01_device_control_byte_pack() -> TestResult {
    use crate::rmi4::{
        f01_device_control_byte, F01_CONFIGURED, F01_REPORT_RATE_HIGH, F01_SLEEP_NORMAL,
    };
    let b = f01_device_control_byte(F01_SLEEP_NORMAL, true, true);
    if b & F01_CONFIGURED == 0 {
        return TestResult::Fail("configured bit not set");
    }
    if b & F01_REPORT_RATE_HIGH == 0 {
        return TestResult::Fail("report-rate-high bit not set");
    }
    if (b & 0x03) != F01_SLEEP_NORMAL {
        return TestResult::Fail("sleep-mode field lost");
    }
    TestResult::Pass
}
kernel_test_in!("input/rmi4", smoke_rmi4_f01_device_control_byte_pack);

fn smoke_rmi4_finger_position_packing() -> TestResult {
    use crate::rmi4::Finger;
    // X = 0xABC (12 bits), Y = 0x123, w_x = 0x07, w_y = 0x05,
    // z = 0x80 (issue #2768, Linux `rmi_f11_abs_pos_process`).
    // X high byte = 0xAB; X low nibble = 0xC -> byte2[3..0].
    // Y high byte = 0x12; Y low nibble = 0x3 -> byte2[7..4].
    // byte3 = Wy<<4 | Wx = 0x57; byte4 = z.
    let buf = [0xAB, 0x12, 0x3C, 0x57, 0x80];
    let f = Finger::parse(&buf);
    if f.x != 0xABC {
        return TestResult::Fail("X 12-bit packing wrong");
    }
    if f.y != 0x123 {
        return TestResult::Fail("Y 12-bit packing wrong");
    }
    if f.w_x != 0x07 || f.w_y != 0x05 {
        return TestResult::Fail("touch widths lost");
    }
    if f.z != 0x80 {
        return TestResult::Fail("pressure (z) lost");
    }
    if !f.present {
        return TestResult::Fail("non-zero report should mark finger present");
    }
    TestResult::Pass
}
kernel_test_in!("input/rmi4", smoke_rmi4_finger_position_packing);

fn smoke_rmi4_touchpad_report_two_fingers() -> TestResult {
    use crate::rmi4::{Finger, TouchpadReport};
    // 2 fingers, each takes 2 bits. So state_bytes = 1.
    // States: finger0 = 01 (present), finger1 = 00 (no finger) ⇒ byte 0 = 0x01.
    // Finger 0 report: x=0x100, y=0x200, w_x=4, w_y=4
    //   byte 0 = 0x10 (X high)
    //   byte 1 = 0x20 (Y high)
    //   byte 2 = 0x00 (low nibbles)
    //   byte 3 = 0x44 (Wy<<4 | Wx)
    //   byte 4 = 0x00 (z)
    // Finger 1 report: all zeros
    let buf = [
        0x01, // state byte
        0x10, 0x20, 0x00, 0x44, 0x00, // finger 0
        0, 0, 0, 0, 0, // finger 1 (all zero)
    ];
    let r = TouchpadReport::parse(&buf, 2).expect("parse");
    if r.fingers.len() != 2 {
        return TestResult::Fail("expected 2 finger slots");
    }
    if !r.fingers[0].present {
        return TestResult::Fail("finger 0 should be present");
    }
    if r.fingers[1].present {
        return TestResult::Fail("finger 1 should be absent");
    }
    if r.fingers[0].x != 0x100 || r.fingers[0].y != 0x200 {
        return TestResult::Fail("finger 0 position decode wrong");
    }
    let _f: Finger = r.fingers[0]; // Copy compile-check
    TestResult::Pass
}
kernel_test_in!("input/rmi4", smoke_rmi4_touchpad_report_two_fingers);

fn smoke_rmi4_touchpad_report_inaccurate_dropped() -> TestResult {
    use crate::rmi4::TouchpadReport;
    // Issue #2769: state 2 (INACCURATE) is not a touch — Linux
    // `rmi_f11_abs_pos_process` maps it to `RMI_2D_OBJECT_NONE`.
    // Finger 0 state=2, finger 1 state=1 (present accurate):
    // state byte = 0b0110. Both carry identical report bytes;
    // only finger 1 may surface.
    let buf = [
        0b0110, 0x10, 0x20, 0x00, 0x44, 0x40, // finger 0 (inaccurate)
        0x10, 0x20, 0x00, 0x44, 0x40, // finger 1 (accurate)
    ];
    let r = TouchpadReport::parse(&buf, 2).expect("parse");
    if r.fingers[0].present {
        return TestResult::Fail("INACCURATE finger must be dropped");
    }
    if !r.fingers[1].present || r.fingers[1].z != 0x40 {
        return TestResult::Fail("accurate finger must surface with z");
    }
    TestResult::Pass
}
kernel_test_in!("input/rmi4", smoke_rmi4_touchpad_report_inaccurate_dropped);

fn smoke_rmi4_touchpad_report_rejects_short_buffer() -> TestResult {
    use crate::rmi4::{Rmi4Error, TouchpadReport};
    // 5 fingers needs 2 state bytes + 5*5 = 27 bytes total.
    // A block shorter than the state header itself is still
    // rejected: no finger state can be determined at all.
    let buf = [0u8; 1];
    match TouchpadReport::parse(&buf, 5) {
        Err(Rmi4Error::Short) => {}
        _ => return TestResult::Fail("header-short buffer must be rejected"),
    }
    // But a block that holds the state header and only some
    // finger blocks is NOT rejected any more (issue #2773):
    // it reports its complete fingers (here: none — 5 bytes
    // hold the 2 state bytes and 3 bytes of finger 0).
    let buf = [0u8; 5];
    match TouchpadReport::parse(&buf, 5) {
        Ok(r) if r.fingers.is_empty() => TestResult::Pass,
        _ => TestResult::Fail("header-complete short buffer must clamp to 0 fingers"),
    }
}
kernel_test_in!(
    "input/rmi4",
    smoke_rmi4_touchpad_report_rejects_short_buffer
);

fn smoke_rmi4_touchpad_report_truncated_clamps_to_complete_fingers() -> TestResult {
    use crate::rmi4::TouchpadReport;
    // Issue #2773: the old SMBus allocation (`1 + n * 5`)
    // delivered 26 bytes for a 5-finger part — one state byte
    // short of the 27-byte frame — and `parse` dropped the
    // whole frame. Linux reports the complete fingers
    // (`rmi_f11_finger_handler`: `abs_fingers = size / 5`).
    // 26-byte frame: 2 state bytes, fingers 0–3 complete,
    // finger 4 present in the state bits but missing its
    // last (z) byte.
    let mut buf = [0u8; 26];
    buf[0] = 0x55; // fingers 0–3: state 01 (present) each
    buf[1] = 0x01; // finger 4: state 01 (present)
    for i in 0..4 {
        let off = 2 + i * 5;
        buf[off] = 0x10 + i as u8; // X high
        buf[off + 1] = 0x20 + i as u8; // Y high
        buf[off + 2] = 0x00; // low nibbles
        buf[off + 3] = 0x44; // Wy<<4 | Wx
        buf[off + 4] = 0x40; // z
    }
    // Finger 4's truncated block: first 4 bytes only.
    buf[22] = 0x14;
    buf[23] = 0x24;
    buf[24] = 0x00;
    buf[25] = 0x04;
    let r = match TouchpadReport::parse(&buf, 5) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("truncated frame must parse, not fail"),
    };
    if r.fingers.len() != 4 {
        return TestResult::Fail("truncated frame must report exactly the 4 complete fingers");
    }
    for (i, f) in r.fingers.iter().enumerate() {
        if !f.present {
            return TestResult::Fail("complete finger must be present");
        }
        let want_x = (0x10 + i as u16) << 4;
        let want_y = (0x20 + i as u16) << 4;
        if f.x != want_x || f.y != want_y {
            return TestResult::Fail("complete finger position decode wrong");
        }
    }
    // The full 27-byte frame parses all 5 fingers.
    let mut full = [0u8; 27];
    full[..26].copy_from_slice(&buf);
    full[26] = 0x40; // finger 4 z
    let r = match TouchpadReport::parse(&full, 5) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("full frame must parse"),
    };
    if r.fingers.len() != 5 || !r.fingers[4].present {
        return TestResult::Fail("full frame must report all 5 fingers");
    }
    if r.fingers[4].x != 0x140 || r.fingers[4].y != 0x240 {
        return TestResult::Fail("finger 4 position decode wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "input/rmi4",
    smoke_rmi4_touchpad_report_truncated_clamps_to_complete_fingers
);

/// Issue #2788: a rel-only F$11 sensor reports 2 signed
/// bytes of motion per finger after the finger-state header
/// (Linux `f11_2d_construct_data` / `rmi_f11_rel_pos_report`).
/// The rel branch never consults the finger-state bits, so a
/// frame parses every complete pair — including fingers whose
/// state bits say absent — and the pump reports the non-zero
/// deltas.
fn smoke_rmi4_f11_rel_report_parse() -> TestResult {
    use crate::rmi4::{F11RelReport, Rmi4Error};
    // 2-finger rel-only frame: 1 state byte + 2x2 rel bytes.
    // Finger 0: (+5, -3); finger 1: (-128, +127) — the
    // extremes of the s8 range Linux clamps to.
    let buf = [0x00, 0x05, 0xFD, 0x80, 0x7F];
    let r = match F11RelReport::parse(&buf, 2, false) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("rel-only frame must parse"),
    };
    if r.fingers.len() != 2 {
        return TestResult::Fail("rel-only frame must report both fingers");
    }
    if r.fingers[0].x != 5 || r.fingers[0].y != -3 {
        return TestResult::Fail("finger 0 rel delta wrong");
    }
    if r.fingers[1].x != -128 || r.fingers[1].y != 127 {
        return TestResult::Fail("finger 1 rel delta wrong (s8 extremes)");
    }
    // The consumer-visible motion of one frame is the sum
    // (Linux reports each finger's REL_X/REL_Y and the input
    // core accumulates them).
    if r.summed_delta() != (-123, 124) {
        return TestResult::Fail("summed rel delta wrong");
    }
    // A frame with has_abs still sends the abs blocks: the
    // rel bytes start after state + 5 bytes per finger
    // (Linux's rel branch skips `abs_size` bytes).
    let mut buf = [0u8; 1 + 5 + 2];
    buf[6] = 0xFE; // -2
    buf[7] = 0x03; // +3
    let r = match F11RelReport::parse(&buf, 1, true) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("abs+rel frame must parse"),
    };
    if r.fingers.len() != 1 || r.fingers[0].x != -2 || r.fingers[0].y != 3 {
        return TestResult::Fail("rel bytes must follow the abs blocks");
    }
    // Truncation clamps to complete pairs: a trailing odd
    // byte is a truncated finger, not a delta.
    let buf = [0x00, 0x01, 0x02, 0x03];
    let r = match F11RelReport::parse(&buf, 2, false) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("truncated rel frame must parse, not fail"),
    };
    if r.fingers.len() != 1 || r.fingers[0].x != 1 || r.fingers[0].y != 2 {
        return TestResult::Fail("truncated rel frame must report only the complete pair");
    }
    // A block shorter than the state header itself is still
    // rejected: the rel offset cannot be located at all.
    let buf = [0u8; 1];
    match F11RelReport::parse(&buf, 5, false) {
        Err(Rmi4Error::Short) => {}
        _ => return TestResult::Fail("header-short rel buffer must be rejected"),
    }
    // Frame sizes: ceil(n/4) + n*2 rel-only, + n*5 with abs.
    if F11RelReport::rel_frame_size(1, false) != 3
        || F11RelReport::rel_frame_size(2, false) != 5
        || F11RelReport::rel_frame_size(5, false) != 12
        || F11RelReport::rel_frame_size(5, true) != 37
        || F11RelReport::rel_frame_size(10, false) != 23
    {
        return TestResult::Fail("F$11 rel frame sizes wrong");
    }
    TestResult::Pass
}
kernel_test_in!("input/rmi4", smoke_rmi4_f11_rel_report_parse);

fn smoke_rmi4_touchpad_report_frame_size() -> TestResult {
    use crate::rmi4::TouchpadReport;
    // Linux `f11_2d_construct_data`: ceil(n/4) + n*5.
    if TouchpadReport::frame_size(1) != 6
        || TouchpadReport::frame_size(2) != 11
        || TouchpadReport::frame_size(4) != 21
        || TouchpadReport::frame_size(5) != 27
        || TouchpadReport::frame_size(10) != 53
    {
        return TestResult::Fail("F$11 frame sizes must be ceil(n/4) + n*5");
    }
    TestResult::Pass
}
kernel_test_in!("input/rmi4", smoke_rmi4_touchpad_report_frame_size);

// ── Goodix GT911 smokes ────────────────────────────────────────────

extern crate alloc;

fn smoke_goodix_addresses_and_constants() -> TestResult {
    use crate::goodix::{
        I2C_ADDR_PRIMARY, I2C_ADDR_SECONDARY, MAX_TOUCH_POINTS, REG_POINT_BASE, REG_STATUS,
    };
    if I2C_ADDR_PRIMARY != 0x5D {
        return TestResult::Fail("primary I²C addr = 0x5D");
    }
    if I2C_ADDR_SECONDARY != 0x14 {
        return TestResult::Fail("secondary I²C addr = 0x14");
    }
    if MAX_TOUCH_POINTS != 10 {
        return TestResult::Fail("GT9xx family reports up to 10 simultaneous touches");
    }
    if REG_STATUS != 0x814E {
        return TestResult::Fail("status register = 0x814E");
    }
    if REG_POINT_BASE != 0x814F {
        return TestResult::Fail("first point register = 0x814F");
    }
    TestResult::Pass
}
kernel_test_in!("input/goodix", smoke_goodix_addresses_and_constants);

fn smoke_goodix_coord_report_decodes_two_fingers() -> TestResult {
    use crate::goodix::{CoordReport, STATUS_BUFFER_READY};
    // Status byte: buffer-ready + 2 touches.
    // Finger 0: track 0, x=400, y=240, size=10
    // Finger 1: track 1, x=600, y=300, size=12
    let mut buf = alloc::vec![STATUS_BUFFER_READY | 2];
    buf.push(0); // track id
    buf.extend_from_slice(&400u16.to_le_bytes());
    buf.extend_from_slice(&240u16.to_le_bytes());
    buf.extend_from_slice(&10u16.to_le_bytes());
    buf.push(0); // reserved
    buf.push(1); // track id
    buf.extend_from_slice(&600u16.to_le_bytes());
    buf.extend_from_slice(&300u16.to_le_bytes());
    buf.extend_from_slice(&12u16.to_le_bytes());
    buf.push(0);
    let r = CoordReport::parse(&buf).expect("parse");
    if !r.buffer_ready {
        return TestResult::Fail("buffer-ready bit lost");
    }
    if r.points.len() != 2 {
        return TestResult::Fail("expected 2 touch points");
    }
    if r.points[0].track_id != 0 || r.points[0].x != 400 || r.points[0].y != 240 {
        return TestResult::Fail("finger 0 decode wrong");
    }
    if r.points[1].x != 600 {
        return TestResult::Fail("finger 1 X decode wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "input/goodix",
    smoke_goodix_coord_report_decodes_two_fingers
);

fn smoke_goodix_coord_report_rejects_overflow() -> TestResult {
    use crate::goodix::{CoordReport, GoodixError};
    let buf = [0xFFu8; 64]; // status byte low nibble = 0xF (15) > 10
    match CoordReport::parse(&buf) {
        Err(GoodixError::BadCount) => TestResult::Pass,
        _ => TestResult::Fail("touch count > 10 must be rejected"),
    }
}
kernel_test_in!("input/goodix", smoke_goodix_coord_report_rejects_overflow);

fn smoke_goodix_coord_report_zero_touches_buffer_ready() -> TestResult {
    use crate::goodix::{CoordReport, STATUS_BUFFER_READY};
    let buf = [STATUS_BUFFER_READY];
    let r = CoordReport::parse(&buf).expect("parse");
    if !r.buffer_ready {
        return TestResult::Fail("buffer-ready flag lost");
    }
    if !r.points.is_empty() {
        return TestResult::Fail("zero touches → empty point list");
    }
    TestResult::Pass
}
kernel_test_in!(
    "input/goodix",
    smoke_goodix_coord_report_zero_touches_buffer_ready
);

fn smoke_goodix_config_checksum_round_trip() -> TestResult {
    use crate::goodix::{config_checksum_byte, verify_config};
    let body = alloc::vec![0x42u8; 184];
    let cs = config_checksum_byte(&body);
    let mut full = body.clone();
    full.push(cs);
    if verify_config(&full).is_err() {
        return TestResult::Fail("freshly-checksummed block must verify");
    }
    full[100] ^= 0xFF;
    if verify_config(&full).is_ok() {
        return TestResult::Fail("tampered block should fail to verify");
    }
    TestResult::Pass
}
kernel_test_in!("input/goodix", smoke_goodix_config_checksum_round_trip);

fn smoke_goodix_command_constants() -> TestResult {
    use crate::goodix::{CMD_CALIBRATION, CMD_READ_COORD, CMD_SOFT_RESET};
    if CMD_READ_COORD != 0 || CMD_SOFT_RESET != 0x02 || CMD_CALIBRATION != 0x04 {
        return TestResult::Fail("command-register byte values per §4.1");
    }
    TestResult::Pass
}
kernel_test_in!("input/goodix", smoke_goodix_command_constants);

// ═══════════════════════════════════════════════════════════════════════════════
// evdev layer smokes (10 required)
// ═══════════════════════════════════════════════════════════════════════════════

// ── 1. EvdevEvent wire-size matches Linux struct input_event (16 bytes) ───────

fn smoke_evdev_event_size_matches_linux() -> TestResult {
    use crate::evdev::EvdevEvent;
    // Linux 64-bit kernel struct input_event:
    //   time = 8 + 8 bytes, type u16 + code u16 + value i32 = 16 bytes.
    // Ref: include/uapi/linux/input.h struct input_event.
    if core::mem::size_of::<EvdevEvent>() != 16 {
        return TestResult::Fail("EvdevEvent must be 16 bytes to match Linux struct input_event");
    }
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_evdev_event_size_matches_linux);

// ── 2. Key + button + axis code constants match Linux ─────────────────────────

fn smoke_evdev_code_constants_pinned() -> TestResult {
    use crate::evdev::key;
    // Ref: include/uapi/linux/input-event-codes.h
    if key::KEY_A != 30 {
        return TestResult::Fail("KEY_A must be 30");
    }
    if key::BTN_LEFT != 0x110 {
        return TestResult::Fail("BTN_LEFT must be 0x110");
    }
    use crate::evdev::rel;
    if rel::REL_X != 0 {
        return TestResult::Fail("REL_X must be 0");
    }
    use crate::evdev::abs;
    if abs::ABS_X != 0 {
        return TestResult::Fail("ABS_X must be 0");
    }
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_evdev_code_constants_pinned);

// ── 3. Queue overflow → SYN_DROPPED emitted ───────────────────────────────────

fn smoke_evdev_queue_overflow_syn_dropped() -> TestResult {
    use crate::evdev::key::KEY_A;
    use crate::evdev::syn::SYN_DROPPED;
    use crate::evdev::{DeviceCaps, EvdevEvent, EventType, ROUTER};

    let mut caps = DeviceCaps::new();
    caps.add_key(KEY_A);
    let (id, node) = ROUTER.register_device(caps);

    // Fill ring to capacity (256 slots).
    for i in 0u32..256 {
        node.dispatch(EvdevEvent {
            time: i as u64,
            type_: EventType::Key,
            code: KEY_A,
            value: 1,
        });
    }
    // One more push causes overflow + SYN_DROPPED insertion.
    node.dispatch(EvdevEvent {
        time: 256,
        type_: EventType::Key,
        code: KEY_A,
        value: 0,
    });

    let reader = ROUTER.open_reader(id).expect("reader");
    let mut found_dropped = false;
    let mut limit = 300usize;
    while let Some(ev) = reader.poll_event() {
        if ev.type_ == EventType::Syn && ev.code == SYN_DROPPED {
            found_dropped = true;
            break;
        }
        limit -= 1;
        if limit == 0 {
            break;
        }
    }
    ROUTER.unregister_device(id);
    if !found_dropped {
        return TestResult::Fail("overflow did not produce SYN_DROPPED");
    }
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_evdev_queue_overflow_syn_dropped);

// ── 4. Capability bitmap: KEY_A + KEY_B reported, not KEY_C ───────────────────

fn smoke_evdev_capability_bitmap() -> TestResult {
    use crate::evdev::key::{KEY_A, KEY_B, KEY_C};
    use crate::evdev::{DeviceCaps, EventType};

    let mut caps = DeviceCaps::new();
    caps.add_key(KEY_A);
    caps.add_key(KEY_B);

    if !caps.has(EventType::Key, KEY_A) {
        return TestResult::Fail("KEY_A should be in caps");
    }
    if !caps.has(EventType::Key, KEY_B) {
        return TestResult::Fail("KEY_B should be in caps");
    }
    if caps.has(EventType::Key, KEY_C) {
        return TestResult::Fail("KEY_C should NOT be in caps");
    }
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_evdev_capability_bitmap);

// ── 4b. Identity + properties round-trip through the router ──────────────────

fn smoke_evdev_identity_round_trips_through_router() -> TestResult {
    use crate::evdev::{bus, prop, DeviceCaps, InputId, ROUTER};

    let mut caps = DeviceCaps::new();
    // The synthetic default every unplumbed producer still reports.
    if caps.name != "narf-input" || caps.id.bustype != bus::VIRTUAL {
        return TestResult::Fail("default caps must keep the virtual narf-input identity");
    }
    caps.set_identity(
        "ELAN09BD I2C-HID Touchpad",
        "i2c-ELAN0001/input0",
        "",
        InputId::new(bus::I2C, 0x04F3, 0x3045, 0x0001),
    );
    caps.add_prop(prop::POINTER);
    caps.add_prop(prop::BUTTONPAD);
    let (id, _node) = ROUTER.register_device(caps);
    let got = ROUTER.caps(id).expect("caps");
    ROUTER.unregister_device(id);
    if got.name != "ELAN09BD I2C-HID Touchpad"
        || got.phys != "i2c-ELAN0001/input0"
        || got.id != InputId::new(bus::I2C, 0x04F3, 0x3045, 0x0001)
        || !got.has_prop(prop::BUTTONPAD)
        || !got.has_prop(prop::POINTER)
        || got.has_prop(prop::DIRECT)
    {
        return TestResult::Fail("registered identity/properties did not round-trip");
    }
    TestResult::Pass
}
kernel_test_in!(
    "input/evdev",
    smoke_evdev_identity_round_trips_through_router
);

// ── 4c. MT slot-protocol-B frame: two contacts, move, primary hand-off ───────

fn smoke_evdev_mt_frame_two_contacts_and_release() -> TestResult {
    use crate::abs;
    use crate::evdev::{DeviceCaps, EventType, MtContactUpdate, MtEvdevState, ROUTER};

    let mut caps = DeviceCaps::new();
    caps.add_key(crate::btn::BTN_TOOL_FINGER);
    caps.add_key(crate::btn::BTN_TOOL_DOUBLETAP);
    let (id, node) = ROUTER.register_device(caps);
    let reader = ROUTER.open_reader(id).expect("reader");
    let mut state = MtEvdevState::new(2);
    let upd = |slot, active, tracking_id, x, y| MtContactUpdate {
        slot,
        active,
        tracking_id,
        x,
        y,
        pressure: None,
        touch_major: None,
        touch_minor: None,
        distance: None,
        tool_type: None,
    };

    // Frame 1: two contacts down — the frame the old I2C-HID path
    // collapsed to a single relative pointer.
    let n = state.dispatch_frame(
        &node,
        &[upd(0, true, 7, 100, 200), upd(1, true, 9, 300, 400)],
        false,
        false,
        false,
    );
    if n == 0 || state.active_contacts() != 2 {
        return TestResult::Fail("two-contact frame emitted nothing");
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
    if !has(EventType::Abs, abs::ABS_MT_SLOT, 1)
        || !has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 9)
        || !has(EventType::Abs, abs::ABS_MT_POSITION_X, 300)
        || !has(EventType::Abs, abs::ABS_X, 100)
        || !has(EventType::Key, crate::evdev::key::BTN_TOUCH, 1)
        || !has(EventType::Key, crate::btn::BTN_TOOL_DOUBLETAP, 1)
    {
        return TestResult::Fail("two-contact frame missing MT/ST events");
    }
    if events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1 {
        return TestResult::Fail("frame must carry exactly one SYN_REPORT");
    }

    // Frame 2: release slot 0 — tracking id -1, ABS_X/Y hand off to the
    // surviving slot-1 contact, BTN_TOUCH stays down. The middle button
    // is pressed in the same frame and must ride in the same SYN frame
    // as BTN_LEFT (issue #2782: `dispatch_frame` carries all three
    // integrated buttons).
    let n = state.dispatch_frame(&node, &[upd(0, false, 7, 100, 200)], true, false, true);
    if n == 0 || state.active_contacts() != 1 {
        return TestResult::Fail("release frame emitted nothing");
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
    if !has(EventType::Abs, abs::ABS_MT_TRACKING_ID, -1)
        || !has(EventType::Abs, abs::ABS_X, 300)
        || !has(EventType::Key, crate::evdev::key::BTN_LEFT, 1)
        || !has(EventType::Key, crate::evdev::key::BTN_MIDDLE, 1)
        || has(EventType::Key, crate::evdev::key::BTN_TOUCH, 0)
        || !has(EventType::Key, crate::btn::BTN_TOOL_DOUBLETAP, 0)
        || !has(EventType::Key, crate::btn::BTN_TOOL_FINGER, 1)
    {
        return TestResult::Fail("release frame must hand off primary and keep BTN_TOUCH");
    }
    // Frame 3 releases the last finger and the middle button together,
    // so the empty frame below is a genuine no-change frame.
    let _ = state.dispatch_frame(&node, &[upd(1, false, 9, 300, 400)], false, false, false);
    let mut released = false;
    while let Some(ev) = reader.poll_event() {
        released |=
            ev.type_ == EventType::Key && ev.code == crate::btn::BTN_TOOL_FINGER && ev.value == 0;
    }
    if !released || state.dispatch_frame(&node, &[], false, false, false) != 0 {
        ROUTER.unregister_device(id);
        return TestResult::Fail("finger release missing or unchanged frame emitted events");
    }
    ROUTER.unregister_device(id);
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_evdev_mt_frame_two_contacts_and_release);

// ── 4d. MT pointer emulation follows the OLDEST contact, not the lowest slot ──

fn smoke_evdev_mt_primary_is_oldest_contact() -> TestResult {
    use crate::abs;
    use crate::evdev::{DeviceCaps, EventType, MtContactUpdate, MtEvdevState, ROUTER};

    let mut caps = DeviceCaps::new();
    caps.add_key(crate::btn::BTN_TOOL_FINGER);
    caps.add_key(crate::btn::BTN_TOOL_DOUBLETAP);
    let (id, node) = ROUTER.register_device(caps);
    let reader = ROUTER.open_reader(id).expect("reader");
    let mut state = MtEvdevState::new(3);
    let upd = |slot, active, tracking_id, x, y| MtContactUpdate {
        slot,
        active,
        tracking_id,
        x,
        y,
        pressure: None,
        touch_major: None,
        touch_minor: None,
        distance: None,
        tool_type: None,
    };
    let drain = |reader: &crate::evdev::Reader| {
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        events
    };
    let has = |events: &alloc::vec::Vec<crate::evdev::EvdevEvent>,
               type_: EventType,
               code: u16,
               value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };

    // Frame 1: a finger lands on slot 1 first — it is the only
    // contact, so the pointer follows it.
    let n = state.dispatch_frame(&node, &[upd(1, true, 5, 300, 400)], false, false, false);
    if n == 0 || state.active_contacts() != 1 {
        ROUTER.unregister_device(id);
        return TestResult::Fail("slot-1-only frame emitted nothing");
    }
    let events = drain(&reader);
    if !has(&events, EventType::Abs, abs::ABS_X, 300) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("pointer must follow the lone slot-1 contact");
    }

    // Frame 2: a second finger lands on slot 0 (the lower slot) and
    // the slot-1 finger moves. Linux `input_mt_report_pointer_emulation`
    // keeps the pointer on the OLDEST contact (slot 1, id 5); the
    // lowest-slot rule would jump it to (100, 200).
    let n = state.dispatch_frame(
        &node,
        &[upd(0, true, 6, 100, 200), upd(1, true, 5, 310, 410)],
        false,
        false,
        false,
    );
    if n == 0 || state.active_contacts() != 2 {
        ROUTER.unregister_device(id);
        return TestResult::Fail("second-contact frame emitted nothing");
    }
    let events = drain(&reader);
    if !has(&events, EventType::Abs, abs::ABS_X, 310)
        || !has(&events, EventType::Abs, abs::ABS_Y, 410)
        || has(&events, EventType::Abs, abs::ABS_X, 100)
    {
        ROUTER.unregister_device(id);
        return TestResult::Fail("pointer must stay on the oldest contact (slot 1), not slot 0");
    }

    // Frame 3: the oldest contact lifts — the pointer hands off to
    // the surviving slot-0 contact.
    let n = state.dispatch_frame(&node, &[upd(1, false, 5, 310, 410)], false, false, false);
    if n == 0 || state.active_contacts() != 1 {
        ROUTER.unregister_device(id);
        return TestResult::Fail("oldest-contact release emitted nothing");
    }
    let events = drain(&reader);
    if !has(&events, EventType::Abs, abs::ABS_X, 100)
        || !has(&events, EventType::Abs, abs::ABS_Y, 200)
    {
        ROUTER.unregister_device(id);
        return TestResult::Fail("pointer must hand off to the surviving slot-0 contact");
    }
    let _ = state.dispatch_frame(&node, &[upd(0, false, 6, 100, 200)], false, false, false);
    ROUTER.unregister_device(id);
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_evdev_mt_primary_is_oldest_contact);

fn smoke_evdev_mt_primary_survives_trkid_wrap() -> TestResult {
    use crate::abs;
    use crate::evdev::{DeviceCaps, EventType, MtContactUpdate, MtEvdevState, ROUTER};

    let mut caps = DeviceCaps::new();
    caps.add_key(crate::btn::BTN_TOOL_FINGER);
    caps.add_key(crate::btn::BTN_TOOL_DOUBLETAP);
    let (id, node) = ROUTER.register_device(caps);
    let reader = ROUTER.open_reader(id).expect("reader");
    let mut state = MtEvdevState::new(2);
    let upd = |slot, active, tracking_id, x, y| MtContactUpdate {
        slot,
        active,
        tracking_id,
        x,
        y,
        pressure: None,
        touch_major: None,
        touch_minor: None,
        distance: None,
        tool_type: None,
    };

    // Frame 1: contact down on slot 0 with tracking id 0xfffe, just
    // below Linux `TRKID_MAX` (0xffff).
    let n = state.dispatch_frame(
        &node,
        &[upd(0, true, 0xfffe, 100, 200)],
        false,
        false,
        false,
    );
    if n == 0 {
        ROUTER.unregister_device(id);
        return TestResult::Fail("pre-wrap frame emitted nothing");
    }
    while reader.poll_event().is_some() {}

    // Frame 2: a second contact lands on slot 1 with id 0x0001 —
    // issued AFTER the wrap, so it is younger despite the smaller
    // id. The pointer must stay on slot 0 (and follow its move),
    // never jump to the lower tracking id.
    let n = state.dispatch_frame(
        &node,
        &[
            upd(0, true, 0xfffe, 110, 210),
            upd(1, true, 0x0001, 300, 400),
        ],
        false,
        false,
        false,
    );
    if n == 0 || state.active_contacts() != 2 {
        ROUTER.unregister_device(id);
        return TestResult::Fail("post-wrap frame emitted nothing");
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
    if !has(EventType::Abs, abs::ABS_X, 110) || has(EventType::Abs, abs::ABS_X, 300) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("pointer must stay on the pre-wrap (oldest) contact");
    }
    let _ = state.dispatch_frame(
        &node,
        &[
            upd(0, false, 0xfffe, 110, 210),
            upd(1, false, 0x0001, 300, 400),
        ],
        false,
        false,
        false,
    );
    ROUTER.unregister_device(id);
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_evdev_mt_primary_survives_trkid_wrap);

// ── 4e. MT frame tail: SGM position / hysteresis touch / pressure / count ────
//
// `dispatch_frame_with_tail` (Linux `synaptics_process_packet` tail,
// issue #2843): the tail overrides the emitter's standing rules for
// one frame — `primary` for `ABS_X/Y`, `touch` for `BTN_TOUCH`,
// `pressure` for frame `ABS_PRESSURE` (change-gated), and
// `tool_finger_count` for the `BTN_TOOL_*` keys (the pad-reported
// count, which may exceed the live slot count) — all inside the
// frame's single `SYN_REPORT`.
fn smoke_evdev_mt_frame_tail_overrides() -> TestResult {
    use crate::abs;
    use crate::evdev::{DeviceCaps, EventType, MtContactUpdate, MtEvdevState, MtFrameTail, ROUTER};

    let mut caps = DeviceCaps::new();
    caps.add_key(crate::btn::BTN_TOOL_FINGER);
    caps.add_key(crate::btn::BTN_TOOL_DOUBLETAP);
    caps.add_key(crate::btn::BTN_TOOL_TRIPLETAP);
    let (id, node) = ROUTER.register_device(caps);
    let reader = ROUTER.open_reader(id).expect("reader");
    let mut state = MtEvdevState::new(2);
    let upd = |slot, active, tracking_id, x, y| MtContactUpdate {
        slot,
        active,
        tracking_id,
        x,
        y,
        pressure: None,
        touch_major: None,
        touch_minor: None,
        distance: None,
        tool_type: None,
    };
    let drain = |reader: &crate::evdev::Reader| {
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        events
    };

    // Frame 1: two contacts down, tail says the pointer is the
    // second contact (300, 400), pressure 50, three fingers.
    // The default rules would report ABS_X/Y from slot 0
    // (100, 200) and DOUBLETAP for two live contacts; the tail
    // must win on both.
    let n = state.dispatch_frame_with_tail(
        &node,
        &[upd(0, true, 7, 100, 200), upd(1, true, 9, 300, 400)],
        false,
        false,
        false,
        Some(MtFrameTail {
            pressure: Some(50),
            tool_finger_count: Some(3),
            touch: Some(true),
            primary: Some((300, 400)),
            extra_buttons: None,
        }),
    );
    if n == 0 || state.active_contacts() != 2 {
        ROUTER.unregister_device(id);
        return TestResult::Fail("tailed two-contact frame emitted nothing");
    }
    let events = drain(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    if !has(EventType::Abs, abs::ABS_X, 300)
        || !has(EventType::Abs, abs::ABS_Y, 400)
        || !has(EventType::Abs, abs::ABS_PRESSURE, 50)
        || !has(EventType::Key, crate::evdev::key::BTN_TOUCH, 1)
        || !has(EventType::Key, crate::btn::BTN_TOOL_TRIPLETAP, 1)
        || has(EventType::Key, crate::btn::BTN_TOOL_DOUBLETAP, 1)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        ROUTER.unregister_device(id);
        return TestResult::Fail("tail must override primary, pressure and tool count");
    }

    // Frame 2: contacts unmoved, tail releases touch (hysteresis)
    // while the slots stay live, pressure and count unchanged.
    // Only the BTN_TOUCH release rides, still one SYN.
    let n = state.dispatch_frame_with_tail(
        &node,
        &[upd(0, true, 7, 100, 200), upd(1, true, 9, 300, 400)],
        false,
        false,
        false,
        Some(MtFrameTail {
            pressure: Some(50),
            tool_finger_count: Some(3),
            touch: Some(false),
            primary: Some((300, 400)),
            extra_buttons: None,
        }),
    );
    if n != 1 {
        ROUTER.unregister_device(id);
        return TestResult::Fail("touch-release frame must emit exactly one event");
    }
    let events = drain(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    if !has(EventType::Key, crate::evdev::key::BTN_TOUCH, 0)
        || events
            .iter()
            .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_PRESSURE)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        ROUTER.unregister_device(id);
        return TestResult::Fail("hysteresis release must not re-report pressure");
    }

    // Frame 3: both slots release, count drops to 0, pressure 0.
    let _ = state.dispatch_frame_with_tail(
        &node,
        &[upd(0, false, 7, 100, 200), upd(1, false, 9, 300, 400)],
        false,
        false,
        false,
        Some(MtFrameTail {
            pressure: Some(0),
            tool_finger_count: Some(0),
            touch: Some(false),
            primary: None,
            extra_buttons: None,
        }),
    );
    let events = drain(&reader);
    let has = |type_: EventType, code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    if !has(EventType::Abs, abs::ABS_PRESSURE, 0)
        || !has(EventType::Key, crate::btn::BTN_TOOL_TRIPLETAP, 0)
        || events
            .iter()
            .any(|e| e.type_ == EventType::Abs && (e.code == abs::ABS_X || e.code == abs::ABS_Y))
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        ROUTER.unregister_device(id);
        return TestResult::Fail("lift frame must release pressure and tool keys in one SYN");
    }
    ROUTER.unregister_device(id);
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_evdev_mt_frame_tail_overrides);

// F$30 extra buttons ride the frame tail (issue #4139): edges
// only, only for declared keys, inside the frame's one SYN.
fn smoke_evdev_mt_frame_tail_extra_buttons() -> TestResult {
    use crate::evdev::{key, DeviceCaps, EvdevEvent, EventType, MtEvdevState, MtFrameTail, ROUTER};
    let mut caps = DeviceCaps::new();
    caps.add_key(key::BTN_SIDE);
    caps.add_key(key::BTN_FORWARD);
    let (id, node) = ROUTER.register_device(caps);
    let reader = ROUTER.open_reader(id).expect("reader");
    let mut state = MtEvdevState::new(1);
    let tail = |extra| {
        Some(MtFrameTail {
            extra_buttons: Some(extra),
            ..Default::default()
        })
    };
    let _ =
        state.dispatch_frame_with_tail(&node, &[], false, false, false, tail([true, true, false]));
    let mut events = alloc::vec::Vec::new();
    while let Some(ev) = reader.poll_event() {
        events.push(ev);
    }
    let has = |events: &[EvdevEvent], code: u16, value: i32| {
        events
            .iter()
            .any(|e| e.type_ == EventType::Key && e.code == code && e.value == value)
    };
    if !has(&events, key::BTN_SIDE, 1)
        || has(&events, key::BTN_EXTRA, 1)
        || events.iter().filter(|e| e.type_ == EventType::Syn).count() != 1
    {
        ROUTER.unregister_device(id);
        return TestResult::Fail("extra buttons must emit declared edges in one SYN");
    }
    // Held state is silent; release emits the falling edge.
    let n =
        state.dispatch_frame_with_tail(&node, &[], false, false, false, tail([true, true, false]));
    if n != 0 {
        ROUTER.unregister_device(id);
        return TestResult::Fail("held extra buttons must not re-report");
    }
    let _ =
        state.dispatch_frame_with_tail(&node, &[], false, false, false, tail([false, false, true]));
    events.clear();
    while let Some(ev) = reader.poll_event() {
        events.push(ev);
    }
    if !has(&events, key::BTN_SIDE, 0) || !has(&events, key::BTN_FORWARD, 1) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("extra button release/press edges missing");
    }
    ROUTER.unregister_device(id);
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_evdev_mt_frame_tail_extra_buttons);

// ── 4f. MT tool type: reported on down / on change, only when declared ────────

fn smoke_evdev_mt_tool_type_reported_when_declared() -> TestResult {
    use crate::abs;
    use crate::evdev::{DeviceCaps, EventType, MtContactUpdate, MtEvdevState, ROUTER};
    use crate::{mt, AxisInfo};

    let tool_axis = AxisInfo {
        min: 0,
        max: mt::MT_TOOL_MAX,
        fuzz: 0,
        flat: 0,
        res: 0,
    };
    let mut caps = DeviceCaps::new();
    caps.add_abs_info(abs::ABS_MT_TOOL_TYPE, tool_axis);
    let (id, node) = ROUTER.register_device(caps);
    let reader = ROUTER.open_reader(id).expect("reader");
    let mut state = MtEvdevState::new(2);
    let upd = |slot, active, tracking_id, x, y, tool_type| MtContactUpdate {
        slot,
        active,
        tracking_id,
        x,
        y,
        pressure: None,
        touch_major: None,
        touch_minor: None,
        distance: None,
        tool_type,
    };
    let drain = |reader: &crate::evdev::Reader| {
        let mut events = alloc::vec::Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        events
    };
    let has = |events: &alloc::vec::Vec<crate::evdev::EvdevEvent>,
               type_: EventType,
               code: u16,
               value: i32| {
        events
            .iter()
            .any(|e| e.type_ == type_ && e.code == code && e.value == value)
    };
    let fail = |id, msg: &'static str| {
        ROUTER.unregister_device(id);
        TestResult::Fail(msg)
    };

    // Frame 1: finger down — the tool type rides with the new
    // contact (Linux `input_mt_report_slot_state`).
    let n = state.dispatch_frame(
        &node,
        &[upd(0, true, 0, 100, 200, Some(mt::MT_TOOL_FINGER))],
        false,
        false,
        false,
    );
    if n == 0 {
        return fail(id, "finger-down frame emitted nothing");
    }
    let events = drain(&reader);
    if !has(
        &events,
        EventType::Abs,
        abs::ABS_MT_TOOL_TYPE,
        mt::MT_TOOL_FINGER,
    ) {
        return fail(
            id,
            "finger down must report ABS_MT_TOOL_TYPE=MT_TOOL_FINGER",
        );
    }

    // Frame 2: the same finger moves with the same tool — no
    // re-report of an unchanged tool type.
    let n = state.dispatch_frame(
        &node,
        &[upd(0, true, 0, 110, 210, Some(mt::MT_TOOL_FINGER))],
        false,
        false,
        false,
    );
    if n == 0 {
        return fail(id, "finger-move frame emitted nothing");
    }
    let events = drain(&reader);
    if events
        .iter()
        .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TOOL_TYPE)
    {
        return fail(id, "unchanged tool type must not be re-reported");
    }

    // Frame 3: the held contact's tool changes to pen — the new
    // type is reported (Linux assigns a new tracking id and
    // re-reports the tool type on a tool change; the emitter
    // reports the type, the producer owns the id).
    let n = state.dispatch_frame(
        &node,
        &[upd(0, true, 0, 110, 210, Some(mt::MT_TOOL_PEN))],
        false,
        false,
        false,
    );
    if n == 0 {
        return fail(id, "tool-change frame emitted nothing");
    }
    let events = drain(&reader);
    if !has(
        &events,
        EventType::Abs,
        abs::ABS_MT_TOOL_TYPE,
        mt::MT_TOOL_PEN,
    ) {
        return fail(id, "tool change must report ABS_MT_TOOL_TYPE=MT_TOOL_PEN");
    }

    // Frame 4: release — no tool type on a release (Linux reports
    // only `ABS_MT_TRACKING_ID` -1).
    let n = state.dispatch_frame(
        &node,
        &[upd(0, false, 0, 110, 210, None)],
        false,
        false,
        false,
    );
    if n == 0 {
        return fail(id, "release frame emitted nothing");
    }
    let events = drain(&reader);
    if events
        .iter()
        .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TOOL_TYPE)
    {
        return fail(id, "release must not report a tool type");
    }
    ROUTER.unregister_device(id);

    // A node that does not declare the axis receives no tool-type
    // events even when the producer carries a tool (Linux reports
    // the tool type only if the absbit is set).
    let (id2, node2) = ROUTER.register_device(DeviceCaps::new());
    let reader2 = ROUTER.open_reader(id2).expect("reader");
    let mut state2 = MtEvdevState::new(1);
    let n = state2.dispatch_frame(
        &node2,
        &[upd(0, true, 0, 100, 200, Some(mt::MT_TOOL_FINGER))],
        false,
        false,
        false,
    );
    if n == 0 {
        return fail(id2, "undeclared-axis frame emitted nothing");
    }
    let events = drain(&reader2);
    if events
        .iter()
        .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_TOOL_TYPE)
    {
        return fail(id2, "node without ABS_MT_TOOL_TYPE must receive none");
    }
    ROUTER.unregister_device(id2);
    TestResult::Pass
}
kernel_test_in!(
    "input/evdev",
    smoke_evdev_mt_tool_type_reported_when_declared
);

// ── 5. Reader blocking-wait future yields when an event arrives ────────────────

fn smoke_evdev_reader_wait_future_resolves() -> TestResult {
    use crate::evdev::{DeviceCaps, EvdevEvent, EventType, ROUTER};
    use core::future::Future;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    let (id, node) = ROUTER.register_device(DeviceCaps::new());
    let reader = ROUTER.open_reader(id).expect("reader");

    // Poll the future before any event arrives — should be Pending.
    let mut fut = reader.wait_event_async();
    // SAFETY: we don't move `fut` after this pin.
    let mut fut = unsafe { core::pin::Pin::new_unchecked(&mut fut) };

    static VTABLE: RawWakerVTable = {
        unsafe fn clone(p: *const ()) -> RawWaker {
            RawWaker::new(p, &VTABLE)
        }
        unsafe fn wake(_: *const ()) {}
        unsafe fn wake_by_ref(_: *const ()) {}
        unsafe fn drop_waker(_: *const ()) {}
        RawWakerVTable::new(clone, wake, wake_by_ref, drop_waker)
    };
    let raw = RawWaker::new(core::ptr::null(), &VTABLE);
    // SAFETY: `raw` pairs a null data pointer with `VTABLE`, whose clone returns a
    // fresh RawWaker over the same null pointer and the same `'static` VTABLE, while
    // wake/wake_by_ref/drop are no-ops that never dereference the (unused) pointer.
    // This satisfies the RawWaker contract, so `Waker::from_raw` is sound.
    // SAFETY: Valid memory or trusted environment
    let waker = unsafe { Waker::from_raw(raw) };
    let mut cx = Context::from_waker(&waker);

    match fut.as_mut().poll(&mut cx) {
        Poll::Pending => {}
        Poll::Ready(_) => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("future should be Pending before event pushed");
        }
    }

    // Push an event — future should now resolve.
    node.dispatch(EvdevEvent {
        time: 0,
        type_: EventType::Key,
        code: crate::evdev::key::KEY_A,
        value: 1,
    });

    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(Some(ev)) => {
            ROUTER.unregister_device(id);
            if ev.type_ != EventType::Key {
                return TestResult::Fail("wrong event type from future");
            }
        }
        Poll::Ready(None) => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("future resolved to None before device removal");
        }
        Poll::Pending => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("future still Pending after event pushed");
        }
    }
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_evdev_reader_wait_future_resolves);

// ── 6. Many-readers fan-out (multiple readers can attach) ─────────────────────

fn smoke_evdev_many_readers_fanout() -> TestResult {
    use crate::evdev::{DeviceCaps, EvdevEvent, EventType, ROUTER};

    let (id, node) = ROUTER.register_device(DeviceCaps::new());
    let r1 = ROUTER.open_reader(id).expect("reader1");
    let r2 = ROUTER.open_reader(id).expect("reader2");
    let r3 = ROUTER.open_reader(id).expect("reader3");

    node.dispatch(EvdevEvent {
        time: 1,
        type_: EventType::Key,
        code: crate::evdev::key::KEY_A,
        value: 1,
    });
    node.dispatch(EvdevEvent {
        time: 2,
        type_: EventType::Key,
        code: crate::evdev::key::KEY_B,
        value: 1,
    });
    node.dispatch(EvdevEvent {
        time: 3,
        type_: EventType::Key,
        code: crate::evdev::key::KEY_A,
        value: 0,
    });

    let ev1 = r1.poll_event();
    let ev2 = r2.poll_event();
    let ev3 = r3.poll_event();

    ROUTER.unregister_device(id);

    // At least one reader must have seen an event (shared ring).
    let saw_event = ev1.is_some() || ev2.is_some() || ev3.is_some();
    drop((r1, r2, r3));
    if !saw_event {
        return TestResult::Fail("no reader received any event");
    }
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_evdev_many_readers_fanout);

// ── 7. uinput: create device with KEY_A cap, inject press, reader sees it ─────

fn smoke_uinput_inject_key_press() -> TestResult {
    use crate::evdev::key::KEY_A;
    use crate::evdev::DeviceCaps;
    use crate::evdev::{EventType, ROUTER};
    use crate::uinput::UserDevice;

    let mut caps = DeviceCaps::new();
    caps.add_key(KEY_A);
    let dev = UserDevice::create(caps);
    let id = dev.id();

    let reader = ROUTER.open_reader(id).expect("reader");
    dev.inject_key(KEY_A, true);

    let mut found = false;
    let mut limit = 10usize;
    while let Some(ev) = reader.poll_event() {
        if ev.type_ == EventType::Key && ev.code == KEY_A && ev.value == 1 {
            found = true;
        }
        limit -= 1;
        if limit == 0 {
            break;
        }
    }
    drop(dev); // unregisters device
    if !found {
        return TestResult::Fail("reader did not see KEY_A press from uinput");
    }
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_uinput_inject_key_press);

// ── 8. i8042 key dispatch helper → reader sees EV_KEY with correct code ───────

fn smoke_evdev_i8042_key_routes_to_evdev() -> TestResult {
    use crate::evdev::key::KEY_A;
    use crate::evdev::{DeviceCaps, EventType, ROUTER};

    let mut caps = DeviceCaps::new();
    caps.add_key(KEY_A);
    let (id, node) = ROUTER.register_device(caps);
    let reader = ROUTER.open_reader(id).expect("reader");

    // Use the i8042 driver helper directly.
    crate::evdev::dispatch_key_to_node(&node, KEY_A, true);

    let ev = reader.poll_event();
    ROUTER.unregister_device(id);
    match ev {
        Some(e) if e.type_ == EventType::Key && e.code == KEY_A && e.value == 1 => TestResult::Pass,
        Some(_) => TestResult::Fail("wrong event from i8042 key dispatch"),
        None => TestResult::Fail("no event from i8042 key dispatch"),
    }
}
kernel_test_in!("input/evdev", smoke_evdev_i8042_key_routes_to_evdev);

// ── 9. i8042 mouse motion helper → reader sees EV_REL/REL_X ──────────────────

fn smoke_evdev_i8042_mouse_routes_to_evdev() -> TestResult {
    use crate::evdev::{rel, DeviceCaps, EventType, ROUTER};

    let mut caps = DeviceCaps::new();
    caps.add_rel(rel::REL_X);
    caps.add_rel(rel::REL_Y);
    let (id, node) = ROUTER.register_device(caps);
    let reader = ROUTER.open_reader(id).expect("reader");

    crate::evdev::dispatch_rel_to_node(&node, 5, -3);

    let mut found_x = false;
    let mut limit = 10usize;
    while let Some(ev) = reader.poll_event() {
        if ev.type_ == EventType::Rel && ev.code == rel::REL_X && ev.value == 5 {
            found_x = true;
        }
        limit -= 1;
        if limit == 0 {
            break;
        }
    }
    ROUTER.unregister_device(id);
    if !found_x {
        return TestResult::Fail("REL_X event not seen from mouse dispatch");
    }
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_evdev_i8042_mouse_routes_to_evdev);

// ── 10. Drop device → SYN_DROPPED + reader handle invalidates ─────────────────

fn smoke_evdev_device_drop_invalidates_reader() -> TestResult {
    use crate::evdev::syn::SYN_DROPPED;
    use crate::evdev::{DeviceCaps, EventType, ROUTER};

    let (id, _node) = ROUTER.register_device(DeviceCaps::new());
    let reader = ROUTER.open_reader(id).expect("reader");

    ROUTER.unregister_device(id);

    let ev = reader.poll_event();
    match ev {
        Some(e) if e.type_ == EventType::Syn && e.code == SYN_DROPPED => {}
        Some(_) => return TestResult::Fail("expected SYN_DROPPED, got different event"),
        None => return TestResult::Fail("expected SYN_DROPPED, got None"),
    }
    if reader.is_valid() {
        return TestResult::Fail("reader should be invalid after device removal");
    }
    TestResult::Pass
}
kernel_test_in!("input/evdev", smoke_evdev_device_drop_invalidates_reader);

// Linux drivers/tty/sysrq.c: with Alt and SysRq held, the next key press is a
// SysRq command, is recorded, and is NOT delivered to readers; a plain key, or
// the letter with only Alt or only SysRq held, is delivered normally.
fn smoke_input_sysrq_alt_sysrq_t_is_a_command() -> TestResult {
    use crate::evdev::{dispatch_key_to_node, take_sysrq_request, DeviceCaps, EventType, ROUTER};
    const KEY_LEFTALT: u16 = 56;
    const KEY_SYSRQ: u16 = 99;
    const KEY_T: u16 = 20;

    let mut caps = DeviceCaps::new();
    for k in [KEY_LEFTALT, KEY_SYSRQ, KEY_T] {
        caps.add_key(k);
    }
    let (id, node) = ROUTER.register_device(caps);
    let reader = match ROUTER.open_reader(id) {
        Some(r) => r,
        None => return TestResult::Fail("open_reader failed"),
    };
    let _ = take_sysrq_request();
    let t_events = |reader: &crate::evdev::Reader| {
        let mut n = 0;
        while let Some(ev) = reader.poll_event() {
            if ev.type_ == EventType::Key && ev.code == KEY_T {
                n += 1;
            }
        }
        n
    };

    // A plain T is an ordinary key.
    dispatch_key_to_node(&node, KEY_T, true);
    dispatch_key_to_node(&node, KEY_T, false);
    if take_sysrq_request().is_some() || t_events(&reader) != 2 {
        return TestResult::Fail("a plain T was treated as a SysRq command");
    }
    // Alt alone, then SysRq alone: still ordinary.
    dispatch_key_to_node(&node, KEY_LEFTALT, true);
    dispatch_key_to_node(&node, KEY_T, true);
    dispatch_key_to_node(&node, KEY_T, false);
    dispatch_key_to_node(&node, KEY_LEFTALT, false);
    dispatch_key_to_node(&node, KEY_SYSRQ, true);
    dispatch_key_to_node(&node, KEY_T, true);
    dispatch_key_to_node(&node, KEY_T, false);
    dispatch_key_to_node(&node, KEY_SYSRQ, false);
    if take_sysrq_request().is_some() || t_events(&reader) != 4 {
        return TestResult::Fail("T with only Alt or only SysRq held was a SysRq command");
    }
    // Alt+SysRq+T: recorded, and the T press/release is swallowed.
    dispatch_key_to_node(&node, KEY_LEFTALT, true);
    dispatch_key_to_node(&node, KEY_SYSRQ, true);
    dispatch_key_to_node(&node, KEY_T, true);
    dispatch_key_to_node(&node, KEY_T, false);
    dispatch_key_to_node(&node, KEY_SYSRQ, false);
    dispatch_key_to_node(&node, KEY_LEFTALT, false);
    let req = take_sysrq_request();
    let delivered = t_events(&reader);
    ROUTER.unregister_device(id);
    if req != Some(KEY_T) {
        return TestResult::Fail("Alt+SysRq+T did not record a SysRq T command");
    }
    if delivered != 0 {
        return TestResult::Fail("the SysRq command key reached the reader");
    }
    if take_sysrq_request().is_some() {
        return TestResult::Fail("a SysRq request was taken twice");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_sysrq_alt_sysrq_t_is_a_command);

// Linux `drivers/tty/sysrq.c` keeps the Alt/SysRq state per input handle
// (`struct sysrq_state`, one per connected keyboard in `sysrq_connect`), so a
// modifier held on one keyboard never arms another. A device whose Alt is
// stuck down (or was unplugged mid-press) must not turn SysRq+T on a second
// keyboard into a command, and must not swallow that keyboard's T.
fn smoke_input_sysrq_state_is_per_device() -> TestResult {
    use crate::evdev::{dispatch_key_to_node, take_sysrq_request, DeviceCaps, EventType, ROUTER};
    const KEY_LEFTALT: u16 = 56;
    const KEY_SYSRQ: u16 = 99;
    const KEY_T: u16 = 20;

    let keyboard = || {
        let mut caps = DeviceCaps::new();
        for k in [KEY_LEFTALT, KEY_SYSRQ, KEY_T] {
            caps.add_key(k);
        }
        ROUTER.register_device(caps)
    };
    let (id_a, node_a) = keyboard();
    let (id_b, node_b) = keyboard();
    let reader_b = match ROUTER.open_reader(id_b) {
        Some(r) => r,
        None => return TestResult::Fail("open_reader failed"),
    };
    let _ = take_sysrq_request();

    // Alt held on keyboard A; SysRq+T on keyboard B.
    dispatch_key_to_node(&node_a, KEY_LEFTALT, true);
    dispatch_key_to_node(&node_b, KEY_SYSRQ, true);
    dispatch_key_to_node(&node_b, KEY_T, true);
    dispatch_key_to_node(&node_b, KEY_T, false);
    dispatch_key_to_node(&node_b, KEY_SYSRQ, false);
    dispatch_key_to_node(&node_a, KEY_LEFTALT, false);
    let req = take_sysrq_request();
    let mut t = 0;
    while let Some(ev) = reader_b.poll_event() {
        if ev.type_ == EventType::Key && ev.code == KEY_T {
            t += 1;
        }
    }
    ROUTER.unregister_device(id_a);
    ROUTER.unregister_device(id_b);
    if req.is_some() {
        return TestResult::Fail("Alt on one keyboard armed SysRq on another");
    }
    if t != 2 {
        return TestResult::Fail("the second keyboard's T was swallowed");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_sysrq_state_is_per_device);

/// The serial producers' fill never overfills the byte ring: it stops at
/// capacity and throttles, leaving the rest in the device, instead of letting
/// `EventRing::push` evict the oldest queued byte. Without the atomic room
/// check two producers (the UART IRQ and the reader's refill) could both push
/// into the last slot and cut a character out of the middle of the input.
fn smoke_input_fill_byte_ring_never_evicts() -> TestResult {
    crate::init_global_ring(64);
    crate::__reset_global_ring_for_test();
    while crate::pop_ascii_byte().is_some() {}
    let cap = crate::BYTE_RING_CAPACITY;
    let mut next = 0usize;
    let queued = crate::fill_byte_ring(
        || {
            next += 1;
            Some((next % 251) as u8)
        },
        usize::MAX,
    );
    let pulled = next;
    // A second producer finds no room and pulls nothing from its device.
    let mut second = 0usize;
    let queued2 = crate::fill_byte_ring(
        || {
            second += 1;
            Some(0xff)
        },
        usize::MAX,
    );
    let first = crate::pop_ascii_byte();
    let mut rest = 1usize;
    while crate::pop_ascii_byte().is_some() {
        rest += 1;
    }
    if queued != cap || pulled != cap {
        return TestResult::Fail("fill_byte_ring did not stop at the ring's capacity");
    }
    if queued2 != 0 || second != 0 {
        return TestResult::Fail("a fill of a full ring pulled a byte it could not queue");
    }
    if first != Some(1) || rest != cap {
        return TestResult::Fail("a queued serial byte was evicted");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_fill_byte_ring_never_evicts);

/// Every parked console reader is woken by serial input, not just the last
/// one to park. With `ttyS0` and the VTs separate ttys, a serial shell and the
/// getty on tty1 park at the same time; a single waker slot let the VT reader
/// overwrite the shell's waker, and the shell slept through its own input.
fn smoke_input_console_input_wakes_every_reader() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{RawWaker, RawWakerVTable, Waker};

    fn counter_waker(c: &Arc<AtomicUsize>) -> Waker {
        unsafe fn clone(p: *const ()) -> RawWaker {
            // SAFETY: `p` came from `Arc::into_raw` below.
            unsafe { Arc::increment_strong_count(p as *const AtomicUsize) };
            RawWaker::new(p, &VTABLE)
        }
        unsafe fn wake(p: *const ()) {
            // SAFETY: consumes the reference `clone`/`into_raw` handed out.
            let c = unsafe { Arc::from_raw(p as *const AtomicUsize) };
            c.fetch_add(1, Ordering::SeqCst);
        }
        unsafe fn wake_by_ref(p: *const ()) {
            // SAFETY: `p` is a live `Arc<AtomicUsize>` pointer.
            unsafe { &*(p as *const AtomicUsize) }.fetch_add(1, Ordering::SeqCst);
        }
        unsafe fn drop(p: *const ()) {
            // SAFETY: releases the reference this waker owned.
            unsafe { Arc::decrement_strong_count(p as *const AtomicUsize) };
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop);
        let p = Arc::into_raw(c.clone()) as *const ();
        // SAFETY: the vtable upholds the RawWaker contract for an Arc.
        unsafe { Waker::from_raw(RawWaker::new(p, &VTABLE)) }
    }

    crate::init_global_ring(64);
    crate::__reset_global_ring_for_test();
    let serial_reader = Arc::new(AtomicUsize::new(0));
    let vt_reader = Arc::new(AtomicUsize::new(0));
    crate::register_byte_waker(&counter_waker(&serial_reader));
    crate::register_byte_waker(&counter_waker(&vt_reader));
    let _ = crate::push_global(crate::InputEvent::AsciiByte(b'x'));
    narf_lib::deferred_wake::drain_and_wake();
    while crate::pop_ascii_byte().is_some() {}
    if serial_reader.load(Ordering::SeqCst) != 1 || vt_reader.load(Ordering::SeqCst) != 1 {
        return TestResult::Fail("console input did not wake every parked reader");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_console_input_wakes_every_reader);

// ── LED state (issue #768) ────────────────────────────────────────
// The input core owns the per-device LED bitmap; producers either
// register a sink (i8042) or poll `led_state` (I2C-HID pump).

static LED_SINK_LAST: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);
static LED_SINK_CALLS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn recording_led_sink(bitmap: u16) {
    LED_SINK_LAST.store(bitmap, core::sync::atomic::Ordering::SeqCst);
    LED_SINK_CALLS.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
}

fn smoke_input_evdev_led_caps_and_ev_led_state() -> TestResult {
    use crate::evdev::{led, DeviceCaps, EvdevEvent, EventType, ROUTER};
    use core::sync::atomic::Ordering;

    // Caps: add_led publishes the ledbit + EV_LED in EVIOCGBIT terms.
    let mut caps = DeviceCaps::new();
    if caps.has(EventType::Led, led::LED_CAPSL) {
        return TestResult::Fail("LED_CAPSL advertised before add_led");
    }
    caps.add_led(led::LED_NUML);
    caps.add_led(led::LED_CAPSL);
    caps.add_led(led::LED_SCROLLL);
    if !caps.has(EventType::Led, led::LED_NUML)
        || !caps.has(EventType::Led, led::LED_CAPSL)
        || !caps.has(EventType::Led, led::LED_SCROLLL)
    {
        return TestResult::Fail("add_led did not set the ledbit bits");
    }
    if caps.has(EventType::Led, led::LED_MAIL) {
        return TestResult::Fail("undeclared LED_MAIL advertised");
    }
    if caps.evbit & (1 << (EventType::Led as u16)) == 0 {
        return TestResult::Fail("EV_LED missing from evbit after add_led");
    }

    LED_SINK_LAST.store(0, Ordering::SeqCst);
    LED_SINK_CALLS.store(0, Ordering::SeqCst);
    let (id, node) = ROUTER.register_device(caps);
    node.set_led_sink(recording_led_sink);
    let ev = |code: u16, value: i32| EvdevEvent {
        time: 0,
        type_: EventType::Led,
        code,
        value,
    };

    // EV_LED set: state bit lands, sink fires once with the bitmap.
    node.dispatch(ev(led::LED_CAPSL, 1));
    if node.led_state() != (1 << led::LED_CAPSL) {
        return TestResult::Fail("EV_LED CAPSL=1 did not set the state bit");
    }
    if ROUTER.led_state(id) != Some(1 << led::LED_CAPSL) {
        return TestResult::Fail("ROUTER.led_state disagrees with the node");
    }
    if LED_SINK_CALLS.load(Ordering::SeqCst) != 1
        || LED_SINK_LAST.load(Ordering::SeqCst) != (1 << led::LED_CAPSL)
    {
        return TestResult::Fail("sink not fired exactly once with the new bitmap");
    }
    // Re-dispatching the same state is a no-op: no second sink call.
    node.dispatch(ev(led::LED_CAPSL, 1));
    if LED_SINK_CALLS.load(Ordering::SeqCst) != 1 {
        return TestResult::Fail("idempotent EV_LED re-set fired the sink again");
    }
    // Clear, then an out-of-range code is ignored entirely.
    node.dispatch(ev(led::LED_CAPSL, 0));
    if node.led_state() != 0 || LED_SINK_CALLS.load(Ordering::SeqCst) != 2 {
        return TestResult::Fail("EV_LED CAPSL=0 did not clear + fire");
    }
    node.dispatch(ev(led::LED_MAX + 1, 1));
    if node.led_state() != 0 || LED_SINK_CALLS.load(Ordering::SeqCst) != 2 {
        return TestResult::Fail("out-of-range EV_LED code changed state");
    }
    ROUTER.unregister_device(id);
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_evdev_led_caps_and_ev_led_state);

/// The LEDs show what `Router::set_leds` says, which the console calls for its lock
/// keys (`kbd_propagate_led_state`), also on a keyboard that comes later. The key
/// alone changes none.
fn smoke_input_evdev_leds_follow_the_router() -> TestResult {
    use crate::evdev::{key, led, DeviceCaps, EvdevEvent, EventType, ROUTER};
    use core::sync::atomic::Ordering;
    const CAPS: u16 = 1 << led::LED_CAPSL;

    LED_SINK_LAST.store(0, Ordering::SeqCst);
    LED_SINK_CALLS.store(0, Ordering::SeqCst);
    let mut caps = DeviceCaps::new();
    caps.add_key(key::KEY_CAPSLOCK);
    caps.add_led(led::LED_NUML);
    caps.add_led(led::LED_CAPSL);
    let (id, node) = ROUTER.register_device(caps.clone());
    ROUTER.set_leds(u16::MAX, 0);
    node.set_led_sink(recording_led_sink);
    let Some(reader) = ROUTER.open_reader(id) else {
        return TestResult::Fail("the device does not open");
    };
    while reader.poll_event().is_some() {}
    node.dispatch(EvdevEvent {
        time: 0,
        type_: EventType::Key,
        code: key::KEY_CAPSLOCK,
        value: 1,
    });
    let by_key = node.led_state();
    let _ = reader.poll_event();
    ROUTER.set_leds(CAPS, CAPS);
    let told = [reader.poll_event(), reader.poll_event()]
        .map(|ev| ev.map(|ev| (ev.type_, ev.code, ev.value)));
    let (late_id, late) = ROUTER.register_device(caps);
    let (early, later) = (node.led_state(), late.led_state());
    ROUTER.set_leds(CAPS, 0);
    let (early_off, late_off) = (node.led_state(), late.led_state());
    ROUTER.unregister_device(id);
    ROUTER.unregister_device(late_id);
    if by_key != 0 {
        return TestResult::Fail("a lock key changed an LED by itself");
    }
    if early != CAPS || later != CAPS || early_off != 0 || late_off != 0 {
        return TestResult::Fail("a keyboard does not show the LEDs of the router");
    }
    if told
        != [
            Some((EventType::Led, led::LED_CAPSL, 1)),
            Some((EventType::Syn, 0, 0)),
        ]
        || LED_SINK_CALLS.load(Ordering::SeqCst) != 2
        || LED_SINK_LAST.load(Ordering::SeqCst) != 0
    {
        return TestResult::Fail("clients or the driver were not told of an LED");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_evdev_leds_follow_the_router);

/// Long enough for a key with a delay and a period of 1 ms to repeat.
fn pass_time() {
    let end = narf_time::monotonic_ns() + 20_000_000;
    while narf_time::monotonic_ns() < end {
        narf_time::timer::run_timer_softirq();
        core::hint::spin_loop();
    }
}

/// `input_repeat_key`: a key that is held repeats, for the device's clients and for
/// the console, until it is released, and no other modifier state comes of it. One
/// of a keyboard that repeats by itself does not.
fn smoke_input_held_key_repeats() -> TestResult {
    use crate::evdev::{dispatch_key_to_node, DeviceCaps, EventType, ROUTER};
    use crate::KeyCode;
    crate::init_global_ring(64);
    crate::__reset_global_ring_for_test();
    crate::__reset_modifiers_for_test();
    let mut caps = DeviceCaps::new();
    caps.add_key(KeyCode::CapsLock as u16);
    let mut own = caps.clone();
    caps.add_rep();
    own.add_hardware_rep();
    let (id, node) = ROUTER.register_device(caps);
    let (own_id, own_node) = ROUTER.register_device(own);
    let (Some(reader), Some(own_reader)) = (ROUTER.open_reader(id), ROUTER.open_reader(own_id))
    else {
        return TestResult::Fail("the devices do not open");
    };
    for node in [&node, &own_node] {
        node.set_rep(1, 1);
        dispatch_key_to_node(node, KeyCode::CapsLock as u16, true);
    }
    let repeats = |reader: &crate::evdev::Reader| {
        core::iter::from_fn(|| reader.poll_event())
            .filter(|ev| ev.type_ == EventType::Key && ev.value == 2)
            .count()
    };
    pass_time();
    let held = repeats(&reader);
    let typed = core::iter::from_fn(crate::pop_key).find(|key| key.code == KeyCode::CapsLock);
    dispatch_key_to_node(&node, KeyCode::CapsLock as u16, false);
    let _ = repeats(&reader);
    pass_time();
    let released = repeats(&reader);
    let by_itself = repeats(&own_reader);
    ROUTER.unregister_device(id);
    ROUTER.unregister_device(own_id);
    crate::__reset_global_ring_for_test();
    if held < 2 || released != 0 {
        return TestResult::Fail("a key does not repeat while it is held, or goes on");
    }
    if by_itself != 0 {
        return TestResult::Fail("a key of a keyboard that repeats by itself repeats twice");
    }
    if typed.is_none_or(|key| !key.pressed || key.modifiers != crate::Modifiers::EMPTY) {
        return TestResult::Fail("the console does not get the repeats as they are");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_held_key_repeats);

/// A client that has a keyboard to itself has its LEDs, too: the console's come back
/// when the grab ends (`kbd_start`). A sink that is set later gets what is lit.
fn smoke_input_grabbed_keyboard_keeps_its_leds() -> TestResult {
    use crate::evdev::{led, DeviceCaps, ROUTER};
    use core::sync::atomic::Ordering;
    const CAPS: u16 = 1 << led::LED_CAPSL;

    ROUTER.set_leds(CAPS, 0);
    let mut caps = DeviceCaps::new();
    caps.add_led(led::LED_CAPSL);
    let (id, node) = ROUTER.register_device(caps);
    let Some(reader) = ROUTER.open_reader(id) else {
        return TestResult::Fail("the device does not open");
    };
    let grabbed = reader.grab();
    ROUTER.set_leds(CAPS, CAPS);
    let during = node.led_state();
    let let_go = reader.ungrab();
    let after = node.led_state();
    LED_SINK_LAST.store(0, Ordering::SeqCst);
    node.set_led_sink(recording_led_sink);
    let told = LED_SINK_LAST.load(Ordering::SeqCst);
    // The same when the client closes the device, or is revoked.
    let _ = reader.grab();
    ROUTER.set_leds(CAPS, 0);
    let still = node.led_state();
    drop(reader);
    let closed = node.led_state();
    ROUTER.unregister_device(id);
    if grabbed.is_err() || let_go.is_err() {
        return TestResult::Fail("the grab was refused");
    }
    if during & CAPS != 0 || still & CAPS == 0 {
        return TestResult::Fail("the console changed the LEDs of a grabbed keyboard");
    }
    if after & CAPS == 0 || closed & CAPS != 0 {
        return TestResult::Fail("the LEDs are not the console's again after the grab");
    }
    if told & CAPS == 0 {
        return TestResult::Fail("a new sink was not told of an LED that is on");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_grabbed_keyboard_keeps_its_leds);

/// `EVIOCSREP` and `KDKBDREP`: clients get an `EV_REP` event for what changes, and a
/// keyboard that repeats by itself gets the rate, of which it takes the nearest it
/// has.
fn smoke_input_repeat_rate_reaches_clients_and_driver() -> TestResult {
    use crate::evdev::{rep, DeviceCaps, EventType, ROUTER};
    fn takes_tens([delay, period]: [u32; 2]) -> [u32; 2] {
        [delay, period.next_multiple_of(10)]
    }
    let mut caps = DeviceCaps::new();
    caps.add_hardware_rep();
    let (id, node) = ROUTER.register_device(caps);
    let Some(reader) = ROUTER.open_reader(id) else {
        return TestResult::Fail("the device does not open");
    };
    node.set_rep_sink(takes_tens);
    node.set_rep(rep::REP_DEFAULT_DELAY_MS, 45);
    let told = [reader.poll_event(), reader.poll_event()]
        .map(|ev| ev.map(|ev| (ev.type_, ev.code, ev.value)));
    let now = node.rep();
    ROUTER.unregister_device(id);
    if told != [Some((EventType::Rep, rep::REP_PERIOD, 45)), None] {
        return TestResult::Fail("clients must hear of the value that changed, only");
    }
    if now != [rep::REP_DEFAULT_DELAY_MS, 50] {
        return TestResult::Fail("the rate is not the one that the keyboard took");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_repeat_rate_reaches_clients_and_driver);

/// The console hears of a key that SysRq takes as little as clients do, and both hear
/// of the release of one that was down before (`sysrq_handle_keypress`). A suspend
/// lets go of what is held.
fn smoke_input_console_key_follows_sysrq_and_suspend() -> TestResult {
    use crate::evdev::key::KEY_A;
    use crate::evdev::{dispatch_key_to_node, DeviceCaps, ROUTER};
    use crate::KeyCode;
    const KEY_T: u16 = KeyCode::T as u16;
    let mut caps = DeviceCaps::new();
    for code in [KeyCode::LeftAlt, KeyCode::SysRq, KeyCode::T, KeyCode::A] {
        caps.add_key(code as u16);
    }
    let (id, node) = ROUTER.register_device(caps);
    let before = node.console_key(KEY_T);
    for code in [KeyCode::A, KeyCode::LeftAlt, KeyCode::SysRq] {
        dispatch_key_to_node(&node, code as u16, true);
    }
    let taken = [KEY_T, KEY_A].map(|code| node.console_key(code));
    dispatch_key_to_node(&node, KEY_A, false);
    let released = !node.is_key_down(KEY_A);
    ROUTER.release_keys();
    let held = [KeyCode::LeftAlt, KeyCode::SysRq].map(|key| node.is_key_down(key as u16));
    let after = node.console_key(KEY_T);
    ROUTER.unregister_device(id);
    if before != KeyCode::T || taken != [KeyCode::Unknown, KeyCode::A] || !released {
        return TestResult::Fail("the console does not get the keys that SysRq leaves");
    }
    if held != [false; 2] || after != KeyCode::T {
        return TestResult::Fail("a key is still down after a suspend");
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_console_key_follows_sysrq_and_suspend);

// ── Secret key entry and the shared keymap ───────────────────────────────────

fn smoke_input_key_to_ascii_us_layout() -> TestResult {
    use crate::{key_to_ascii, KeyCode as K, Modifiers as M};
    let none = M::from_bits_truncate(0);
    let caps = M::CAPS_LOCK;
    let shift_caps = M::from_bits_truncate(M::SHIFT.bits() | M::CAPS_LOCK.bits());
    let cases = [
        (K::A, none, Some(b'a')),
        (K::A, M::SHIFT, Some(b'A')),
        (K::A, caps, Some(b'A')),
        (K::A, shift_caps, Some(b'a')),
        // Caps Lock leaves digits and punctuation alone (Linux KT_LATIN).
        (K::Key1, caps, Some(b'1')),
        (K::Key1, M::SHIFT, Some(b'!')),
        (K::Key1, shift_caps, Some(b'!')),
        (K::Slash, caps, Some(b'/')),
        (K::Slash, M::SHIFT, Some(b'?')),
        (K::Key102nd, none, Some(b'<')),
        (K::Key102nd, M::SHIFT, Some(b'>')),
        (K::Backspace, none, Some(0x7f)),
        (K::Enter, none, Some(b'\n')),
        (K::Escape, none, Some(0x1b)),
        (K::LeftShift, none, None),
        (K::F1, none, None),
    ];
    for &(code, mods, want) in &cases {
        if key_to_ascii(code, mods) != want {
            return TestResult::Fail("key_to_ascii differs from the Linux US keymap");
        }
    }
    TestResult::Pass
}
kernel_test_in!("input/keymap", smoke_input_key_to_ascii_us_layout);

fn smoke_input_secret_entry_diverts_keys() -> TestResult {
    use crate::{
        __reset_modifiers_for_test, begin_secret_entry, init_global_ring, pop_key, pop_secret_key,
        push_key, secret_entry_active, KeyCode,
    };
    init_global_ring(8);
    __reset_modifiers_for_test();
    while pop_key().is_some() {}
    let guard = match begin_secret_entry() {
        Some(g) => g,
        None => return TestResult::Fail("secret entry already active"),
    };
    if begin_secret_entry().is_some() {
        return TestResult::Fail("a second prompt must not share secret entry");
    }
    let _ = push_key(KeyCode::A, true);
    let _ = push_key(KeyCode::A, false);
    let leaked = pop_key();
    let first = pop_secret_key();
    let second = pop_secret_key();
    let third = pop_secret_key();
    // Queued but unread keys are wiped when the guard drops.
    let _ = push_key(KeyCode::B, true);
    drop(guard);
    let after_drop = pop_secret_key();
    let active = secret_entry_active();
    let _ = push_key(KeyCode::C, true);
    let normal = pop_key();
    __reset_modifiers_for_test();
    if leaked.is_some() {
        return TestResult::Fail("a secret keystroke reached the console key ring");
    }
    if !matches!(first, Some(k) if k.code == KeyCode::A && k.pressed)
        || !matches!(second, Some(k) if k.code == KeyCode::A && !k.pressed)
        || third.is_some()
    {
        return TestResult::Fail("secret queue lost or reordered keystrokes");
    }
    if after_drop.is_some() || active {
        return TestResult::Fail("dropping the guard must wipe the queue and end the mode");
    }
    if !matches!(normal, Some(k) if k.code == KeyCode::C) {
        return TestResult::Fail("keys must reach the console ring again after the prompt");
    }
    TestResult::Pass
}
kernel_test_in!("input/secret", smoke_input_secret_entry_diverts_keys);

fn smoke_input_secret_entry_withholds_evdev_keys() -> TestResult {
    use crate::begin_secret_entry;
    use crate::evdev::key::{BTN_LEFT, KEY_A};
    use crate::evdev::{dispatch_key_to_node, DeviceCaps, EvdevEvent, EventType, ROUTER};

    let mut caps = DeviceCaps::new();
    caps.add_key(KEY_A);
    caps.add_key(BTN_LEFT);
    let (id, node) = ROUTER.register_device(caps);
    let reader = match ROUTER.open_reader(id) {
        Some(r) => r,
        None => return TestResult::Fail("open_reader failed"),
    };
    let guard = match begin_secret_entry() {
        Some(g) => g,
        None => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("secret entry already active");
        }
    };
    dispatch_key_to_node(&node, KEY_A, true);
    node.dispatch(EvdevEvent {
        time: 0,
        type_: EventType::Msc,
        code: 4, // MSC_SCAN
        value: 0x70004,
    });
    dispatch_key_to_node(&node, BTN_LEFT, true);
    drop(guard);
    dispatch_key_to_node(&node, KEY_A, false);
    let mut keys = alloc::vec::Vec::new();
    let mut saw_msc = false;
    while let Some(ev) = reader.poll_event() {
        match ev.type_ {
            EventType::Key => keys.push((ev.code, ev.value)),
            EventType::Msc => saw_msc = true,
            _ => {}
        }
    }
    ROUTER.unregister_device(id);
    if saw_msc || keys.contains(&(KEY_A, 1)) {
        return TestResult::Fail("a keystroke typed during secret entry reached an evdev node");
    }
    if !keys.contains(&(BTN_LEFT, 1)) {
        return TestResult::Fail("pointer buttons must still pass during secret entry");
    }
    if !keys.contains(&(KEY_A, 0)) {
        return TestResult::Fail("keys must reach evdev again after the prompt");
    }
    TestResult::Pass
}
kernel_test_in!(
    "input/secret",
    smoke_input_secret_entry_withholds_evdev_keys
);

/// A key that is down when a prompt starts does not repeat into it, and a driver that
/// asks the node what is news still learns of every release.
fn smoke_input_secret_entry_keeps_track_of_keys() -> TestResult {
    use crate::evdev::key::KEY_A;
    use crate::evdev::{dispatch_key_to_node, DeviceCaps, EvdevEvent, EventType, ROUTER};
    use crate::{begin_secret_entry, pop_secret_key, KeyCode};
    const SHIFT: u16 = KeyCode::LeftShift as u16;

    let mut caps = DeviceCaps::new();
    caps.add_key(KEY_A);
    caps.add_key(SHIFT);
    caps.add_rep();
    let (id, node) = ROUTER.register_device(caps);
    node.set_rep(1, 1);
    let change = |code: u16, value: i32| {
        node.dispatch_change(EvdevEvent {
            time: 0,
            type_: EventType::Key,
            code,
            value,
        })
    };
    dispatch_key_to_node(&node, KEY_A, true);
    let Some(guard) = begin_secret_entry() else {
        ROUTER.unregister_device(id);
        return TestResult::Fail("secret entry already active");
    };
    pass_time();
    let typed = pop_secret_key();
    let news = [
        change(KEY_A, 0),
        change(SHIFT, 1),
        change(SHIFT, 0),
        change(KEY_A, 1),
    ];
    let down = [KEY_A, SHIFT].map(|code| node.is_key_down(code));
    pass_time();
    let again = pop_secret_key();
    drop(guard);
    ROUTER.unregister_device(id);
    if typed.is_some() || again.is_some() {
        return TestResult::Fail("a key that is held repeats into a prompt");
    }
    if news != [true; 4] || down != [true, false] {
        return TestResult::Fail("a prompt hides from the driver which keys are down");
    }
    TestResult::Pass
}
kernel_test_in!("input/secret", smoke_input_secret_entry_keeps_track_of_keys);

static POLLED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn count_poll() {
    POLLED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

fn smoke_input_keyboard_pollers_register_once() -> TestResult {
    use crate::secret::{__restore_keyboard_pollers_for_test, __take_keyboard_pollers_for_test};
    use crate::{poll_keyboards, register_keyboard_poller};
    use core::sync::atomic::Ordering;
    let saved = __take_keyboard_pollers_for_test();
    POLLED.store(0, Ordering::Relaxed);
    let first = register_keyboard_poller(count_poll);
    let again = register_keyboard_poller(count_poll);
    poll_keyboards();
    poll_keyboards();
    let calls = POLLED.load(Ordering::Relaxed);
    __restore_keyboard_pollers_for_test(saved);
    if !first || !again {
        return TestResult::Fail("registering a poller must succeed (twice is a no-op)");
    }
    if calls != 2 {
        return TestResult::Fail("each poll_keyboards must run each poller exactly once");
    }
    TestResult::Pass
}
kernel_test_in!("input/secret", smoke_input_keyboard_pollers_register_once);

fn smoke_input_prop_codes_match_linux() -> TestResult {
    use crate::evdev::prop;
    // Linux include/uapi/linux/input.h INPUT_PROP_* values; pairwise
    // distinct so EVIOCGPROP bits cannot alias two properties.
    let codes = [
        (prop::POINTER, 0x00),
        (prop::DIRECT, 0x01),
        (prop::BUTTONPAD, 0x02),
        (prop::SEMI_MT, 0x03),
        (prop::TOPBUTTONPAD, 0x04),
        (prop::POINTING_STICK, 0x05),
        (prop::ACCELEROMETER, 0x06),
        (prop::PRESSUREPAD, 0x07),
    ];
    for (i, (got, want)) in codes.iter().enumerate() {
        if got != want {
            return TestResult::Fail("INPUT_PROP code diverges from Linux");
        }
        if codes[..i].iter().any(|(prev, _)| prev == got) {
            return TestResult::Fail("INPUT_PROP codes must be pairwise distinct");
        }
    }
    TestResult::Pass
}
kernel_test_in!("input", smoke_input_prop_codes_match_linux);

/// A driver registers its device in its own protection domain, a client reads
/// it in another, and a third drops it.
fn smoke_evdev_device_of_a_driver_domain_is_shared() -> TestResult {
    use crate::evdev::{DeviceCaps, EvdevEvent, EventType, ROUTER};
    use narf_lib::id::DomainId;
    use narf_scheduler::domain_scope::BuiltinDomainScope;

    let (id, node) = {
        let _driver = BuiltinDomainScope::enter(DomainId::DRIVER_3);
        let mut caps = DeviceCaps::new();
        caps.name = alloc::string::String::from("Domain test keyboard");
        caps.add_key(crate::evdev::key::KEY_A);
        ROUTER.register_device(caps)
    };
    let _client = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
    let shared =
        narf_memory::is_shared(&*node) && narf_memory::is_shared(node.caps.name.as_bytes());
    let listed = ROUTER.nodes().iter().any(|n| n.id == id);
    let Some(reader) = ROUTER.open_reader(id) else {
        ROUTER.unregister_device(id);
        return TestResult::Fail("the device does not open");
    };
    {
        // More events than one queue holds, from the driver's domain.
        let _driver = BuiltinDomainScope::enter(DomainId::DRIVER_3);
        for time in 0..600 {
            node.dispatch(EvdevEvent {
                time,
                type_: EventType::Key,
                code: crate::evdev::key::KEY_A,
                value: (time % 2) as i32,
            });
            node.dispatch(EvdevEvent {
                time,
                type_: EventType::Syn,
                code: crate::evdev::syn::SYN_REPORT,
                value: 0,
            });
        }
    }
    let read = reader.poll_event().is_some();
    ROUTER.unregister_device(id);
    drop(reader);
    drop(node);
    if !shared || !listed {
        return TestResult::Fail("an input device is the driver's own memory");
    }
    if !read {
        return TestResult::Fail("a client of another domain reads no event");
    }
    TestResult::Pass
}
kernel_test_in!(
    "input/evdev",
    smoke_evdev_device_of_a_driver_domain_is_shared
);
