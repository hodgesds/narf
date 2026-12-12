// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Host tests for the shared System76 keyboard-backlight code: the
//! definitions, the method-path join, the shared quad codec and the
//! probe/hotkey state machine (checked against the Linux
//! `system76_acpi.c` behaviour step by step).

use crate::defs::{
    method_path, notify, DEVICE_PATH_MAX, GKBB, GKBL, HIDS, KBD_LED_NAME, KB_COLORS,
    KB_COLOR_WHITE, KB_LEVELS, METHOD_PATH_MAX, SKBB, SKBC, SKBL, SYSTEM76_ACPI_HID,
};
use crate::kbd::{next_color, setup_new, setup_old, Hotkey, KbdState, KbledType, Methods, Write};
use crate::quad;

fn state(brightness: u32, toggle_brightness: u32, color: u32) -> KbdState {
    KbdState {
        brightness,
        toggle_brightness,
        color,
    }
}

// ── defs ─────────────────────────────────────────────────────────────

#[test]
fn hids_buffer_matches_hid() {
    let mut expected = [0u8; 9];
    for (d, s) in expected.iter_mut().zip(SYSTEM76_ACPI_HID.bytes()) {
        *d = s;
    }
    assert_eq!(HIDS, &expected[..]);
    assert_eq!(SYSTEM76_ACPI_HID, "17761776");
}

#[test]
fn linux_names_and_tables() {
    assert_eq!(KBD_LED_NAME, "system76_acpi::kbd_backlight");
    assert_eq!(KB_LEVELS, [48, 72, 96, 144, 192, 255]);
    assert_eq!(KB_COLORS[0], KB_COLOR_WHITE);
    assert_eq!(KB_COLORS.len(), 7);
    assert!(KB_LEVELS.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(notify::SCREEN_LOCK, 0x85);
}

#[test]
fn method_path_joins_device_and_name() {
    let mut out = [0xAAu8; METHOD_PATH_MAX];
    let len = method_path(br"\_SB.PCI0.LPCB.EC0.S76D", &SKBC, &mut out).unwrap();
    assert_eq!(&out[..len], br"\_SB.PCI0.LPCB.EC0.S76D.SKBC");
}

#[test]
fn method_path_rejects_empty_and_long_devices() {
    let mut out = [0u8; METHOD_PATH_MAX];
    assert_eq!(method_path(b"", &SKBC, &mut out), None);
    let long = [b'A'; DEVICE_PATH_MAX + 1];
    assert_eq!(method_path(&long, &SKBC, &mut out), None);
    let max = [b'A'; DEVICE_PATH_MAX];
    assert_eq!(method_path(&max, &SKBC, &mut out), Some(METHOD_PATH_MAX));
    assert_eq!(&out[DEVICE_PATH_MAX..], b".SKBC");
}

// ── shared quad codec ────────────────────────────────────────────────

#[test]
fn quad_encodes_zero_and_one_integer_args() {
    let mut quads = [0u8; quad::QUAD_LEN];
    assert_eq!(quad::encode_integer_args(&[], &mut quads), Ok(0));
    assert_eq!(
        quad::encode_integer_args(&[0x00FF_FFFF], &mut quads),
        Ok(quad::QUAD_LEN)
    );
    assert_eq!(&quads[0..4], &quad::TAG_INTEGER.to_le_bytes());
    assert_eq!(&quads[4..8], &[0u8; 4]);
    assert_eq!(&quads[8..16], &0x00FF_FFFFu64.to_le_bytes());
    assert_eq!(&quads[16..32], &[0u8; 16]);
    // Two arguments do not fit in one quad.
    assert!(quad::encode_integer_args(&[1, 2], &mut quads).is_err());
}

#[test]
fn quad_decodes_integer_and_rejects_others() {
    let mut out = [0u8; 64];
    out[0..4].copy_from_slice(&quad::TAG_INTEGER.to_le_bytes());
    out[8..16].copy_from_slice(&72u64.to_le_bytes());
    assert_eq!(quad::decode_integer_result(&out[..32]), Ok(72));
    assert!(quad::decode_integer_result(&out[..31]).is_err());
    out[0..4].copy_from_slice(&quad::TAG_BUFFER.to_le_bytes());
    assert!(quad::decode_integer_result(&out).is_err());
}

// ── probe setup ──────────────────────────────────────────────────────

#[test]
fn new_interface_kinds() {
    let none = setup_new(Some(0));
    assert_eq!(none.kind, KbledType::None);
    assert!(!none.has_led());
    assert_eq!(none.methods, Methods::New);

    let white = setup_new(Some(1));
    assert_eq!(white.kind, KbledType::White);
    assert_eq!(white.max_brightness, 255);
    assert_eq!(white.toggle_brightness, 72);
    assert!(!white.write_white);

    let rgb = setup_new(Some(2));
    assert_eq!(rgb.kind, KbledType::Rgb);
    assert_eq!(rgb.max_brightness, 255);
    assert_eq!(rgb.toggle_brightness, 72);
    assert!(rgb.write_white);
}

#[test]
fn new_interface_unknown_or_failed_read_still_registers() {
    // Linux stores the raw value; no case matches, the LED registers
    // with the LED core's default maximum (255) and toggle 0.
    for gkbk in [Some(3), Some(u64::MAX), None] {
        let s = setup_new(gkbk);
        assert_eq!(s.kind, KbledType::Other);
        assert!(s.has_led());
        assert_eq!(s.max_brightness, 255);
        assert_eq!(s.toggle_brightness, 0);
        assert!(!s.write_white);
    }
    // The value is truncated to an `int` first.
    assert_eq!(setup_new(Some(0x1_0000_0002)).kind, KbledType::Rgb);
}

#[test]
fn old_interface_kinds() {
    let rgb = setup_old(true);
    assert_eq!(rgb.methods, Methods::Old);
    assert_eq!(rgb.kind, KbledType::Rgb);
    assert_eq!(rgb.max_brightness, 255);
    assert_eq!(rgb.toggle_brightness, 72);

    let white = setup_old(false);
    assert_eq!(white.kind, KbledType::White);
    assert_eq!(white.max_brightness, 5);
    assert_eq!(white.toggle_brightness, 0);
    assert!(white.has_led());
}

#[test]
fn method_pairs() {
    assert_eq!(Methods::New.get(), GKBB);
    assert_eq!(Methods::New.set(), SKBB);
    assert_eq!(Methods::Old.get(), GKBL);
    assert_eq!(Methods::Old.set(), SKBL);
}

#[test]
fn state_after_probe() {
    let s = KbdState::after_probe(&setup_new(Some(2)));
    assert_eq!(s, state(0, 72, KB_COLOR_WHITE));
    let s = KbdState::after_probe(&setup_old(false));
    assert_eq!(s, state(0, 0, 0));
}

// ── hotkeys ──────────────────────────────────────────────────────────

#[test]
fn notify_decode() {
    assert_eq!(Hotkey::from_notify(0x80), Some(Hotkey::Hardware));
    assert_eq!(Hotkey::from_notify(0x81), Some(Hotkey::Toggle));
    assert_eq!(Hotkey::from_notify(0x82), Some(Hotkey::Down));
    assert_eq!(Hotkey::from_notify(0x83), Some(Hotkey::Up));
    assert_eq!(Hotkey::from_notify(0x84), Some(Hotkey::Color));
    assert_eq!(Hotkey::from_notify(0x85), None);
    assert_eq!(Hotkey::from_notify(0), None);
}

#[test]
fn led_set_caches_then_writes() {
    let mut s = state(0, 72, 0);
    assert_eq!(s.set_brightness(144), Write::Brightness(144));
    assert_eq!(s.brightness, 144);
}

#[test]
fn toggle_remembers_and_restores() {
    let mut s = state(144, 72, 0);
    assert_eq!(
        s.hotkey(Hotkey::Toggle, KbledType::White),
        Some(Write::Brightness(0))
    );
    assert_eq!(s, state(0, 144, 0));
    assert_eq!(
        s.hotkey(Hotkey::Toggle, KbledType::White),
        Some(Write::Brightness(144))
    );
    assert_eq!(s, state(144, 144, 0));
}

#[test]
fn down_walks_levels_and_stops_at_lowest() {
    let mut s = state(255, 72, 0);
    assert_eq!(
        s.hotkey(Hotkey::Down, KbledType::White),
        Some(Write::Brightness(192))
    );
    // Between levels: the next lower one.
    let mut s2 = state(100, 72, 0);
    assert_eq!(
        s2.hotkey(Hotkey::Down, KbledType::White),
        Some(Write::Brightness(96))
    );
    // At or below the lowest level: nothing.
    s.brightness = 48;
    assert_eq!(s.hotkey(Hotkey::Down, KbledType::White), None);
    assert_eq!(s.brightness, 48);
    // Off: restore the toggle level.
    s.brightness = 0;
    assert_eq!(
        s.hotkey(Hotkey::Down, KbledType::White),
        Some(Write::Brightness(72))
    );
}

#[test]
fn up_walks_levels_and_stops_at_highest() {
    let mut s = state(48, 72, 0);
    assert_eq!(
        s.hotkey(Hotkey::Up, KbledType::White),
        Some(Write::Brightness(72))
    );
    assert_eq!(s.brightness, 72);
    s.brightness = 255;
    assert_eq!(s.hotkey(Hotkey::Up, KbledType::White), None);
    s.brightness = 0;
    assert_eq!(
        s.hotkey(Hotkey::Up, KbledType::White),
        Some(Write::Brightness(72))
    );
}

#[test]
fn color_cycles_only_on_rgb() {
    let mut s = state(72, 72, KB_COLOR_WHITE);
    assert_eq!(s.hotkey(Hotkey::Color, KbledType::White), None);
    assert_eq!(s.hotkey(Hotkey::Color, KbledType::Other), None);
    assert_eq!(
        s.hotkey(Hotkey::Color, KbledType::Rgb),
        Some(Write::Color(0x00_00FF))
    );
    assert_eq!(s.color, 0x00_00FF);
    // Off: the colour key turns the keyboard back on instead.
    s.brightness = 0;
    assert_eq!(
        s.hotkey(Hotkey::Color, KbledType::Rgb),
        Some(Write::Brightness(72))
    );
    assert_eq!(s.color, 0x00_00FF);
}

#[test]
fn next_color_wraps_and_resets_unknown() {
    for (i, c) in KB_COLORS.iter().enumerate() {
        let expected = KB_COLORS[(i + 1) % KB_COLORS.len()];
        assert_eq!(next_color(*c), expected);
    }
    assert_eq!(next_color(0x12_3456), KB_COLOR_WHITE);
}

#[test]
fn hardware_read_ignores_negative() {
    let mut s = state(72, 72, 0);
    s.hardware_changed(5);
    assert_eq!(s.brightness, 5);
    // `system76_get`'s `-ENODEV`, or any value negative as an `int`.
    s.hardware_changed(0xFFFF_FFED);
    assert_eq!(s.brightness, 5);
    assert_eq!(s.hotkey(Hotkey::Hardware, KbledType::White), None);
}
