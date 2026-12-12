// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2008-2010 Henrik Rydberg
// Copyright (c) 1999-2002 Vojtech Pavlik
// Copyright (c) 2003-2004 Dmitry Torokhov
// Copyright (C) 2001 Stefan Gmeiner <riddlebox@freesurf.ch>
// Copyright (c) 1997 C. Scott Ananian <cananian@alumni.priceton.edu>
// Copyright (c) 1998-2000 Bruce Kalk <kall@compass.com>
// Copyright (c) 2003 Neil Brown <neilb@cse.unsw.edu.au>
// Copyright (c) 2003-2005 Peter Osterlund <petero2@telia.com>
// Copyright (c) 2004 Dmitry Torokhov <dtor@mail.ru>
// Copyright (c) 2005 Vojtech Pavlik <vojtech@suse.cz>
// Copyright (c) 2009 Sebastian Kapfer <sebastian_kapfer@gmx.net>
// Linux sources for portions of this file:
// - drivers/input/input-mt.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/input/input-mt.c
//   Original authors: Henrik Rydberg
// - drivers/input/mouse/psmouse-base.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/input/mouse/psmouse-base.c
//   Original authors: Vojtech Pavlik, Dmitry Torokhov
// - drivers/input/mouse/synaptics.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/input/mouse/synaptics.c
//   Original authors: Stefan Gmeiner, C. Scott Ananian, Bruce Kalk
// - drivers/input/mouse/alps.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/input/mouse/alps.c
//   Original authors: Neil Brown, Peter Osterlund, Dmitry Torokhov, Vojtech Pavlik, Sebastian Kapfer
// Modified for NARF. Attribution updated 2026-12-04.

//! PS/2 pointing-device protocol extensions.
//!
//! The device behind the i8042 AUX channel is usually more than a
//! bare 3-byte mouse. This module owns the protocol knowledge for
//! everything above the 3-byte baseline:
//!
//! * IntelliMouse (wheel) and IntelliMouse Explorer (wheel + 4th/5th
//!   buttons + tilt wheel) — sample-rate knock sequences and 4-byte
//!   packet decode, following Linux `drivers/input/mouse/psmouse-base.c`
//!   (`intellimouse_detect`, `im_explorer_detect`, `psmouse_process_byte`).
//! * Synaptics / ALPS touchpad *detection* — the magic knocks from
//!   Linux `synaptics_detect` (`drivers/input/mouse/synaptics.c`) and
//!   `Documentation/input/alps.txt` ("E6 report" / "E7 report",
//!   sent as Linux `alps_rpt_cmd` does: `E8-00` + 3 repeats + `E9`).
//!   A detected pad keeps working in relative mode (all three vendors
//!   emulate a standard PS/2 mouse until told otherwise).
//! * ALPS absolute-mode *enablement* — [`alps_enable_absolute`]
//!   (Linux `alps_detect` + `alps_init` in
//!   `drivers/input/mouse/alps.c`): identify the model over the
//!   wire (`alps::probe_alps_with_id`), then enter absolute mode
//!   (`alps::enter_absolute_mode`). A pad that completes both
//!   claims the device outright and returns from
//!   [`negotiate_protocol`] before the reset / wheel knocks —
//!   the reset would drop absolute mode again, and the knocks
//!   must not run on an absolute-mode pad — exactly like the
//!   Elantech claim below it. A pad whose enablement fails falls
//!   through to the Elantech probe and the wheel knocks and stays
//!   a relative mouse. The negotiated protocol + E7 signature are
//!   stored as [`AlpsInfo`] for the IRQ path
//!   (`i8042_mouse::set_alps_protocol` arms the decoder).
//! * Synaptics absolute-mode *enablement* — the hardware queries from
//!   Linux `synaptics_query_hardware` (`__synaptics_init` order:
//!   identify → model → firmware → board → capability → resolution)
//!   and the mode byte from Linux `synaptics_set_mode`, sent with
//!   `synaptics_mode_cmd` (sliced mode byte + `SETRATE(0x14)`).
//!   A negotiated pad runs 6-byte absolute packets reporting `ABS_X` /
//!   `ABS_Y` / `ABS_PRESSURE` + `BTN_TOUCH` (see `i8042_mouse`).
//! * Synaptics PNP/DMI *quirks* — [`crate::psmouse_quirks`]: the
//!   `min_max_pnpid_table`, ForcePad / TopButtonPad PNP-ID tables
//!   and the Toshiba / OLPC / Cr-48 DMI tables from Linux
//!   `synaptics.c`, applied by
//!   [`synaptics_enable_absolute_with_quirks`] (quirked axis
//!   ranges, ForcePad / TopButtonPad / Cr-48 flags, Toshiba 40 pps
//!   rate cap); the OLPC relative-force lives in `i8042_mouse`,
//!   which skips absolute enablement on an OLPC XO.
//! * Elantech touchpad *detection* + absolute mode (v1–v4) —
//!   the magic knock from Linux `elantech_detect`
//!   (`drivers/input/mouse/elantech.c`): `RESET_DIS`, `DISABLE`,
//!   3x `SETSCALE11`, `GETINFO` must answer `0x3C, 0x03, 0xC8|0x00`,
//!   then the firmware-version query (`ETP_FW_VERSION_QUERY = 0x01`)
//!   must pass `elantech_is_signature_valid` — the check that keeps
//!   Linux from mis-detecting standard/Logitech mice (their `GETINFO`
//!   reply parses as a plausible version triple, e.g. `00.02.64`,
//!   and fails the signature: `param[0] == 0` is invalid, and a
//!   `param[2]` that is a sample rate is invalid). The probe also
//!   carries the Linux DMI quirks (`ElantechDmiQuirks`: v3 reg 0x10
//!   `0x01` on `no_hw_res` machines, forced CRC on the Fujitsu
//!   table), the retry delays (`ETP_PS2_COMMAND_DELAY` /
//!   `ETP_READ_BACK_DELAY` between attempts), and the hw-v4-only
//!   query extras (IC-body query, product ID, trackpoint
//!   report-ID change, resolution query).
//!   Absolute-mode packet decoders for v1 (4-byte) and v2/v3/v4 (6-byte) follow
//!   `elantech_report_absolute_v1/v2/v3/v4` + the per-version
//!   packet checks, verbatim from the same file.
//! * Synaptics absolute-packet *decoders* (NEWABS / OLDABS, from Linux
//!   `synaptics_parse_hw_state` + `synaptics_validate_byte`) as pure
//!   functions with spec fixtures. The wrap rule follows Linux
//!   (`X_MAX_POSITIVE` 8176: `== 8176` clamps to 6143, above it wraps
//!   negative). Button resolution is a second pure step
//!   (`synaptics_resolve_buttons`, NEWABS only): ClickPad primary,
//!   middle button, four-button up/down, extended buttons, ForcePad
//!   press state, and scroll deltas (Linux `synaptics_parse_hw_state`
//!   NEWABS branch + `synaptics_parse_ext_buttons` +
//!   `synaptics_process_packet` scroll accumulator).
//!
//! * Synaptics pass-through + Elantech trackpoint routing — the
//!   guest (trackpoint) behind the pad is no longer dropped. A
//!   Synaptics pad advertising `SYN_CAP_PASS_THROUGH` diverts
//!   pass-through packets (Linux `synaptics_is_pt_packet` +
//!   `synaptics_pass_pt_packet`, `drivers/input/mouse/synaptics.c`)
//!   to a serio pass-through port whose child speaks the standard
//!   3-byte PS/2 protocol; an Elantech v3/v4 trackpoint packet
//!   (Linux `elantech_report_trackpoint`, same file family
//!   `elantech.c`) reports `REL_X`/`REL_Y` + standard buttons on
//!   the pad's second input device. See `i8042_mouse` for the
//!   port + second-node wiring.
//!
//! * Synaptics AGM (advanced gesture mode) + multi-finger — the
//!   `synaptics_set_advanced_gesture_mode` sequence (sliced
//!   `SYN_QUE_MODEL` + `SETRATE(0xC8)`, from Linux
//!   `synaptics_set_mode`), the `w == 2` AGM packet decode (Linux
//!   `synaptics_parse_agm`: gesture packets carry the second contact
//!   at half resolution, AGM-CONTACT packets carry the finger count),
//!   the SGM finger count (Linux `synaptics_process_packet`: `w`
//!   0..=1 → `w + 2` fingers on multifinger pads, `w == 2` is the
//!   AGM marker), and the two-slot semi-MT report (Linux
//!   `synaptics_report_semi_mt_data`: min/max corners). Image-sensor
//!   pads (`SYN_CAP_IMAGE_SENSOR`) share the AGM mode set and the
//!   `w == 2` decode, and take the full-MT path instead of the
//!   semi-MT one (Linux `synaptics_image_sensor_process` +
//!   `synaptics_report_mt_data`, slot assignment via
//!   `input_mt_assign_slots`, `DMAX * x_res`): the finger count
//!   comes from `w` + the AGM-CONTACT count, and each contact
//!   reports its own `ABS_MT_PRESSURE`.
//!
//! Probe order follows Linux `psmouse_extensions()`: Synaptics, then
//! ALPS, then Elantech, then TrackPoint, then RESET_DIS + a full
//! reset (the vendor probes can confuse a plain mouse), then
//! Explorer (whose knock includes the IntelliMouse knock as a
//! prefix), then IntelliMouse, then bare PS/2 fallback. The vendor
//! probes are first-match-wins, as in Linux: a Synaptics match is
//! never re-probed as ALPS, Elantech, or TrackPoint, and an ALPS or
//! Elantech claim returns before the later probes run. A probe that
//! detects but fails to enable (ALPS) still falls through to the
//! next family, matching Linux's `*_init` failure path. An
//! Elantech match claims the device outright — absolute
//! mode is already enabled, so the wheel knocks must not run after it.
//! An ALPS match claims it the same way, once `alps_enable_absolute`
//! has entered absolute mode; a failed ALPS enablement does not
//! claim it, and the Elantech probe + wheel knocks still run.
//!
//! References:
//! * Adam Chapweske, "The PS/2 Mouse Interface" — IntelliMouse /
//!   Explorer knocks (200/100/80 → ID 0x03; 200/200/80 → ID 0x04),
//!   4-byte packet, Z wheel as 4-bit two's complement (-8..+7).
//! * Linux `drivers/input/mouse/psmouse-base.c` (ti-linux-6.12.y-cicd
//!   mirror) — `intellimouse_detect`, `im_explorer_detect` (incl. the
//!   200/80/40 Explorer 4.0 tilt enable), `psmouse_process_byte`
//!   (wheel = `-(signed char)packet[3]` for IMPS; the `packet[3] & 0xC0`
//!   switch for IMEX), `psmouse_extensions` probe order,
//!   `psmouse_initialize` (sample rate restored to 100 after probing),
//!   `psmouse_sliced_command` (`0xE6`, then `0xE8` + each 2-bit
//!   slice, most significant first).
//! * Linux `drivers/input/mouse/synaptics.h` — `SYN_QUE_*`,
//!   `SYN_BIT_*`, `SYN_MODEL_*`, `SYN_CAP_*`, `SYN_ID_*`,
//!   `SYN_PS_SET_MODE2 = 0x14`.
//! * Linux `drivers/input/mouse/synaptics.c` — `synaptics_detect`,
//!   `synaptics_send_cmd`, `synaptics_query_hardware`,
//!   `synaptics_set_mode`, `synaptics_set_advanced_gesture_mode`,
//!   `synaptics_mode_cmd`, `synaptics_parse_hw_state`,
//!   `synaptics_parse_agm`, `synaptics_validate_byte`,
//!   `synaptics_process_packet` (BTN_TOUCH hysteresis `z > 30` /
//!   `z < 25`, X/Y reported only when `z > 0 && x > 1`,
//!   `w == 2` AGM packets, `w` 0..=1 → `w + 2` fingers on
//!   multifinger pads), `synaptics_report_semi_mt_data`,
//!   `synaptics_is_pt_packet` + `synaptics_pass_pt_packet`
//!   (pass-through diversion to the guest stick),
//!   `synaptics_image_sensor_process` (finger count from `w` +
//!   `agm_count`), `synaptics_report_mt_data` (tracked two-slot
//!   report, per-contact `ABS_MT_PRESSURE`, `BTN_TOOL_*` from the
//!   count), `synaptics_invert_y`, `__synaptics_init`.
//! * Linux `drivers/input/mouse/elantech.c` —
//!   `elantech_report_trackpoint` (9-bit trackpoint decode on
//!   the second input device) — and `psmouse-base.c` —
//!   `psmouse_report_standard_buttons` /
//!   `psmouse_report_standard_motion` (standard 3-byte packet
//!   decode for the pass-through guest).
//! * Linux `drivers/input/input-mt.c` — `input_mt_assign_slots`
//!   (best-match slot assignment, `DMAX` = 10 mm) +
//!   `input_mt_report_finger_count` (`BTN_TOOL_*` from the count)
//!   + `input_mt_new_trkid` (`TRKID_MAX` = 0xffff).
//! * Linux `Documentation/input/alps.txt` — "E6 report"
//!   (`E8-E6-E6-E6-E9` → `00-00-0A` or `00-00-64`) and "E7 report"
//!   (`E8-E7-E7-E7-E9` → model signature, `0x73...` for v3/v4);
//!   the doc omits the `SETRES` argument, which `alps_rpt_cmd`
//!   sends as `0x00` (`E8-00-E6-E6-E6-E9`).
//! * Synaptics TouchPad Interfacing Guide, 2nd ed. — §2.3 absolute
//!   packet contents, §2.4 queries, §2.5 mode byte (Fig 2-14/2-15),
//!   §3.5.1 information queries, §3.5.2 mode setting sequence
//!   (`$F3, $14` commit, e.g. `$C1` = Absolute + high rate + W),
//!   §3.6.2 absolute packet format (Fig 3-18 NEWABS, Fig 3-20
//!   OLDABS).

use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU8, Ordering};

use narf_console::Writer;

use crate::alps::{self, AlpsProtocol, AlpsVersion};

// ── PS/2 device commands (sent behind the i8042 0xD4 prefix) ─────────────

/// Set sample rate (0xF3) — takes one rate byte (10/20/40/60/80/100/200).
pub const CMD_SET_RATE: u8 = 0xF3;
/// Get device ID (0xF2) — one reply byte (0x00 standard, 0x03 IMPS, 0x04 IMEX).
pub const CMD_GET_ID: u8 = 0xF2;
/// Get info / status (0xE9) — three reply bytes.
pub const CMD_GET_INFO: u8 = 0xE9;
/// Set resolution (0xE8) — takes one resolution byte.
pub const CMD_SET_RES: u8 = 0xE8;
/// Set scaling 1:1 (0xE6) — first byte of a sliced command.
pub const CMD_SET_SCALE11: u8 = 0xE6;
/// Set scaling 2:1 (0xE7).
pub const CMD_SET_SCALE21: u8 = 0xE7;
/// Disable data reporting (0xF5).
pub const CMD_DISABLE: u8 = 0xF5;
/// Enable data reporting (0xF4).
pub const CMD_ENABLE: u8 = 0xF4;
/// Set defaults (0xF6).
pub const CMD_SET_DEFAULTS: u8 = 0xF6;
/// Reset (0xFF) — replies ACK, BAT (0xAA), device-id byte.
pub const CMD_RESET: u8 = 0xFF;

/// ACK byte (0xFA) sent after every accepted command byte.
pub const ACK: u8 = 0xFA;
/// BAT-ok byte (0xAA) sent after a reset.
pub const BAT_OK: u8 = 0xAA;

/// Device ID of a bare standard PS/2 mouse.
pub const ID_STANDARD: u8 = 0x00;
/// Device ID of an IntelliMouse (wheel) after the 200/100/80 knock.
pub const ID_INTELLI: u8 = 0x03;
/// Device ID of an IntelliMouse Explorer after the 200/200/80 knock.
pub const ID_EXPLORER: u8 = 0x04;

/// IntelliMouse knock: set sample rate 200, 100, 80, then `GETID`.
pub const INTELLI_RATES: [u8; 3] = [200, 100, 80];
/// Explorer knock (sent after the IntelliMouse knock): 200, 200, 80.
pub const EXPLORER_RATES: [u8; 3] = [200, 200, 80];
/// Explorer 4.0 tilt-wheel enable (sent after ID 0x04): 200, 80, 40.
pub const EXPLORER4_RATES: [u8; 3] = [200, 80, 40];

/// Sample rate restored after probing (Linux `psmouse_initialize`
/// re-applies the configured rate, default 100, once the protocol
/// is settled — the knocks leave it at 80, or 40 after the tilt knock).
pub const RESTORE_RATE: u8 = 100;

/// Second byte of the `GETINFO` reply from a Synaptics pad
/// (Linux `synaptics_detect`: `param[1] != 0x47` → not Synaptics).
pub const SYNAPTICS_ID_BYTE: u8 = 0x47;

// ── Synaptics queries (Linux `synaptics.h`) ───────────────────────────────
//
// Query numbers are the 8-bit argument encoded as a sliced command
// (§3.5.1 of the Interfacing Guide: $00 Identify, $01 Read Modes,
// $02 Read Capabilities, $03 Read Model ID, $08 Read Resolutions;
// Linux added $06/$07 serial, $09 ext caps, $0a firmware ID,
// $0c ext caps 0x0c, $0d/$0f max/min coords).

/// Identify TouchPad.
pub const SYN_QUE_IDENTIFY: u8 = 0x00;
/// Read TouchPad modes (board ID rides in this response).
pub const SYN_QUE_MODES: u8 = 0x01;
/// Read capability bits.
pub const SYN_QUE_CAPABILITIES: u8 = 0x02;
/// Read model ID.
pub const SYN_QUE_MODEL: u8 = 0x03;
/// Read serial number prefix.
pub const SYN_QUE_SERIAL_NUMBER_PREFIX: u8 = 0x06;
/// Read serial number suffix.
pub const SYN_QUE_SERIAL_NUMBER_SUFFIX: u8 = 0x07;
/// Read X/Y resolutions (units/mm).
pub const SYN_QUE_RESOLUTION: u8 = 0x08;
/// Read extended capabilities.
pub const SYN_QUE_EXT_CAPAB: u8 = 0x09;
/// Read firmware ID.
pub const SYN_QUE_FIRMWARE_ID: u8 = 0x0a;
/// Read extended capabilities 0x0c (clickpad / AGM / image sensor).
pub const SYN_QUE_EXT_CAPAB_0C: u8 = 0x0c;
/// Read maximum reported coordinates.
pub const SYN_QUE_EXT_MAX_COORDS: u8 = 0x0d;
/// Read minimum reported coordinates.
pub const SYN_QUE_EXT_MIN_COORDS: u8 = 0x0f;
/// Read more-extended capabilities (Linux `synaptics.h`:
/// `SYN_QUE_MEXT_CAPAB_10` — ext-buttons-stick / SecurePad);
/// answered only when the MODES response carries the MEXT bit
/// (Linux `synaptics_query_modes`).
pub const SYN_QUE_MEXT_CAPAB_10: u8 = 0x10;

// ── Synaptics mode byte bits (Linux `synaptics.h` / Guide Fig 2-14) ───────

/// Absolute mode (bit 7).
pub const SYN_BIT_ABSOLUTE_MODE: u8 = 0x80;
/// High packet rate, ~80/s instead of ~40/s (bit 6).
pub const SYN_BIT_HIGH_RATE: u8 = 0x40;
/// Sleep mode (bit 3; PS/2 only, relative mode only).
pub const SYN_BIT_SLEEP_MODE: u8 = 0x08;
/// Disable tap/drag gesture detection (bit 2; major version >= 4).
pub const SYN_BIT_DISABLE_GESTURE: u8 = 0x04;
/// Four-byte pass-through client (bit 1).
pub const SYN_BIT_FOUR_BYTE_CLIENT: u8 = 0x02;
/// W mode: enhanced absolute packets carrying the W value (bit 0).
pub const SYN_BIT_W_MODE: u8 = 0x01;

// ── Synaptics special commands (Linux `synaptics.h`) ──────────────────────

/// `SETRATE` argument that commits a sliced mode byte
/// (Guide §3.5.2: `Set Sample Rate 20 ($F3, $14)`).
pub const SYN_PS_SET_MODE2: u8 = 0x14;
/// `SETRATE` argument for the pass-through port.
pub const SYN_PS_CLIENT_CMD: u8 = 0x28;
/// `SETRATE` argument that enters advanced gesture mode (Linux
/// `synaptics_set_advanced_gesture_mode`: sliced `SYN_QUE_MODEL`
/// then `SETRATE(0xC8)`).
pub const SYN_AGM_SET_RATE: u8 = 0xC8;

/// Sample rate Linux records for a Synaptics pad (Linux
/// `synaptics_set_rate`: a rate >= 80 sets the `HIGH_RATE` mode
/// bit and clamps `psmouse->rate` to 80 — no `SETRATE` byte is
/// ever sent on the wire for a Synaptics pad, the mode byte
/// governs the report rate). The mode byte takes `HIGH_RATE`
/// when the rate is >= 80 (Linux `synaptics_set_mode` /
/// `synaptics_set_rate`); 80 keeps it set, exactly like 100 did.
pub const SYNAPTICS_RATE: u32 = 80;

/// BTN_TOUCH hysteresis (Linux `synaptics_process_packet`):
/// touch asserts when `z > 30`, releases when `z < 25`.
pub const SYN_TOUCH_ON_Z: u8 = 30;
pub const SYN_TOUCH_OFF_Z: u8 = 25;

// ── Synaptics identity / model / capability decodes ────────────────────────

/// `SYN_MODEL_NEWABS(m)`: model-ID bit 7 — new absolute packet format.
pub const fn syn_model_newabs(model_id: u32) -> bool {
    model_id & (1 << 7) != 0
}

/// `SYN_MODEL_PEN(m)`: model-ID bit 6 — pen sensing.
pub const fn syn_model_pen(model_id: u32) -> bool {
    model_id & (1 << 6) != 0
}

/// `SYN_CAP_EXTENDED(c)`: capability bit 23 — extended capability
/// bits present, which also means W mode is supported.
pub const fn syn_cap_extended(capabilities: u32) -> bool {
    capabilities & (1 << 23) != 0
}

/// `SYN_CAP_MULTIFINGER(c)`: capability bit 1 — the pad reports
/// more than one finger (Linux `synaptics_has_multifinger`).
pub const fn syn_cap_multifinger(capabilities: u32) -> bool {
    capabilities & (1 << 1) != 0
}

/// `SYN_CAP_PALMDETECT(c)`: capability bit 0 — the pad reports
/// palm width in `w` (4..=15).
pub const fn syn_cap_palm_detect(capabilities: u32) -> bool {
    capabilities & (1 << 0) != 0
}

/// `SYN_CAP_PASS_THROUGH(c)`: capability bit 7 — the pad has a
/// pass-through port for a guest pointing stick (Linux
/// `synaptics.h`, `SYN_CAP_PASS_THROUGH`). Only a pad advertising
/// this bit ever diverts packets to the port (Linux
/// `synaptics_process_byte`).
pub const fn syn_cap_pass_through(capabilities: u32) -> bool {
    capabilities & (1 << 7) != 0
}

/// `SYN_CAP_SUBMODEL_ID(c)`: capability bits 15–8.
pub const fn syn_cap_submodel_id(capabilities: u32) -> u32 {
    (capabilities & 0x00ff00) >> 8
}

/// `SYN_EXT_CAP_REQUESTS(c)`: capability bits 22–20 — how many
/// extended-capability queries the pad answers.
pub const fn syn_ext_cap_requests(capabilities: u32) -> u32 {
    (capabilities & 0x700000) >> 20
}

/// `SYN_CAP_MULTI_BUTTON_NO(ec)`: extended-capability bits 15–12.
pub const fn syn_cap_multi_button_no(ext_cap: u32) -> u32 {
    (ext_cap & 0x00f000) >> 12
}

/// `SYN_CAP_MAX_DIMENSIONS(ex0c)`: ext-cap-0x0c bit 17 — the pad
/// answers the max-coordinates query (0x0d).
pub const fn syn_cap_max_dimensions(ext_cap_0c: u32) -> bool {
    ext_cap_0c & 0x020000 != 0
}

/// `SYN_CAP_MIN_DIMENSIONS(ex0c)`: ext-cap-0x0c bit 13 — the pad
/// answers the min-coordinates query (0x0f).
pub const fn syn_cap_min_dimensions(ext_cap_0c: u32) -> bool {
    ext_cap_0c & 0x002000 != 0
}

/// `SYN_MEXT_CAP_BIT(m)`: MODES-response byte 0 bit 1 — the pad
/// answers the more-extended-capabilities query
/// (`SYN_QUE_MEXT_CAPAB_10`, Linux `synaptics_query_modes`).
pub const fn syn_mext_cap_bit(modes_byte0: u8) -> bool {
    modes_byte0 & 0x02 != 0
}

/// `SYN_CAP_EXT_BUTTONS_STICK(ex10)`: extended-capabilities-0x10
/// bit 16 — the pad's external buttons are the trackstick's,
/// wired through the pass-through port (Linux
/// `synaptics_report_ext_buttons` / `set_input_params`). Stored
/// with the queried hardware; the evdev caps do not consume it yet.
pub const fn syn_cap_ext_buttons_stick(ext_cap_10: u32) -> bool {
    ext_cap_10 & 0x010000 != 0
}

/// `SYN_CAP_ADV_GESTURE(ex0c)`: ext-cap-0x0c bit 19.
pub const fn syn_cap_adv_gesture(ext_cap_0c: u32) -> bool {
    ext_cap_0c & 0x080000 != 0
}

/// `SYN_CAP_IMAGE_SENSOR(ex0c)`: ext-cap-0x0c bit 11.
pub const fn syn_cap_image_sensor(ext_cap_0c: u32) -> bool {
    ext_cap_0c & 0x000800 != 0
}

/// `SYN_CAP_MIDDLE_BUTTON(c)`: capability bit 18 — the pad has a
/// physical middle button, reported on the `(buf[0] ^ buf[3]) & 0x01` bit
/// (and, with `w == 2`, scroll deltas in `buf[1]`). Linux
/// `set_input_params` only then advertises `BTN_MIDDLE`, and
/// `BTN_FORWARD`/`BTN_BACK` with `SYN_CAP_FOUR_BUTTON`.
pub const fn syn_cap_middle_button(capabilities: u32) -> bool {
    capabilities & (1 << 18) != 0
}

/// `SYN_CAP_FOUR_BUTTON(c)`: capability bit 3 — the pad has
/// four buttons: up/down (forward/back) buttons, reported on the
/// `(buf[0] ^ buf[3])` bits 0/1. Linux advertises
/// `BTN_FORWARD`/`BTN_BACK`.
pub const fn syn_cap_four_button(capabilities: u32) -> bool {
    capabilities & (1 << 3) != 0
}

/// `SYN_CAP_CLICKPAD(ex0c)`: ext-cap-0x0c bit 20 — 1-button
/// ClickPad: the primary button rides on the
/// `(buf[0] ^ buf[3]) & 0x01` bit and reports as `BTN_LEFT`.
/// Linux then advertises only `BTN_LEFT` (no
/// `BTN_RIGHT`/`BTN_MIDDLE`) and sets `INPUT_PROP_BUTTONPAD`.
pub const fn syn_cap_clickpad(ext_cap_0c: u32) -> bool {
    ext_cap_0c & 0x100000 != 0
}

/// `SYN_CAP_CLICKPAD2BTN(ex0c)`: ext-cap-0x0c bit 8 — 2-button
/// ClickPad.
pub const fn syn_cap_clickpad2btn(ext_cap_0c: u32) -> bool {
    ext_cap_0c & 0x000100 != 0
}

/// `SYN_CAP_REDUCED_FILTERING(ex0c)`: ext-cap-0x0c bit 10 — the
/// firmware does less filtering on position data, so Linux
/// advertises `SYN_REDUCED_FILTER_FUZZ` on the position axes
/// (`set_abs_position_params`).
pub const fn syn_cap_reduced_filtering(ext_cap_0c: u32) -> bool {
    ext_cap_0c & 0x000400 != 0
}

/// Amount to fuzz position data when the touchpad reports reduced
/// filtering (Linux `synaptics.h`: `SYN_REDUCED_FILTER_FUZZ`).
pub const SYN_REDUCED_FILTER_FUZZ: i32 = 8;

/// `synaptics_has_multifinger(priv)` (Linux `synaptics.c`): the
/// multifinger capability bit, or AGM (advanced-gesture and
/// image-sensor pads send multi-finger data). Linux only then
/// advertises `BTN_TOOL_DOUBLETAP` / `BTN_TOOL_TRIPLETAP`.
pub const fn synaptics_has_multifinger(capabilities: u32, ext_cap_0c: u32) -> bool {
    syn_cap_multifinger(capabilities) || synaptics_has_agm(ext_cap_0c)
}

/// `synaptics_has_agm(priv)` (Linux `synaptics.c`): the pad sends
/// AGM packets — advanced-gesture pads and image-sensor pads both
/// do, so both take the AGM mode set and the `w == 2` decode.
pub const fn synaptics_has_agm(ext_cap_0c: u32) -> bool {
    syn_cap_adv_gesture(ext_cap_0c) || syn_cap_image_sensor(ext_cap_0c)
}

/// `SYN_ID_MAJOR(i)`: identify low nibble of the third byte.
pub const fn syn_id_major(identity: u32) -> u32 {
    identity & 0x0f
}

/// `SYN_ID_MINOR(i)`: identify first byte.
pub const fn syn_id_minor(identity: u32) -> u32 {
    (identity >> 16) & 0xff
}

/// `SYN_ID_FULL(i)`: `(major << 8) | minor`.
pub const fn syn_id_full(identity: u32) -> u32 {
    (syn_id_major(identity) << 8) | syn_id_minor(identity)
}

/// `SYN_ID_IS_SYNAPTICS(i)`: identify middle byte is `0x47`.
pub const fn syn_id_is_synaptics(identity: u32) -> bool {
    ((identity >> 8) & 0xff) == 0x47
}

/// `SYN_ID_DISGEST_SUPPORTED(i)`: major version >= 4.
pub const fn syn_id_disgest_supported(identity: u32) -> bool {
    syn_id_major(identity) >= 4
}

/// First byte of an ALPS "E7 report" model signature (v3/v4 pads
/// answer `73-02-64`; newer pads `73-03-50` / `73-03-0A`).
pub const ALPS_SIGNATURE_PREFIX: u8 = 0x73;

// ── Elantech (Linux `drivers/input/mouse/elantech.h` / `elantech.c`) ───────

/// Synaptics-style sliced query commands.
pub const ETP_FW_ID_QUERY: u8 = 0x00;
pub const ETP_FW_VERSION_QUERY: u8 = 0x01;
pub const ETP_CAPABILITIES_QUERY: u8 = 0x02;
pub const ETP_SAMPLE_QUERY: u8 = 0x03;
/// Resolution query (hw v4, Linux `elantech_get_resolution_v4`):
/// v4 pads answer with the resolution nibbles in the second reply byte.
pub const ETP_RESOLUTION_QUERY: u8 = 0x04;
/// IC-body query (hw v4 with `pattern`, Linux `elantech_query_info`).
pub const ETP_ICBODY_QUERY: u8 = 0x05;
/// Elantech custom PS/2 command prefix (0xF8) for register access (hw v2+).
pub const ETP_PS2_CUSTOM_COMMAND: u8 = 0xF8;
/// Register read/write command values (sliced for v1, after 0xF8 for v2+).
pub const ETP_REGISTER_READ: u8 = 0x10;
pub const ETP_REGISTER_WRITE: u8 = 0x11;
pub const ETP_REGISTER_READWRITE: u8 = 0x00;
/// Register 0x10 bit: absolute mode (hw v1).
pub const ETP_R10_ABSOLUTE_MODE: u8 = 0x04;
/// Magic-knock reply (Linux `elantech_detect`): after `RESET_DIS`,
/// `DISABLE`, 3x `SETSCALE11`, `GETINFO` must answer these bytes
/// (`param[2]` is `0xC8` or `0x00`).
pub const ELANTECH_MAGIC_0: u8 = 0x3C;
pub const ELANTECH_MAGIC_1: u8 = 0x03;
/// Linux input product id for the Elantech PS/2 trackpoint
/// (`PSMOUSE_ELANTECH`, `drivers/input/mouse/psmouse.h`,
/// v7.4-rc5): the `enum psmouse_type` slot used as the second
/// input device's product id (`elantech_setup_ps2`).
pub const PSMOUSE_ELANTECH_PRODUCT: u16 = 14;
/// Retries per register byte (Linux `ETP_PS2_COMMAND_TRIES`).
pub const ETP_PS2_COMMAND_TRIES: u32 = 3;
/// Milliseconds to sleep between command retries (Linux
/// `ETP_PS2_COMMAND_DELAY` in `elantech_ps2_command`).
pub const ETP_PS2_COMMAND_DELAY_MS: u64 = 500;
/// Read-back attempts for register 0x10 after the mode set
/// (Linux `ETP_READ_BACK_TRIES`).
pub const ETP_READ_BACK_TRIES: u32 = 5;
/// Capabilities byte 0 bit: the pad has a rocker button
/// (Linux `elantech.h`: `ETP_CAP_HAS_ROCKER`).
pub const ETP_CAP_HAS_ROCKER: u8 = 0x04;

/// New-IC SMBus host-notify firmware (Linux `elantech.h`:
/// `ETP_NEW_IC_SMBUS_HOST_NOTIFY`): IC-body nibble `0xF` with the
/// host-notify bit set and a non-zero low byte.
pub fn elantech_new_ic_smbus_host_notify(fw_version: u32) -> bool {
    (fw_version & 0x0f2000) == 0x0f2000 && (fw_version & 0x0000ff) > 0
}

/// Byte-slice substring search (`DMI_MATCH` semantics).
fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// DMI half of `has_middle_button` (Linux `elantech.c`:
/// `elantech_dmi_has_middle_button`): FUJITSU CELSIUS H730 / H760 /
/// H780. Takes the raw SMBIOS type-1 strings (NUL-padded fixed
/// arrays are fine — the needle holds no NUL, so a match can never
/// span the terminator).
pub fn elantech_dmi_has_middle_button(manufacturer: &[u8], product_name: &[u8]) -> bool {
    const VENDOR: &[u8] = b"FUJITSU";
    const MODELS: &[&[u8]] = &[b"CELSIUS H730", b"CELSIUS H760", b"CELSIUS H780"];
    bytes_contain(manufacturer, VENDOR) && MODELS.iter().any(|m| bytes_contain(product_name, m))
}

/// Middle-button gating (Linux `elantech.c`:
/// `elantech_set_properties` tail): a DMI-listed model, or a
/// new-IC SMBus host-notify firmware on a non-buttonpad pad.
pub fn elantech_has_middle_button(fw_version: u32, buttonpad: bool, dmi_match: bool) -> bool {
    dmi_match || (elantech_new_ic_smbus_host_notify(fw_version) && !buttonpad)
}

/// Read the SMBIOS type-1 strings and apply the DMI middle-button
/// table. No SMBIOS record (QEMU without SMBIOS, host tests) means
/// no DMI match — the firmware half still applies.
fn elantech_system_has_middle_button() -> bool {
    let mut sys = [narf_firmware_smbios::SmbiosSystem::ZERO];
    if narf_firmware_smbios::copy_system(&mut sys) == 0 {
        return false;
    }
    elantech_dmi_has_middle_button(&sys[0].manufacturer, &sys[0].product_name)
}
/// Milliseconds to sleep between register 0x10 read-back tries
/// (Linux `ETP_READ_BACK_DELAY` in `elantech_set_absolute_mode`).
pub const ETP_READ_BACK_DELAY_MS: u64 = 2000;
/// Default axis resolution in units/mm (Linux `elantech_query_info`:
/// `x_res = y_res = 31`; hw v4 overrides it with the queried value).
pub const ETP_RESOLUTION_DEFAULT: u32 = 31;

/// Hardware version 1 axis ranges (Linux `elantech.h`:
/// 0..576 / 0..384 minus the 32-unit edge fuzz).
pub const ETP_XMAX_V1: u32 = 576 - 32;
pub const ETP_YMAX_V1: u32 = 384 - 32;
/// Hardware version 2 axis ranges for the known firmwares
/// (`0x020800` / `0x020B00` / `0x020030`).
pub const ETP_XMAX_V2: u32 = 1152;
pub const ETP_YMAX_V2: u32 = 768;
/// Pressure range for v2/v4 pads (Linux `ETP_PMIN_V2` /
/// `ETP_PMAX_V2`).
pub const ETP_PMIN_V2: u32 = 0;
pub const ETP_PMAX_V2: u32 = 255;
/// Finger-width range for v2/v4 pads (Linux `ETP_WMIN_V2` /
/// `ETP_WMAX_V2`).
pub const ETP_WMIN_V2: u32 = 0;
pub const ETP_WMAX_V2: u32 = 15;
/// Maximum tracked fingers for v4 pads (Linux `ETP_MAX_FINGERS`).
pub const ETP_MAX_FINGERS: u32 = 5;

// ── Detected hardware / active protocol ───────────────────────────────────

/// What the vendor probes found behind the AUX channel. Distinct
/// from [`PsmouseProtocol`]: a Synaptics pad can still run the
/// IntelliMouse packet protocol in relative mode (Linux keeps a
/// `synaptics_hardware` flag alongside `psmouse->type`);
/// absolute mode is a separate protocol variant, enabled after the
/// relative-mode negotiation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PsmouseHardware {
    /// No vendor protocol detected (plain mouse or unknown pad).
    Generic = 0,
    /// Synaptics pad (`synaptics_detect` matched).
    Synaptics = 1,
    /// ALPS pad ("E6 report" + "E7 report" matched).
    Alps = 2,
    /// Elantech pad (`elantech_detect` magic knock + firmware
    /// signature matched; absolute mode already enabled).
    Elantech = 3,
    /// PS/2 pointing stick identified by its secondary ID (0xE1).
    TrackPoint = 4,
}

impl PsmouseHardware {
    pub fn as_str(self) -> &'static str {
        match self {
            PsmouseHardware::Generic => "generic",
            PsmouseHardware::Synaptics => "Synaptics",
            PsmouseHardware::Alps => "ALPS",
            PsmouseHardware::Elantech => "Elantech",
            PsmouseHardware::TrackPoint => "TrackPoint",
        }
    }
}

/// Active packet protocol negotiated on the AUX channel.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PsmouseProtocol {
    /// Bare 3-byte PS/2 packets.
    Standard = 0,
    /// IntelliMouse: 4-byte packets, wheel in byte 3.
    IntelliMouse = 3,
    /// IntelliMouse Explorer: 4-byte packets, wheel + 4th/5th buttons.
    Explorer = 4,
    /// Explorer with the 4.0 tilt-wheel enable: byte 3 can also carry
    /// horizontal scroll (Linux `im_explorer_detect` sends the extra
    /// 200/80/40 knock after ID 0x04).
    ExplorerTilt = 5,
    /// Elantech hardware version 1: 4-byte absolute packets
    /// (Linux `elantech_setup_ps2`: `pktsize = hw_version > 1 ? 6 : 4`).
    ElantechV1 = 6,
    /// Elantech hardware versions 2–4: 6-byte absolute packets.
    Elantech = 7,
    /// Synaptics absolute mode: 6-byte packets.
    ///
    /// Discriminant 8: 6 was already taken by `ElantechV1` when this
    /// variant landed (PR #1689 merged first), so Synaptics takes the
    /// next free value rather than colliding.
    SynapticsAbsolute = 8,
    /// ALPS absolute mode: 6-byte packets (Linux `alps_init`:
    /// `psmouse->pktsize = proto == V4 ? 8 : 6`).
    Alps = 9,
    /// ALPS absolute mode, version 4: 8-byte packets.
    AlpsV4 = 10,
}

impl PsmouseProtocol {
    /// Movement-packet length in bytes for this protocol.
    pub fn packet_len(self) -> usize {
        match self {
            PsmouseProtocol::Standard => 3,
            PsmouseProtocol::IntelliMouse
            | PsmouseProtocol::Explorer
            | PsmouseProtocol::ExplorerTilt
            | PsmouseProtocol::ElantechV1 => 4,
            PsmouseProtocol::Elantech | PsmouseProtocol::SynapticsAbsolute => 6,
            PsmouseProtocol::Alps => 6,
            PsmouseProtocol::AlpsV4 => 8,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            PsmouseProtocol::Standard => "PS/2",
            PsmouseProtocol::IntelliMouse => "ImPS/2",
            PsmouseProtocol::Explorer => "ImExPS/2",
            PsmouseProtocol::ExplorerTilt => "ImExPS/2-4.0",
            PsmouseProtocol::ElantechV1 => "ETPS/2-v1",
            PsmouseProtocol::Elantech => "ETPS/2",
            PsmouseProtocol::SynapticsAbsolute => "SynPS/2",
            PsmouseProtocol::Alps => "ALPS/2",
            PsmouseProtocol::AlpsV4 => "ALPS/2-v4",
        }
    }
}

/// Hardware found by the vendor probes (write-once at init, before
/// IRQ 12 is armed; read-only afterwards).
static HARDWARE: AtomicU8 = AtomicU8::new(PsmouseHardware::Generic as u8);
/// Active packet protocol (same lifetime as `HARDWARE`).
static PROTOCOL: AtomicU8 = AtomicU8::new(PsmouseProtocol::Standard as u8);

pub fn hardware() -> PsmouseHardware {
    match HARDWARE.load(Ordering::Acquire) {
        1 => PsmouseHardware::Synaptics,
        2 => PsmouseHardware::Alps,
        3 => PsmouseHardware::Elantech,
        4 => PsmouseHardware::TrackPoint,
        _ => PsmouseHardware::Generic,
    }
}

pub fn protocol() -> PsmouseProtocol {
    match PROTOCOL.load(Ordering::Acquire) {
        3 => PsmouseProtocol::IntelliMouse,
        4 => PsmouseProtocol::Explorer,
        5 => PsmouseProtocol::ExplorerTilt,
        6 => PsmouseProtocol::ElantechV1,
        7 => PsmouseProtocol::Elantech,
        8 => PsmouseProtocol::SynapticsAbsolute,
        9 => PsmouseProtocol::Alps,
        10 => PsmouseProtocol::AlpsV4,
        _ => PsmouseProtocol::Standard,
    }
}

/// Packet length for the active protocol (3, 4, or 6 bytes).
pub fn packet_len() -> usize {
    protocol().packet_len()
}

/// Record the negotiation result. Called once from
/// `i8042_mouse::init`, before IRQ 12 is armed. Clears the
/// Elantech info unless the negotiated hardware is Elantech, so
/// "info present" always implies "Elantech active"; same for the
/// Synaptics info below, and the ALPS info (see [`alps_info`]).
pub fn set_detected(hw: PsmouseHardware, proto: PsmouseProtocol) {
    HARDWARE.store(hw as u8, Ordering::Release);
    PROTOCOL.store(proto as u8, Ordering::Release);
    if hw != PsmouseHardware::Elantech {
        clear_elantech_info();
    }
    if hw != PsmouseHardware::Synaptics {
        clear_synaptics_info();
    }
    if hw != PsmouseHardware::Alps {
        clear_alps_info();
    }
    if hw != PsmouseHardware::TrackPoint {
        TRACKPOINT_INFO.store(0, Ordering::Release);
    }
}

/// Test-only: force a protocol (lets packet fixtures feed 4- or 6-byte
/// packets without a device). `__reset_for_test` in `i8042_mouse`
/// restores `Standard`.
pub fn set_protocol_for_test(proto: PsmouseProtocol) {
    PROTOCOL.store(proto as u8, Ordering::Release);
}

// ── Synaptics negotiated info ─────────────────────────────────────────────

/// The queried words the IRQ path and the evdev caps need after
/// enablement: `capabilities` (multifinger / extended, for the SGM
/// finger count), `ext_cap_0c` (AGM / image sensor, for the `w == 2`
/// decode and the semi-MT report), `x_res`/`y_res` (units/mm, for
/// the image-sensor MT tracking distance `DMAX * x_res` and the
/// advertised axis resolution) and the queried `x_min`/`x_max`/
/// `y_min`/`y_max` (advertised axis ranges, falling back to the
/// nominal edges when the pad does not answer — Linux
/// `set_abs_position_params`). The button words ride alongside:
/// `ext_cap` (multi-button count), `ext_cap_10`
/// (ext-buttons-stick), `identity` (the FW 8.1/8.2 ext-button bug
/// gate), and `is_forcepad` (the ForcePad press state machine).
/// Stored like the Elantech info above — write-once at init,
/// before IRQ 12 is armed.
static SYNAPTICS_CAPABILITIES: AtomicU32 = AtomicU32::new(0);
static SYNAPTICS_EXT_CAP: AtomicU32 = AtomicU32::new(0);
static SYNAPTICS_EXT_CAP_0C: AtomicU32 = AtomicU32::new(0);
static SYNAPTICS_EXT_CAP_10: AtomicU32 = AtomicU32::new(0);
static SYNAPTICS_IDENTITY: AtomicU32 = AtomicU32::new(0);
static SYNAPTICS_X_RES: AtomicU32 = AtomicU32::new(0);
/// Cr-48 profile sensor flag of the negotiated Synaptics pad
/// (Linux `cr48_profile_sensor`; see `psmouse_quirks`).
static SYNAPTICS_CR48_PROFILE_SENSOR: AtomicBool = AtomicBool::new(false);
/// ForcePad flag of the negotiated Synaptics pad (Linux
/// `priv->is_forcepad`; see `psmouse_quirks`).
static SYNAPTICS_IS_FORCEPAD: AtomicBool = AtomicBool::new(false);
/// TopButtonPad flag of the negotiated Synaptics pad (Linux
/// `psmouse_matches_pnp_id(psmouse, topbuttonpad_pnp_ids)`; see
/// `psmouse_quirks`).
static SYNAPTICS_IS_TOPBUTTONPAD: AtomicBool = AtomicBool::new(false);
static SYNAPTICS_Y_RES: AtomicU32 = AtomicU32::new(0);
static SYNAPTICS_X_MIN: AtomicU32 = AtomicU32::new(0);
static SYNAPTICS_X_MAX: AtomicU32 = AtomicU32::new(0);
static SYNAPTICS_Y_MIN: AtomicU32 = AtomicU32::new(0);
static SYNAPTICS_Y_MAX: AtomicU32 = AtomicU32::new(0);

/// Queried capabilities word of the negotiated Synaptics pad
/// (0 when no Synaptics pad was negotiated).
pub fn synaptics_capabilities() -> u32 {
    SYNAPTICS_CAPABILITIES.load(Ordering::Acquire)
}

/// Queried extended-capabilities word of the negotiated
/// Synaptics pad (0 when no Synaptics pad was negotiated).
pub fn synaptics_ext_cap() -> u32 {
    SYNAPTICS_EXT_CAP.load(Ordering::Acquire)
}

/// Queried identify word of the negotiated Synaptics pad (0 when
/// the pad was never queried — a real Synaptics identify always
/// carries `0x47` in the middle byte, so 0 means "unknown", not
/// "plain pad". The relative-mode caps use it to tell a queried
/// pad with no capability bits from a pad whose absolute-mode
/// enablement failed before any query).
pub fn synaptics_identity() -> u32 {
    SYNAPTICS_IDENTITY.load(Ordering::Acquire)
}

/// Queried extended-capabilities-0x0c word of the negotiated
/// Synaptics pad (0 when no Synaptics pad was negotiated).
pub fn synaptics_ext_cap_0c() -> u32 {
    SYNAPTICS_EXT_CAP_0C.load(Ordering::Acquire)
}

/// Queried more-extended-capabilities-0x10 word of the
/// negotiated Synaptics pad (0 when the pad does not answer the
/// query).
pub fn synaptics_ext_cap_10() -> u32 {
    SYNAPTICS_EXT_CAP_10.load(Ordering::Acquire)
}

/// Queried X resolution in units/mm of the negotiated Synaptics
/// pad (0 when the pad does not answer the resolution query —
/// Linux then passes `DMAX * x_res == 0` to
/// `input_mt_assign_slots`, which means "unbounded" there).
pub fn synaptics_x_res() -> u32 {
    SYNAPTICS_X_RES.load(Ordering::Acquire)
}

/// Cr-48 profile-sensor flag of the negotiated Synaptics pad
/// (`false` when no Synaptics pad was negotiated, or when the
/// pad is not on a Cr-48).
pub fn synaptics_cr48_profile_sensor() -> bool {
    SYNAPTICS_CR48_PROFILE_SENSOR.load(Ordering::Acquire)
}

/// ForcePad flag of the negotiated Synaptics pad (`false` when
/// no Synaptics pad was negotiated).
pub fn synaptics_is_forcepad() -> bool {
    SYNAPTICS_IS_FORCEPAD.load(Ordering::Acquire)
}

/// TopButtonPad flag of the negotiated Synaptics pad (`false`
/// when no Synaptics pad was negotiated).
pub fn synaptics_is_topbuttonpad() -> bool {
    SYNAPTICS_IS_TOPBUTTONPAD.load(Ordering::Acquire)
}

/// Queried Y resolution in units/mm of the negotiated Synaptics
/// pad (0 when the pad does not answer the resolution query).
pub fn synaptics_y_res() -> u32 {
    SYNAPTICS_Y_RES.load(Ordering::Acquire)
}

/// Queried minimum X of the negotiated Synaptics pad (0 when the
/// pad does not answer the min-coordinates query — the caps then
/// fall back to `SYN_X_MIN_NOMINAL`, Linux
/// `set_abs_position_params`).
pub fn synaptics_x_min() -> u32 {
    SYNAPTICS_X_MIN.load(Ordering::Acquire)
}

/// Queried maximum X of the negotiated Synaptics pad (0 when the
/// pad does not answer the max-coordinates query — the caps then
/// fall back to `SYN_X_MAX_NOMINAL`).
pub fn synaptics_x_max() -> u32 {
    SYNAPTICS_X_MAX.load(Ordering::Acquire)
}

/// Queried minimum Y of the negotiated Synaptics pad (0 when the
/// pad does not answer the min-coordinates query — the caps then
/// fall back to `SYN_Y_MIN_NOMINAL`).
pub fn synaptics_y_min() -> u32 {
    SYNAPTICS_Y_MIN.load(Ordering::Acquire)
}

/// Queried maximum Y of the negotiated Synaptics pad (0 when the
/// pad does not answer the max-coordinates query — the caps then
/// fall back to `SYN_Y_MAX_NOMINAL`).
pub fn synaptics_y_max() -> u32 {
    SYNAPTICS_Y_MAX.load(Ordering::Acquire)
}

/// Record the negotiated Synaptics hardware. Called from
/// `i8042_mouse` right after a successful
/// [`synaptics_enable_absolute`]; the IRQ path reads it back via
/// [`synaptics_capabilities`] / [`synaptics_ext_cap_0c`], and the
/// evdev caps read the queried geometry via the accessors above.
pub fn set_synaptics_info(hw: &SynapticsHw) {
    SYNAPTICS_CAPABILITIES.store(hw.capabilities, Ordering::Release);
    SYNAPTICS_EXT_CAP.store(hw.ext_cap, Ordering::Release);
    SYNAPTICS_EXT_CAP_0C.store(hw.ext_cap_0c, Ordering::Release);
    SYNAPTICS_EXT_CAP_10.store(hw.ext_cap_10, Ordering::Release);
    SYNAPTICS_IDENTITY.store(hw.identity, Ordering::Release);
    SYNAPTICS_X_RES.store(hw.x_res, Ordering::Release);
    SYNAPTICS_CR48_PROFILE_SENSOR.store(hw.cr48_profile_sensor, Ordering::Release);
    SYNAPTICS_IS_FORCEPAD.store(hw.is_forcepad, Ordering::Release);
    SYNAPTICS_IS_TOPBUTTONPAD.store(hw.is_topbuttonpad, Ordering::Release);
    SYNAPTICS_Y_RES.store(hw.y_res, Ordering::Release);
    SYNAPTICS_X_MIN.store(hw.x_min, Ordering::Release);
    SYNAPTICS_X_MAX.store(hw.x_max, Ordering::Release);
    SYNAPTICS_Y_MIN.store(hw.y_min, Ordering::Release);
    SYNAPTICS_Y_MAX.store(hw.y_max, Ordering::Release);
}

/// Test-only: install Synaptics info directly (lets packet
/// fixtures feed AGM packets without a device). Cleared by
/// `set_detected` with non-Synaptics hardware.
pub fn set_synaptics_info_for_test(hw: &SynapticsHw) {
    set_synaptics_info(hw);
}

fn clear_synaptics_info() {
    SYNAPTICS_CAPABILITIES.store(0, Ordering::Release);
    SYNAPTICS_EXT_CAP.store(0, Ordering::Release);
    SYNAPTICS_EXT_CAP_0C.store(0, Ordering::Release);
    SYNAPTICS_EXT_CAP_10.store(0, Ordering::Release);
    SYNAPTICS_IDENTITY.store(0, Ordering::Release);
    SYNAPTICS_X_RES.store(0, Ordering::Release);
    SYNAPTICS_CR48_PROFILE_SENSOR.store(false, Ordering::Release);
    SYNAPTICS_IS_FORCEPAD.store(false, Ordering::Release);
    SYNAPTICS_IS_TOPBUTTONPAD.store(false, Ordering::Release);
    SYNAPTICS_Y_RES.store(0, Ordering::Release);
    SYNAPTICS_X_MIN.store(0, Ordering::Release);
    SYNAPTICS_X_MAX.store(0, Ordering::Release);
    SYNAPTICS_Y_MIN.store(0, Ordering::Release);
    SYNAPTICS_Y_MAX.store(0, Ordering::Release);
}

// ── Elantech negotiated info ──────────────────────────────────────────────

/// What `detect_elantech` learned about the pad: the firmware
/// version triple as one `u32` (`param[0]<<16 | param[1]<<8 |
/// param[2]`), the derived hardware version, the axis ranges the
/// decoders invert Y against, and the flags the packet checks and
/// the evdev caps need. All of it comes from Linux
/// `elantech_query_info` + `elantech_set_properties`, including the
/// DMI-gated quirks ([`ElantechDmiQuirks`]) and the hw-v4-only
/// query extras (IC-body, product ID, resolution).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ElantechInfo {
    /// Hardware version 1–4 (`elantech_set_properties`).
    pub hw_version: u8,
    /// Firmware version (`ETP_FW_VERSION_QUERY` reply as one word).
    pub fw_version: u32,
    /// IC-body version: `(fw_version & 0x0f0000) >> 16`, replaced
    /// by the `ETP_ICBODY_QUERY` result on hw v4 pads with a
    /// nonzero `pattern` (Linux `elantech_query_info`).
    pub ic_version: u32,
    /// Absolute X maximum (device units; min is 0, except v1's
    /// 32-unit edge fuzz which the decoders do not subtract —
    /// Linux reports the fuzzed range via `ETP_XMIN_V1` but the
    /// packets themselves span 0..`x_max`).
    pub x_max: u32,
    /// Absolute Y maximum; decoders report `y_max - raw_y`.
    pub y_max: u32,
    /// v4 touch-major scale `x_max / (traces - 1)`; 0 for hw < 4.
    pub width: u32,
    /// Firmware reports pressure/width (hw > 1 and fw >= 0x020800).
    pub reports_pressure: bool,
    /// Packet signatures use the CRC form (`fw_version & 0x4000`,
    /// or forced by the DMI quirk — see [`ElantechDmiQuirks`]).
    pub crc_enabled: bool,
    /// Clickpad: both buttons map to `BTN_LEFT` (fw bit 12).
    pub buttonpad: bool,
    /// Trackpoint present (capabilities byte 0 bit 7). Trackpoint
    /// packets report on the pad's second evdev node (Linux
    /// `elantech_report_trackpoint` on `tp_dev`).
    pub has_trackpoint: bool,
    /// Rocker button present (capabilities byte 0 bit 2,
    /// `ETP_CAP_HAS_ROCKER`); only reported on hw v1 with
    /// firmware below `0x020000`.
    pub has_rocker: bool,
    /// Middle button present: a DMI-listed model (FUJITSU CELSIUS
    /// H730/H760/H780) or a new-IC SMBus host-notify firmware on
    /// a non-buttonpad pad (Linux `elantech_set_properties`).
    pub has_middle_button: bool,
    /// Second byte of the SAMPLE query (v4 packet sanity check
    /// needs it for IC version 7).
    pub samples_1: u8,
    /// Firmware misreports coordinates at touch start (fw
    /// `0x020022` / `0x020600`): the first two single-finger
    /// reports are discarded (Linux `jumpy_cursor`).
    pub jumpy_cursor: bool,
    /// hw v3 may use the real hardware resolution in register
    /// 0x10 (`0x0b`); the DMI quirk clears it (`0x01`) — Linux
    /// `elantech_set_properties` (`set_hw_resolution`).
    pub set_hw_resolution: bool,
    /// X resolution in units/mm (Linux default 31; hw v4 queries
    /// the real value with `ETP_RESOLUTION_QUERY`).
    pub x_res: u32,
    /// Y resolution in units/mm (same source as `x_res`).
    pub y_res: u32,
    /// Bus byte from the hw-v4 resolution query
    /// (`ETP_BUS_*`); 0 when unqueried.
    pub bus: u32,
    /// hw-v4 column trace count (`capabilities[1]`); 0 for hw < 4.
    pub x_traces: u32,
    /// hw-v4 row trace count (`capabilities[2]`, when it is a
    /// plausible count); 0 for hw < 4 or out of range.
    pub y_traces: u32,
    /// Product ID from the SAMPLE query (`be16` of its first two
    /// bytes, masked to the low byte when `pattern` is 0).
    pub product_id: u32,
}

use core::sync::atomic::AtomicU32;

/// DMI-gated Elantech probe quirks (Linux `elantech.c` DMI tables,
/// `dmi_check_system` semantics: an entry matches only when the
/// machine's system vendor *and* product name both equal the
/// table strings exactly).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ElantechDmiQuirks {
    /// hw v3 goes into error state when bits 3 and/or 1 of
    /// register 0x10 are set: write `0x01` there instead of
    /// `0x0b` (Linux `no_hw_res_dmi_table`).
    pub no_hw_resolution: bool,
    /// The pad does not work with CRC disabled: force
    /// `crc_enabled` on (Linux `elantech_dmi_force_crc_enabled`).
    pub force_crc: bool,
}

/// DMI table: hw-v3 pads that must not get the hardware-resolution
/// bit in register 0x10 (Linux `no_hw_res_dmi_table`).
const ELANTECH_NO_HW_RES_DMI: &[(&str, &str)] = &[
    // Gigabyte U2442.
    ("GIGABYTE", "U2442"),
];

/// DMI table: pads that do not work with `crc_enabled == 0`
/// (Linux `elantech_dmi_force_crc_enabled`).
const ELANTECH_FORCE_CRC_DMI: &[(&str, &str)] = &[
    // Fujitsu H730 / H760 do not work with crc_enabled == 0.
    ("FUJITSU", "CELSIUS H730"),
    ("FUJITSU", "CELSIUS H760"),
    // Fujitsu LIFEBOOK E544 / E546 / E547 / E554 / E556 / E557 /
    // U745 do not work with crc_enabled == 0.
    ("FUJITSU", "LIFEBOOK E544"),
    ("FUJITSU", "LIFEBOOK E546"),
    ("FUJITSU", "LIFEBOOK E547"),
    ("FUJITSU", "LIFEBOOK E554"),
    ("FUJITSU", "LIFEBOOK E556"),
    ("FUJITSU", "LIFEBOOK E557"),
    ("FUJITSU", "LIFEBOOK U745"),
];

/// Pure DMI-table lookup for the Elantech probe quirks: exact
/// (`strcmp`) match on system vendor + product name, as Linux
/// `dmi_check_system` does. Pure so the tables are unit-testable
/// without firmware SMBIOS.
pub fn elantech_dmi_quirks(sys_vendor: &str, product_name: &str) -> ElantechDmiQuirks {
    ElantechDmiQuirks {
        no_hw_resolution: ELANTECH_NO_HW_RES_DMI
            .iter()
            .any(|&(v, p)| v == sys_vendor && p == product_name),
        force_crc: ELANTECH_FORCE_CRC_DMI
            .iter()
            .any(|&(v, p)| v == sys_vendor && p == product_name),
    }
}

/// This machine's Elantech probe quirks, from the firmware SMBIOS
/// Type 1 system vendor / product name. No SMBIOS record means no
/// quirk (the tables only name machines Linux knows need them).
fn elantech_dmi_quirks_from_firmware() -> ElantechDmiQuirks {
    fn text(bytes: &[u8]) -> &str {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        core::str::from_utf8(&bytes[..end]).unwrap_or("")
    }
    let mut sys = [narf_firmware_smbios::SmbiosSystem::ZERO];
    if narf_firmware_smbios::copy_system(&mut sys) == 0 {
        return ElantechDmiQuirks::default();
    }
    elantech_dmi_quirks(text(&sys[0].manufacturer), text(&sys[0].product_name))
}

static ELANTECH_HW_VERSION: AtomicU8 = AtomicU8::new(0);
static ELANTECH_FW_VERSION: AtomicU32 = AtomicU32::new(0);
static ELANTECH_IC_VERSION: AtomicU32 = AtomicU32::new(0);
static ELANTECH_X_MAX: AtomicU32 = AtomicU32::new(0);
static ELANTECH_Y_MAX: AtomicU32 = AtomicU32::new(0);
static ELANTECH_WIDTH: AtomicU32 = AtomicU32::new(0);
static ELANTECH_X_RES: AtomicU32 = AtomicU32::new(0);
static ELANTECH_Y_RES: AtomicU32 = AtomicU32::new(0);
static ELANTECH_BUS: AtomicU32 = AtomicU32::new(0);
static ELANTECH_X_TRACES: AtomicU32 = AtomicU32::new(0);
static ELANTECH_Y_TRACES: AtomicU32 = AtomicU32::new(0);
static ELANTECH_PRODUCT_ID: AtomicU32 = AtomicU32::new(0);
static ELANTECH_SAMPLES_1: AtomicU8 = AtomicU8::new(0);
/// Bit 0 reports_pressure, bit 1 crc_enabled, bit 2 buttonpad,
/// bit 3 has_trackpoint, bit 4 jumpy_cursor, bit 5 has_rocker,
/// bit 6 has_middle_button, bit 7 set_hw_resolution.
static ELANTECH_FLAGS: AtomicU8 = AtomicU8::new(0);

/// Snapshot of the negotiated Elantech info, or `None` when no
/// Elantech pad was detected (see `set_detected`).
pub fn elantech_info() -> Option<ElantechInfo> {
    let hw_version = ELANTECH_HW_VERSION.load(Ordering::Acquire);
    if hw_version == 0 {
        return None;
    }
    let fw_version = ELANTECH_FW_VERSION.load(Ordering::Acquire);
    let flags = ELANTECH_FLAGS.load(Ordering::Acquire);
    Some(ElantechInfo {
        hw_version,
        fw_version,
        ic_version: ELANTECH_IC_VERSION.load(Ordering::Acquire),
        x_max: ELANTECH_X_MAX.load(Ordering::Acquire),
        y_max: ELANTECH_Y_MAX.load(Ordering::Acquire),
        width: ELANTECH_WIDTH.load(Ordering::Acquire),
        reports_pressure: flags & 0x01 != 0,
        crc_enabled: flags & 0x02 != 0,
        buttonpad: flags & 0x04 != 0,
        has_trackpoint: flags & 0x08 != 0,
        samples_1: ELANTECH_SAMPLES_1.load(Ordering::Acquire),
        jumpy_cursor: flags & 0x10 != 0,
        has_rocker: flags & 0x20 != 0,
        has_middle_button: flags & 0x40 != 0,
        set_hw_resolution: flags & 0x80 != 0,
        x_res: ELANTECH_X_RES.load(Ordering::Acquire),
        y_res: ELANTECH_Y_RES.load(Ordering::Acquire),
        bus: ELANTECH_BUS.load(Ordering::Acquire),
        x_traces: ELANTECH_X_TRACES.load(Ordering::Acquire),
        y_traces: ELANTECH_Y_TRACES.load(Ordering::Acquire),
        product_id: ELANTECH_PRODUCT_ID.load(Ordering::Acquire),
    })
}

pub fn set_elantech_info(info: &ElantechInfo) {
    ELANTECH_HW_VERSION.store(info.hw_version, Ordering::Release);
    ELANTECH_FW_VERSION.store(info.fw_version, Ordering::Release);
    ELANTECH_IC_VERSION.store(info.ic_version, Ordering::Release);
    ELANTECH_X_MAX.store(info.x_max, Ordering::Release);
    ELANTECH_Y_MAX.store(info.y_max, Ordering::Release);
    ELANTECH_WIDTH.store(info.width, Ordering::Release);
    ELANTECH_X_RES.store(info.x_res, Ordering::Release);
    ELANTECH_Y_RES.store(info.y_res, Ordering::Release);
    ELANTECH_BUS.store(info.bus, Ordering::Release);
    ELANTECH_X_TRACES.store(info.x_traces, Ordering::Release);
    ELANTECH_Y_TRACES.store(info.y_traces, Ordering::Release);
    ELANTECH_PRODUCT_ID.store(info.product_id, Ordering::Release);
    ELANTECH_SAMPLES_1.store(info.samples_1, Ordering::Release);
    let mut flags = 0u8;
    if info.reports_pressure {
        flags |= 0x01;
    }
    if info.crc_enabled {
        flags |= 0x02;
    }
    if info.buttonpad {
        flags |= 0x04;
    }
    if info.has_trackpoint {
        flags |= 0x08;
    }
    if info.jumpy_cursor {
        flags |= 0x10;
    }
    if info.has_rocker {
        flags |= 0x20;
    }
    if info.has_middle_button {
        flags |= 0x40;
    }
    if info.set_hw_resolution {
        flags |= 0x80;
    }
    ELANTECH_FLAGS.store(flags, Ordering::Release);
}

/// Test-only: install Elantech info directly (lets packet fixtures
/// feed absolute packets without a device). Cleared by
/// `set_detected` with non-Elantech hardware.
pub fn set_elantech_info_for_test(info: &ElantechInfo) {
    set_elantech_info(info);
}

fn clear_elantech_info() {
    ELANTECH_HW_VERSION.store(0, Ordering::Release);
    ELANTECH_FW_VERSION.store(0, Ordering::Release);
    ELANTECH_IC_VERSION.store(0, Ordering::Release);
    ELANTECH_X_MAX.store(0, Ordering::Release);
    ELANTECH_Y_MAX.store(0, Ordering::Release);
    ELANTECH_WIDTH.store(0, Ordering::Release);
    ELANTECH_X_RES.store(0, Ordering::Release);
    ELANTECH_Y_RES.store(0, Ordering::Release);
    ELANTECH_BUS.store(0, Ordering::Release);
    ELANTECH_X_TRACES.store(0, Ordering::Release);
    ELANTECH_Y_TRACES.store(0, Ordering::Release);
    ELANTECH_PRODUCT_ID.store(0, Ordering::Release);
    ELANTECH_SAMPLES_1.store(0, Ordering::Release);
    ELANTECH_FLAGS.store(0, Ordering::Release);
}

// ── ALPS negotiated info ────────────────────────────────────────────────

/// What [`alps_enable_absolute`] learned about the pad: the
/// negotiated protocol (version, first-byte check, flags) and
/// the pad's E7 signature. The IRQ path needs both:
/// `i8042_mouse::set_alps_protocol` builds the decoder from
/// them (`AlpsDecoder::with_dev_id` — the v8 SS4-Plus
/// multi-finger macros key off the E7 signature). Stored like
/// the Elantech info above — write-once at negotiation, before
/// IRQ 12 is armed; `None` (version code 0) means no ALPS pad
/// was negotiated.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AlpsInfo {
    /// Negotiated protocol for the identified model.
    pub protocol: AlpsProtocol,
    /// E7 signature (`73-...`) of the identified pad.
    pub dev_id: [u8; 3],
}

static ALPS_VERSION_CODE: AtomicU16 = AtomicU16::new(0);
static ALPS_BYTE0: AtomicU8 = AtomicU8::new(0);
static ALPS_MASK0: AtomicU8 = AtomicU8::new(0);
static ALPS_FLAGS: AtomicU16 = AtomicU16::new(0);
static ALPS_DEV_ID_0: AtomicU8 = AtomicU8::new(0);
static ALPS_DEV_ID_1: AtomicU8 = AtomicU8::new(0);
static ALPS_DEV_ID_2: AtomicU8 = AtomicU8::new(0);

/// Snapshot of the negotiated ALPS info, or `None` when no
/// ALPS pad was negotiated (see [`set_detected`]).
pub fn alps_info() -> Option<AlpsInfo> {
    let version = AlpsVersion::from_code(ALPS_VERSION_CODE.load(Ordering::Acquire))?;
    Some(AlpsInfo {
        protocol: AlpsProtocol {
            version,
            byte0: ALPS_BYTE0.load(Ordering::Acquire),
            mask0: ALPS_MASK0.load(Ordering::Acquire),
            flags: ALPS_FLAGS.load(Ordering::Acquire),
        },
        dev_id: [
            ALPS_DEV_ID_0.load(Ordering::Acquire),
            ALPS_DEV_ID_1.load(Ordering::Acquire),
            ALPS_DEV_ID_2.load(Ordering::Acquire),
        ],
    })
}

pub fn set_alps_info(info: &AlpsInfo) {
    ALPS_VERSION_CODE.store(info.protocol.version.code(), Ordering::Release);
    ALPS_BYTE0.store(info.protocol.byte0, Ordering::Release);
    ALPS_MASK0.store(info.protocol.mask0, Ordering::Release);
    ALPS_FLAGS.store(info.protocol.flags, Ordering::Release);
    ALPS_DEV_ID_0.store(info.dev_id[0], Ordering::Release);
    ALPS_DEV_ID_1.store(info.dev_id[1], Ordering::Release);
    ALPS_DEV_ID_2.store(info.dev_id[2], Ordering::Release);
}

/// Test-only: install ALPS info directly (lets packet fixtures
/// feed absolute packets without a device). Cleared by
/// `set_detected` with non-ALPS hardware.
pub fn set_alps_info_for_test(info: &AlpsInfo) {
    set_alps_info(info);
}

fn clear_alps_info() {
    ALPS_VERSION_CODE.store(0, Ordering::Release);
    ALPS_BYTE0.store(0, Ordering::Release);
    ALPS_MASK0.store(0, Ordering::Release);
    ALPS_FLAGS.store(0, Ordering::Release);
    ALPS_DEV_ID_0.store(0, Ordering::Release);
    ALPS_DEV_ID_1.store(0, Ordering::Release);
    ALPS_DEV_ID_2.store(0, Ordering::Release);
}

/// Why ALPS absolute-mode enablement failed. Any failure leaves
/// the pad in relative mode (the caller keeps the 3-byte
/// protocol, or falls through to the Elantech probe and the
/// wheel knocks); `enter_absolute_mode` exits command mode on
/// every path, including its error paths.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AlpsEnableError {
    /// The E6/E7/EC reports did not identify an ALPS pad.
    Identify,
    /// The pad was identified but the per-version absolute-mode
    /// sequence did not complete.
    AbsoluteMode,
}

/// `alps::AlpsTransport` over a [`Ps2Transport`]. The two
/// traits share the same `send` / `recv` shapes (the defaults
/// for `send_param` / `recv_exact` / `reset` ride on them), so
/// the bridge is a plain delegation — no second transport
/// implementation to keep in sync.
struct AlpsTransportAdapter<'a, T: Ps2Transport>(&'a mut T);

impl<'a, T: Ps2Transport> alps::AlpsTransport for AlpsTransportAdapter<'a, T> {
    fn send(&mut self, byte: u8) -> bool {
        self.0.send(byte)
    }

    fn recv(&mut self) -> Option<u8> {
        self.0.recv()
    }
}

/// Full ALPS absolute-mode enablement (Linux `alps_detect` +
/// `alps_init`): identify the pad over the wire, then enter
/// absolute mode for the identified version. The caller must
/// return before its post-probe reset, which would drop
/// absolute mode again (see [`negotiate_protocol`]).
///
/// Precondition: data reporting is still disabled (the pad is
/// idle for the probe; the caller sends Enable `0xF4`
/// afterwards to start the absolute packet stream). On any
/// error the pad stays in relative mode and the caller falls
/// through to the Elantech probe / wheel knocks.
pub fn alps_enable_absolute<T: Ps2Transport>(t: &mut T) -> Result<AlpsInfo, AlpsEnableError> {
    let mut adapter = AlpsTransportAdapter(t);
    let (protocol, dev_id) =
        alps::probe_alps_with_id(&mut adapter).ok_or(AlpsEnableError::Identify)?;
    if !alps::enter_absolute_mode(&mut adapter, protocol.version) {
        return Err(AlpsEnableError::AbsoluteMode);
    }
    Ok(AlpsInfo { protocol, dev_id })
}

/// ALPS resync poll (Linux `alps_poll`) over a [`Ps2Transport`]:
/// see [`alps::poll`]. `badbyte` is the first byte of the
/// partial packet that lost sync.
pub(crate) fn alps_poll<T: Ps2Transport>(
    t: &mut T,
    protocol: AlpsProtocol,
    badbyte: u8,
    packet: &mut [u8; 8],
) -> bool {
    alps::poll(&mut AlpsTransportAdapter(t), protocol, badbyte, packet)
}

/// Secondary-ID command supported by IBM and compatible pointing sticks.
pub const CMD_TRACKPOINT_ID: u8 = 0xE1;

/// Identity returned by a TrackPoint's two-byte secondary-ID reply.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TrackPointInfo {
    pub variant: u8,
    pub firmware: u8,
}

impl TrackPointInfo {
    pub fn name(self) -> &'static str {
        match self.variant {
            1 => "TPPS/2 IBM TrackPoint",
            2 => "TPPS/2 ALPS TrackPoint",
            3 => "TPPS/2 Elan TrackPoint",
            4 => "TPPS/2 NXP TrackPoint",
            5 => "TPPS/2 JYT_Synaptics TrackPoint",
            6 => "TPPS/2 Synaptics TrackPoint",
            _ => "TPPS/2 TrackPoint",
        }
    }
}

static TRACKPOINT_INFO: AtomicU16 = AtomicU16::new(0);

pub fn trackpoint_info() -> Option<TrackPointInfo> {
    let raw = TRACKPOINT_INFO.load(Ordering::Acquire);
    let variant = (raw >> 8) as u8;
    (1..=6).contains(&variant).then_some(TrackPointInfo {
        variant,
        firmware: raw as u8,
    })
}

/// Linux psmouse_probe first checks GETID, then resets defaults/disabled
/// state with F6. A power-on FF/BAT reset is not a prerequisite for probing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MouseProbeError {
    GetIdCommand,
    GetIdReply,
    UnsupportedId(u8),
}

pub fn probe_device<T: Ps2Transport>(t: &mut T) -> Result<(), MouseProbeError> {
    if !t.send(CMD_GET_ID) {
        return Err(MouseProbeError::GetIdCommand);
    }
    let id = t.recv().ok_or(MouseProbeError::GetIdReply)?;
    if !matches!(id, ID_STANDARD | ID_INTELLI | ID_EXPLORER | 0xFF) {
        return Err(MouseProbeError::UnsupportedId(id));
    }
    // Linux warns on a missed RESET_DIS ACK but still probes the device.
    let _ = t.send(CMD_SET_DEFAULTS);
    Ok(())
}

fn detect_trackpoint<T: Ps2Transport>(t: &mut T) -> Option<TrackPointInfo> {
    if !t.send(CMD_TRACKPOINT_ID) {
        return None;
    }
    let mut reply = [0u8; 2];
    if !t.recv_exact(&mut reply) || !(1..=6).contains(&reply[0]) {
        return None;
    }
    Some(TrackPointInfo {
        variant: reply[0],
        firmware: reply[1],
    })
}

// ── Transport ─────────────────────────────────────────────────────────────

/// Byte transport to the PS/2 device. The real implementation lives
/// in `i8042_mouse` (0xD4-prefixed port I/O); tests use a fake that
/// records sends and replays canned replies, so the knock sequences
/// are fixture-pinned byte-for-byte instead of trusted from the impl.
pub trait Ps2Transport {
    /// Send one byte to the device. Returns `true` if the device ACKed
    /// (`0xFA`). Detection ignores ACK failures (Linux ignores the
    /// `SET RATE` results too — only the reply bytes decide).
    fn send(&mut self, byte: u8) -> bool;

    /// Read one reply byte, if one arrives within the transport's timeout.
    fn recv(&mut self) -> Option<u8>;

    /// Sleep for `ms` milliseconds. The Elantech probe retries sleep
    /// between attempts (Linux `ETP_PS2_COMMAND_DELAY` /
    /// `ETP_READ_BACK_DELAY`); a transport without a clock must
    /// still implement this (the real AUX transport spins on the
    /// monotonic clock, the test fixture records the sleeps).
    fn sleep_ms(&mut self, ms: u64);

    /// Send a command byte followed by one parameter byte.
    fn send_param(&mut self, cmd: u8, param: u8) -> bool {
        self.send(cmd) && self.send(param)
    }

    /// Read exactly `buf.len()` reply bytes.
    fn recv_exact(&mut self, buf: &mut [u8]) -> bool {
        for b in buf.iter_mut() {
            match self.recv() {
                Some(v) => *b = v,
                None => return false,
            }
        }
        true
    }

    /// Full device reset: `0xFF`, expect ACK (consumed by `send`),
    /// then BAT (`0xAA`), then the device-id byte. Restores power-on
    /// defaults (3-byte packets, rate 100, reporting disabled).
    /// Transports with a slow BAT (real hardware: up to ~500 ms)
    /// override this to wait longer for the BAT byte.
    fn reset(&mut self) -> bool {
        if !self.send(CMD_RESET) {
            return false;
        }
        if self.recv() != Some(BAT_OK) {
            return false;
        }
        self.recv().is_some()
    }

    /// Sliced command (Linux `psmouse_sliced_command`): `0xE6`,
    /// then `0xE8` + each 2-bit slice of `command`, most significant
    /// first — wire bytes `E6 E8 rr E8 ss E8 tt E8 uu` where
    /// `(rr*64)+(ss*16)+(tt*4)+uu` is the command. Used by the
    /// Synaptics query / mode-set mechanism.
    fn sliced_command(&mut self, command: u8) -> bool {
        if !self.send(CMD_SET_SCALE11) {
            return false;
        }
        for shift in [6, 4, 2, 0] {
            let slice = (command >> shift) & 0x03;
            if !self.send_param(CMD_SET_RES, slice) {
                return false;
            }
        }
        true
    }
}

// ── Detection ─────────────────────────────────────────────────────────────

/// Synaptics detect (Linux `synaptics_detect`): four `SETRES(0)`
/// commands, then `GETINFO`; a Synaptics pad answers with `0x47`
/// in the *second* reply byte.
///
/// Note the old stub in this file claimed the knock was four
/// `Disable (0xF5)` commands checked against the *first* reply
/// byte — that was wrong on both counts; the Linux source says
/// `SETRES` and `param[1]`.
///
/// The only detect on the init path: Linux detects once in
/// `psmouse_extensions` and `__synaptics_init` never re-detects
/// (the second `synaptics_detect` in Linux is reconnect-only), so
/// [`synaptics_enable_absolute`] does not detect — it assumes
/// this already ran in [`negotiate_protocol`].
pub(crate) fn detect_synaptics<T: Ps2Transport>(t: &mut T) -> bool {
    for _ in 0..4 {
        let _ = t.send_param(CMD_SET_RES, 0);
    }
    if !t.send(CMD_GET_INFO) {
        return false;
    }
    let mut resp = [0u8; 3];
    if !t.recv_exact(&mut resp) {
        return false;
    }
    resp[1] == SYNAPTICS_ID_BYTE
}

// ── Query + mode set ───────────────────────────────────────────────────────

/// Hardware identity read back by [`synaptics_query_hardware`]
/// (Linux `struct synaptics_data` fields this lane uses). Zero
/// means "unqueried / unsupported" for the optional fields
/// (`x_res`/`y_res`, `x_min`/`x_max`/`y_min`/`y_max`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SynapticsHw {
    /// Identify triple as one 24-bit value.
    pub identity: u32,
    /// Model-ID triple as one 24-bit value.
    pub model_id: u32,
    /// Firmware-ID triple as one 24-bit value.
    pub firmware_id: u32,
    /// Board ID (from the QUERY MODES response).
    pub board_id: u32,
    /// Capability triple as one 24-bit value.
    pub capabilities: u32,
    /// Extended capabilities (0x09 query) as one 24-bit value.
    pub ext_cap: u32,
    /// Extended capabilities 0x0c as one 24-bit value.
    pub ext_cap_0c: u32,
    /// More-extended capabilities (0x10 query) as one 24-bit
    /// value (0 when the pad has no MEXT bit or was not queried —
    /// Linux only queries it when `SYN_ID_FULL >= 0x705` and the
    /// MODES response carries the MEXT bit).
    pub ext_cap_10: u32,
    /// X resolution in units/mm (0 if the pad does not answer).
    pub x_res: u32,
    /// Y resolution in units/mm (0 if the pad does not answer).
    pub y_res: u32,
    /// Queried minimum X (0 if unqueried — use the nominal edge).
    pub x_min: u32,
    /// Queried maximum X (0 if unqueried — use the nominal edge).
    pub x_max: u32,
    /// Queried minimum Y (0 if unqueried — use the nominal edge).
    pub y_min: u32,
    /// Queried maximum Y (0 if unqueried — use the nominal edge).
    pub y_max: u32,
    /// Packet flavour selected by `SYN_MODEL_NEWABS(model_id)`.
    pub newabs: bool,
    /// Mode byte actually programmed (Linux `priv->mode`).
    pub mode: u8,
    /// ForcePad (no physical buttons; Linux `priv->is_forcepad`,
    /// PNP-ID detected — see `psmouse_quirks`).
    pub is_forcepad: bool,
    /// TopButtonPad (clickpad whose top edge is buttons; Linux
    /// `psmouse_matches_pnp_id(psmouse, topbuttonpad_pnp_ids)` —
    /// see `psmouse_quirks`).
    pub is_topbuttonpad: bool,
    /// Cr-48 profile sensor (Linux `cr48_profile_sensor`, DMI
    /// detected — see `psmouse_quirks`): the pad takes the tracked
    /// full-MT report instead of semi-MT.
    pub cr48_profile_sensor: bool,
}

/// Why absolute-mode enablement failed. Any failure leaves the pad
/// in relative mode (the caller keeps the 3-byte protocol); only
/// `ModeSet` needs the best-effort re-assert of mode 0, which
/// [`synaptics_enable_absolute`] performs before returning.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SynapticsEnableError {
    /// A hardware query failed or answered inconsistently.
    Query,
    /// The mode-set sequence was not accepted.
    ModeSet,
}

/// One Synaptics query (Linux `synaptics_send_cmd`): the query
/// number as a sliced command, then `GETINFO`, which returns the
/// 3-byte response.
pub fn synaptics_send_cmd<T: Ps2Transport>(t: &mut T, query: u8, resp: &mut [u8; 3]) -> bool {
    if !t.sliced_command(query) {
        return false;
    }
    if !t.send(CMD_GET_INFO) {
        return false;
    }
    t.recv_exact(resp)
}

/// Read the touchpad hardware (Linux `synaptics_query_hardware`,
/// in `__synaptics_init` order): identify → model → firmware →
/// board → capability → resolution. The identify/model/firmware/
/// board/capability queries are fatal on failure; the resolution
/// and extended-coordinate queries are best-effort, exactly as in
/// Linux (a pad that does not answer them simply reports 0).
pub fn synaptics_query_hardware<T: Ps2Transport>(
    t: &mut T,
) -> Result<SynapticsHw, SynapticsEnableError> {
    let mut hw = SynapticsHw::default();
    let mut r = [0u8; 3];

    // Identify.
    if !synaptics_send_cmd(t, SYN_QUE_IDENTIFY, &mut r) {
        return Err(SynapticsEnableError::Query);
    }
    hw.identity = ((r[0] as u32) << 16) | ((r[1] as u32) << 8) | r[2] as u32;
    if !syn_id_is_synaptics(hw.identity) {
        return Err(SynapticsEnableError::Query);
    }

    // Model ID.
    if !synaptics_send_cmd(t, SYN_QUE_MODEL, &mut r) {
        return Err(SynapticsEnableError::Query);
    }
    hw.model_id = ((r[0] as u32) << 16) | ((r[1] as u32) << 8) | r[2] as u32;
    hw.newabs = syn_model_newabs(hw.model_id);

    // Firmware ID.
    if !synaptics_send_cmd(t, SYN_QUE_FIRMWARE_ID, &mut r) {
        return Err(SynapticsEnableError::Query);
    }
    hw.firmware_id = ((r[0] as u32) << 16) | ((r[1] as u32) << 8) | r[2] as u32;

    // Board ID (encoded in the QUERY MODES response) + the
    // more-extended capabilities (Linux `synaptics_query_modes`):
    // firmwares before 7.5 (`SYN_ID_FULL < 0x705`) encode no
    // board ID, so the query is skipped entirely for them; a
    // MODES response with the MEXT bit set is followed by the
    // 0x10 query. Both queries are fatal on failure for pads
    // that answer them, exactly as in Linux.
    if syn_id_full(hw.identity) >= 0x705 {
        if !synaptics_send_cmd(t, SYN_QUE_MODES, &mut r) {
            return Err(SynapticsEnableError::Query);
        }
        hw.board_id = (((r[0] & 0xfc) as u32) << 6) | r[1] as u32;
        if syn_mext_cap_bit(r[0]) {
            if !synaptics_send_cmd(t, SYN_QUE_MEXT_CAPAB_10, &mut r) {
                return Err(SynapticsEnableError::Query);
            }
            hw.ext_cap_10 = ((r[0] as u32) << 16) | ((r[1] as u32) << 8) | r[2] as u32;
        }
    }

    // Capabilities.
    if !synaptics_send_cmd(t, SYN_QUE_CAPABILITIES, &mut r) {
        return Err(SynapticsEnableError::Query);
    }
    hw.capabilities = ((r[0] as u32) << 16) | ((r[1] as u32) << 8) | r[2] as u32;
    // Older firmwares had submodel ID fixed to 0x47.
    if syn_id_full(hw.identity) < 0x705 && syn_cap_submodel_id(hw.capabilities) != 0x47 {
        return Err(SynapticsEnableError::Query);
    }
    // Unless capExtended is set the rest of the flags should be ignored.
    if !syn_cap_extended(hw.capabilities) {
        hw.capabilities = 0;
    }
    if syn_ext_cap_requests(hw.capabilities) >= 1 {
        // A pad that claims extended capabilities but does not
        // answer only loses the extended bits (Linux warns and
        // continues).
        if synaptics_send_cmd(t, SYN_QUE_EXT_CAPAB, &mut r) {
            hw.ext_cap = ((r[0] as u32) << 16) | ((r[1] as u32) << 8) | r[2] as u32;
            // If nExtBtn is greater than 8 it should be considered
            // invalid and treated as 0.
            if syn_cap_multi_button_no(hw.ext_cap) > 8 {
                hw.ext_cap &= 0xff0fff;
            }
        }
    }
    if syn_ext_cap_requests(hw.capabilities) >= 4
        && synaptics_send_cmd(t, SYN_QUE_EXT_CAPAB_0C, &mut r)
    {
        hw.ext_cap_0c = ((r[0] as u32) << 16) | ((r[1] as u32) << 8) | r[2] as u32;
    }

    // Resolution and reported coordinate limits (major >= 4 only).
    if syn_id_major(hw.identity) >= 4 {
        if synaptics_send_cmd(t, SYN_QUE_RESOLUTION, &mut r)
            && r[0] != 0
            && (r[1] & 0x80) != 0
            && r[2] != 0
        {
            hw.x_res = r[0] as u32;
            hw.y_res = r[2] as u32;
        }
        if syn_ext_cap_requests(hw.capabilities) >= 5
            && syn_cap_max_dimensions(hw.ext_cap_0c)
            && synaptics_send_cmd(t, SYN_QUE_EXT_MAX_COORDS, &mut r)
        {
            hw.x_max = ((r[0] as u32) << 5) | (((r[1] & 0x0f) as u32) << 1);
            hw.y_max = ((r[2] as u32) << 5) | (((r[1] & 0xf0) as u32) >> 3);
        }
        if syn_cap_min_dimensions(hw.ext_cap_0c)
            && (syn_ext_cap_requests(hw.capabilities) >= 7
                // Firmware v8.1 does not report a proper number
                // of extended capabilities, but has been proven
                // to report correct min coordinates (Linux
                // `synaptics_resolution`, comment verbatim).
                || syn_id_full(hw.identity) == 0x801)
            && synaptics_send_cmd(t, SYN_QUE_EXT_MIN_COORDS, &mut r)
        {
            hw.x_min = ((r[0] as u32) << 5) | (((r[1] & 0x0f) as u32) << 1);
            hw.y_min = ((r[2] as u32) << 5) | (((r[1] & 0xf0) as u32) >> 3);
        }
    }

    Ok(hw)
}

/// Set the touchpad mode byte by special commands (Linux
/// `synaptics_mode_cmd`): the mode byte as a sliced command, then
/// `SETRATE(SYN_PS_SET_MODE2)` commits it.
pub fn synaptics_mode_cmd<T: Ps2Transport>(t: &mut T, mode: u8) -> bool {
    if !t.sliced_command(mode) {
        return false;
    }
    t.send_param(CMD_SET_RATE, SYN_PS_SET_MODE2)
}

/// Enter advanced gesture mode (Linux
/// `synaptics_set_advanced_gesture_mode`, called from
/// `synaptics_set_mode` when the pad has AGM): the model query as
/// a sliced command, then `SETRATE(0xC8)`. Without it an AGM pad
/// never sends `w == 2` packets, so the multi-finger state
/// machine below would stay empty.
pub fn synaptics_set_advanced_gesture_mode<T: Ps2Transport>(t: &mut T) -> bool {
    if !t.sliced_command(SYN_QUE_MODEL) {
        return false;
    }
    t.send_param(CMD_SET_RATE, SYN_AGM_SET_RATE)
}

/// Compose the absolute-mode byte (Linux `synaptics_set_mode`):
/// `ABSOLUTE`, plus `HIGH_RATE` when the report rate is >= 80,
/// plus `W_MODE` when the pad reports extended capabilities, plus
/// `DISABLE_GESTURE` when the identity major version is >= 4
/// (Linux sets `disable_gesture` for those pads in
/// `__synaptics_init`). Typical modern pad at rate 100:
/// `0x80 | 0x40 | 0x01 | 0x04 = 0xC5` (Guide Fig 2-15 `$C1`
/// plus the Linux gesture bit).
pub fn synaptics_mode_byte(hw: &SynapticsHw, rate: u32) -> u8 {
    let mut mode = SYN_BIT_ABSOLUTE_MODE;
    if syn_id_disgest_supported(hw.identity) {
        mode |= SYN_BIT_DISABLE_GESTURE;
    }
    if rate >= 80 {
        mode |= SYN_BIT_HIGH_RATE;
    }
    if syn_cap_extended(hw.capabilities) {
        mode |= SYN_BIT_W_MODE;
    }
    mode
}

/// Full absolute-mode enablement (Linux `__synaptics_init` minus
/// the reset, which the caller already performed): query hardware
/// → set the absolute mode byte. The detect is NOT repeated here:
/// Linux detects once in `psmouse_extensions` and `__synaptics_init`
/// never re-detects (its second `synaptics_detect` is
/// reconnect-only), so a pad detected by [`negotiate_protocol`]
/// is initialized without a second knock — the reset and wheel
/// knocks in between must not get a vote on whether it is still
/// a Synaptics pad. The identify query re-verifies the pad
/// (`SYN_ID_IS_SYNAPTICS` is fatal), which is the agreement Linux
/// relies on after the detect.
///
/// Precondition: the device was detected as Synaptics in this
/// same bring-up (see [`negotiate_protocol`]), was reset and set
/// to defaults, and data reporting is still disabled (the Guide
/// requires the pad to be disabled before the mode-set sequence;
/// the caller sends Enable `0xF4` afterwards to start the 6-byte
/// packet stream). On any error the pad stays in relative mode
/// and the caller keeps the 3-byte protocol.
///
/// No quirks are applied: the PNP firmware id is unknown and the
/// DMI strings are empty. Callers that know the machine (see
/// `i8042_mouse`) use [`synaptics_enable_absolute_with_quirks`]
/// instead.
pub fn synaptics_enable_absolute<T: Ps2Transport>(
    t: &mut T,
    rate: u32,
) -> Result<SynapticsHw, SynapticsEnableError> {
    synaptics_enable_absolute_with_quirks(t, rate, "", &crate::psmouse_quirks::DmiSystem::default())
}

/// Full absolute-mode enablement with the PNP/DMI quirks (issue
/// #2841; Linux `__synaptics_init` + `synaptics_init_ps2`):
/// query hardware → apply the quirk table
/// ([`crate::psmouse_quirks::apply_synaptics_quirks`]) → set the
/// absolute mode byte from the quirked rate (Toshiba KBC cap —
/// see `psmouse_quirks::synaptics_effective_rate`).
///
/// Precondition and failure behaviour are the same as
/// [`synaptics_enable_absolute`]. The detect is NOT repeated
/// here: it already ran inside [`negotiate_protocol`].
pub fn synaptics_enable_absolute_with_quirks<T: Ps2Transport>(
    t: &mut T,
    rate: u32,
    pnp_firmware_id: &str,
    dmi: &crate::psmouse_quirks::DmiSystem<'_>,
) -> Result<SynapticsHw, SynapticsEnableError> {
    let mut hw = synaptics_query_hardware(t)?;
    crate::psmouse_quirks::apply_synaptics_quirks(&mut hw, pnp_firmware_id, dmi);
    let rate = crate::psmouse_quirks::synaptics_effective_rate(rate, dmi);
    let mode = synaptics_mode_byte(&hw, rate);
    if !synaptics_mode_cmd(t, mode) {
        // Best-effort: force the pad back to relative mode so a
        // half-committed mode byte cannot leave the IRQ path
        // parsing 3-byte packets from an absolute-mode pad.
        let _ = synaptics_mode_cmd(t, 0);
        return Err(SynapticsEnableError::ModeSet);
    }
    // AGM pads need the extra mode set (Linux `synaptics_set_mode`
    // calls `synaptics_set_advanced_gesture_mode` right after the
    // mode byte when `absolute_mode && synaptics_has_agm(priv)`).
    // A failure here is fatal the same way: the pad stays in
    // relative mode.
    if synaptics_has_agm(hw.ext_cap_0c) && !synaptics_set_advanced_gesture_mode(t) {
        let _ = synaptics_mode_cmd(t, 0);
        return Err(SynapticsEnableError::ModeSet);
    }
    hw.mode = mode;
    Ok(hw)
}

/// ALPS "E6 report" (Linux `alps_identify` / `alps_rpt_cmd`):
/// wire bytes `E8-00-E6-E6-E6-E9`, i.e. `SETRES(0)`,
/// `SETSCALE11` three times, `GETINFO` — the same report
/// [`alps::e6_report`] sends. An ALPS pad answers `00-00-0A` or
/// `00-00-64` (bits 0-2 of the first byte are 1 when buttons are
/// pressed, so only the top five bits must be zero).
fn alps_e6_report<T: Ps2Transport>(t: &mut T) -> bool {
    match alps::e6_report(&mut AlpsTransportAdapter(t)) {
        Some(resp) => alps::e6_report_valid(&resp),
        None => false,
    }
}

/// ALPS "E7 report" (Linux `alps_identify` / `alps_rpt_cmd`):
/// wire bytes `E8-00-E7-E7-E7-E9`, i.e. `SETRES(0)`,
/// `SETSCALE21` three times, `GETINFO` ([`alps::e7_report`]).
/// The reply is the model signature; v3/v4 pads answer
/// `73-02-64`, newer pads `73-03-50` / `73-03-0A` — all start
/// with `0x73`.
fn alps_e7_report<T: Ps2Transport>(t: &mut T) -> bool {
    match alps::e7_report(&mut AlpsTransportAdapter(t)) {
        Some(resp) => resp[0] == ALPS_SIGNATURE_PREFIX,
        None => false,
    }
}

fn detect_alps<T: Ps2Transport>(t: &mut T) -> bool {
    alps_e6_report(t) && alps_e7_report(t)
}

// ── Elantech detection ────────────────────────────────────────────────────

/// Firmware-version signature check (Linux
/// `elantech_is_signature_valid`, verbatim). This is the whole
/// anti-mis-detection story, and why a bare "FW version query
/// succeeded" check is wrong:
/// * `param[0] == 0` — a standard mouse's `GETINFO` reply (e.g.
///   `00.02.64`) parses as a version triple with a zero major, so
///   it is rejected here;
/// * `param[1] == 0` — a real Elantech firmware (e.g. `02.00.22`);
/// * hw >= 4 firmwares with a revision above 20 (`param[2]` may be
///   10 or 20, not a sample rate) are accepted by the carve-out;
/// * `param[2]` equal to a sample rate (200/100/80/60/40/20/10)
///   means the "version" is just the mouse echoing rates — a
///   Logitech mouse answering the magic knock is rejected here.
pub fn elantech_is_signature_valid(param: &[u8; 3]) -> bool {
    if param[0] == 0 {
        return false;
    }
    if param[1] == 0 {
        return true;
    }
    // Some hw_version >= 4 models have a revision higher than 20.
    // Meaning that param[2] may be 10 or 20, skip the rates check
    // for these.
    if (param[0] & 0x0f) >= 0x06 && (param[1] & 0xaf) == 0x0f && param[2] < 40 {
        return true;
    }
    const RATES: [u8; 7] = [200, 100, 80, 60, 40, 20, 10];
    if RATES.contains(&param[2]) {
        return false;
    }
    true
}

/// Hardware version from the firmware version (Linux
/// `elantech_set_properties`): early firmwares are v1; otherwise
/// the IC-body version (`(fw & 0x0f0000) >> 16`) selects v2 (2/4),
/// v3 (5) or v4 (6..=15). `None` is an unknown IC — Linux aborts
/// init, and so do we.
pub fn elantech_hw_version(fw_version: u32) -> Option<u8> {
    let ic_version = ((fw_version & 0x0f0000) >> 16) as u8;
    // Early version of Elan touchpads doesn't obey the rule.
    if fw_version < 0x020030 || fw_version == 0x020600 {
        return Some(1);
    }
    match ic_version {
        2 | 4 => Some(2),
        5 => Some(3),
        6..=15 => Some(4),
        _ => None,
    }
}

/// Convert one v4 resolution-query nibble to units/mm (Linux
/// `elantech_convert_res`: `(value from firmware) * 10 + 790 =
/// dpi`, converted to dots/mm as `* 10 / 254`).
pub const fn elantech_convert_res(val: u32) -> u32 {
    (val * 10 + 790) * 10 / 254
}

/// One Elantech query (Linux `elantech_device_info::send_cmd`):
/// hw v3+ uses the fast command (`0xF8`, cmd, `GETINFO`); hw v1/v2
/// use the Synaptics sliced command. The reply is the 3-byte
/// `GETINFO` payload.
fn elantech_query<T: Ps2Transport>(t: &mut T, hw_version: u8, cmd: u8, out: &mut [u8; 3]) -> bool {
    if hw_version >= 3 {
        // elantech_send_cmd: F8, cmd, GETINFO (single attempt).
        if !t.send(ETP_PS2_CUSTOM_COMMAND) || !t.send(cmd) || !t.send(CMD_GET_INFO) {
            return false;
        }
    } else if !t.sliced_command(cmd) || !t.send(CMD_GET_INFO) {
        return false;
    }
    t.recv_exact(out)
}

/// Send one byte with up to 3 attempts (Linux
/// `elantech_ps2_command`: `ETP_PS2_COMMAND_TRIES` = 3), sleeping
/// `ETP_PS2_COMMAND_DELAY` between tries — the delay is what lets a
/// still-initializing pad answer the retry.
fn send_retry<T: Ps2Transport>(t: &mut T, byte: u8) -> bool {
    for _ in 0..ETP_PS2_COMMAND_TRIES {
        if t.send(byte) {
            return true;
        }
        t.sleep_ms(ETP_PS2_COMMAND_DELAY_MS);
    }
    false
}

/// Write one register byte (Linux `elantech_write_reg`).
/// Registers live at 0x07..=0x26 excluding 0x12..=0x1F; the wire
/// form depends on the hardware version (sliced commands for v1,
/// `0xF8`-prefixed sequences for v2/v3/v4, with the v4 form
/// repeating the `0x00` (READWRITE) step before the value).
fn elantech_write_reg<T: Ps2Transport>(t: &mut T, hw_version: u8, reg: u8, val: u8) -> bool {
    if !(0x07..=0x26).contains(&reg) || (0x12..0x20).contains(&reg) {
        return false;
    }
    match hw_version {
        1 => {
            t.sliced_command(ETP_REGISTER_WRITE)
                && t.sliced_command(reg)
                && t.sliced_command(val)
                && t.send(CMD_SET_SCALE11)
        }
        2 => {
            send_retry(t, ETP_PS2_CUSTOM_COMMAND)
                && send_retry(t, ETP_REGISTER_WRITE)
                && send_retry(t, ETP_PS2_CUSTOM_COMMAND)
                && send_retry(t, reg)
                && send_retry(t, ETP_PS2_CUSTOM_COMMAND)
                && send_retry(t, val)
                && send_retry(t, CMD_SET_SCALE11)
        }
        3 => {
            send_retry(t, ETP_PS2_CUSTOM_COMMAND)
                && send_retry(t, ETP_REGISTER_READWRITE)
                && send_retry(t, ETP_PS2_CUSTOM_COMMAND)
                && send_retry(t, reg)
                && send_retry(t, ETP_PS2_CUSTOM_COMMAND)
                && send_retry(t, val)
                && send_retry(t, CMD_SET_SCALE11)
        }
        4 => {
            send_retry(t, ETP_PS2_CUSTOM_COMMAND)
                && send_retry(t, ETP_REGISTER_READWRITE)
                && send_retry(t, ETP_PS2_CUSTOM_COMMAND)
                && send_retry(t, reg)
                && send_retry(t, ETP_PS2_CUSTOM_COMMAND)
                && send_retry(t, ETP_REGISTER_READWRITE)
                && send_retry(t, ETP_PS2_CUSTOM_COMMAND)
                && send_retry(t, val)
                && send_retry(t, CMD_SET_SCALE11)
        }
        _ => false,
    }
}

/// Read one register byte (Linux `elantech_read_reg`). The value
/// is `param[0]` of the `GETINFO` reply, except on hw v4 where it
/// is `param[1]`.
fn elantech_read_reg<T: Ps2Transport>(t: &mut T, hw_version: u8, reg: u8) -> Option<u8> {
    if !(0x07..=0x26).contains(&reg) || (0x12..0x20).contains(&reg) {
        return None;
    }
    let mut param = [0u8; 3];
    let ok = match hw_version {
        1 => {
            t.sliced_command(ETP_REGISTER_READ)
                && t.sliced_command(reg)
                && t.send(CMD_GET_INFO)
                && t.recv_exact(&mut param)
        }
        2 => {
            send_retry(t, ETP_PS2_CUSTOM_COMMAND)
                && send_retry(t, ETP_REGISTER_READ)
                && send_retry(t, ETP_PS2_CUSTOM_COMMAND)
                && send_retry(t, reg)
                && send_retry(t, CMD_GET_INFO)
                && t.recv_exact(&mut param)
        }
        3 | 4 => {
            send_retry(t, ETP_PS2_CUSTOM_COMMAND)
                && send_retry(t, ETP_REGISTER_READWRITE)
                && send_retry(t, ETP_PS2_CUSTOM_COMMAND)
                && send_retry(t, reg)
                && send_retry(t, CMD_GET_INFO)
                && t.recv_exact(&mut param)
        }
        _ => false,
    };
    if !ok {
        return None;
    }
    Some(if hw_version == 4 { param[1] } else { param[0] })
}

/// Write two register bytes (Linux `elantech_write_reg_params`):
/// the `0xF8`/`READWRITE` form with both parameter bytes, each
/// step retried. Used by the hw-v4 trackpoint report-ID change.
fn elantech_write_reg_params<T: Ps2Transport>(t: &mut T, reg: u8, param: &[u8; 2]) -> bool {
    send_retry(t, ETP_PS2_CUSTOM_COMMAND)
        && send_retry(t, ETP_REGISTER_READWRITE)
        && send_retry(t, ETP_PS2_CUSTOM_COMMAND)
        && send_retry(t, reg)
        && send_retry(t, ETP_PS2_CUSTOM_COMMAND)
        && send_retry(t, param[0])
        && send_retry(t, ETP_PS2_CUSTOM_COMMAND)
        && send_retry(t, param[1])
        && send_retry(t, CMD_SET_SCALE11)
}

/// Read a register's full 3-byte `GETINFO` reply (Linux
/// `elantech_read_reg_params`): the `0xF8`/`READWRITE` form.
/// Used by the hw-v4 trackpoint report-ID change.
fn elantech_read_reg_params<T: Ps2Transport>(t: &mut T, reg: u8, param: &mut [u8; 3]) -> bool {
    send_retry(t, ETP_PS2_CUSTOM_COMMAND)
        && send_retry(t, ETP_REGISTER_READWRITE)
        && send_retry(t, ETP_PS2_CUSTOM_COMMAND)
        && send_retry(t, reg)
        && send_retry(t, CMD_GET_INFO)
        && t.recv_exact(param)
}

/// Change report ID 0x5E to 0x5F (Linux
/// `elantech_change_report_id`): write `{0x10, 0x03}` to register
/// 0x07, read it back, and require the same two bytes. Some
/// trackpoint modules return invalid data in SMBus mode unless
/// the report ID is switched; a failed switch aborts the probe.
fn elantech_change_report_id<T: Ps2Transport>(t: &mut T) -> bool {
    let param = [0x10u8, 0x03];
    let mut read_back = [0u8; 3];
    elantech_write_reg_params(t, 0x07, &param)
        && elantech_read_reg_params(t, 0x07, &mut read_back)
        && read_back[0] == 0x10
        && read_back[1] == 0x03
}

/// Query the hw-v4 resolution (Linux `elantech_get_resolution_v4`):
/// `ETP_RESOLUTION_QUERY` returns the X/Y resolution nibbles in
/// `param[1]` and the bus byte in `param[2]`. `None` on query
/// failure — the caller keeps the default 31 units/mm.
fn elantech_get_resolution_v4<T: Ps2Transport>(t: &mut T) -> Option<(u32, u32, u32)> {
    let mut param = [0u8; 3];
    if !elantech_query(t, 4, ETP_RESOLUTION_QUERY, &mut param) {
        return None;
    }
    Some((
        elantech_convert_res((param[1] & 0x0f) as u32),
        elantech_convert_res(((param[1] & 0xf0) >> 4) as u32),
        param[2] as u32,
    ))
}

/// Put the pad into absolute mode (Linux
/// `elantech_set_absolute_mode`): the per-version register values,
/// then a read-back of register 0x10 (up to 5 attempts; v4 has no
/// reg 0x10 to read). For hw v1 the read-back must show the
/// absolute-mode bit, or the pad refused the mode switch.
fn set_elantech_absolute_mode<T: Ps2Transport>(t: &mut T, info: &ElantechInfo) -> bool {
    let ok = match info.hw_version {
        1 => elantech_write_reg(t, 1, 0x10, 0x16) && elantech_write_reg(t, 1, 0x11, 0x8f),
        2 => {
            // Windows driver values (Linux comment verbatim).
            elantech_write_reg(t, 2, 0x10, 0x54)
                && elantech_write_reg(t, 2, 0x11, 0x88)
                && elantech_write_reg(t, 2, 0x21, 0x60)
        }
        // hw v3 writes 0x0b to reg 0x10 only when the machine may
        // use the real hardware resolution; the DMI quirk
        // (`no_hw_res_dmi_table`, e.g. Gigabyte U2442) forces 0x01
        // because those pads go into error state on bits 3/1.
        3 => elantech_write_reg(t, 3, 0x10, if info.set_hw_resolution { 0x0b } else { 0x01 }),
        4 => elantech_write_reg(t, 4, 0x07, 0x01),
        _ => return false,
    };
    if !ok {
        return false;
    }
    // v4 has no reg 0x10 to read back.
    if info.hw_version == 4 {
        return true;
    }
    for _ in 0..ETP_READ_BACK_TRIES {
        match elantech_read_reg(t, info.hw_version, 0x10) {
            Some(val) => {
                if info.hw_version == 1 && val & ETP_R10_ABSOLUTE_MODE == 0 {
                    return false;
                }
                return true;
            }
            // A still-initializing pad answers the retry after the
            // read-back delay (Linux `ETP_READ_BACK_DELAY`).
            None => t.sleep_ms(ETP_READ_BACK_DELAY_MS),
        }
    }
    false
}

/// Query capabilities / samples / firmware id and derive the axis
/// ranges (Linux `elantech_query_info`, PS/2-relevant subset — the
/// SMBus companion setup is not applicable here; the v4 resolution
/// query is). Any query failure aborts: Linux returns `-EINVAL` and
/// falls back to standard PS/2, and so do we — except the v4
/// resolution query, which Linux treats as best-effort (a pad that
/// does not answer keeps the default resolution of 31).
fn query_elantech_info<T: Ps2Transport>(
    t: &mut T,
    hw_version: u8,
    fw_version: u32,
    quirks: ElantechDmiQuirks,
) -> Option<ElantechInfo> {
    let mut caps = [0u8; 3];
    if !elantech_query(t, hw_version, ETP_CAPABILITIES_QUERY, &mut caps) {
        return None;
    }
    let mut samples = [0u8; 3];
    if hw_version != 1 && !elantech_query(t, hw_version, ETP_SAMPLE_QUERY, &mut samples) {
        return None;
    }
    if hw_version == 3 && samples[1] == 0x74 {
        // This module has a bug which makes absolute mode unusable,
        // so let's abort so we'll be using standard PS/2 protocol.
        return None;
    }
    // IC-body version (Linux `elantech_set_properties`): the
    // firmware-derived nibble, replaced by the ICBODY query on hw
    // v4 pads whose `pattern` is nonzero.
    let ic_version_fw = (fw_version & 0x0f0000) >> 16;
    let pattern = if ic_version_fw == 0x0f && (fw_version & 0xff) <= 0x02 {
        (fw_version & 0xff) as u8
    } else {
        0
    };
    let mut ic_version = ic_version_fw;
    if pattern > 0 && ic_version == 0x0f {
        let mut ic_body = [0u8; 3];
        if !elantech_query(t, hw_version, ETP_ICBODY_QUERY, &mut ic_body) {
            return None;
        }
        ic_version = u16::from_be_bytes([ic_body[0], ic_body[1]]) as u32;
    }
    // Product ID from the SAMPLE query (Linux `elantech_query_info`).
    let mut product_id = u16::from_be_bytes([samples[0], samples[1]]) as u32;
    if pattern == 0 {
        product_id &= 0xff;
    }
    // The MSB indicates the presence of the trackpoint.
    let has_trackpoint = caps[0] & 0x80 != 0;
    if has_trackpoint
        && ic_version == 0x0011
        && matches!(product_id, 0x08 | 0x09 | 0x0d | 0x0e)
        && !elantech_change_report_id(t)
    {
        // This module's trackpoint returns invalid data unless
        // the report ID is switched from 0x5e to 0x5f; abort so
        // we'll be using standard PS/2 protocol.
        return None;
    }
    // Axis resolution defaults to 31 units/mm; hw v4 queries the
    // real values (a failed query keeps the defaults — Linux only
    // warns there).
    let (mut x_res, mut y_res, mut bus) = (ETP_RESOLUTION_DEFAULT, ETP_RESOLUTION_DEFAULT, 0);
    if hw_version == 4 {
        if let Some((xr, yr, b)) = elantech_get_resolution_v4(t) {
            x_res = xr;
            y_res = yr;
            bus = b;
        }
    }
    let (x_max, y_max, width) = match hw_version {
        1 => (ETP_XMAX_V1, ETP_YMAX_V1, 0),
        2 => {
            if fw_version == 0x020800 || fw_version == 0x020b00 || fw_version == 0x020030 {
                (ETP_XMAX_V2, ETP_YMAX_V2, 0)
            } else {
                let i: u32 = if fw_version > 0x020800 && fw_version < 0x020900 {
                    1
                } else {
                    2
                };
                let mut id = [0u8; 3];
                if !elantech_query(t, hw_version, ETP_FW_ID_QUERY, &mut id) {
                    return None;
                }
                let fixed_dpi = id[1] & 0x10 != 0;
                if (fw_version >> 16) == 0x14 && fixed_dpi {
                    let mut s = [0u8; 3];
                    if !elantech_query(t, hw_version, ETP_SAMPLE_QUERY, &mut s) {
                        return None;
                    }
                    (
                        (caps[1] as u32).saturating_sub(i) * s[1] as u32 / 2,
                        (caps[2] as u32).saturating_sub(i) * s[2] as u32 / 2,
                        0,
                    )
                } else if fw_version == 0x040216 {
                    (819, 405, 0)
                } else if fw_version == 0x040219 || fw_version == 0x040215 {
                    (900, 500, 0)
                } else {
                    (
                        (caps[1] as u32).saturating_sub(i) * 64,
                        (caps[2] as u32).saturating_sub(i) * 64,
                        0,
                    )
                }
            }
        }
        3 | 4 => {
            let mut id = [0u8; 3];
            if !elantech_query(t, hw_version, ETP_FW_ID_QUERY, &mut id) {
                return None;
            }
            let x_max = (((id[0] & 0x0f) as u32) << 8) | id[1] as u32;
            let y_max = (((id[0] & 0xf0) as u32) << 4) | id[2] as u32;
            if hw_version == 4 {
                let traces = caps[1] as u32;
                if traces < 2 || traces > x_max {
                    return None;
                }
                (x_max, y_max, x_max / (traces - 1))
            } else {
                (x_max, y_max, 0)
            }
        }
        _ => return None,
    };
    // Clickpad: both buttons map to `BTN_LEFT` (fw bit 12).
    let buttonpad = fw_version & 0x001000 != 0;
    // hw-v4 trace counts (Linux `elantech_query_info`): the column
    // count is `capabilities[1]`; the row count is
    // `capabilities[2]` when it is a plausible count.
    let (x_traces, y_traces) = if hw_version == 4 {
        let y = caps[2] as u32;
        (caps[1] as u32, if (2..=y_max).contains(&y) { y } else { 0 })
    } else {
        (0, 0)
    };
    Some(ElantechInfo {
        hw_version,
        fw_version,
        ic_version,
        x_max,
        y_max,
        width,
        // Firmware >= 0x020800 on hw > 1 reports pressure/width
        // (Linux `elantech_set_properties`).
        reports_pressure: hw_version > 1 && fw_version >= 0x020800,
        // The signatures of v3 and v4 packets change depending on
        // the value of this hardware flag (fw bit 0x4000, or the
        // DMI quirk for pads that need CRC on).
        crc_enabled: fw_version & 0x4000 == 0x4000 || quirks.force_crc,
        buttonpad,
        // The MSB indicates the presence of the trackpoint.
        has_trackpoint,
        // Capabilities byte 0 bit 2: rocker button.
        has_rocker: caps[0] & ETP_CAP_HAS_ROCKER != 0,
        // DMI-listed model or new-IC SMBus host-notify firmware
        // on a non-buttonpad pad.
        has_middle_button: elantech_has_middle_button(
            fw_version,
            buttonpad,
            elantech_system_has_middle_button(),
        ),
        samples_1: samples[1],
        jumpy_cursor: fw_version == 0x020022 || fw_version == 0x020600,
        set_hw_resolution: !quirks.no_hw_resolution,
        x_res,
        y_res,
        bus,
        x_traces,
        y_traces,
        product_id,
    })
}

/// Elantech detect (Linux `elantech_detect` + `elantech_query_info`
/// + `elantech_set_absolute_mode`): the magic knock, the firmware
///   version query with its signature check, the capability/range
///   queries, and the absolute-mode register writes. `None` on any
///   failure — the caller falls through to the reset + wheel knocks,
///   exactly as Linux falls back to standard PS/2.
///
/// On a resume reconnect (`mode` is [`NegotiateMode::Reconnect`])
/// whose DMI matches [`elantech_needs_reenable`], the N24
/// disable/enable cycle (Linux `elantech_reconnect`) runs after
/// the info queries and before the absolute-mode writes: some
/// hw v4 pads fail to activate absolute mode on resume without
/// it. A plain probe never runs the cycle — Linux's connect path
/// has no equivalent step.
fn detect_elantech<T: Ps2Transport>(
    t: &mut T,
    mode: NegotiateMode<'_>,
    quirks: ElantechDmiQuirks,
) -> Option<ElantechInfo> {
    // Use magic knock to detect Elantech touchpad. RESET_DIS is
    // 0xF6 (`CMD_SET_DEFAULTS`).
    let _ = t.send(CMD_SET_DEFAULTS);
    let _ = t.send(CMD_DISABLE);
    let _ = t.send(CMD_SET_SCALE11);
    let _ = t.send(CMD_SET_SCALE11);
    let _ = t.send(CMD_SET_SCALE11);
    if !t.send(CMD_GET_INFO) {
        return None;
    }
    let mut param = [0u8; 3];
    if !t.recv_exact(&mut param) {
        return None;
    }
    if param[0] != ELANTECH_MAGIC_0
        || param[1] != ELANTECH_MAGIC_1
        || (param[2] != 0xC8 && param[2] != 0x00)
    {
        return None;
    }
    // Query touchpad's firmware version and see if it reports known
    // value to avoid mis-detection. Logitech mice are known to
    // respond to Elantech magic knock and there might be more.
    if !t.sliced_command(ETP_FW_VERSION_QUERY) || !t.send(CMD_GET_INFO) {
        return None;
    }
    let mut fw = [0u8; 3];
    if !t.recv_exact(&mut fw) {
        return None;
    }
    if !elantech_is_signature_valid(&fw) {
        return None;
    }
    let fw_version = ((fw[0] as u32) << 16) | ((fw[1] as u32) << 8) | fw[2] as u32;
    let hw_version = elantech_hw_version(fw_version)?;
    let info = query_elantech_info(t, hw_version, fw_version, quirks)?;
    if let NegotiateMode::Reconnect {
        dmi_vendor,
        dmi_product,
    } = mode
    {
        if elantech_needs_reenable(dmi_vendor, dmi_product) {
            // Linux `elantech_reconnect`'s N24 cycle: DISABLE
            // (0xF5) then ENABLE (0xF4). Best-effort, as in Linux
            // (a failed cycle only warns there); the absolute-mode
            // writes below still decide whether the pad comes up.
            let _ = t.send(CMD_DISABLE);
            let _ = t.send(CMD_ENABLE);
        }
    }
    if !set_elantech_absolute_mode(t, &info) {
        return None;
    }
    Some(info)
}

/// Send a sample-rate knock sequence and read the device ID
/// afterwards (Linux `intellimouse_detect` / `im_explorer_detect`).
/// Rate-set ACKs are ignored — only the ID byte decides.
fn knock_get_id<T: Ps2Transport>(t: &mut T, rates: &[u8]) -> Option<u8> {
    for &rate in rates {
        let _ = t.send_param(CMD_SET_RATE, rate);
    }
    if !t.send(CMD_GET_ID) {
        return None;
    }
    t.recv()
}

/// How [`negotiate_protocol`] was entered: a fresh probe
/// (`init()` / rescan), or a resume reconnect (`resume()`).
/// The reconnect case carries the machine's DMI system vendor
/// and product name, so the Elantech N24 disable/enable cycle
/// can be decided from the calling context instead of a global
/// — fixtures pass the DMI strings directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NegotiateMode<'a> {
    /// Fresh probe: no resume-only steps run.
    Probe,
    /// Resume reconnect: the N24 cycle runs when
    /// [`elantech_needs_reenable`] matches the DMI strings.
    Reconnect {
        /// SMBIOS Type-1 manufacturer (Linux `DMI_SYS_VENDOR`).
        dmi_vendor: &'a str,
        /// SMBIOS Type-1 product name (Linux `DMI_PRODUCT_NAME`).
        dmi_product: &'a str,
    },
}

/// Whether this machine needs the Elantech resume re-enable
/// cycle: Linux `elantech_needs_reenable`
/// (`drivers/input/mouse/elantech.c`, v7.4-rc5) matches exactly
/// one DMI entry — vendor LENOVO, product 81AF (the Lenovo N24,
/// whose hw v4 pad fails to activate absolute mode on resume
/// without a disable/enable cycle). Substring match, mirroring
/// Linux `DMI_MATCH` semantics as NARF uses them
/// (`drivers/platform/src/intel_hid.rs::dmi_entry_matches`).
pub fn elantech_needs_reenable(dmi_vendor: &str, dmi_product: &str) -> bool {
    dmi_vendor.contains("LENOVO") && dmi_product.contains("81AF")
}

/// Negotiate the active protocol, in Linux `psmouse_extensions()`
/// order, first-match-wins: Synaptics detect (a match claims the
/// device — ALPS, Elantech, and TrackPoint are never probed after
/// it, exactly as Linux returns from `synaptics_init` before trying
/// the later families; absolute-mode enablement itself is deferred
/// to the caller, so the reset + wheel knocks below still run to
/// settle the relative-mode fallback protocol), ALPS detect +
/// absolute-mode enablement (a match claims the device outright and
/// returns immediately, before any reset or wheel knock — the reset
/// would drop absolute mode again, and the knocks must not run on
/// an absolute-mode pad; a detected pad whose enablement fails
/// falls through, as a failed Linux `alps_init` does), Elantech
/// detect (magic knock + firmware signature + absolute-mode
/// enablement — a match claims the device outright and returns
/// immediately, before any reset or wheel knock), TrackPoint
/// secondary ID (claims the standard protocol), RESET_DIS + full
/// reset to defaults, Explorer attempt (IntelliMouse knock as its
/// prefix, then the Explorer knock; ID must be `0x04`, then the 4.0
/// tilt knock), IntelliMouse attempt (ID must be `0x03`), bare PS/2
/// fallback.
///
/// The vendor probes run before the wheel knocks because some
/// Synaptics pads emulate the IntelliMouse protocol — probing them
/// first is what lets Linux tell a real wheel mouse from a pad in
/// relative mode. The post-probe reset is Linux's "reset to defaults
/// in case the device got confused by extended protocol probes".
/// `mode` selects the entry path: [`NegotiateMode::Probe`] for a
/// fresh probe, [`NegotiateMode::Reconnect`] for a resume
/// reconnect (Linux `__psmouse_reconnect`, which re-runs the same
/// extensions with `set_properties = false` — in NARF the evdev
/// capabilities live at registration, not in negotiation, so the
/// reconnect differs from a probe only by the Elantech N24 cycle).
///
/// The Elantech DMI quirks come from firmware SMBIOS Type 1 on a
/// fresh probe, and from the reconnect's DMI strings on a resume
/// reconnect (the caller already read them for the N24 decision).
pub fn negotiate_protocol<T: Ps2Transport>(
    t: &mut T,
    mode: NegotiateMode<'_>,
) -> (PsmouseHardware, PsmouseProtocol) {
    let quirks = match mode {
        NegotiateMode::Probe => elantech_dmi_quirks_from_firmware(),
        NegotiateMode::Reconnect {
            dmi_vendor,
            dmi_product,
        } => elantech_dmi_quirks(dmi_vendor, dmi_product),
    };
    negotiate_protocol_with_dmi_quirks(t, mode, quirks)
}

/// [`negotiate_protocol`] with the Elantech DMI quirks supplied by
/// the caller instead of read from firmware SMBIOS — the probe is
/// otherwise identical. Tests use this to drive the quirk paths
/// (v3 reg 0x10 `0x01`, forced CRC) without firmware.
pub fn negotiate_protocol_with_dmi_quirks<T: Ps2Transport>(
    t: &mut T,
    mode: NegotiateMode<'_>,
    quirks: ElantechDmiQuirks,
) -> (PsmouseHardware, PsmouseProtocol) {
    // Negotiation owns the Elantech info: it is set if and only
    // if this call returns Elantech, so a failed probe can never
    // leave a stale info behind for the IRQ path (or a later test)
    // to read. Same for the ALPS info below.
    clear_elantech_info();
    clear_alps_info();
    TRACKPOINT_INFO.store(0, Ordering::Release);
    let mut hw = PsmouseHardware::Generic;
    if detect_synaptics(t) {
        hw = PsmouseHardware::Synaptics;
    } else {
        // Linux `psmouse_extensions` sends RESET_DIS immediately
        // before the ALPS try, so a device confused by the
        // Synaptics knock is back at defaults before the ALPS
        // reports are read.
        let _ = t.send(CMD_SET_DEFAULTS);
        if detect_alps(t) {
            hw = PsmouseHardware::Alps;
        }
    }
    // ALPS, in Linux order (after Synaptics, before Elantech).
    // A pad that identifies AND enters absolute mode claims the
    // device outright: return before the reset + wheel knocks.
    // A pad whose enablement fails keeps `hw == Alps` for the
    // name / fallback, but falls through to the Elantech probe
    // and the wheel knocks as a relative mouse — the failed
    // enablement must never leave a stale info behind.
    if hw == PsmouseHardware::Alps {
        if let Ok(info) = alps_enable_absolute(t) {
            set_alps_info(&info);
            let proto = if info.protocol.version == AlpsVersion::V4 {
                PsmouseProtocol::AlpsV4
            } else {
                PsmouseProtocol::Alps
            };
            return (PsmouseHardware::Alps, proto);
        }
        clear_alps_info();
    }
    // Elantech, in Linux order (after Synaptics/ALPS, before the
    // reset + wheel knocks). First-match-wins: a Synaptics match
    // above already claimed the device, so the Elantech knock must
    // not run on it — Linux returns from `synaptics_init` before
    // `elantech_init` is ever tried, and a device answering both
    // knocks is Synaptics there. (This reverses the previous
    // Elantech-over-Synaptics override; see issue #2832.) A failed
    // ALPS enablement does not claim the device, so Elantech still
    // runs after it. Absolute mode is already enabled on an
    // Elantech return, so the wheel knocks must not run afterwards.
    if hw != PsmouseHardware::Synaptics {
        if let Some(info) = detect_elantech(t, mode, quirks) {
            set_elantech_info(&info);
            let proto = if info.hw_version == 1 {
                PsmouseProtocol::ElantechV1
            } else {
                PsmouseProtocol::Elantech
            };
            return (PsmouseHardware::Elantech, proto);
        }

        // TrackPoint claims the standard three-byte protocol before
        // the full reset and wheel knocks, in Linux
        // psmouse_extensions order — and, like Elantech, only when
        // no earlier family claimed the device. Compatible
        // Elan/NXP/Synaptics variants do not support IBM
        // extended-register writes.
        if let Some(info) = detect_trackpoint(t) {
            TRACKPOINT_INFO.store(
                ((info.variant as u16) << 8) | info.firmware as u16,
                Ordering::Release,
            );
            return (PsmouseHardware::TrackPoint, PsmouseProtocol::Standard);
        }
    }

    // Reset to defaults before the wheel knocks (Linux
    // `psmouse_extensions`: RESET_DIS, then a full reset —
    // "some mice put themselves to sleep when they see
    // PSMOUSE_RESET_DIS", so the full reset follows it).
    let _ = t.send(CMD_SET_DEFAULTS);
    let _ = t.reset();

    // Explorer attempt (Linux `im_explorer_detect`).
    let _ = knock_get_id(t, &INTELLI_RATES);
    if knock_get_id(t, &EXPLORER_RATES) == Some(ID_EXPLORER) {
        // Explorer 4.0 tilt-wheel enable (Linux: 200, 80, 40).
        for &rate in &EXPLORER4_RATES {
            let _ = t.send_param(CMD_SET_RATE, rate);
        }
        return (hw, PsmouseProtocol::ExplorerTilt);
    }
    // IntelliMouse attempt (Linux `intellimouse_detect`).
    if knock_get_id(t, &INTELLI_RATES) == Some(ID_INTELLI) {
        return (hw, PsmouseProtocol::IntelliMouse);
    }
    (hw, PsmouseProtocol::Standard)
}

// ── Wheel decode (IntelliMouse / Explorer 4-byte packets) ──────────────────

/// IntelliMouse wheel delta (Linux `psmouse_process_byte` for
/// `PSMOUSE_IMPS`: `REL_WHEEL = -(signed char)packet[3]`).
/// The whole 4th byte is the Z movement: 4-bit two's complement
/// (-8..+7) sign-extended into the full byte.
pub fn decode_imps_wheel(b3: u8) -> i32 {
    -(b3 as i8) as i32
}

/// Explorer 4th-byte decode (Linux `psmouse_process_byte` for
/// `PSMOUSE_IMEX`, `packet[3] & 0xC0` switch, verbatim):
/// * `0x80` — Explorer 4.0 vertical scroll: 6-bit value
///   `(b3 & 32) - (b3 & 31)` on `REL_WHEEL`.
/// * `0x40` — Explorer 4.0 horizontal scroll: same value on `REL_HWHEEL`.
/// * `0x00` / `0xC0` — wheel in the low nibble
///   (`(b3 & 8) - (b3 & 7)`), 4th button in bit 4 (`BTN_SIDE`),
///   5th button in bit 5 (`BTN_EXTRA`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ImexWheel {
    /// Vertical wheel delta (`REL_WHEEL`).
    pub wheel: i32,
    /// Horizontal wheel delta (`REL_HWHEEL`, Explorer 4.0 tilt only).
    pub hwheel: i32,
    /// 4th button pressed (`BTN_SIDE`).
    pub side: bool,
    /// 5th button pressed (`BTN_EXTRA`).
    pub extra: bool,
}

pub fn decode_imex(b3: u8) -> ImexWheel {
    match b3 & 0xC0 {
        0x80 => ImexWheel {
            wheel: (b3 & 32) as i32 - (b3 & 31) as i32,
            hwheel: 0,
            side: false,
            extra: false,
        },
        0x40 => ImexWheel {
            wheel: 0,
            hwheel: (b3 & 32) as i32 - (b3 & 31) as i32,
            side: false,
            extra: false,
        },
        _ => ImexWheel {
            wheel: (b3 & 8) as i32 - (b3 & 7) as i32,
            hwheel: 0,
            side: (b3 >> 4) & 1 != 0,
            extra: (b3 >> 5) & 1 != 0,
        },
    }
}

// ── Standard 3-byte relative decode (pure; wired in `i8042_mouse`) ──────────
//
// From Linux `drivers/input/mouse/psmouse-base.c`
// (`psmouse_process_byte` for `PSMOUSE_PS2` +
// `psmouse_report_standard_buttons` /
// `psmouse_report_standard_motion`): the byte-0 sign bits extend
// the motion bytes, a zero motion byte stays zero even with a
// stale sign bit (otherwise a button-only report moves the
// pointer by 256), and PS/2 +Y (up) is inverted to the screen
// convention (+Y down). The pass-through port's guest
// (trackpoint) speaks exactly this protocol; the main relative
// path in `i8042_mouse` decodes the same way inline (with the
// 4-byte wheel/explorer extensions layered on top).

/// One decoded standard 3-byte PS/2 packet.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StandardRelative {
    /// X delta, screen convention.
    pub dx: i32,
    /// Y delta, screen convention (+Y down).
    pub dy: i32,
    /// Left button (byte 0 bit 0).
    pub left: bool,
    /// Right button (byte 0 bit 1).
    pub right: bool,
    /// Middle button (byte 0 bit 2).
    pub middle: bool,
}

pub fn decode_standard_relative(packet: &[u8; 3]) -> StandardRelative {
    let b0 = packet[0];
    let b1 = packet[1] as i16;
    let b2 = packet[2] as i16;
    // Linux preserves a zero movement byte even with a stale
    // sign bit.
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
    StandardRelative {
        dx,
        // PS/2 reports +Y as up; our screen convention is +Y down.
        dy: -dy_raw,
        left: b0 & 0x01 != 0,
        right: b0 & 0x02 != 0,
        middle: b0 & 0x04 != 0,
    }
}

// ── Elantech absolute-packet decode (pure; wired in `i8042_mouse`) ────────
//
// From Linux `drivers/input/mouse/elantech.c`. All coordinates are
// reported Y-inverted (`y_max - raw_y`: the pad reports Y bottom
// to top, userspace expects top to bottom), in device units
// (0..`x_max` / 0..`y_max` from [`ElantechInfo`]).

/// Packet class for hw v3/v4 (Linux `elantech_packet_check_v3/v4`).
/// `Debounce` packets are ignored whole; `Unknown` packets are
/// dropped (`PSMOUSE_BAD_DATA`); `Trackpoint` packets are
/// reported on the pad's second evdev node ("ETPS/2 Elantech
/// TrackPoint", Linux `elantech_report_trackpoint`; see
/// [`decode_elantech_trackpoint`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ElantechPacket {
    Unknown,
    Debounce,
    V3Head,
    V3Tail,
    V4Head,
    V4Motion,
    V4Status,
    Trackpoint,
}

/// One contact slot of a decoded Elantech frame. `width` is the
/// Linux `ABS_TOOL_WIDTH` value (v2/v3 decoded width; v4 trace
/// count scaled by `ElantechInfo::width`); `pressure` is the Linux
/// `ABS_PRESSURE` / `ABS_MT_PRESSURE` value (0 when the firmware
/// does not report pressure).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ElantechSlot {
    pub active: bool,
    pub x: u32,
    pub y: u32,
    pub pressure: u16,
    pub width: u16,
}

impl ElantechSlot {
    pub const fn new() -> Self {
        Self {
            active: false,
            x: 0,
            y: 0,
            pressure: 0,
            width: 0,
        }
    }
}

/// One decoded Elantech absolute packet, as the IRQ path reports
/// it: up to 5 slots (v4) — v1/v2/v3 fill slots 0..=1 at most —
/// plus the primary-finger pressure/width and the physical
/// buttons. `fingers` is the hardware finger count (0..=5); for
/// v2/v3 a 3- or 4-finger touch reports one position with
/// `fingers` 3/4 (Linux's semi-MT second slot at (0,0) is not
/// replicated — a phantom (0,0) contact is worse than a missing
/// second contact, and the count still rides in `fingers`).
/// `middle` is packet byte 0 bit 2 (`psmouse_report_standard_buttons`)
/// on v2/v3/v4 non-buttonpad packets; on v1 it stays false — the bit
/// there is the p3 parity bit, and aliasing it into `BTN_MIDDLE`
/// (Linux's generic reporter does) would flicker a middle press on
/// every other packet. `forward`/`back` are the v1 rocker buttons
/// (byte 0 bits 6/7, old firmware only, `ETP_CAP_HAS_ROCKER`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ElantechFrame {
    pub slots: [ElantechSlot; 5],
    pub fingers: u8,
    pub left: bool,
    pub right: bool,
    pub middle: bool,
    pub forward: bool,
    pub back: bool,
    pub pressure: u16,
    pub width: u16,
}

/// Decode state that survives across packets: v4 finger slots
/// (motion packets are deltas against the last head position),
/// the v3 two-finger head stash, and the v1 jumpy-cursor counter.
/// Owned by the IRQ/test feed path in `i8042_mouse`.
#[derive(Copy, Clone, Debug)]
pub struct ElantechState {
    /// Last known per-slot positions (v4 motion base; also the
    /// last reported frame for v1/v2/v3).
    pub slots: [ElantechSlot; 5],
    /// Bit per slot currently down.
    pub active_mask: u8,
    /// v3 two-finger head position, awaiting its tail packet.
    pub v3_head: (u32, u32),
    /// A v3 head packet was stashed (`v3_head` is live).
    pub v3_head_pending: bool,
    /// v1 jumpy-cursor workaround: single-finger reports seen
    /// since the last multi-finger report.
    pub single_finger_reports: u32,
}

impl ElantechState {
    pub const fn new() -> Self {
        Self {
            slots: [ElantechSlot::new(); 5],
            active_mask: 0,
            v3_head: (0, 0),
            v3_head_pending: false,
            single_finger_reports: 0,
        }
    }
}

impl Default for ElantechState {
    fn default() -> Self {
        Self::new()
    }
}

/// v1 parity bit (Linux `elantech_data::parity` table:
/// `parity[0] = 1`, `parity[i] = parity[i & (i - 1)] ^ 1` —
/// i.e. 1 when the byte has an even popcount).
pub fn elantech_parity(byte: u8) -> u8 {
    if byte.count_ones() % 2 == 0 {
        1
    } else {
        0
    }
}

/// v1 packet check (Linux `elantech_packet_check_v1`): the three
/// parity bits ride in byte 0, placed differently before/after
/// firmware 0x020000.
pub fn elantech_packet_check_v1(packet: &[u8; 4], fw_version: u32) -> bool {
    // Parity bits are placed differently.
    let (p1, p2) = if fw_version < 0x020000 {
        // byte 0:  D   U  p1  p2   1  p3   R   L
        ((packet[0] & 0x20) >> 5, (packet[0] & 0x10) >> 4)
    } else {
        // byte 0: n1  n0  p2  p1   1  p3   R   L
        ((packet[0] & 0x10) >> 4, (packet[0] & 0x20) >> 5)
    };
    let p3 = (packet[0] & 0x04) >> 2;
    elantech_parity(packet[1]) == p1
        && elantech_parity(packet[2]) == p2
        && elantech_parity(packet[3]) == p3
}

/// v2 debounce packet (Linux `elantech_debounce_check_v2`): when
/// the hardware is in debounce status the whole packet is ignored.
pub fn elantech_is_debounce_v2(packet: &[u8; 6]) -> bool {
    packet == &[0x84, 0xff, 0xff, 0x02, 0xff, 0xff]
}

/// v2 packet check (Linux `elantech_packet_check_v2`): constant
/// bits, which differ between pressure-reporting firmware and the
/// older flavours (1/3-finger vs 2-finger layouts).
pub fn elantech_packet_check_v2(packet: &[u8; 6], reports_pressure: bool) -> bool {
    if reports_pressure {
        return (packet[0] & 0x0c) == 0x04 && (packet[3] & 0x0f) == 0x02;
    }
    if (packet[0] & 0xc0) == 0x80 {
        return (packet[0] & 0x0c) == 0x0c && (packet[3] & 0x0e) == 0x08;
    }
    (packet[0] & 0x3c) == 0x3c
        && (packet[1] & 0xf0) == 0x00
        && (packet[3] & 0x3e) == 0x38
        && (packet[4] & 0xf0) == 0x00
}

/// v3 packet classification (Linux `elantech_packet_check_v3`).
/// The debounce packet is checked first — it shares byte 0 / byte
/// 3 signatures with `V3Head`. With CRC enabled the head/tail
/// signatures change.
pub fn elantech_packet_check_v3(packet: &[u8; 6], crc_enabled: bool) -> ElantechPacket {
    const DEBOUNCE: [u8; 6] = [0xc4, 0xff, 0xff, 0x02, 0xff, 0xff];
    if packet == &DEBOUNCE {
        return ElantechPacket::Debounce;
    }
    if crc_enabled {
        if (packet[3] & 0x09) == 0x08 {
            return ElantechPacket::V3Head;
        }
        if (packet[3] & 0x09) == 0x09 {
            return ElantechPacket::V3Tail;
        }
    } else {
        if (packet[0] & 0x0c) == 0x04 && (packet[3] & 0xcf) == 0x02 {
            return ElantechPacket::V3Head;
        }
        if (packet[0] & 0x0c) == 0x0c && (packet[3] & 0xce) == 0x0c {
            return ElantechPacket::V3Tail;
        }
        if (packet[3] & 0x0f) == 0x06 {
            return ElantechPacket::Trackpoint;
        }
    }
    ElantechPacket::Unknown
}

/// v4 packet classification (Linux `elantech_packet_check_v4`).
/// The trackpoint signature needs a trackpoint device to exist;
/// without one the packet falls through to the sanity check.
/// `samples_1` is the second byte of the SAMPLE query.
pub fn elantech_packet_check_v4(
    packet: &[u8; 6],
    crc_enabled: bool,
    fw_version: u32,
    samples_1: u8,
    has_trackpoint: bool,
) -> ElantechPacket {
    if has_trackpoint && (packet[3] & 0x0f) == 0x06 {
        return ElantechPacket::Trackpoint;
    }
    // This represents the version of IC body.
    let ic_version = ((fw_version & 0x0f0000) >> 16) as u8;
    // Sanity check based on the constant bits of a packet. The
    // constant bits change depending on the value of the hardware
    // flag 'crc_enabled' and the version of the IC body, but are
    // the same for every packet, regardless of the type.
    let sanity = if crc_enabled {
        (packet[3] & 0x08) == 0x00
    } else if ic_version == 7 && samples_1 == 0x2A {
        (packet[3] & 0x1c) == 0x10
    } else {
        (packet[0] & 0x08) == 0x00 && (packet[3] & 0x1c) == 0x10
    };
    if !sanity {
        return ElantechPacket::Unknown;
    }
    match packet[3] & 0x03 {
        0 => ElantechPacket::V4Status,
        1 => ElantechPacket::V4Head,
        2 => ElantechPacket::V4Motion,
        _ => ElantechPacket::Unknown,
    }
}

/// One decoded Elantech trackpoint packet (Linux
/// `elantech_report_trackpoint`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ElantechTrackpoint {
    /// X delta, screen convention.
    pub dx: i32,
    /// Y delta, screen convention (+Y down — the firmware's
    /// sign is opposite to what a relative report expects).
    pub dy: i32,
    /// Left button (packet byte 0 bit 0, via
    /// `psmouse_report_standard_buttons`).
    pub left: bool,
    /// Right button (packet byte 0 bit 1).
    pub right: bool,
    /// Middle button (packet byte 0 bit 2).
    pub middle: bool,
}

/// Decode an Elantech v3/v4 trackpoint packet (Linux
/// `elantech_report_trackpoint`, verbatim): x and y ride in
/// two's complement spread over 9 bits — `sx`/`sy` (packet
/// bytes 1/2 bit 7, inverted) are the top bit, bytes 4/5 the
/// low 8 — and y's sign is flipped for a relative report.
/// Returns `None` when the packet is not one of the four
/// firmware signatures (`t & ~7`, first four bytes as
/// little-endian) or when the firmware misreports coordinates
/// (either motion byte `0x80`, or a sign bit that disagrees
/// with its byte) — Linux discards those to prevent cursor
/// jumps, and never reports a frame for them.
pub fn decode_elantech_trackpoint(packet: &[u8; 6]) -> Option<ElantechTrackpoint> {
    let t = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]);
    match t & !7 {
        0x0600_0030 | 0x1600_8020 | 0x2680_0010 | 0x3680_8000 => {}
        _ => return None,
    }
    if packet[4] == 0x80
        || packet[5] == 0x80
        || packet[1] >> 7 == packet[4] >> 7
        || packet[2] >> 7 == packet[5] >> 7
    {
        return None;
    }
    Some(ElantechTrackpoint {
        dx: packet[4] as i32 - (((packet[1] ^ 0x80) as i32) << 1),
        dy: (((packet[2] ^ 0x80) as i32) << 1) - packet[5] as i32,
        left: packet[0] & 0x01 != 0,
        right: packet[0] & 0x02 != 0,
        middle: packet[0] & 0x04 != 0,
    })
}

/// Decode a v1 4-byte packet (Linux
/// `elantech_report_absolute_v1`). Returns `None` for the
/// jumpy-cursor discards (first two single-finger reports on fw
/// `0x020022` / `0x020600`). Byte 0 bit 2 is the p3 parity bit,
/// not a middle button — Linux's generic button reporter aliases
/// it into `BTN_MIDDLE`; we do not. Byte 0 bits 6/7 are the rocker
/// buttons on old firmware (`fw_version < 0x020000`) when the pad
/// reports `ETP_CAP_HAS_ROCKER` — on newer firmware those bits are
/// the finger-count high bits instead.
pub fn decode_elantech_v1(
    state: &mut ElantechState,
    packet: &[u8; 4],
    fw_version: u32,
    y_max: u32,
    jumpy_cursor: bool,
    has_rocker: bool,
) -> Option<ElantechFrame> {
    let fingers = if fw_version < 0x020000 {
        // byte 0:  D   U  p1  p2   1  p3   R   L
        // byte 1:  f   0  th  tw  x9  x8  y9  y8
        ((packet[1] & 0x80) >> 7) + ((packet[1] & 0x30) >> 4)
    } else {
        // byte 0: n1  n0  p2  p1   1  p3   R   L
        // byte 1:  0   0   0   0  x9  x8  y9  y8
        (packet[0] & 0xc0) >> 6
    };
    if jumpy_cursor {
        if fingers != 1 {
            state.single_finger_reports = 0;
        } else if state.single_finger_reports < 2 {
            // Discard first 2 reports of one finger, bogus.
            state.single_finger_reports += 1;
            return None;
        }
    }
    let mut frame = ElantechFrame {
        fingers,
        ..Default::default()
    };
    if fingers != 0 {
        // byte 2: x7..x0; byte 3: y7..y0.
        let x = (((packet[1] & 0x0c) as u32) << 6) | packet[2] as u32;
        let raw_y = (((packet[1] & 0x03) as u32) << 8) | packet[3] as u32;
        frame.slots[0] = ElantechSlot {
            active: true,
            x,
            y: y_max.saturating_sub(raw_y),
            pressure: 0,
            width: 0,
        };
    }
    frame.left = packet[0] & 0x01 != 0;
    frame.right = packet[0] & 0x02 != 0;
    // Rocker (Linux `elantech_report_absolute_v1`): byte 0 bits
    // 6/7 are D/U only below firmware 0x020000, and only when the
    // capability bit is set — above that they are finger count.
    frame.forward = has_rocker && fw_version < 0x020000 && packet[0] & 0x40 != 0;
    frame.back = has_rocker && fw_version < 0x020000 && packet[0] & 0x80 != 0;
    state.slots = frame.slots;
    state.active_mask = if fingers != 0 { 1 } else { 0 };
    Some(frame)
}

/// Decode a v2 6-byte packet (Linux
/// `elantech_report_absolute_v2`). `fingers` 3 with bit 7 of byte
/// 3 set means 4 fingers (same 1-finger layout otherwise); 2
/// fingers report both contacts at half resolution.
pub fn decode_elantech_v2(
    state: &mut ElantechState,
    packet: &[u8; 6],
    y_max: u32,
) -> ElantechFrame {
    // byte 0: n1  n0   .   .   .   .   R   L
    let mut fingers = (packet[0] & 0xc0) >> 6;
    if fingers == 3 && packet[3] & 0x80 != 0 {
        fingers = 4;
    }
    let mut frame = ElantechFrame {
        fingers,
        ..Default::default()
    };
    let (mut x1, mut y1, mut x2, mut y2) = (0u32, 0u32, 0u32, 0u32);
    let (mut pres, mut width) = (0u16, 0u16);
    match fingers {
        1 | 3 | 4 => {
            // byte 1:  .   .   .   .  x11 x10 x9  x8
            // byte 2: x7..x0
            x1 = (((packet[1] & 0x0f) as u32) << 8) | packet[2] as u32;
            // byte 4:  .   .   .   .  y11 y10 y9  y8
            // byte 5: y7..y0
            y1 = y_max.saturating_sub((((packet[4] & 0x0f) as u32) << 8) | packet[5] as u32);
            pres = ((packet[1] & 0xf0) | ((packet[4] & 0xf0) >> 4)) as u16;
            width = (((packet[0] & 0x30) >> 2) | ((packet[3] & 0x30) >> 4)) as u16;
        }
        2 => {
            // The coordinate of each finger is reported separately
            // with a lower resolution for two finger touches.
            x1 = ((((packet[0] & 0x10) as u32) << 4) | packet[1] as u32) << 2;
            y1 = y_max.saturating_sub(((((packet[0] & 0x20) as u32) << 3) | packet[2] as u32) << 2);
            x2 = ((((packet[3] & 0x10) as u32) << 4) | packet[4] as u32) << 2;
            y2 = y_max.saturating_sub(((((packet[3] & 0x20) as u32) << 3) | packet[5] as u32) << 2);
            // Unknown so just report sensible values.
            pres = 127;
            width = 7;
        }
        _ => {}
    }
    if fingers != 0 {
        frame.slots[0] = ElantechSlot {
            active: true,
            x: x1,
            y: y1,
            pressure: pres,
            width,
        };
        if fingers == 2 {
            frame.slots[1] = ElantechSlot {
                active: true,
                x: x2,
                y: y2,
                pressure: pres,
                width,
            };
        }
    }
    frame.pressure = pres;
    frame.width = width;
    frame.left = packet[0] & 0x01 != 0;
    frame.right = packet[0] & 0x02 != 0;
    // Middle button (Linux `psmouse_report_standard_buttons`):
    // byte 0 bit 2. Gated on `has_middle_button` at the emit layer,
    // not here — the frame reports what the packet says.
    frame.middle = packet[0] & 0x04 != 0;
    state.slots = frame.slots;
    state.active_mask = match fingers {
        0 => 0,
        2 => 0b11,
        _ => 0b01,
    };
    frame
}

/// Decode a v3 6-byte packet (Linux
/// `elantech_report_absolute_v3`). A two-finger head packet only
/// stashes finger A and returns `None` — the frame is reported
/// when its tail packet arrives (12 bytes per two-finger report).
pub fn decode_elantech_v3(
    state: &mut ElantechState,
    packet: &[u8; 6],
    packet_type: ElantechPacket,
    y_max: u32,
    buttonpad: bool,
) -> Option<ElantechFrame> {
    let fingers = (packet[0] & 0xc0) >> 6;
    let (mut x1, mut y1, mut x2, mut y2) = (0u32, 0u32, 0u32, 0u32);
    match fingers {
        1 | 3 => {
            x1 = (((packet[1] & 0x0f) as u32) << 8) | packet[2] as u32;
            y1 = y_max.saturating_sub((((packet[4] & 0x0f) as u32) << 8) | packet[5] as u32);
        }
        2 => {
            if packet_type == ElantechPacket::V3Head {
                state.v3_head = (
                    (((packet[1] & 0x0f) as u32) << 8) | packet[2] as u32,
                    y_max.saturating_sub((((packet[4] & 0x0f) as u32) << 8) | packet[5] as u32),
                );
                state.v3_head_pending = true;
                // Wait for next packet.
                return None;
            }
            // packet_type == PACKET_V3_TAIL
            x1 = state.v3_head.0;
            y1 = state.v3_head.1;
            x2 = (((packet[1] & 0x0f) as u32) << 8) | packet[2] as u32;
            y2 = y_max.saturating_sub((((packet[4] & 0x0f) as u32) << 8) | packet[5] as u32);
            state.v3_head_pending = false;
        }
        _ => {}
    }
    let pres = ((packet[1] & 0xf0) | ((packet[4] & 0xf0) >> 4)) as u16;
    let width = (((packet[0] & 0x30) >> 2) | ((packet[3] & 0x30) >> 4)) as u16;
    let mut frame = ElantechFrame {
        fingers,
        ..Default::default()
    };
    if fingers != 0 {
        frame.slots[0] = ElantechSlot {
            active: true,
            x: x1,
            y: y1,
            pressure: pres,
            width,
        };
        if fingers == 2 {
            frame.slots[1] = ElantechSlot {
                active: true,
                x: x2,
                y: y2,
                pressure: pres,
                width,
            };
        }
    }
    frame.pressure = pres;
    frame.width = width;
    // For clickpads map both buttons to BTN_LEFT.
    if buttonpad {
        frame.left = packet[0] & 0x03 != 0;
        frame.right = false;
    } else {
        frame.left = packet[0] & 0x01 != 0;
        frame.right = packet[0] & 0x02 != 0;
        // Middle button (Linux `psmouse_report_standard_buttons`):
        // byte 0 bit 2. Gated on `has_middle_button` at the emit
        // layer, not here — the frame reports what the packet says.
        frame.middle = packet[0] & 0x04 != 0;
    }
    state.slots = frame.slots;
    state.active_mask = match fingers {
        0 => 0,
        2 => 0b11,
        _ => 0b01,
    };
    Some(frame)
}

/// Decode a v4 6-byte packet (Linux
/// `elantech_report_absolute_v4`): status packets release fingers,
/// head packets place one finger, motion packets move one or two
/// fingers by signed deltas. The returned frame is the whole
/// current slot state after applying the packet. Delta
/// application clamps at 0 instead of wrapping like Linux's
/// unsigned arithmetic — a wrap would teleport the cursor to
/// ~4 billion on a single underflowing delta.
pub fn decode_elantech_v4(
    state: &mut ElantechState,
    packet: &[u8; 6],
    packet_type: ElantechPacket,
    y_max: u32,
    width: u32,
    buttonpad: bool,
) -> Option<ElantechFrame> {
    match packet_type {
        ElantechPacket::V4Status => {
            // Notify finger state change.
            let fingers = packet[1] & 0x1f;
            for i in 0..5 {
                if fingers & (1 << i) == 0 {
                    state.slots[i].active = false;
                    state.active_mask &= !(1 << i);
                }
            }
        }
        ElantechPacket::V4Head => {
            let id = (((packet[3] & 0xe0) >> 5) as i32) - 1;
            if !(0..5).contains(&id) {
                return None;
            }
            let id = id as usize;
            let x = (((packet[1] & 0x0f) as u32) << 8) | packet[2] as u32;
            let y = y_max.saturating_sub((((packet[4] & 0x0f) as u32) << 8) | packet[5] as u32);
            let pres = ((packet[1] & 0xf0) | ((packet[4] & 0xf0) >> 4)) as u16;
            let traces = ((packet[0] & 0xf0) >> 4) as u32;
            state.slots[id] = ElantechSlot {
                active: true,
                x,
                y,
                pressure: pres,
                width: (traces * width) as u16,
            };
            state.active_mask |= 1 << id;
        }
        ElantechPacket::V4Motion => {
            let id = (((packet[0] & 0xe0) >> 5) as i32) - 1;
            if !(0..5).contains(&id) {
                return None;
            }
            let id = id as usize;
            let sid = (((packet[3] & 0xe0) >> 5) as i32) - 1;
            let weight: i32 = if packet[0] & 0x10 != 0 { 5 } else { 1 };
            // Motion packets give us the delta of x, y values of
            // specific fingers, but in two's complement.
            let dx1 = packet[1] as i8 as i32;
            let dy1 = packet[2] as i8 as i32;
            let dx2 = packet[4] as i8 as i32;
            let dy2 = packet[5] as i8 as i32;
            state.slots[id].x = (state.slots[id].x as i32 + dx1 * weight).max(0) as u32;
            state.slots[id].y = (state.slots[id].y as i32 - dy1 * weight).max(0) as u32;
            if (0..5).contains(&sid) {
                let sid = sid as usize;
                state.slots[sid].x = (state.slots[sid].x as i32 + dx2 * weight).max(0) as u32;
                state.slots[sid].y = (state.slots[sid].y as i32 - dy2 * weight).max(0) as u32;
            }
        }
        _ => return None,
    }
    let mut frame = ElantechFrame {
        slots: state.slots,
        fingers: state.active_mask.count_ones() as u8,
        ..Default::default()
    };
    // For clickpads map both buttons to BTN_LEFT.
    if buttonpad {
        frame.left = packet[0] & 0x03 != 0;
        frame.right = false;
    } else {
        frame.left = packet[0] & 0x01 != 0;
        frame.right = packet[0] & 0x02 != 0;
        // Middle button (Linux `psmouse_report_standard_buttons`):
        // byte 0 bit 2. Gated on `has_middle_button` at the emit
        // layer, not here — the frame reports what the packet says.
        frame.middle = packet[0] & 0x04 != 0;
    }
    for s in state.slots {
        if s.active {
            frame.pressure = s.pressure;
            frame.width = s.width;
            break;
        }
    }
    Some(frame)
}

// ── Synaptics absolute-packet decoders (pure; not yet wired) ───────────────
//
// From Linux `synaptics_parse_hw_state` (`drivers/input/mouse/synaptics.c`).
// 6-byte absolute packets, two layouts selected by model
// (`SYN_MODEL_NEWABS`): NEWABS on current pads, OLDABS on old ones.
// Both share the wrap-around rule (values above the positive limit
// are negative values truncated to the 13-bit reporting range) and
// the Y inversion (`synaptics_invert_y`: the pad reports Y bottom
// to top, userspace expects top to bottom).

/// Synaptics absolute-mode coordinate limits (Interfacing Guide §2.3.2).
pub const SYN_X_MAX: i32 = 6143;
pub const SYN_Y_MAX: i32 = 6143;
/// Nominal (unqueried) edges, used by the Y inversion and by the
/// evdev `ABS_X`/`ABS_Y` ranges.
pub const SYN_X_MIN_NOMINAL: i32 = 1472;
pub const SYN_X_MAX_NOMINAL: i32 = 5472;
pub const SYN_Y_MIN_NOMINAL: i32 = 1408;
pub const SYN_Y_MAX_NOMINAL: i32 = 4448;
/// Wrap-around limit (Linux `X_MAX_POSITIVE` / `Y_MAX_POSITIVE`):
/// values above this are negative values truncated to the 13-bit
/// reporting range, and a value exactly equal to it means the
/// finger is at the edge whose precise position cannot be
/// determined, so it clamps to the axis maximum (6143).
///
/// NOTE: an earlier draft used a 7167 midpoint rule here
/// (`((1 << 13) + 6143) / 2`); that deviates from Linux, which
/// uses 8176 with the `== 8176 → XMAX` clamp. This lane follows
/// Linux.
pub const SYN_MAX_POSITIVE: i32 = 8176;
/// Absolute position is 13 bits wide.
pub const SYN_ABS_POS_BITS: u32 = 13;

/// One decoded Synaptics absolute packet (single-finger fields;
/// on AGM pads the second contact rides in [`SynapticsAgmState`]
/// and the finger count comes from [`synaptics_num_fingers`]).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SynapticsHwState {
    /// Absolute X (0..6143 nominal, before Y-style inversion — X is not inverted).
    pub x: i32,
    /// Absolute Y, raw pad orientation (bottom-to-top); use
    /// [`synaptics_invert_y`] before reporting.
    pub y: i32,
    /// Finger pressure (Z, 0..255).
    pub z: u8,
    /// Finger width (W; 0 = one finger, 1 = two fingers on
    /// multifinger pads — see `synaptics_process_packet`).
    pub w: u8,
    pub left: bool,
    pub right: bool,
    /// Middle button (NEWABS only, middle-button pads — see
    /// [`synaptics_resolve_buttons`]; always false from the raw
    /// decoders below).
    pub middle: bool,
    /// Four-button up (BTN_FORWARD) / down (BTN_BACK) (NEWABS
    /// only — see [`synaptics_resolve_buttons`]).
    pub up: bool,
    pub down: bool,
    /// Extended buttons, raw packed bits from
    /// [`synaptics_parse_ext_buttons`] (NEWABS only — see
    /// [`synaptics_resolve_buttons`]).
    pub ext_buttons: u8,
    /// Scroll delta for this packet (NEWABS only, middle-button
    /// pads with `w == 2` — see [`synaptics_resolve_buttons`]);
    /// 0 on every other packet.
    pub scroll: i8,
}

impl SynapticsHwState {
    /// Zero state (no contact); the const form of `Default`, for
    /// static initializers.
    pub const fn new() -> Self {
        Self {
            x: 0,
            y: 0,
            z: 0,
            w: 0,
            left: false,
            right: false,
            middle: false,
            up: false,
            down: false,
            ext_buttons: 0,
            scroll: 0,
        }
    }
}

/// Wrap-around conversion (Linux `synaptics_parse_hw_state` tail):
/// above `SYN_MAX_POSITIVE` the value is a truncated negative;
/// exactly at the limit it is the edge-indeterminate maximum.
fn synaptics_wrap(value: i32) -> i32 {
    if value > SYN_MAX_POSITIVE {
        value - (1 << SYN_ABS_POS_BITS)
    } else if value == SYN_MAX_POSITIVE {
        SYN_X_MAX
    } else {
        value
    }
}

/// Invert Y to userspace orientation (Linux `synaptics_invert_y`:
/// `YMAX_NOMINAL + YMIN_NOMINAL - y`).
pub fn synaptics_invert_y(y: i32) -> i32 {
    SYN_Y_MAX_NOMINAL + SYN_Y_MIN_NOMINAL - y
}

/// NEWABS 6-byte packet (Linux `synaptics_parse_hw_state`,
/// `SYN_MODEL_NEWABS` branch):
/// `x = ((b3 & 0x10) << 8) | ((b1 & 0x0f) << 8) | b4`,
/// `y = ((b3 & 0x20) << 7) | ((b1 & 0xf0) << 4) | b5`,
/// `z = b2`,
/// `w = ((b0 & 0x30) >> 2) | ((b0 & 0x04) >> 1) | ((b3 & 0x04) >> 2)`,
/// left = `b0 & 0x01`, right = `b0 & 0x02`.
pub fn decode_synaptics_newabs(buf: &[u8; 6]) -> SynapticsHwState {
    let w = ((buf[0] & 0x30) >> 2) | ((buf[0] & 0x04) >> 1) | ((buf[3] & 0x04) >> 2);
    let x = synaptics_wrap(
        ((buf[3] as i32 & 0x10) << 8) | ((buf[1] as i32 & 0x0f) << 8) | buf[4] as i32,
    );
    let y = synaptics_wrap(
        ((buf[3] as i32 & 0x20) << 7) | ((buf[1] as i32 & 0xf0) << 4) | buf[5] as i32,
    );
    SynapticsHwState {
        x,
        y,
        z: buf[2],
        w,
        left: buf[0] & 0x01 != 0,
        right: buf[0] & 0x02 != 0,
        middle: false,
        up: false,
        down: false,
        ext_buttons: 0,
        scroll: 0,
    }
}

/// OLDABS 6-byte packet (Linux `synaptics_parse_hw_state`, else branch):
/// `x = ((b1 & 0x1f) << 8) | b2`, `y = ((b4 & 0x1f) << 8) | b5`,
/// `z = ((b0 & 0x30) << 2) | (b3 & 0x3F)`,
/// `w = ((b1 & 0x80) >> 4) | ((b0 & 0x04) >> 1)`,
/// left = `b0 & 0x01`, right = `b0 & 0x02`.
pub fn decode_synaptics_oldabs(buf: &[u8; 6]) -> SynapticsHwState {
    let w = ((buf[1] & 0x80) >> 4) | ((buf[0] & 0x04) >> 1);
    let x = synaptics_wrap(((buf[1] as i32 & 0x1f) << 8) | buf[2] as i32);
    let y = synaptics_wrap(((buf[4] as i32 & 0x1f) << 8) | buf[5] as i32);
    SynapticsHwState {
        x,
        y,
        z: (((buf[0] as i32 & 0x30) << 2) | (buf[3] as i32 & 0x3F)) as u8,
        w,
        left: buf[0] & 0x01 != 0,
        right: buf[0] & 0x02 != 0,
        middle: false,
        up: false,
        down: false,
        ext_buttons: 0,
        scroll: 0,
    }
}

/// Synaptics absolute packet flavour, for byte validation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SynapticsPktType {
    /// NEWABS, not yet classified strict/relaxed (validates with
    /// the relaxed masks, as Linux does for `SYN_NEWABS`).
    NewAbs = 0,
    /// NEWABS, strict masks.
    NewAbsStrict = 1,
    /// NEWABS, relaxed masks.
    NewAbsRelaxed = 2,
    /// OLDABS.
    OldAbs = 3,
}

impl SynapticsPktType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => SynapticsPktType::NewAbsStrict,
            2 => SynapticsPktType::NewAbsRelaxed,
            3 => SynapticsPktType::OldAbs,
            _ => SynapticsPktType::NewAbs,
        }
    }

    /// Initial streaming packet type for a pad (Linux
    /// `__synaptics_init`: `SYN_MODEL_NEWABS(model_id) ?
    /// SYN_NEWABS : SYN_OLDABS`).
    pub fn initial(newabs: bool) -> Self {
        if newabs {
            SynapticsPktType::NewAbs
        } else {
            SynapticsPktType::OldAbs
        }
    }
}

/// Per-byte validation (Linux `synaptics_validate_byte`).
/// Only bytes 0..=4 are validated (the 6th byte completes the
/// packet); `idx` outside that range is invalid.
/// Masks/results, verbatim from Linux:
/// * NEWABS strict: mask `{0xC8,0,0,0xC8,0}`, result `{0x80,0,0,0xC0,0}`
/// * NEWABS relaxed: mask `{0xC0,0,0,0xC0,0}`, result `{0x80,0,0,0xC0,0}`
/// * OLDABS: mask `{0xC0,0x60,0,0xC0,0x60}`, result `{0xC0,0,0,0x80,0}`
///
/// An unclassified NEWABS stream validates with the relaxed masks
/// (Linux: `case SYN_NEWABS: case SYN_NEWABS_RELAXED:`).
pub fn synaptics_validate_byte(buf: &[u8; 6], idx: usize, pkt_type: SynapticsPktType) -> bool {
    if idx > 4 {
        return false;
    }
    let (mask, rslt): ([u8; 5], [u8; 5]) = match pkt_type {
        SynapticsPktType::NewAbsStrict => (
            [0xC8, 0x00, 0x00, 0xC8, 0x00],
            [0x80, 0x00, 0x00, 0xC0, 0x00],
        ),
        SynapticsPktType::NewAbs | SynapticsPktType::NewAbsRelaxed => (
            [0xC0, 0x00, 0x00, 0xC0, 0x00],
            [0x80, 0x00, 0x00, 0xC0, 0x00],
        ),
        SynapticsPktType::OldAbs => (
            [0xC0, 0x60, 0x00, 0xC0, 0x60],
            [0xC0, 0x00, 0x00, 0x80, 0x00],
        ),
    };
    (buf[idx] & mask[idx]) == rslt[idx]
}

/// Classify a NEWABS pad as strict or relaxed from its first
/// full packet (Linux `synaptics_detect_pkt_type`): strict when
/// all five validated bytes pass the strict masks.
pub fn synaptics_detect_pkt_type(buf: &[u8; 6]) -> SynapticsPktType {
    for i in 0..5 {
        if !synaptics_validate_byte(buf, i, SynapticsPktType::NewAbsStrict) {
            return SynapticsPktType::NewAbsRelaxed;
        }
    }
    SynapticsPktType::NewAbsStrict
}

// ── Synaptics button resolution (pure) ─────────────────────────────────────
//
// From Linux `synaptics_parse_hw_state` (NEWABS branch) +
// `synaptics_parse_ext_buttons` + `synaptics_report_ext_buttons` +
// `synaptics_process_packet` (scroll accumulator) +
// `synaptics_report_buttons` (`drivers/input/mouse/synaptics.c`).
// The raw decoders above only fill `left`/`right`; this section
// resolves the rest from the negotiated capabilities: clickpad
// primary, middle button, four-button up/down, extended buttons,
// ForcePad press state, and scroll deltas.

/// ForcePad press hold (Linux `synaptics_parse_hw_state`):
/// a single-finger press above the threshold only starts
/// reporting the primary button after 50 ms.
pub const SYN_FORCEPRESS_DELAY_NS: u64 = 50_000_000;

/// Negotiated capabilities a Synaptics button decode needs
/// (Linux `struct synaptics_device_info` + `priv->is_forcepad`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SynapticsButtonCaps {
    /// Capability word (middle / four-button bits).
    pub capabilities: u32,
    /// Extended capabilities (multi-button count).
    pub ext_cap: u32,
    /// Extended capabilities 0x0c (clickpad bit).
    pub ext_cap_0c: u32,
    /// More extended capabilities 0x10 (ext-buttons-stick).
    pub ext_cap_10: u32,
    /// Identify word (FW 8.1/8.2 ext-button bug gate).
    pub identity: u32,
    /// ForcePad: primary button is a pressure threshold, not a
    /// physical switch.
    pub is_forcepad: bool,
}

impl SynapticsButtonCaps {
    /// All-zero caps (plain pad: left/right only).
    pub const fn new() -> Self {
        Self {
            capabilities: 0,
            ext_cap: 0,
            ext_cap_0c: 0,
            ext_cap_10: 0,
            identity: 0,
            is_forcepad: false,
        }
    }

    /// Caps for a negotiated pad, from its queried hardware.
    pub const fn from_hw(hw: &SynapticsHw) -> Self {
        Self {
            capabilities: hw.capabilities,
            ext_cap: hw.ext_cap,
            ext_cap_0c: hw.ext_cap_0c,
            ext_cap_10: hw.ext_cap_10,
            identity: hw.identity,
            is_forcepad: hw.is_forcepad,
        }
    }
}

/// ForcePad press state that survives across packets (Linux
/// `priv->press` / `priv->report_press` / `priv->press_start` in
/// `struct synaptics_data`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SynapticsForcePadState {
    /// A qualifying press is in progress.
    pub press: bool,
    /// The press has held long enough to report the primary button.
    pub report_press: bool,
    /// Monotonic time (ns) the current press started.
    pub press_start_ns: u64,
}

impl SynapticsForcePadState {
    /// No press in progress; the const form of `Default`, for
    /// static initializers.
    pub const fn new() -> Self {
        Self {
            press: false,
            report_press: false,
            press_start_ns: 0,
        }
    }
}

/// ForcePad primary-button state for one packet (Linux
/// `synaptics_parse_hw_state`, `is_forcepad` branch, verbatim):
/// no contact clears both flags; a single-finger touch with
/// pressure above the threshold (`w >= 4`) and the click bit set
/// starts a press, which only reports after 50 ms; anything else
/// ends the press (but keeps a latched report until liftoff).
/// Returns the primary-button state for this packet.
pub fn synaptics_forcepad_left(
    state: &mut SynapticsForcePadState,
    z: u8,
    w: u8,
    click_bit: bool,
    now_ns: u64,
) -> bool {
    if z == 0 {
        state.press = false;
        state.report_press = false;
    } else if w >= 4 && click_bit {
        if !state.press {
            state.press_start_ns = now_ns;
            state.press = true;
        } else if now_ns.saturating_sub(state.press_start_ns) > SYN_FORCEPRESS_DELAY_NS {
            state.report_press = true;
        }
    } else {
        state.press = false;
    }
    state.report_press
}

/// Extended-button bits for one packet (Linux
/// `synaptics_parse_ext_buttons`, verbatim): `ext_bits =
/// (multi_button_no + 1) >> 1` low bits from each of bytes 4/5,
/// the byte-5 half shifted up by `ext_bits`. Only called when
/// the pad reports extended buttons.
pub fn synaptics_parse_ext_buttons(buf: &[u8; 6], ext_cap: u32) -> u8 {
    let ext_bits = (syn_cap_multi_button_no(ext_cap) + 1) >> 1;
    if ext_bits == 0 {
        return 0;
    }
    let ext_mask = (1u8 << ext_bits) - 1;
    (buf[4] & ext_mask) | ((buf[5] & ext_mask) << ext_bits)
}

/// Per-button states for the extended buttons, index `i` is
/// `BTN_0 + i` (Linux `synaptics_report_ext_buttons`, verbatim):
/// `BTN_0 + 2i` reads bit `i` of the packed byte,
/// `BTN_1 + 2i` reads bit `i + ext_bits`. All false when the pad
/// reports no extended buttons, when the buttons belong to the
/// trackstick (`SYN_CAP_EXT_BUTTONS_STICK` — re-routed through
/// the pass-through port, issue #2845, so the pad reports none),
/// or on the FW 8.1/8.2 bug (identity `0x801`/`0x802`: buttons
/// are only valid when the ExtBit `(buf[0] ^ buf[3]) & 0x02`
/// is set).
pub fn synaptics_ext_button_states(
    ext_buttons: u8,
    ext_cap: u32,
    ext_cap_10: u32,
    identity: u32,
    ext_bit: bool,
) -> [bool; 8] {
    let n = syn_cap_multi_button_no(ext_cap) as usize;
    let mut out = [false; 8];
    if n == 0 || syn_cap_ext_buttons_stick(ext_cap_10) {
        return out;
    }
    let full = syn_id_full(identity);
    if (full == 0x801 || full == 0x802) && !ext_bit {
        return out;
    }
    let ext_bits = (n + 1) >> 1;
    for i in 0..ext_bits {
        out[2 * i] = ext_buttons & (1u8 << i) != 0;
        out[2 * i + 1] = ext_buttons & (1u8 << (i + ext_bits)) != 0;
    }
    out
}

/// Scroll pulses for an accumulated scroll delta (Linux
/// `synaptics_process_packet`: `priv->scroll += hw.scroll`,
/// then one `BTN_BACK` pulse per +4 and one `BTN_FORWARD` pulse
/// per -4, each pulse a press/release pair around a sync).
/// Returns `(back_pulses, forward_pulses, remaining_accumulator)`.
pub fn synaptics_scroll_pulses(acc: i32) -> (u32, u32, i32) {
    let back = if acc >= 0 { (acc / 4) as u32 } else { 0 };
    let forward = if acc <= 0 { acc.unsigned_abs() / 4 } else { 0 };
    let new_acc = acc - 4 * back as i32 + 4 * forward as i32;
    (back, forward, new_acc)
}

/// Resolve the button fields of a decoded NEWABS packet
/// (Linux `synaptics_parse_hw_state`, NEWABS branch, verbatim):
/// ForcePad primary from the press state machine; otherwise a
/// ClickPad's primary rides on the `(buf[0] ^ buf[3]) & 0x01`
/// click bit and reports as `BTN_LEFT`; otherwise a
/// middle-button pad reports that bit as `middle`, and with
/// `w == 2` the packet is a scroll packet (`buf[1]` as the
/// signed delta). Four-button up/down ride on the
/// `(buf[0] ^ buf[3])` bits 0/1 independently, and extended
/// buttons decode when the multi-button count is nonzero and
/// the ExtBit `(buf[0] ^ buf[3]) & 0x02` is set.
///
/// Callers only route NEWABS packets here — Linux's OLDABS
/// branch decodes left/right only, so OLDABS packets keep the
/// raw decoder fields untouched.
pub fn synaptics_resolve_buttons(
    buf: &[u8; 6],
    hw: &mut SynapticsHwState,
    caps: &SynapticsButtonCaps,
    forcepad: &mut SynapticsForcePadState,
    now_ns: u64,
) {
    let click_bit = (buf[0] ^ buf[3]) & 0x01 != 0;
    if caps.is_forcepad {
        hw.left = synaptics_forcepad_left(forcepad, hw.z, hw.w, click_bit, now_ns);
    } else if syn_cap_clickpad(caps.ext_cap_0c) {
        hw.left = click_bit;
    } else if syn_cap_middle_button(caps.capabilities) {
        hw.middle = click_bit;
        if hw.w == 2 {
            hw.scroll = buf[1] as i8;
        }
    }
    if syn_cap_four_button(caps.capabilities) {
        hw.up = click_bit;
        hw.down = (buf[0] ^ buf[3]) & 0x02 != 0;
    }
    if syn_cap_multi_button_no(caps.ext_cap) > 0 && (buf[0] ^ buf[3]) & 0x02 != 0 {
        hw.ext_buttons = synaptics_parse_ext_buttons(buf, caps.ext_cap);
    } else {
        hw.ext_buttons = 0;
    }
}

// ── Synaptics pass-through port (pure; wired in `i8042_mouse`) ─────────────
//
// From Linux `drivers/input/mouse/synaptics.c` (`synaptics_pt_create`,
// `synaptics_is_pt_packet`, `synaptics_pass_pt_packet`,
// `synaptics_process_byte`): a pad advertising
// `SYN_CAP_PASS_THROUGH` exposes a serio pass-through port
// (type `SERIO_PS_PSTHRU`, "Synaptics pass-through",
// "synaptics-pt/serio0") whose child is the guest pointing
// stick. A full 6-byte packet matching the pass-through
// signature is diverted to the port instead of being decoded
// as touchpad data; the child reassembles the forwarded bytes
// into standard 3-byte PS/2 packets (see
// [`decode_standard_relative`]).
//
// NARF's child is a fixed 3-byte standard-protocol stick: the
// port is open and the child activated from registration (there
// is no guest driver to open the port, and no probe of the guest
// — the forwarded bytes decode unconditionally), so the
// four-byte-client branch (`SYN_BIT_FOUR_BYTE_CLIENT`, Linux
// `synaptics_pt_activate`) never engages here. The forwarding
// function below still takes the open/activated/four-byte
// inputs so the Linux gating stays testable in isolation.

/// Pass-through packet signature (Linux `synaptics_is_pt_packet`,
/// verbatim): byte 0 `0x84` with the low two bits masked out,
/// byte 3 `0xC4` with bits 1 and 5 masked out.
pub const fn synaptics_is_pt_packet(packet: &[u8; 6]) -> bool {
    (packet[0] & 0xFC) == 0x84 && (packet[3] & 0xCC) == 0xC4
}

/// Bytes a pass-through packet forwards to the guest, in wire
/// order (Linux `synaptics_pass_pt_packet`, verbatim): byte 1
/// always; bytes 4 and 5 once the port is open and the child is
/// activated; byte 2 as well for a four-byte client. Returns the
/// bytes plus how many of them are live (`1`, `3`, or `4`).
/// The caller only invokes this when the port exists (Linux
/// returns early on a null `pt_port`).
pub fn synaptics_pt_forward(
    packet: &[u8; 6],
    port_open: bool,
    child_activated: bool,
    child_four_byte: bool,
) -> ([u8; 4], usize) {
    let mut out = [0u8; 4];
    out[0] = packet[1];
    let mut len = 1;
    if port_open && child_activated {
        out[1] = packet[4];
        out[2] = packet[5];
        len = 3;
        if child_four_byte {
            out[3] = packet[2];
            len = 4;
        }
    }
    (out, len)
}

/// The serio pass-through port's child-side state: the
/// guest's 3-byte packet reassembly plus the open/activated
/// flags `synaptics_pt_forward` gates on. One port per pad;
/// `i8042_mouse` owns the single instance. NARF's child is a
/// fixed 3-byte standard-protocol stick, so there is no
/// four-byte flag here — a four-byte guest would need a
/// `synaptics_pt_activate` equivalent (mode-bit negotiation
/// with the guest) that NARF does not implement yet, and the
/// wiring always forwards for a 3-byte child.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ps2Passthrough {
    /// Bytes collected toward the guest's next 3-byte packet.
    buf: [u8; 3],
    /// Bytes collected so far (0..=3).
    phase: u8,
    /// The port is open (Linux `pt_port_open`).
    pub open: bool,
    /// The child is streaming (Linux `child->state ==
    /// PSMOUSE_ACTIVATED`).
    pub activated: bool,
}

impl Ps2Passthrough {
    /// A registered port: open with an activated 3-byte child
    /// (NARF's fixed child — see the section note above).
    pub const fn new() -> Self {
        Self {
            buf: [0u8; 3],
            phase: 0,
            open: true,
            activated: true,
        }
    }

    /// Feed one forwarded byte. Returns the completed 3-byte
    /// guest packet, if this byte finished one. Bytes only ever
    /// arrive from validated pass-through packets, so no sync
    /// check is needed — the guest's byte 0 carries the sync
    /// bit by construction.
    pub fn feed(&mut self, byte: u8) -> Option<[u8; 3]> {
        self.buf[self.phase as usize] = byte;
        self.phase += 1;
        if self.phase < 3 {
            return None;
        }
        self.phase = 0;
        Some(self.buf)
    }

    /// Drop any half-assembled guest packet (re-probe / resume).
    pub fn reset(&mut self) {
        self.buf = [0u8; 3];
        self.phase = 0;
    }
}

impl Default for Ps2Passthrough {
    /// A registered port: open with an activated 3-byte child
    /// (same as [`Ps2Passthrough::new`]; a derived `Default`
    /// would leave the port closed and the child inactive).
    fn default() -> Self {
        Self::new()
    }
}

// ── Synaptics AGM / multi-finger (pure) ────────────────────────────────────
//
// From Linux `synaptics_parse_agm` + `synaptics_process_packet` +
// `synaptics_report_semi_mt_data` (`drivers/input/mouse/synaptics.c`).
// Only NEWABS pads take this path: Linux checks `w == 2` inside
// the `SYN_MODEL_NEWABS` branch of `synaptics_parse_hw_state`,
// and only when the pad has AGM (`synaptics_has_agm`).

/// AGM state that survives across packets (Linux `priv->agm` +
/// `priv->agm_count` in `struct synaptics_data`): the second
/// contact's position from the last AGM gesture packet, and the
/// finger count from the last AGM-CONTACT packet. An AGM packet
/// (`w == 2`) updates this state and produces no report itself;
/// the next SGM packet reports both contacts together.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SynapticsAgmState {
    /// Second-contact state (gesture packet, type 1). `x`/`y`
    /// are raw pad orientation like [`SynapticsHwState`]; the
    /// reporter inverts Y.
    pub agm: SynapticsHwState,
    /// Finger count from the last AGM-CONTACT packet (type 2);
    /// 0 until one arrives.
    pub agm_count: u8,
}

impl SynapticsAgmState {
    /// Empty state (no second contact, no count); the const form
    /// of `Default`, for static initializers.
    pub const fn new() -> Self {
        Self {
            agm: SynapticsHwState::new(),
            agm_count: 0,
        }
    }
}

/// One slot of the two-slot semi-MT report (Linux
/// `synaptics_report_semi_mt_data`). Y is already inverted to
/// userspace orientation via [`synaptics_invert_y`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SynapticsMtSlot {
    /// The slot carries a live contact in this frame.
    pub active: bool,
    /// Absolute X (not inverted).
    pub x: i32,
    /// Absolute Y, inverted.
    pub y: i32,
}

impl SynapticsMtSlot {
    /// Inactive slot; the const form of `Default`, for static
    /// initializers.
    pub const fn new() -> Self {
        Self {
            active: false,
            x: 0,
            y: 0,
        }
    }
}

/// AGM packet decode (Linux `synaptics_parse_agm`, verbatim):
/// the packet type is `(buf[5] & 0x30) >> 4`. Type 1 is a gesture
/// packet — the second contact at half resolution, so the
/// coordinates double back (`x`/`y`) and the pressure too (`z`);
/// type 2 is an AGM-CONTACT packet — only the count in `buf[1]`
/// matters; any other type is ignored. `w` is the packet's own
/// `w` (2 at every call site — the caller only routes `w == 2`
/// packets here). Unlike the SGM decode, Linux applies no wrap
/// conversion to AGM coordinates.
pub fn parse_synaptics_agm(buf: &[u8; 6], w: u8, state: &mut SynapticsAgmState) {
    match (buf[5] & 0x30) >> 4 {
        1 => {
            state.agm.w = w;
            state.agm.x = (((buf[4] & 0x0f) as i32) << 8 | buf[1] as i32) << 1;
            state.agm.y = (((buf[4] & 0xf0) as i32) << 4 | buf[2] as i32) << 1;
            state.agm.z = ((buf[3] & 0x30) | (buf[5] & 0x0f)) << 1;
        }
        2 => {
            state.agm_count = buf[1];
        }
        _ => {}
    }
}

/// Finger count for one SGM packet (Linux `synaptics_process_packet`,
/// verbatim): 0 when there is no finger (`z == 0 || x <= 1`); 1 by
/// default; on extended-capability pads `w` 0..=1 means `w + 2`
/// fingers when the pad reports multifinger, `w == 2` is the AGM
/// marker (one finger — the second contact rides in the AGM
/// state), and `w` 4..=15 is a palm (count stays 1; the width is
/// the palm width, which NARF does not report as `ABS_TOOL_WIDTH`
/// yet). Non-extended pads always report 1.
pub fn synaptics_num_fingers(hw: &SynapticsHwState, capabilities: u32) -> u8 {
    if hw.z == 0 || hw.x <= 1 {
        return 0;
    }
    if !syn_cap_extended(capabilities) {
        return 1;
    }
    match hw.w {
        0 | 1 => {
            if syn_cap_multifinger(capabilities) {
                hw.w + 2
            } else {
                1
            }
        }
        _ => 1,
    }
}

/// The two semi-MT slots for an AGM pad (Linux
/// `synaptics_report_semi_mt_data`, verbatim): with 2+ fingers
/// slot 0 is the min-X/min-Y corner and slot 1 the max-X/max-Y
/// corner (positions are the SGM contact and the AGM second
/// contact, whichever is smaller/larger per axis); with 1 finger
/// only slot 0 is live (the SGM contact) and slot 1 is released;
/// with 0 fingers neither is live. Linux clamps the finger count
/// to 2 slots (`clamp_val(num_fingers, 0, 2)`), so a 3-finger
/// report still fills both slots. Y is inverted here, as Linux
/// inverts inside `synaptics_report_semi_mt_slot`.
pub fn synaptics_semi_mt_slots(
    sgm: &SynapticsHwState,
    agm: &SynapticsHwState,
    num_fingers: u8,
) -> [SynapticsMtSlot; 2] {
    let nsemi = num_fingers.clamp(0, 2);
    if nsemi >= 2 {
        [
            SynapticsMtSlot {
                active: true,
                x: sgm.x.min(agm.x),
                y: synaptics_invert_y(sgm.y.min(agm.y)),
            },
            SynapticsMtSlot {
                active: true,
                x: sgm.x.max(agm.x),
                y: synaptics_invert_y(sgm.y.max(agm.y)),
            },
        ]
    } else if nsemi == 1 {
        [
            SynapticsMtSlot {
                active: true,
                x: sgm.x,
                y: synaptics_invert_y(sgm.y),
            },
            SynapticsMtSlot::new(),
        ]
    } else {
        [SynapticsMtSlot::new(), SynapticsMtSlot::new()]
    }
}

// ── Synaptics image-sensor full-MT (pure) ──────────────────────────────────
//
// From Linux `synaptics_image_sensor_process` +
// `synaptics_report_mt_data` (`drivers/input/mouse/synaptics.c`)
// and `input_mt_assign_slots` (`drivers/input/input-mt.c`).
// Only image-sensor pads take this path: Linux routes them in
// `synaptics_process_packet` before the AGM/semi-MT and
// single-finger tails, and they share the AGM mode set + the
// `w == 2` decode (an AGM packet updates the second-contact
// state and produces no report itself).

/// Maximum `ABS_MT_POSITION` displacement in mm for slot
/// tracking (Linux `DMAX` in `synaptics.c`); the IRQ path passes
/// `SYN_MT_DMAX_MM * x_res` device units to the assignment.
pub const SYN_MT_DMAX_MM: i32 = 10;

/// Maximum tracking id (Linux `TRKID_MAX` in
/// `include/linux/input/mt.h`); ids wrap at this value.
pub const SYN_MT_TRKID_MAX: i32 = 0xffff;

/// Finger count for one image-sensor SGM packet (Linux
/// `synaptics_image_sensor_process`, verbatim): 0 when there is no
/// finger (`z == 0`); 1 for a palm (`w >= 4`); 2 when `w == 0`;
/// the AGM-CONTACT count when `w == 1` (3 while no AGM-CONTACT
/// packet has arrived yet); 4 otherwise (`w == 2` or `w == 3` —
/// a `w == 2` SGM packet never reaches here in practice, the
/// `w == 2` decode consumes it as an AGM packet first).
pub fn synaptics_image_sensor_num_fingers(sgm: &SynapticsHwState, agm_count: u8) -> u8 {
    if sgm.z == 0 {
        0
    } else if sgm.w >= 4 {
        1
    } else if sgm.w == 0 {
        2
    } else if sgm.w == 1 {
        if agm_count != 0 {
            agm_count
        } else {
            3
        }
    } else {
        4
    }
}

/// The ≤2 reported contacts of an image-sensor frame (Linux
/// `synaptics_report_mt_data`: `hw[2] = {sgm, agm}`,
/// `nsemi = clamp(num_fingers, 0, 2)`, Y inverted per contact).
/// Slot 0 is the SGM contact, slot 1 the AGM second contact;
/// pressures ride by index (`sgm.z` / `agm.z`) — see
/// [`synaptics_image_mt_pressures`].
pub fn synaptics_image_mt_slots(
    sgm: &SynapticsHwState,
    agm: &SynapticsHwState,
    num_fingers: u8,
) -> [SynapticsMtSlot; 2] {
    let nsemi = num_fingers.clamp(0, 2);
    let mut slots = [SynapticsMtSlot::new(); 2];
    if nsemi >= 1 {
        slots[0] = SynapticsMtSlot {
            active: true,
            x: sgm.x,
            y: synaptics_invert_y(sgm.y),
        };
    }
    if nsemi >= 2 {
        slots[1] = SynapticsMtSlot {
            active: true,
            x: agm.x,
            y: synaptics_invert_y(agm.y),
        };
    }
    slots
}

/// Per-contact pressure for an image-sensor frame (Linux
/// `synaptics_report_mt_data`: `ABS_MT_PRESSURE` is `hw[i]->z`
/// for the contact in slot `i`): index 0 is the SGM pressure,
/// index 1 the AGM second-contact pressure.
pub fn synaptics_image_mt_pressures(sgm: &SynapticsHwState, agm: &SynapticsHwState) -> [u8; 2] {
    [sgm.z, agm.z]
}

/// `BTN_TOOL_*` states for a finger count (Linux
/// `input_mt_report_finger_count`, verbatim): index 0..=4 is
/// `FINGER`, `DOUBLETAP`, `TRIPLETAP`, `QUADTAP`, `QUINTTAP` —
/// the key whose count matches is pressed, the rest released
/// (a count above 5, or 0, releases all five).
pub fn synaptics_mt_tool_keys(num_fingers: u8) -> [bool; 5] {
    [
        num_fingers == 1,
        num_fingers == 2,
        num_fingers == 3,
        num_fingers == 4,
        num_fingers == 5,
    ]
}

/// Tracking state that survives across image-sensor frames:
/// the previous slot positions (the `input_mt_assign_slots`
/// match input), the tracking id on each slot, and the next id
/// to issue. Owned by the IRQ/test feed path in `i8042_mouse`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SynapticsImageMtState {
    /// Last reported slot positions (Y already inverted).
    pub slots: [SynapticsMtSlot; 2],
    /// Tracking id currently on each slot (`None` = inactive).
    pub tracking_ids: [Option<i32>; 2],
    /// Next tracking id to issue (masked to
    /// [`SYN_MT_TRKID_MAX`] on issue, Linux
    /// `input_mt_new_trkid`).
    pub next_tracking_id: i32,
}

impl SynapticsImageMtState {
    /// Empty state (no contacts, ids from 0); the const form of
    /// `Default`, for static initializers.
    pub const fn new() -> Self {
        Self {
            slots: [SynapticsMtSlot::new(); 2],
            tracking_ids: [None; 2],
            next_tracking_id: 0,
        }
    }

    /// Issue the next tracking id (Linux `input_mt_new_trkid`:
    /// `trkid++ & TRKID_MAX`).
    pub fn new_tracking_id(&mut self) -> i32 {
        let id = self.next_tracking_id & SYN_MT_TRKID_MAX;
        self.next_tracking_id = (self.next_tracking_id + 1) & SYN_MT_TRKID_MAX;
        id
    }
}

/// Monotonic tracking-id bookkeeping for one PS/2 MT path whose
/// slots are positional (Linux `input_mt_new_trkid`): the tracking
/// id currently on each slot, plus the next id to issue. Sized for
/// the widest PS/2 MT path (Elantech, 5 slots); narrower paths use
/// the leading entries. Owned by the IRQ/test feed path in
/// `i8042_mouse`, next to that path's previous-slot state — the
/// image-sensor path instead keeps its ids inside
/// [`SynapticsImageMtState`], which already had this shape.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Ps2SlotTracking {
    /// Tracking id currently on each slot (`None` = inactive).
    pub ids: [Option<i32>; 5],
    /// Next tracking id to issue (masked to
    /// [`SYN_MT_TRKID_MAX`] on issue, Linux
    /// `input_mt_new_trkid`).
    pub next_tracking_id: i32,
}

impl Ps2SlotTracking {
    /// Empty state (no contacts, ids from 0); the const form of
    /// `Default`, for static initializers.
    pub const fn new() -> Self {
        Self {
            ids: [None; 5],
            next_tracking_id: 0,
        }
    }

    /// Issue the next tracking id (Linux `input_mt_new_trkid`:
    /// `trkid++ & TRKID_MAX`).
    pub fn new_tracking_id(&mut self) -> i32 {
        let id = self.next_tracking_id & SYN_MT_TRKID_MAX;
        self.next_tracking_id = (self.next_tracking_id + 1) & SYN_MT_TRKID_MAX;
        id
    }
}

/// One dual-adjustment pass of the assignment reduction (Linux
/// `adjust_dual` in `input-mt.c`, verbatim, over the flat
/// `red` matrix: `begin` is the first element, `step` the
/// stride, `end` the exclusive bound). C integer division
/// truncates toward zero, as does Rust's `/` on `i32`, so the
/// `(f + s + 1) / 2` midpoint matches exactly.
fn mt_assign_adjust_dual(
    red: &mut [i32; 4],
    begin: usize,
    step: usize,
    end: usize,
    eq: bool,
    mu: i32,
) -> i32 {
    if begin == end {
        return 0;
    }
    let mut f = red[begin];
    let mut p = begin + step;
    let mut s = if p == end { f + 1 } else { red[p] };
    while p != end {
        if red[p] < f {
            s = f;
            f = red[p];
        } else if red[p] < s {
            s = red[p];
        }
        p += step;
    }
    let c = (f + s + 1) / 2;
    if c == 0 || (c > mu && (!eq || mu > 0)) {
        return 0;
    }
    // Improve convergence for positive matrices by penalizing
    // overcovers.
    let mut c = c;
    if s < 0 && mu <= 0 {
        c *= 2;
    }
    let mut p = begin;
    while p != end {
        red[p] -= c;
        p += step;
    }
    i32::from((c < s && s <= 0) || (f >= 0 && f < c))
}

/// Reduce the cost matrix (Linux `find_reduced_matrix` in
/// `input-mt.c`, verbatim): column adjustments, then row
/// adjustments, until a pass changes nothing (`sum == 0`) or
/// the pass budget (`nrc`) is spent. `nr` is the number of
/// positions (columns), `nc` the number of active slots (rows).
fn mt_assign_find_reduced_matrix(red: &mut [i32; 4], nr: usize, nc: usize, nrc: usize, mu: i32) {
    for _ in 0..nrc {
        for i in 0..nr {
            mt_assign_adjust_dual(red, i, nr, i + nrc, nr <= nc, mu);
        }
        let mut sum = 0;
        let mut i = 0;
        while i < nrc {
            sum += mt_assign_adjust_dual(red, i, 1, i + nr, nc <= nr, mu);
            i += nr;
        }
        if sum == 0 {
            break;
        }
    }
}

/// Fill the cost matrix (Linux `input_mt_set_matrix` in
/// `input-mt.c`, verbatim): one row per active slot, one entry
/// per position, `dx * dx + dy * dy - mu`. Returns the number of
/// entries written (`nrc`).
fn mt_assign_set_matrix(
    prev: &[SynapticsMtSlot; 2],
    pos: &[(i32, i32); 2],
    npos: usize,
    mu: i32,
    red: &mut [i32; 4],
) -> usize {
    let mut w = 0;
    for s in prev.iter() {
        if !s.active {
            continue;
        }
        for p in pos.iter().take(npos) {
            let dx = s.x - p.0;
            let dy = s.y - p.1;
            red[w] = dx * dx + dy * dy - mu;
            w += 1;
        }
    }
    w
}

/// Read the slot assignment out of the reduced matrix (Linux
/// `input_mt_set_slots` in `input-mt.c`, verbatim): each active
/// slot takes the first position whose reduced cost is negative;
/// each inactive slot then takes the first position still
/// unassigned, in slot order.
fn mt_assign_set_slots(prev: &[SynapticsMtSlot; 2], red: &[i32; 4], npos: usize) -> [i32; 2] {
    let mut slots = [-1i32; 2];
    let mut w = 0;
    for (si, s) in prev.iter().enumerate() {
        if !s.active {
            continue;
        }
        for j in 0..npos {
            if red[w + j] < 0 {
                slots[j] = si as i32;
                break;
            }
        }
        w += npos;
    }
    for (si, s) in prev.iter().enumerate() {
        if s.active {
            continue;
        }
        for slot in slots.iter_mut() {
            if *slot < 0 {
                *slot = si as i32;
                break;
            }
        }
    }
    slots
}

/// Assign MT slots to this frame's contacts (Linux
/// `input_mt_assign_slots` in `input-mt.c`, verbatim port for
/// the 2-slot / ≤2-position case). `prev` is the previous
/// frame's slots (active flags + positions), `slots` this
/// frame's contacts ([`synaptics_image_mt_slots`]: actives are a
/// prefix), `dmax` the maximum displacement in device units
/// (`SYN_MT_DMAX_MM * x_res`; 0 means unbounded, as in Linux).
/// Returns the slot per contact (`-1` where Linux leaves the
/// contact unassigned — every live slot is far from every new
/// contact — which the caller re-homes to a free slot, since
/// the evdev emitter cannot express slot `-1`).
pub fn synaptics_mt_assign_slots(
    prev: &[SynapticsMtSlot; 2],
    slots: &[SynapticsMtSlot; 2],
    dmax: i32,
) -> [i32; 2] {
    let npos = slots.iter().filter(|s| s.active).count();
    if npos == 0 {
        return [-1, -1];
    }
    let mu = 2 * dmax * dmax;
    let pos = [(slots[0].x, slots[0].y), (slots[1].x, slots[1].y)];
    let mut red = [0i32; 4];
    let nrc = mt_assign_set_matrix(prev, &pos, npos, mu, &mut red);
    mt_assign_find_reduced_matrix(&mut red, npos, nrc / npos, nrc, mu);
    mt_assign_set_slots(prev, &red, npos)
}

/// Poll command (0xEB) — request one packet (Linux `psmouse.h`:
/// `PSMOUSE_CMD_POLL`; the caller sets the number of bytes to
/// receive, here the negotiated packet length).
pub const CMD_POLL: u8 = 0xEB;

/// Second byte of a BAT announcement (Linux `psmouse.h`:
/// `PSMOUSE_RET_ID` = 0x00). A `0xAA 0x00` pair arriving
/// mid-stream means the device reset itself.
pub const RET_ID: u8 = 0x00;

// ── Error recovery (pure) ──────────────────────────────────────────────────
//
// From Linux `drivers/input/mouse/psmouse-base.c` (`psmouse.h` for
// the state enum and return codes): `psmouse_handle_byte`
// (BAD_DATA counting + `resetafter` reconnect),
// `psmouse_receive_byte` (stale-partial resync + BAT
// announcement), `psmouse_resync` (the resync work) and
// `__psmouse_reconnect` (the reconnect path).
//
// The state machine itself is pure — the IRQ feed path in
// `i8042_mouse` owns one behind a lock and asks it what to do on
// each event; the resync/reconnect work that talks to the device
// runs in task context (`i8042_mouse::recovery_task`).

/// Bad packets before the device is reconnected (Linux module
/// parameter `psmouse_resetafter`, default 5; 0 = never — see
/// [`PsmouseRecovery::on_bad_data`]).
pub const PSMOUSE_RESET_AFTER: u32 = 5;
/// Idle gap that marks a partial packet stale (Linux
/// `psmouse_receive_byte`: `time_after(jiffies, last + HZ/2)`).
pub const PSMOUSE_RESYNC_STALE_MS: u64 = 500;
/// DISABLE ACK wait during resync (Linux `psmouse_resync`:
/// `ps2_sendbyte(..., PSMOUSE_CMD_DISABLE, 20)` — a short wait,
/// because the mouse may be mid-packet and never ACK).
pub const PSMOUSE_RESYNC_DISABLE_TIMEOUT_MS: u64 = 20;
/// ENABLE attempts during resync (Linux `psmouse_resync`).
pub const PSMOUSE_RESYNC_ENABLE_TRIES: u32 = 5;
/// Delay between ENABLE attempts, in ms (Linux `psmouse_resync`:
/// `msleep(200)`).
pub const PSMOUSE_RESYNC_ENABLE_DELAY_MS: u64 = 200;
/// Resyncs before a missed DISABLE ACK is tolerated (Linux
/// `psmouse_resync`: `num_resyncs < 3` — some mice never ACK
/// disable, so after three resyncs a missing ACK stops failing
/// the resync; but once a mouse has ACKed disable at least once,
/// a later missing ACK fails it — the ALPS quirk, where a
/// non-ACKed disable can also stop the pad reporting taps).
pub const PSMOUSE_RESYNC_DISABLE_GRACE: u32 = 3;

/// Streaming state (Linux `enum psmouse_state` in `psmouse.h`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum PsmouseState {
    /// Error recovery gave up; the device is being reconnected
    /// (or is gone). Bytes are dropped until the re-probe
    /// finishes — Linux `PSMOUSE_IGNORE`.
    Ignore,
    /// Re-probe in progress — Linux `PSMOUSE_INITIALIZING`.
    Initializing,
    /// A resync is running — Linux `PSMOUSE_RESYNCING`.
    Resyncing,
    /// Commands in flight, not streaming — Linux
    /// `PSMOUSE_CMD_MODE`.
    CmdMode,
    /// Streaming packets — Linux `PSMOUSE_ACTIVATED`.
    #[default]
    Activated,
}

/// What the recovery state machine asks the feed path / worker
/// to do next.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RecoveryRequest {
    /// Nothing to do.
    None,
    /// Run the resync sequence (DISABLE → poll → validate →
    /// ENABLE) — Linux `schedule_work(&resync_work)`.
    Resync,
    /// Run the reconnect sequence (full re-probe) — Linux
    /// `serio_reconnect()`.
    Reconnect,
}

/// Error-recovery state for one PS/2 device (Linux fields of
/// `struct psmouse` in `psmouse.h`: `state`, `out_of_sync_cnt`,
/// `num_resyncs`, `acks_disable_command`, `badbyte`,
/// `resetafter`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PsmouseRecovery {
    /// Streaming state.
    pub state: PsmouseState,
    /// Consecutive bad packets since the last good one (Linux
    /// `out_of_sync_cnt`).
    pub out_of_sync_cnt: u32,
    /// Resyncs run so far (Linux `num_resyncs`).
    pub num_resyncs: u32,
    /// The device ACKed a DISABLE at least once (Linux
    /// `acks_disable_command`).
    pub acks_disable_command: bool,
    /// First byte of the partial packet that triggered the
    /// current resync (Linux `badbyte`).
    pub badbyte: u8,
    /// Bad packets before a reconnect (Linux `resetafter`).
    pub resetafter: u32,
}

impl Default for PsmouseRecovery {
    fn default() -> Self {
        Self::new()
    }
}

impl PsmouseRecovery {
    /// Fresh state: streaming, no bad packets yet, Linux
    /// defaults (`resetafter` = 5).
    pub const fn new() -> Self {
        Self {
            state: PsmouseState::Activated,
            out_of_sync_cnt: 0,
            num_resyncs: 0,
            acks_disable_command: false,
            badbyte: 0,
            resetafter: PSMOUSE_RESET_AFTER,
        }
    }

    /// Set a new state, clearing the bad-packet count (Linux
    /// `__psmouse_set_state`: resets `pktcnt` and
    /// `out_of_sync_cnt` on every transition; the packet count
    /// itself lives in the feed path, not here).
    pub fn set_state(&mut self, state: PsmouseState) {
        self.state = state;
        self.out_of_sync_cnt = 0;
    }

    /// One bad packet arrived (Linux `psmouse_handle_byte`,
    /// `PSMOUSE_BAD_DATA` arm): while streaming, count it; at
    /// `resetafter` consecutive bad packets give up on the
    /// stream and ask for a reconnect. A `resetafter` of 0
    /// means never (Linux: `++cnt == 0` is unreachable).
    /// Outside `Activated` the packet is just dropped — the
    /// count only runs while streaming.
    pub fn on_bad_data(&mut self) -> RecoveryRequest {
        if self.state != PsmouseState::Activated || self.resetafter == 0 {
            return RecoveryRequest::None;
        }
        self.out_of_sync_cnt += 1;
        if self.out_of_sync_cnt >= self.resetafter {
            self.state = PsmouseState::Ignore;
            return RecoveryRequest::Reconnect;
        }
        RecoveryRequest::None
    }

    /// One full packet arrived (Linux `psmouse_handle_byte`,
    /// `PSMOUSE_FULL_PACKET` arm): clear the bad-packet count.
    /// Returns `true` when this packet resynchronised the
    /// stream (the count was non-zero — Linux prints its
    /// "driver resynced" notice on exactly this transition).
    pub fn on_full_packet(&mut self) -> bool {
        if self.out_of_sync_cnt != 0 {
            self.out_of_sync_cnt = 0;
            true
        } else {
            false
        }
    }

    /// A BAT announcement (`0xAA 0x00`) arrived mid-stream
    /// (Linux `psmouse_receive_byte`): the device reset itself,
    /// so the stream is dead — ask for a reconnect at once,
    /// whatever the bad-packet count is.
    pub fn on_bat_announcement(&mut self) -> RecoveryRequest {
        self.state = PsmouseState::Ignore;
        RecoveryRequest::Reconnect
    }

    /// Enter the resync state after dropping a stale partial
    /// packet (Linux `psmouse_receive_byte`: "lost
    /// synchronization, throwing N bytes away" → `RESYNCING`).
    pub fn begin_resync(&mut self, badbyte: u8) {
        self.set_state(PsmouseState::Resyncing);
        self.badbyte = badbyte;
    }

    /// The resync sequence re-validated the protocol — back to
    /// streaming (Linux `psmouse_resync` success arm).
    pub fn resync_succeeded(&mut self) {
        self.state = PsmouseState::Activated;
    }

    /// The resync sequence failed — give up on the stream and
    /// ask for a reconnect (Linux `psmouse_resync` failure arm:
    /// `IGNORE` + `serio_reconnect()`).
    pub fn resync_failed(&mut self) -> RecoveryRequest {
        self.state = PsmouseState::Ignore;
        RecoveryRequest::Reconnect
    }

    /// Whether a missed DISABLE ACK fails this resync (Linux
    /// `psmouse_resync`: fail when `num_resyncs < 3` or the
    /// device has ACKed disable before — see
    /// [`PSMOUSE_RESYNC_DISABLE_GRACE`]).
    pub fn disable_ack_failed(&self) -> bool {
        self.num_resyncs < PSMOUSE_RESYNC_DISABLE_GRACE || self.acks_disable_command
    }
}

pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Subsys, "psmouse", || {
        // Negotiation already ran inside `i8042_mouse::init`
        // (it must precede the 0xF4 enable); report the result.
        let _ = writeln!(
            Writer,
            "  psmouse: hardware={} protocol={} ({}-byte packets)",
            hardware().as_str(),
            protocol().as_str(),
            packet_len(),
        );
        InitResult::Ok
    });
}
