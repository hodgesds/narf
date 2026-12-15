// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/input/mouse/synaptics.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/input/mouse/synaptics.c
//   Original authors: Stefan Gmeiner, C. Scott Ananian, Bruce Kalk
// - drivers/input/mouse/psmouse-base.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/input/mouse/psmouse-base.c
//   Original authors: Vojtech Pavlik, Dmitry Torokhov
// - drivers/firmware/dmi_scan.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/firmware/dmi_scan.c
// Modified for NARF.

//! PS/2 Synaptics PNP/DMI quirk tables (issue #2841).
//!
//! Linux applies device-specific workarounds to Synaptics PS/2
//! touchpads, keyed on two machine/device identities:
//!
//! * the serio PNP firmware id (`psmouse_matches_pnp_id` in
//!   `psmouse-base.c`): the space-separated PNP IDs of the i8042
//!   AUX port device — the touchpad's own PNP ID plus the port's
//!   (`"PNP: LEN0033 PNP0f13"`). NARF builds the same string from
//!   the ACPI namespace: the PnP IDs (`_HID`, then `_CID`) of the
//!   device the i8042 AUX driver binds — any of its IDs in Linux's
//!   `pnp_aux_devids`, usually `PNP0F13` as the `_CID` (see
//!   `i8042_mouse`'s provider).
//! * the DMI system strings (`dmi_check_system` in `dmi_scan.c`):
//!   the SMBIOS Type 1 manufacturer / product name / version.
//!
//! The tables below are verbatim from Linux v7.4-rc5
//! `drivers/input/mouse/synaptics.c` (`topbuttonpad_pnp_ids`,
//! `forcepad_pnp_ids`, `min_max_pnpid_table`,
//! `toshiba_dmi_table`, `olpc_dmi_table`, `cr48_dmi_table`).
//! Matching semantics are Linux's, not approximations:
//! PNP matching is case-insensitive whole-token equality against
//! the `"PNP: ..."` firmware-id string (`psmouse_check_pnp_id`:
//! `strncasecmp` + a space-or-NUL boundary); DMI matching is a
//! case-sensitive *substring* match per field (`dmi_matches`:
//! `strstr` unless the row asks for an exact match — none of
//! these rows do).
//!
//! What each quirk does (consumers in `psmouse` / `i8042_mouse`):
//! * min/max — the pad reports wrong axis ranges over PS/2, so
//!   the quirk overrides the queried `x_min`/`x_max`/`y_min`/
//!   `y_max` (Linux `synaptics_apply_quirks`).
//! * ForcePad — the pad has no physical buttons; detected by PNP
//!   ID only, because the capability is not exported over PS/2
//!   (Linux `priv->is_forcepad`).
//! * TopButtonPad — a clickpad whose top edge is buttons, not
//!   sensor (Linux `INPUT_PROP_TOPBUTTONPAD`).
//! * Toshiba KBC — the KBC drops Synaptics data at full rate, so
//!   the report rate is capped at 40 pps (Linux
//!   `impaired_toshiba_kbc`).
//! * OLPC XO — absolute-mode packet spew overloads the EC and
//!   keyboard presses get missed, so the pad stays in relative
//!   mode (Linux `broken_olpc_ec`).
//! * Cr-48 — the profile sensor tracks contacts well enough for
//!   the tracked full-MT report instead of semi-MT (Linux
//!   `cr48_profile_sensor`).
//!
//! Deliberately NOT here: the SMBus PNP-ID table
//! (`smbus_pnp_ids`) and the InterTouch blocklist. Both serve
//! Linux's SMBus InterTouch bring-up, which NARF does not do
//! through the PS/2 path (RMI-over-SMBus binds separately in
//! `smbus_rmi.rs` with its own ACPI matching); carrying them
//! with no consumer would be dead weight.

use crate::psmouse::SynapticsHw;

// ── PNP-ID matching (Linux `psmouse_matches_pnp_id`) ────────────────────────

/// Clickpads whose top edge is buttons (Linux
/// `topbuttonpad_pnp_ids`, "kindly provided by Synaptics").
pub const TOPBUTTONPAD_PNP_IDS: &[&str] = &[
    "LEN0017", "LEN0018", "LEN0019", "LEN0023", "LEN002A", "LEN002B", "LEN002C", "LEN002D",
    "LEN002E", "LEN0033", // Helix
    "LEN0034", // T431s, L440, L540, T540, W540, X1 Carbon 2nd
    "LEN0035", // X240
    "LEN0036", // T440
    "LEN0037", // X1 Carbon 2nd
    "LEN0038", "LEN0039", // T440s
    "LEN0041", "LEN0042", // Yoga
    "LEN0045", "LEN0047", "LEN2000", // S540
    "LEN2001", // Edge E431
    "LEN2002", // Edge E531
    "LEN2003", "LEN2004", // L440
    "LEN2005", "LEN2006", // Edge E440/E540
    "LEN2007", "LEN2008", "LEN2009", "LEN200A", "LEN200B",
];

/// ForcePads: no physical buttons, primary click is a hard press
/// (Linux `forcepad_pnp_ids`).
pub const FORCEPAD_PNP_IDS: &[&str] = &["SYN300D", "SYN3014"];

/// One PNP firmware-id token matches one table entry when it is
/// equal case-insensitively (Linux `psmouse_check_pnp_id`:
/// `strncasecmp` over the entry length plus a space-or-NUL
/// boundary — i.e. whole-token equality, so `"LEN0033X"` does
/// not match `"LEN0033"`).
fn pnp_token_matches(token: &str, id: &str) -> bool {
    token.eq_ignore_ascii_case(id)
}

/// Check whether the serio PNP firmware id matches one of the
/// given ids (Linux `psmouse_matches_pnp_id`, verbatim): the id
/// string must start with `"PNP: "`, then each space-separated
/// token is tried in turn. A string without the prefix, or an
/// empty one, matches nothing.
pub fn matches_pnp_id(firmware_id: &str, ids: &[&str]) -> bool {
    let Some(tokens) = firmware_id.strip_prefix("PNP: ") else {
        return false;
    };
    for token in tokens.split_ascii_whitespace() {
        for id in ids {
            if pnp_token_matches(token, id) {
                return true;
            }
        }
    }
    false
}

/// ForcePad detection (Linux `priv->is_forcepad =
/// psmouse_matches_pnp_id(psmouse, forcepad_pnp_ids)`).
pub fn is_forcepad(firmware_id: &str) -> bool {
    matches_pnp_id(firmware_id, FORCEPAD_PNP_IDS)
}

/// TopButtonPad detection (Linux `psmouse_matches_pnp_id(psmouse,
/// topbuttonpad_pnp_ids)` in `set_input_params` /
/// `synaptics_create_intertouch`).
pub fn is_topbuttonpad(firmware_id: &str) -> bool {
    matches_pnp_id(firmware_id, TOPBUTTONPAD_PNP_IDS)
}

// ── Min/max PNP quirks (Linux `min_max_pnpid_table`) ────────────────────────

/// Board-ID bound that means "any board" (Linux `ANY_BOARD_ID`).
pub const ANY_BOARD_ID: u32 = 0;

/// One min/max quirk row (Linux `struct min_max_quirk`): the PNP
/// IDs it keys off, the board-ID range it applies to
/// (`ANY_BOARD_ID` on either end means unbounded), and the axis
/// ranges the pad should report instead of its queried ones.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MinMaxQuirk {
    /// PNP IDs that select this row (any one matches).
    pub pnp_ids: &'static [&'static str],
    /// Inclusive board-ID range the row applies to.
    pub board_id_min: u32,
    /// Inclusive board-ID range the row applies to.
    pub board_id_max: u32,
    /// Quirked minimum X.
    pub x_min: u32,
    /// Quirked maximum X.
    pub x_max: u32,
    /// Quirked minimum Y.
    pub y_min: u32,
    /// Quirked maximum Y.
    pub y_max: u32,
}

/// Min/max quirk rows (Linux `min_max_pnpid_table`, in Linux
/// order — first match wins, so the board-2691 `LEN2006` row
/// must precede the any-board `LEN2006` row).
pub const MIN_MAX_PNPID_TABLE: &[MinMaxQuirk] = &[
    MinMaxQuirk {
        pnp_ids: &["LEN0033"],
        board_id_min: ANY_BOARD_ID,
        board_id_max: ANY_BOARD_ID,
        x_min: 1024,
        x_max: 5052,
        y_min: 2258,
        y_max: 4832,
    },
    MinMaxQuirk {
        pnp_ids: &["LEN0042"],
        board_id_min: ANY_BOARD_ID,
        board_id_max: ANY_BOARD_ID,
        x_min: 1232,
        x_max: 5710,
        y_min: 1156,
        y_max: 4696,
    },
    MinMaxQuirk {
        pnp_ids: &[
            "LEN0034", "LEN0036", "LEN0037", "LEN0039", "LEN2002", "LEN2004",
        ],
        board_id_min: ANY_BOARD_ID,
        board_id_max: 2961,
        x_min: 1024,
        x_max: 5112,
        y_min: 2024,
        y_max: 4832,
    },
    MinMaxQuirk {
        pnp_ids: &["LEN2000"],
        board_id_min: ANY_BOARD_ID,
        board_id_max: ANY_BOARD_ID,
        x_min: 1024,
        x_max: 5113,
        y_min: 2021,
        y_max: 4832,
    },
    MinMaxQuirk {
        pnp_ids: &["LEN2001"],
        board_id_min: ANY_BOARD_ID,
        board_id_max: ANY_BOARD_ID,
        x_min: 1024,
        x_max: 5022,
        y_min: 2508,
        y_max: 4832,
    },
    MinMaxQuirk {
        pnp_ids: &["LEN2006"],
        board_id_min: 2691,
        board_id_max: 2691,
        x_min: 1024,
        x_max: 5045,
        y_min: 2457,
        y_max: 4832,
    },
    MinMaxQuirk {
        pnp_ids: &["LEN2006"],
        board_id_min: ANY_BOARD_ID,
        board_id_max: ANY_BOARD_ID,
        x_min: 1264,
        x_max: 5675,
        y_min: 1171,
        y_max: 4688,
    },
];

/// Find the min/max quirk for a pad (Linux
/// `synaptics_apply_quirks`: first row whose PNP IDs match and
/// whose board-ID range contains the pad's board id). `None`
/// means the pad reports its queried ranges.
pub fn lookup_min_max_quirk(firmware_id: &str, board_id: u32) -> Option<&'static MinMaxQuirk> {
    for quirk in MIN_MAX_PNPID_TABLE {
        if !matches_pnp_id(firmware_id, quirk.pnp_ids) {
            continue;
        }
        if quirk.board_id_min != ANY_BOARD_ID && board_id < quirk.board_id_min {
            continue;
        }
        if quirk.board_id_max != ANY_BOARD_ID && board_id > quirk.board_id_max {
            continue;
        }
        return Some(quirk);
    }
    None
}

// ── DMI matching (Linux `dmi_check_system` / `dmi_matches`) ─────────────────

/// The DMI system strings a quirk table matches against (Linux
/// `DMI_SYS_VENDOR` / `DMI_PRODUCT_NAME` / `DMI_PRODUCT_VERSION`,
/// from SMBIOS Type 1). Empty means "unknown / not present" and
/// matches nothing that asks for a value.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DmiSystem<'a> {
    /// SMBIOS Type 1 manufacturer (`DMI_SYS_VENDOR`).
    pub sys_vendor: &'a str,
    /// SMBIOS Type 1 product name (`DMI_PRODUCT_NAME`).
    pub product_name: &'a str,
    /// SMBIOS Type 1 version (`DMI_PRODUCT_VERSION`).
    pub product_version: &'a str,
}

/// One DMI table row (Linux `struct dmi_system_id`): every field
/// that is `Some` must substring-match the machine's string
/// (Linux `dmi_matches` uses `strstr`, case-sensitive, unless
/// the row sets `exact_match` — none of these rows do); a `None`
/// field is not consulted.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DmiMatchRow {
    /// Required substring of `DMI_SYS_VENDOR`, if any.
    pub sys_vendor: Option<&'static str>,
    /// Required substring of `DMI_PRODUCT_NAME`, if any.
    pub product_name: Option<&'static str>,
    /// Required substring of `DMI_PRODUCT_VERSION`, if any.
    pub product_version: Option<&'static str>,
}

fn dmi_row_matches(dmi: &DmiSystem<'_>, row: &DmiMatchRow) -> bool {
    if let Some(want) = row.sys_vendor {
        if !dmi.sys_vendor.contains(want) {
            return false;
        }
    }
    if let Some(want) = row.product_name {
        if !dmi.product_name.contains(want) {
            return false;
        }
    }
    if let Some(want) = row.product_version {
        if !dmi.product_version.contains(want) {
            return false;
        }
    }
    true
}

/// True when any row of the table matches the machine (Linux
/// `dmi_check_system`: first match wins, any match counts).
pub fn dmi_matches_table(dmi: &DmiSystem<'_>, table: &[DmiMatchRow]) -> bool {
    table.iter().any(|row| dmi_row_matches(dmi, row))
}

/// Toshiba machines whose KBC cannot keep up with a Synaptics
/// pad at full rate (Linux `toshiba_dmi_table`, x86 only there;
/// NARF has no Kconfig gate — the strings themselves are the
/// gate).
pub const TOSHIBA_DMI_TABLE: &[DmiMatchRow] = &[
    DmiMatchRow {
        sys_vendor: Some("TOSHIBA"),
        product_name: Some("Satellite"),
        product_version: None,
    },
    DmiMatchRow {
        sys_vendor: Some("TOSHIBA"),
        product_name: Some("dynabook"),
        product_version: None,
    },
    DmiMatchRow {
        sys_vendor: Some("TOSHIBA"),
        product_name: Some("PORTEGE M300"),
        product_version: None,
    },
    DmiMatchRow {
        sys_vendor: Some("TOSHIBA"),
        product_name: Some("Portable PC"),
        product_version: Some("Version 1.0"),
    },
];

/// OLPC XO-1 / XO-1.5 (Linux `olpc_dmi_table`, OLPC only there).
pub const OLPC_DMI_TABLE: &[DmiMatchRow] = &[DmiMatchRow {
    sys_vendor: Some("OLPC"),
    product_name: Some("XO"),
    product_version: None,
}];

/// Cr-48 Chromebook, codename Mario (Linux `cr48_dmi_table`, x86
/// only there).
pub const CR48_DMI_TABLE: &[DmiMatchRow] = &[DmiMatchRow {
    sys_vendor: Some("IEC"),
    product_name: Some("Mario"),
    product_version: None,
}];

/// Toshiba KBC impairment (Linux `impaired_toshiba_kbc`).
pub fn is_impaired_toshiba_kbc(dmi: &DmiSystem<'_>) -> bool {
    dmi_matches_table(dmi, TOSHIBA_DMI_TABLE)
}

/// OLPC XO detection (Linux `broken_olpc_ec`).
pub fn is_olpc_xo(dmi: &DmiSystem<'_>) -> bool {
    dmi_matches_table(dmi, OLPC_DMI_TABLE)
}

/// Cr-48 profile-sensor detection (Linux `cr48_profile_sensor`).
pub fn is_cr48_profile_sensor(dmi: &DmiSystem<'_>) -> bool {
    dmi_matches_table(dmi, CR48_DMI_TABLE)
}

/// The Toshiba KBC rate cap in reports per second (Linux
/// `synaptics_init_ps2`: `psmouse->rate = 40`).
pub const TOSHIBA_KBC_RATE_CAP_PPS: u32 = 40;

/// The Synaptics report rate for this machine (Linux
/// `synaptics_init_ps2` + `synaptics_set_rate`): the requested
/// rate, capped to 40 pps on Toshiba machines whose KBC cannot
/// keep up.
///
/// Ordering note: Linux composes the mode byte from the
/// pre-cap rate and only then caps `psmouse->rate`, so its
/// boot-time mode byte still carries `HIGH_RATE` until a later
/// `set_rate` call re-derives it from the capped rate. NARF has
/// no `set_rate` hook — the mode byte is composed once — so the
/// cap feeds the composition directly: a Toshiba pad comes up
/// without `HIGH_RATE`, which is Linux's steady state after its
/// first reconnect / `set_rate`.
pub fn synaptics_effective_rate(requested_rate: u32, dmi: &DmiSystem<'_>) -> u32 {
    if is_impaired_toshiba_kbc(dmi) {
        requested_rate.min(TOSHIBA_KBC_RATE_CAP_PPS)
    } else {
        requested_rate
    }
}

// ── Applying the quirks to a queried pad ─────────────────────────────────────

/// Apply the PNP/DMI quirks to a queried Synaptics pad (Linux
/// `synaptics_apply_quirks` + the `is_forcepad` /
/// `cr48_profile_sensor` assignments in `synaptics_init_ps2`).
/// Runs after `synaptics_query_hardware`, so a min/max quirk
/// overrides the queried ranges. The Toshiba rate cap and the
/// OLPC relative-force are not fields on the pad — see
/// [`synaptics_effective_rate`] and the `i8042_mouse` enablement
/// guard.
pub fn apply_synaptics_quirks(hw: &mut SynapticsHw, pnp_firmware_id: &str, dmi: &DmiSystem<'_>) {
    if let Some(quirk) = lookup_min_max_quirk(pnp_firmware_id, hw.board_id) {
        hw.x_min = quirk.x_min;
        hw.x_max = quirk.x_max;
        hw.y_min = quirk.y_min;
        hw.y_max = quirk.y_max;
    }
    hw.is_forcepad = is_forcepad(pnp_firmware_id);
    hw.is_topbuttonpad = is_topbuttonpad(pnp_firmware_id);
    hw.cr48_profile_sensor = is_cr48_profile_sensor(dmi);
}
