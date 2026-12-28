// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GMBUS — Intel iGPU I²C controller for DDC / EDID — codec +
//! MMIO transport.
//!
//! References: **Tiger Lake PRM Vol. 12 §"GMBUS Programming"**
//! (register map + programming sequence), cross-checked against
//! the Alder Lake PRM (same offsets) and Linux i915's
//! `drivers/gpu/drm/i915/display/intel_gmbus_regs.h` +
//! `intel_gmbus.c` (`gmbus_xfer` / `gmbus_wait` /
//! `gmbus_wait_idle`), the authoritative implementation of the
//! same PRM text. Where this module's earlier codec-only shape
//! disagreed with that protocol, the protocol won — the
//! corrections are listed under "Register-map corrections"
//! below.
//!
//! ## Block layout
//!
//! GMBUS is a six-register block at MMIO `0xC5100`:
//!
//! | Offset | Register      | Purpose                             |
//! | ------ | ------------- | ----------------------------------- |
//! | +0x00  | `GMBUS0`      | Pin pair selection + bus rate       |
//! | +0x04  | `GMBUS1`      | Command + slave address             |
//! | +0x08  | `GMBUS2`      | Status + handshake                  |
//! | +0x0C  | `GMBUS3`      | Data port (4 bytes per FIFO entry)  |
//! | +0x10  | `GMBUS4`      | Interrupt mask                      |
//! | +0x20  | `GMBUS5`      | 2-byte index for byte-indexed reads |
//!
//! ## Register-map corrections (2026-10-27, #1018)
//!
//! The codec landed with four dormant errors — dormant only
//! because nothing performed MMIO through it:
//!
//! - `GMBUS_BASE` was `0xC510`, one nibble short of the PRM's
//!   `0xC5100` (the regions table and its smoke already said
//!   `0xC5100`). Every `GMBUSn` constant inherited the error.
//! - `GMBUS5` was at `+0x14`; the register is at `+0x20`.
//! - `GMBUS2_INUSE` was at bit 14; `INUSE` is bit 15. Bit 14 is
//!   `HW_WAIT_PHASE`, which the old map also carried as a
//!   duplicate constant `GMBUS2_HW_DONE` ("hardware completed
//!   without error") — dead, wrong, and now deleted.
//! - `GMBUS0_HOLD_TIME` was at bit 6; bit 6 is
//!   `BYTE_CNT_OVERRIDE`. The hold-time extension is bit 7
//!   (`GMBUS0_HOLD_EXT`).
//! - `GMBUS2` bit 10, previously named `NACK`, is `SATOER`
//!   (slave-address timeout error) — the status i915's
//!   `gmbus_wait` folds into every wait and reports as the
//!   NAK / no-such-slave outcome. Same bit, correct name.
//!
//! ## Pin numbering correction (2026-11, Linux b90c984d)
//!
//! [`PinPair`] encoded DDI A..F as GMBUS pins 2..7. The source numbering
//! (`intel_gmbus.h` `GMBUS_PIN_*`, tables in `intel_gmbus.c`) is DDI A/B/C
//! = 1/2/3 and TC1..TC6 = 9..14, so every Gen12 DDC transfer selected the
//! wrong wires (DDI B drove "dpc"). The per-PCH table is
//! [`GmbusPinTable`] (`get_gmbus_pin`: icp for TGP/ADP, dg1, dg2, mtp
//! for Meteor Lake and later); the Gen12 DDI default is
//! [`gen12_ddc_pin`] (`intel_hdmi_default_ddc_pin`).
//!
//! ## Transport protocol (implemented by [`GmbusBus`])
//!
//! [`GmbusBus::xfer`] is `intel_gmbus.c::do_gmbus_xfer` for a list of
//! I²C messages (`struct i2c_msg`), one combined transfer with a single
//! trailing STOP:
//!
//! 1. Write `GMBUS0` = rate | pin pair (bus select).
//! 2. Per message (`gmbus_xfer_read`/`gmbus_xfer_write`): the program is
//!    `SW_RDY | CYCLE_WAIT | count | slave | dir`; a write preloads its
//!    first `GMBUS3` dword before the program (`gmbus_xfer_write_chunk`).
//!    A 1- or 2-byte write followed by a message to the same slave is an
//!    index transfer (`gmbus_is_index_xfer`/`gmbus_index_xfer`): a 1-byte
//!    index rides the second message's program as `CYCLE_INDEX` with the
//!    byte at `GMBUS1[15:8]` (the program is `CYCLE_INDEX | CYCLE_WAIT`),
//!    a 2-byte index goes through `GMBUS5` (`2BYTE_INDEX_EN`, cleared
//!    right after the data phase).
//! 3. Data phase: poll `GMBUS2` for `HW_RDY` (poll-counted budget,
//!    [`GMBUS_POLL_BUDGET`] — the #879 discipline: wall-clock budgets
//!    misfire under TCG), draining / filling `GMBUS3` little-endian.
//!    Every wait also watches `SATOER` (→ [`GmbusError::SlaveNack`]) and
//!    `STALL_TIMEOUT` (→ [`GmbusError::HardwareTimeout`]).
//! 4. After each message, wait for `HW_WAIT_PHASE`: the controller holds
//!    the bus, so the next message starts with a repeated START. This is
//!    what lets the E-DDC segment pointer, the offset and the read share
//!    one transfer ([`read_edid_eddc`]).
//! 5. After the last message: the STOP cycle (`GMBUS1` =
//!    [`GMBUS1_CYCLE_STOP`] | `SW_RDY`), wait for `ACTIVE` to clear and
//!    restore `GMBUS0` = 0.
//! 6. On `SATOER`: wait for idle first, then toggle `SW_CLR_INT` (`GMBUS1`
//!    = `SW_CLR_INT`, then 0) and restore `GMBUS0` = 0 (`clear_err`); a
//!    NAK on the first message is retried once from the bus select. On a
//!    timeout, restore `GMBUS0` = 0.
//!
//! [`GmbusStatus::classify`] is retained as the snapshot
//! decoder the codec documented; the transport polls the
//! status bits directly because its completion signal is
//! `HW_WAIT_PHASE`, which `classify` deliberately does not
//! model (a new variant would break exhaustive matches in
//! consumers of the codec).
//!
//! ## Xe3 GPIO bit-bash workaround (modeled, not connected)
//!
//! Linux 7.0-rc7 Wa_16025573575 applies to display 30.00, 30.02 and 35.00.
//! A future GPIO fallback must set all four GPIO direction/value mask bits
//! before the transfer, preserve them with the pull-up-disable bits in every
//! line operation, and clear the masks afterward. The pure helpers below pin
//! those images; [`GmbusBus`] remains hardware-GMBUS-only and does not invoke
//! them.

use core::convert::TryFrom;
use core::sync::atomic::{compiler_fence, Ordering};

use crate::intel_gpu_aux::MmioWindow;
use crate::intel_gpu_ddi::Ddi;
use crate::intel_gpu_gt::Gen12Platform;

// ── Register offsets (TGL PRM Vol. 12 §"GMBUS Registers") ────────

/// MMIO base of the GMBUS block on Gen12 iGPUs.
pub const GMBUS_BASE: u64 = 0x000C_5100;
/// Pin pair selection + clock rate.
pub const GMBUS0: u64 = GMBUS_BASE;
/// Command + slave address.
pub const GMBUS1: u64 = GMBUS_BASE + 0x04;
/// Status + handshake.
pub const GMBUS2: u64 = GMBUS_BASE + 0x08;
/// Data port — 4 bytes per FIFO entry.
pub const GMBUS3: u64 = GMBUS_BASE + 0x0C;
/// Interrupt mask.
pub const GMBUS4: u64 = GMBUS_BASE + 0x10;
/// 2-byte index for byte-indexed transfers.
pub const GMBUS5: u64 = GMBUS_BASE + 0x20;

/// GPIO bit-bash fields from `intel_gmbus_regs.h`.
pub const GPIO_CLOCK_DIR_MASK: u32 = 1 << 0;
pub const GPIO_CLOCK_DIR_OUT: u32 = 1 << 1;
pub const GPIO_CLOCK_VAL_MASK: u32 = 1 << 2;
pub const GPIO_CLOCK_PULLUP_DISABLE: u32 = 1 << 5;
pub const GPIO_DATA_DIR_MASK: u32 = 1 << 8;
pub const GPIO_DATA_DIR_OUT: u32 = 1 << 9;
pub const GPIO_DATA_VAL_MASK: u32 = 1 << 10;
pub const GPIO_DATA_PULLUP_DISABLE: u32 = 1 << 13;
pub const GPIO_XE3_MASK_BITS: u32 =
    GPIO_CLOCK_DIR_MASK | GPIO_CLOCK_VAL_MASK | GPIO_DATA_DIR_MASK | GPIO_DATA_VAL_MASK;
pub const GPIO_PULLUP_DISABLE_BITS: u32 = GPIO_CLOCK_PULLUP_DISABLE | GPIO_DATA_PULLUP_DISABLE;

/// `intel_display_needs_wa_16025573575`: exact GMD display identities.
pub const fn wa_16025573575(display_version: u8, display_release: u8) -> bool {
    matches!(
        (display_version, display_release),
        (30, 0) | (30, 2) | (35, 0)
    )
}

/// `ptl_handle_mask_bits` before/after one GPIO transfer.
pub const fn gpio_xe3_mask_image(current: u32, set: bool) -> u32 {
    if set {
        current | GPIO_XE3_MASK_BITS
    } else {
        current & !GPIO_XE3_MASK_BITS
    }
}

/// `get_reserved`: pull-up-disable bits are always preserved on modern Intel;
/// the four direction/value mask bits are additionally retained under the Xe3
/// workaround.
pub const fn gpio_reserved(current: u32, xe3_mask_wa: bool) -> u32 {
    let preserve = if xe3_mask_wa {
        GPIO_PULLUP_DISABLE_BITS | GPIO_XE3_MASK_BITS
    } else {
        GPIO_PULLUP_DISABLE_BITS
    };
    current & preserve
}

/// One `set_clock` image over a value returned by [`gpio_reserved`].
pub const fn gpio_clock_image(reserved: u32, high: bool) -> u32 {
    if high {
        reserved | GPIO_CLOCK_DIR_MASK
    } else {
        reserved | GPIO_CLOCK_DIR_OUT | GPIO_CLOCK_DIR_MASK | GPIO_CLOCK_VAL_MASK
    }
}

/// One `set_data` image over a value returned by [`gpio_reserved`].
pub const fn gpio_data_image(reserved: u32, high: bool) -> u32 {
    if high {
        reserved | GPIO_DATA_DIR_MASK
    } else {
        reserved | GPIO_DATA_DIR_OUT | GPIO_DATA_DIR_MASK | GPIO_DATA_VAL_MASK
    }
}

// ── GMBUS0 — pin pair + rate (TGL PRM Vol. 12 §"GMBUS0") ─────────

/// Bus rate select bits[9:8] → 100 kHz (the conservative default
/// on every pin pair).
pub const GMBUS0_RATE_100KHZ: u32 = 0b000 << 8;
/// Bus rate select → 50 kHz (slow-recovery for marginal cables).
pub const GMBUS0_RATE_50KHZ: u32 = 0b001 << 8;
/// Bus rate select → 400 kHz.
pub const GMBUS0_RATE_400KHZ: u32 = 0b010 << 8;
/// Bus rate select → 1 MHz (DDR rate).
pub const GMBUS0_RATE_1MHZ: u32 = 0b011 << 8;

/// Hold-time extension bit (bit 7) — extends DATA hold by
/// ~300 ns when EDID monitors mis-sample.
pub const GMBUS0_HOLD_EXT: u32 = 1 << 7;
/// Byte-count override (bit 6) — used only by the >511-byte
/// burst-read sequence; the transport's transfers are ≤ 511
/// bytes and never set it.
pub const GMBUS0_BYTE_CNT_OVERRIDE: u32 = 1 << 6;
/// `GMBUS_AKSV_SELECT` (bit 11): the controller sources the write data of
/// the transfer from the hardware HDCP Aksv instead of `GMBUS3`
/// (`intel_gmbus_output_aksv`).
pub const GMBUS0_AKSV_SELECT: u32 = 1 << 11;
/// `GEN9_GMBUS_BYTE_COUNT_MAX`: one data phase's limit; longer messages
/// run as several phases (`gmbus_xfer_read` / `gmbus_xfer_write`).
pub const GMBUS_CHUNK_MAX: usize = 511;

/// A GMBUS pin number, the value `intel_gmbus.c` writes into `GMBUS0`
/// with the rate (`bus->reg0 = pin | GMBUS_RATE_100KHZ`). Names and
/// values are `intel_gmbus.h`'s `GMBUS_PIN_*` for the BXT/CNP-and-later
/// numbering every display this driver programs uses. What a pin is
/// wired to depends on the PCH pin table ([`GmbusPinTable`]); this type
/// is only the number.
///
/// Correction (Linux b90c984d): this enum used to encode DDI A..F as
/// 2..7 (a PRM pair-index reading). The source numbering is DDI A/B/C =
/// 1/2/3 (`GMBUS_PIN_1_BXT`..`GMBUS_PIN_3_BXT`, "dpa"/"dpb"/"dpc" in
/// `gmbus_pins_icp`) and Type-C TC1..TC6 = 9..14
/// (`GMBUS_PIN_9_TC1_ICP`..`GMBUS_PIN_14_TC6_TGP`).
///
/// SPT numbering (Gen9, `gmbus_pins_spt`): the old
/// `GMBUS_PIN_DPC` = 4 / `DPB` = 5 / `DPD` = 6. Rust forbids two
/// variants sharing one discriminant (E0081), so there are no
/// `Pin4SptDpc` / `Pin5SptDpb` aliases — the SPT meanings ride on
/// the existing numbers: SPT pin 4 IS [`PinPair::Pin4Cnp`]'s number
/// (wired "dpc" on SPT, "dpd" on CNP/DG1/DG2/MTP), SPT pin 5 IS
/// [`PinPair::Pin5Mtp`]'s number ("dpb" on SPT, "dpe" on MTP), and
/// SPT pin 6 is the new [`PinPair::Pin6SptDpd`]. The variant names
/// are BXT/CNP-era labels; the discriminant is the ground truth,
/// and [`GmbusPinTable::name`] disambiguates by table.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PinPair {
    /// `GMBUS_PIN_DISABLED`.
    Disabled = 0,
    /// `GMBUS_PIN_1_BXT` ("dpa" on ICP/DG1/DG2/MTP).
    Pin1Bxt = 1,
    /// `GMBUS_PIN_2_BXT` ("dpb").
    Pin2Bxt = 2,
    /// `GMBUS_PIN_3_BXT` ("dpc").
    Pin3Bxt = 3,
    /// `GMBUS_PIN_4_CNP` ("dpd" on DG1/DG2/MTP; "dpc" on SPT —
    /// same number, different table).
    Pin4Cnp = 4,
    /// `GMBUS_PIN_5_MTP` ("dpe" on MTP; "dpb" on SPT — same
    /// number, different table).
    Pin5Mtp = 5,
    /// `GMBUS_PIN_DPD` = 6 on SPT ("dpd" in `gmbus_pins_spt`).
    Pin6SptDpd = 6,
    /// `GMBUS_PIN_9_TC1_ICP` ("tc1").
    Pin9Tc1 = 9,
    /// `GMBUS_PIN_10_TC2_ICP` ("tc2").
    Pin10Tc2 = 10,
    /// `GMBUS_PIN_11_TC3_ICP` ("tc3").
    Pin11Tc3 = 11,
    /// `GMBUS_PIN_12_TC4_ICP` ("tc4").
    Pin12Tc4 = 12,
    /// `GMBUS_PIN_13_TC5_TGP` ("tc5" on ICP-table PCHs).
    Pin13Tc5 = 13,
    /// `GMBUS_PIN_14_TC6_TGP` ("tc6" on ICP-table PCHs).
    Pin14Tc6 = 14,
}

impl PinPair {
    /// The `GMBUS0` pin value (ORed with the rate field).
    pub const fn encode(self) -> u32 {
        self as u32
    }

    /// The Type-C DDC pin for `enum tc_port` index `tc` (TC1 = 0), as
    /// `icl_encoder_to_ddc_pin` computes it: `GMBUS_PIN_9_TC1_ICP + tc`.
    pub const fn type_c(tc: u8) -> Option<Self> {
        Some(match tc {
            0 => PinPair::Pin9Tc1,
            1 => PinPair::Pin10Tc2,
            2 => PinPair::Pin11Tc3,
            3 => PinPair::Pin12Tc4,
            4 => PinPair::Pin13Tc5,
            5 => PinPair::Pin14Tc6,
            _ => return None,
        })
    }
}

/// The PCH pin table `intel_gmbus.c::get_gmbus_pin` selects (newest
/// first: `PCH_MTL` and later → `gmbus_pins_mtp`, `PCH_DG2` →
/// `gmbus_pins_dg2`, `PCH_DG1` → `gmbus_pins_dg1`, `PCH_ICP` and later →
/// `gmbus_pins_icp`). Older tables (CNP, BXT, SKL, BDW, gen4) belong to
/// displays this driver never programs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GmbusPinTable {
    /// `gmbus_pins_icp` (PCH_ICP, PCH_TGP, PCH_ADP).
    Icp,
    /// `gmbus_pins_dg1`.
    Dg1,
    /// `gmbus_pins_dg2`.
    Dg2,
    /// `gmbus_pins_mtp` (PCH_MTL, PCH_LNL).
    Mtp,
    /// `gmbus_pins_spt` (PCH_SPT — Skylake / Kaby Lake), now
    /// transcribed: exactly three pins, the old numbering
    /// `GMBUS_PIN_DPC` = 4 ("dpc"), `DPB` = 5 ("dpb"),
    /// `DPD` = 6 ("dpd"). `PinPair` expresses them as
    /// `Pin4Cnp` (4), `Pin5Mtp` (5) and `Pin6SptDpd` (6) —
    /// Rust forbids duplicate discriminants (E0081), so the
    /// SPT meanings ride on those numbers and
    /// [`GmbusPinTable::name`] disambiguates by table.
    /// Coffee Lake / Whiskey Lake / Comet Lake ride PCH_CNP
    /// ([`GmbusPinTable::Cnp`]) — the per-PCH split is a
    /// named remainder, since the driver does not model PCH
    /// yet (see `for_generation`).
    Spt,
    /// `gmbus_pins_cnp` (PCH_CNP — Coffee Lake / Whiskey Lake
    /// / Comet Lake): pins 1-4, "dpb" / "dpc" / "misc" /
    /// "dpd". The driver does not model PCH yet, so
    /// `for_generation` still returns `Spt` for all of Gen9;
    /// callers that know the PCH pass this table to
    /// [`gen9_ddc_pin`] directly.
    Cnp,
    /// `gmbus_pins_bxt` (Broxton and Gemini Lake, which have no PCH):
    /// pins 1-3, "dpb" / "dpc" / "misc". No Gen9-LP display path runs; the
    /// arm keeps the table selection honest.
    Bxt,
}

impl GmbusPinTable {
    /// The table for a display generation. Tiger Lake (PCH_TGP) and
    /// Alder/Raptor Lake S/P/N (PCH_ADP, `intel_pch.c::intel_pch_type`)
    /// are `>= PCH_ICP` and below `PCH_DG1`; Meteor/Arrow Lake fake
    /// `PCH_MTL` and display 20+ fakes `PCH_LNL`
    /// (`intel_pch_fake_for_south_display`), both `>= PCH_MTL`.
    pub const fn for_generation(generation: crate::intel_gpu::Generation) -> Self {
        use crate::intel_gpu::Generation;
        match generation {
            // Ice Lake uses the ICP PCH pin table, as do TGL/RKL/
            // ADL (all `>= PCH_ICP`). Gen11 GMBUS programming itself
            // is a later lane's work; this arm only keeps the table
            // selection honest now that the generation exists.
            Generation::IceLake
            | Generation::TigerLake
            | Generation::RocketLake
            | Generation::AlderLake => GmbusPinTable::Icp,
            // Gen9 uses the SPT PCH pin table (SKL/KBL; CFL/WHL/
            // CML ride CNP — see the `Spt` variant note). Gen9
            // GMBUS programming itself is a later lane's work;
            // this arm only keeps the table selection honest now
            // that the generation exists.
            Generation::Skylake => GmbusPinTable::Spt,
            Generation::Broxton => GmbusPinTable::Bxt,
            Generation::MeteorLake | Generation::LunarLake | Generation::PantherLake => {
                GmbusPinTable::Mtp
            }
        }
    }

    /// `gmbus_pins_*[pin].name`, or `None` when the table has no such
    /// pin (`intel_gmbus_is_valid_pin` false).
    pub const fn name(self, pin: PinPair) -> Option<&'static str> {
        use GmbusPinTable::{Bxt, Cnp, Dg1, Dg2, Icp, Mtp, Spt};
        Some(match (self, pin) {
            // SPT has no pins 1-3 — the wildcard arms below
            // would wrongly admit them.
            (Spt, PinPair::Pin1Bxt | PinPair::Pin2Bxt | PinPair::Pin3Bxt) => return None,
            // CNP renames pins 1-3: "dpb" / "dpc" / "misc".
            (Cnp | Bxt, PinPair::Pin1Bxt) => "dpb",
            (Cnp | Bxt, PinPair::Pin2Bxt) => "dpc",
            (Cnp | Bxt, PinPair::Pin3Bxt) => "misc",
            (Bxt, _) => return None,
            (Cnp, PinPair::Pin4Cnp) => "dpd",
            // SPT old numbering: 4 "dpc", 5 "dpb", 6 "dpd".
            (Spt, PinPair::Pin4Cnp) => "dpc",
            (Spt, PinPair::Pin5Mtp) => "dpb",
            (Spt, PinPair::Pin6SptDpd) => "dpd",
            (_, PinPair::Pin1Bxt) => "dpa",
            (_, PinPair::Pin2Bxt) => "dpb",
            (_, PinPair::Pin3Bxt) => "dpc",
            (Dg1 | Dg2 | Mtp, PinPair::Pin4Cnp) => "dpd",
            (Mtp, PinPair::Pin5Mtp) => "dpe",
            (Icp | Dg2 | Mtp, PinPair::Pin9Tc1) => "tc1",
            (Icp | Mtp, PinPair::Pin10Tc2) => "tc2",
            (Icp | Mtp, PinPair::Pin11Tc3) => "tc3",
            (Icp | Mtp, PinPair::Pin12Tc4) => "tc4",
            (Icp, PinPair::Pin13Tc5) => "tc5",
            (Icp, PinPair::Pin14Tc6) => "tc6",
            _ => return None,
        })
    }

    /// `intel_gmbus_is_valid_pin`.
    pub const fn is_valid(self, pin: PinPair) -> bool {
        self.name(pin).is_some()
    }
}

/// The default DDC pin of a Gen12 DDI, `intel_hdmi.c` b90c984d
/// `intel_hdmi_default_ddc_pin` with no VBT pin: Alder Lake S uses
/// `adls_encoder_to_ddc_pin` (PHY A → pin 1, every other port →
/// `GMBUS_PIN_9_TC1_ICP + phy - PHY_B`, its TC1..TC4 being PHY B..E);
/// Tiger Lake and Alder Lake P/N use `icl_encoder_to_ddc_pin` (combo
/// PHY A/B → `GMBUS_PIN_1_BXT + port`, Type-C → `GMBUS_PIN_9_TC1_ICP +
/// tc`). Combo is PHY A/B on display 12 and on ADL-P
/// (`intel_phy_is_combo`); Type-C is PORT_TC1..TC6 (DDI D..I) on Tiger
/// Lake and TC1..TC4 (DDI D..G) on ADL-P/N, per the platform port masks
/// in `intel_display_device.c`. A DDI the platform does not have (the
/// source's WARN paths) has no pin. Every result is valid in
/// `gmbus_pins_icp`, the table these PCHs select. Rocket Lake takes
/// `rkl_encoder_to_ddc_pin`: PHY A/B → `GMBUS_PIN_1_BXT + phy` with
/// either PCH, but its TC1/TC2 ports (combo PHY C/D) take the Type-C
/// pins only with TGP and `GMBUS_PIN_1_BXT + phy` with CMP, so without
/// the PCH they have no default.
pub const fn gen12_ddc_pin(family: Gen12Platform, ddi: Ddi) -> Option<PinPair> {
    match (family, ddi) {
        (_, Ddi::A) => Some(PinPair::Pin1Bxt),
        (Gen12Platform::RocketLake, Ddi::B) => Some(PinPair::Pin2Bxt),
        (Gen12Platform::RocketLake, _) => None,
        (Gen12Platform::AlderLakeS, Ddi::B | Ddi::C | Ddi::H | Ddi::I) => None,
        (_, Ddi::B) => Some(PinPair::Pin2Bxt),
        (_, Ddi::C) => None,
        (_, Ddi::D) => Some(PinPair::Pin9Tc1),
        (_, Ddi::E) => Some(PinPair::Pin10Tc2),
        (_, Ddi::F) => Some(PinPair::Pin11Tc3),
        (_, Ddi::G) => Some(PinPair::Pin12Tc4),
        (Gen12Platform::TigerLake, Ddi::H) => Some(PinPair::Pin13Tc5),
        (_, Ddi::H) => None,
        (Gen12Platform::TigerLake, Ddi::I) => Some(PinPair::Pin14Tc6),
        (_, Ddi::I) => None,
    }
}

/// The default DDC pin of a Gen11 DDI, with no VBT pin
/// (`intel_hdmi_default_ddc_pin`). Ice Lake's ICP takes
/// `icl_encoder_to_ddc_pin`: a combo port gets `GMBUS_PIN_1 + port`, a
/// Type-C port `GMBUS_PIN_9_TC1 + tc`. Elkhart/Jasper Lake depend on the
/// PCH beyond A and B: MCC is TGP-compatible and takes
/// `mcc_encoder_to_ddc_pin` (PHY C → pin 9, PORT_D on PHY A → pin 1),
/// while JSP is ICP-compatible (C → pin 3, D → pin 4, which
/// `gmbus_pins_icp` lacks). Without the PCH, C and D have no default.
pub const fn gen11_ddc_pin(
    platform: crate::intel_gpu_gt::Gen11Platform,
    ddi: Ddi,
) -> Option<PinPair> {
    use crate::intel_gpu_gt::Gen11Platform;
    match (platform, ddi) {
        (_, Ddi::A) => Some(PinPair::Pin1Bxt),
        (_, Ddi::B) => Some(PinPair::Pin2Bxt),
        (Gen11Platform::IceLake, Ddi::C) => Some(PinPair::Pin9Tc1),
        (Gen11Platform::IceLake, Ddi::D) => Some(PinPair::Pin10Tc2),
        (Gen11Platform::IceLake, Ddi::E) => Some(PinPair::Pin11Tc3),
        (Gen11Platform::IceLake, Ddi::F) => Some(PinPair::Pin12Tc4),
        _ => None,
    }
}

/// The default DDC pin of a Gen9 DDI, with no VBT pin:
/// `g4x_encoder_to_ddc_pin` (SPT) / `cnp_encoder_to_ddc_pin`
/// (CNP) in `intel_hdmi.c`.
///
/// - SPT: B → DPB (5), C → DPC (4), D → DPD (6), A → DPB (5)
///   (the source's `MISSING_CASE` fallback).
/// - CNP: B → 1, C → 2, D → 4, A → 1 (fallback).
///
/// A DDI the PCH does not map (E and above) has no pin.
/// Every result is valid in the table it was selected from.
/// The TGP PCH Gen9 BC mapping (`gen9bc_tgp_encoder_to_ddc_pin`,
/// TC pins 9+ by PHY) is out of scope: it needs PCH modeling
/// plus the PHY mapping, neither of which this driver has yet.
pub const fn gen9_ddc_pin(table: GmbusPinTable, ddi: Ddi) -> Option<PinPair> {
    match table {
        GmbusPinTable::Spt => match ddi {
            Ddi::A | Ddi::B => Some(PinPair::Pin5Mtp),
            Ddi::C => Some(PinPair::Pin4Cnp),
            Ddi::D => Some(PinPair::Pin6SptDpd),
            _ => None,
        },
        GmbusPinTable::Cnp => match ddi {
            Ddi::A | Ddi::B => Some(PinPair::Pin1Bxt),
            Ddi::C => Some(PinPair::Pin2Bxt),
            Ddi::D => Some(PinPair::Pin4Cnp),
            _ => None,
        },
        // `bxt_port_to_ddc_pin`: port B pin 1, port C pin 2.
        GmbusPinTable::Bxt => match ddi {
            Ddi::B => Some(PinPair::Pin1Bxt),
            Ddi::C => Some(PinPair::Pin2Bxt),
            _ => None,
        },
        _ => None,
    }
}

// ── GMBUS1 — command (TGL PRM Vol. 12 §"GMBUS1") ─────────────────

/// Software clear-interrupt + reset (`GMBUS1[31]`). One-shot
/// write-only. In the transport this is *only* the post-NAK
/// recovery toggle — it resets the controller and clears a
/// latched bus error; it does not belong in transfer programs.
pub const GMBUS1_SW_CLR_INT: u32 = 1 << 31;
/// Software-ready flag (`GMBUS1[30]`). Set in every transfer
/// program; cleared by hardware on completion.
pub const GMBUS1_SW_RDY: u32 = 1 << 30;
/// ENT — "ENable Timeout" (`GMBUS1[29]`). When set, hardware
/// aborts a stalled transfer and latches
/// [`GMBUS2_STALL_TIMEOUT`]. The transport does not arm it —
/// i915 doesn't either; its waits are poll budgets, and the
/// stall-timeout status is still checked defensively.
pub const GMBUS1_ENT: u32 = 1 << 29;

/// Bus-cycle select field (`GMBUS1[27:25]`): no cycle — the
/// controller stays in direct software control.
pub const GMBUS1_CYCLE_NONE: u32 = 0 << 25;
/// Bus-cycle select: run the transfer, then hold the bus in
/// the wait phase (SCL held low) awaiting the next program.
/// The data cycle for every transport transfer.
pub const GMBUS1_CYCLE_WAIT: u32 = 1 << 25;
/// Bus-cycle select: INDEX — the controller first emits the
/// index byte in `GMBUS1[15:8]` as a write segment, then
/// repeated-STARTs into the data segment this program
/// describes. The byte-indexed transfer mechanism for 1-byte
/// indices (EDID block offsets, SCDC register addresses).
pub const GMBUS1_CYCLE_INDEX: u32 = 2 << 25;
/// Bus-cycle select: run the transfer, then drive an I²C STOP
/// condition. The transport issues this as a standalone
/// trailing program (`SW_RDY | CYCLE_STOP`, byte count 0) at
/// the end of every transfer — never folded into the data
/// program, so transfers can chain without an intervening
/// STOP.
pub const GMBUS1_CYCLE_STOP: u32 = 4 << 25;
/// The codec's original name for the STOP cycle encoding
/// (`1 << 27` — the same value as [`GMBUS1_CYCLE_STOP`], one
/// bit of the `[27:25]` cycle-select field, not a standalone
/// flag). Retained as an alias so existing compositions keep
/// their meaning; new code should use `GMBUS1_CYCLE_STOP`.
pub const GMBUS1_STO: u32 = GMBUS1_CYCLE_STOP;

/// Read direction bit (`GMBUS1[0]`). When set, the slave-address
/// byte's R/W bit is a read.
pub const GMBUS1_DIR_READ: u32 = 1;

/// Slave address sits in `GMBUS1[7:1]` — left-shifted by 1 from
/// the natural 7-bit address.
pub const fn gmbus1_slave_addr(addr_7bit: u8) -> u32 {
    ((addr_7bit as u32) & 0x7F) << 1
}

/// Byte count sits in `GMBUS1[24:16]` — up to 511 bytes per
/// transfer on Gen9+ (the field is 9 bits).
pub const fn gmbus1_byte_count(bytes: u16) -> u32 {
    ((bytes as u32) & 0x1FF) << 16
}

/// Index byte sits in `GMBUS1[15:8]` for
/// [`GMBUS1_CYCLE_INDEX`] programs.
pub const fn gmbus1_index_byte(index: u8) -> u32 {
    (index as u32) << 8
}

// ── GMBUS2 — status (TGL PRM Vol. 12 §"GMBUS2") ──────────────────

/// In use (`GMBUS2[15]`). Set while the bus is owned.
pub const GMBUS2_INUSE: u32 = 1 << 15;
/// Hardware wait phase (`GMBUS2[14]`). Set when a
/// [`GMBUS1_CYCLE_WAIT`] transfer has moved all its bytes and
/// the controller is holding the bus for the next program —
/// the transport's transfer-complete signal.
pub const GMBUS2_HW_WAIT_PHASE: u32 = 1 << 14;
/// Stall timeout (`GMBUS2[13]`). Latched when an
/// [`GMBUS1_ENT`]-armed transfer stalls past the hardware
/// timeout.
pub const GMBUS2_STALL_TIMEOUT: u32 = 1 << 13;
/// Interrupt status (`GMBUS2[12]`). The transport polls and
/// never enables GMBUS interrupts; listed for completeness.
pub const GMBUS2_INT: u32 = 1 << 12;
/// Hardware ready (`GMBUS2[11]`). Set when the controller has
/// data waiting in `GMBUS3` (read direction) or has consumed
/// the data we wrote (write direction).
pub const GMBUS2_HW_RDY: u32 = 1 << 11;
/// Slave-address timeout error (`GMBUS2[10]`). Set when the
/// addressed slave does not ACK — the NAK / no-such-slave
/// outcome. (Named `NACK` in this module's first revision;
/// `SATOER` is the PRM / i915 name for the bit.)
pub const GMBUS2_SATOER: u32 = 1 << 10;
/// Active bus (`GMBUS2[9]`). Set while a transfer owns the
/// bus; the idle wait polls for it to clear.
pub const GMBUS2_ACTIVE: u32 = 1 << 9;

// ── GMBUS5 — 2-byte index (TGL PRM Vol. 12 §"GMBUS5") ────────────

/// 2-byte index enable (`GMBUS5[31]`). With this set, the
/// controller emits the 16-bit index in `GMBUS5[15:0]` as the
/// write segment before the data segment (the INDEX mechanism
/// for indices that don't fit `GMBUS1[15:8]`). Software must
/// clear `GMBUS5` back to 0 after the transfer.
pub const GMBUS5_2BYTE_INDEX_EN: u32 = 1 << 31;

/// Pack a 2-byte index for [`GMBUS5`]: the first-emitted byte
/// (the index's high byte, e.g. an EDID block offset's MSB) in
/// bits `[15:8]`, the second in bits `[7:0]`.
pub const fn gmbus5_two_byte_index(first: u8, second: u8) -> u32 {
    GMBUS5_2BYTE_INDEX_EN | ((first as u32) << 8) | (second as u32)
}

// ── E-EDID DDC slave addresses ───────────────────────────────────

/// Standard DDC slave address for E-EDID readout (VESA E-EDID 1.4
/// §3.2.1). The DDC2B convention is universal across HDMI / DP /
/// DVI / VGA monitors.
pub const DDC_SLAVE_EDID: u8 = 0x50;
/// DDC2 segment-pointer slave for >256-byte EDID extension reads.
pub const DDC_SLAVE_SEGMENT: u8 = 0x30;

// ── Errors ───────────────────────────────────────────────────────

/// Errors produced by the codec encoders and the transport.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GmbusError {
    /// The pin pair is reserved or not present on this generation.
    InvalidPinPair,
    /// A message is empty or longer than an `i2c_msg` (64 KiB); messages
    /// above the 511-byte data-phase limit run as several phases.
    TooManyBytes,
    /// The addressed slave did not ACK (`GMBUS2_SATOER`) — no
    /// sink at that address, or not that slave.
    SlaveNack,
    /// A poll budget ran out before the controller reached the
    /// expected state.
    Timeout,
    /// The controller latched `GMBUS2_STALL_TIMEOUT`.
    HardwareTimeout,
}

// ── Encoded transaction shapes ───────────────────────────────────

/// One programmed EDID-read transaction: the `GMBUS0` and
/// `GMBUS1` register values to write, plus the byte count the
/// caller will pull out of `GMBUS3` after each `HW_RDY` pulse.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EdidReadProgram {
    pub gmbus0: u32,
    pub gmbus1: u32,
    pub byte_count: u16,
}

impl EdidReadProgram {
    /// Number of `GMBUS3` reads (4 bytes per read) needed to
    /// drain `byte_count` bytes from the FIFO. Rounded up.
    pub const fn fifo_reads(&self) -> u16 {
        self.byte_count.div_ceil(4)
    }
}

/// Encode the register values for "read `bytes` bytes of E-EDID
/// from `pin_pair` at 100 kHz".
///
/// The program is the data segment only, in the transport's
/// shape: `SW_RDY | CYCLE_WAIT` + byte count + slave + read.
/// Running it end-to-end (bus select, data phase, wait phase,
/// STOP cycle, idle) is [`GmbusBus::read_edid`]'s job; a caller
/// driving the registers by hand must reproduce that sequence
/// (see the module header's "Transport protocol").
pub fn build_edid_read(pin_pair: PinPair, bytes: u16) -> Result<EdidReadProgram, GmbusError> {
    if matches!(pin_pair, PinPair::Disabled) {
        return Err(GmbusError::InvalidPinPair);
    }
    if bytes == 0 || bytes > 0x1FF {
        return Err(GmbusError::TooManyBytes);
    }
    let gmbus0 = GMBUS0_RATE_100KHZ | pin_pair.encode();
    let gmbus1 = GMBUS1_SW_RDY
        | GMBUS1_CYCLE_WAIT
        | gmbus1_byte_count(bytes)
        | gmbus1_slave_addr(DDC_SLAVE_EDID)
        | GMBUS1_DIR_READ;
    Ok(EdidReadProgram {
        gmbus0,
        gmbus1,
        byte_count: bytes,
    })
}

/// Decode a `GMBUS2` snapshot.
///
/// Returns `Ok(true)` when the transaction has completed and the
/// caller should drain the FIFO (or transaction has completed
/// cleanly with no further data). Returns `Err(_)` for NACK / bus
/// errors. Returns `Ok(false)` when the controller is still
/// servicing the request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GmbusStatus {
    /// Controller still servicing.
    Pending,
    /// New 4-byte chunk available in `GMBUS3`.
    DataReady,
    /// Transaction complete, no further data.
    Done,
    /// Slave NACKed its address (`GMBUS2_SATOER`).
    SlaveNack,
}

impl GmbusStatus {
    pub fn classify(gmbus2: u32) -> Self {
        if gmbus2 & GMBUS2_SATOER != 0 {
            return GmbusStatus::SlaveNack;
        }
        if gmbus2 & GMBUS2_HW_RDY != 0 {
            return GmbusStatus::DataReady;
        }
        if gmbus2 & GMBUS2_ACTIVE == 0 {
            return GmbusStatus::Done;
        }
        GmbusStatus::Pending
    }
}

impl TryFrom<u32> for PinPair {
    type Error = GmbusError;
    /// Decode a pin number (exactly a `GMBUS_PIN_*` value; 7..8 and
    /// 15+ name no pin in the BXT+ numbering; 6 is the SPT DPD pin).
    fn try_from(v: u32) -> Result<Self, Self::Error> {
        Ok(match v {
            0 => PinPair::Disabled,
            1 => PinPair::Pin1Bxt,
            2 => PinPair::Pin2Bxt,
            3 => PinPair::Pin3Bxt,
            4 => PinPair::Pin4Cnp,
            5 => PinPair::Pin5Mtp,
            6 => PinPair::Pin6SptDpd,
            9 => PinPair::Pin9Tc1,
            10 => PinPair::Pin10Tc2,
            11 => PinPair::Pin11Tc3,
            12 => PinPair::Pin12Tc4,
            13 => PinPair::Pin13Tc5,
            14 => PinPair::Pin14Tc6,
            _ => return Err(GmbusError::InvalidPinPair),
        })
    }
}

// ── Transport ────────────────────────────────────────────────────

/// Poll budget for one GMBUS wait phase. Poll-counted, not
/// time-based (the #879 discipline: aarch64 cycle counters
/// crawl and x86 TSC leaps under TCG, so wall-clock budgets
/// misfire). 100 000 polls ≫ the ~50 ms the reference driver
/// allows a phase on silicon.
pub const GMBUS_POLL_BUDGET: u32 = 100_000;

/// Serialises GMBUS transfers across every pin and caller
/// (`display->gmbus.mutex`).
static GMBUS_MUTEX: narf_lib::sync::SharedRegistryLock<()> =
    narf_lib::sync::SharedRegistryLock::new(());

/// One message of a combined transfer (`struct i2c_msg`).
#[derive(Debug)]
pub enum I2cMsg<'b> {
    /// Write `data` to the 7-bit slave `addr`.
    Write {
        /// 7-bit slave address.
        addr: u8,
        /// Bytes to send.
        data: &'b [u8],
    },
    /// Read `buf.len()` bytes from the 7-bit slave `addr`.
    Read {
        /// 7-bit slave address.
        addr: u8,
        /// Destination.
        buf: &'b mut [u8],
    },
}

impl I2cMsg<'_> {
    fn addr(&self) -> u8 {
        match self {
            I2cMsg::Write { addr, .. } | I2cMsg::Read { addr, .. } => *addr,
        }
    }
    fn len(&self) -> usize {
        match self {
            I2cMsg::Write { data, .. } => data.len(),
            I2cMsg::Read { buf, .. } => buf.len(),
        }
    }
    fn is_read(&self) -> bool {
        matches!(self, I2cMsg::Read { .. })
    }
}

/// `gmbus_is_index_xfer`: a 1- or 2-byte write followed by a non-empty
/// message to the same slave.
fn is_index_xfer(msgs: &[I2cMsg<'_>], i: usize) -> bool {
    i + 1 < msgs.len()
        && msgs[i].addr() == msgs[i + 1].addr()
        && !msgs[i].is_read()
        && matches!(msgs[i].len(), 1 | 2)
        && msgs[i + 1].len() > 0
}

/// MMIO transport for one GMBUS pin pair — the DDC/I²C engine
/// behind EDID reads and SCDC register traffic. Borrows the
/// BAR0 window (via the crate's shared [`MmioWindow`]) and
/// holds no state across transfers: every method runs one
/// complete [`GmbusBus::xfer`] (select → messages, each ending in
/// the wait phase → STOP → idle) per the module header's protocol.
pub struct GmbusBus<'a, M: MmioWindow + ?Sized> {
    mmio: &'a M,
    pin: PinPair,
    rate: u32,
}

impl<'a, M: MmioWindow + ?Sized> core::fmt::Debug for GmbusBus<'a, M> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GmbusBus")
            .field("pin", &self.pin)
            .field("rate", &self.rate)
            .finish()
    }
}

impl<'a, M: MmioWindow + ?Sized> GmbusBus<'a, M> {
    /// Create a transport for `pin` over the BAR0 window
    /// `mmio`, at the default 100 kHz bus rate.
    pub fn new(mmio: &'a M, pin: PinPair) -> Self {
        Self {
            mmio,
            pin,
            rate: GMBUS0_RATE_100KHZ,
        }
    }

    /// Create a transport with an explicit `GMBUS0` rate field
    /// (one of the `GMBUS0_RATE_*` constants).
    pub fn with_rate(mmio: &'a M, pin: PinPair, rate: u32) -> Self {
        Self { mmio, pin, rate }
    }

    /// The pin pair this bus drives.
    pub fn pin(&self) -> PinPair {
        self.pin
    }

    fn check_len(len: usize) -> Result<(), GmbusError> {
        if len == 0 || len > 0xFFFF {
            return Err(GmbusError::TooManyBytes);
        }
        Ok(())
    }

    /// Step 1 of every transfer: select this bus's pin pair +
    /// rate, with the data `source` (`gmbus0_source`: 0, or
    /// [`GMBUS0_AKSV_SELECT`]).
    fn select_bus(&self, source: u32) {
        self.mmio
            .write32(GMBUS0, source | self.rate | self.pin.encode());
        compiler_fence(Ordering::SeqCst);
    }

    /// Park the controller: pin pair disabled. Written on every
    /// exit path, success or failure (i915 ends every `xfer`
    /// with `GMBUS0` = 0).
    fn idle_bus(&self) {
        self.mmio.write32(GMBUS0, 0);
        compiler_fence(Ordering::SeqCst);
    }

    /// Compose a data-segment program
    /// (`gmbus_xfer_read_chunk`/`gmbus_xfer_write_chunk`):
    /// `gmbus1_index | CYCLE_WAIT | count | slave | dir | SW_RDY`.
    fn program(&self, slave: u8, len: usize, read: bool, gmbus1_index: u32) -> u32 {
        let mut gmbus1 = GMBUS1_SW_RDY
            | gmbus1_index
            | GMBUS1_CYCLE_WAIT
            | gmbus1_byte_count(len as u16)
            | gmbus1_slave_addr(slave);
        if read {
            gmbus1 |= GMBUS1_DIR_READ;
        }
        gmbus1
    }

    /// Poll `GMBUS2` until `mask` sets. `SATOER` and
    /// `STALL_TIMEOUT` pre-empt the wait (in that order — the
    /// reference driver's wait folds `SATOER` into every status
    /// mask and reports it even when data also arrived).
    fn wait_bits(&self, mask: u32) -> Result<u32, GmbusError> {
        let mut budget = GMBUS_POLL_BUDGET;
        loop {
            let status = self.mmio.read32(GMBUS2);
            if status & GMBUS2_SATOER != 0 {
                return Err(GmbusError::SlaveNack);
            }
            if status & GMBUS2_STALL_TIMEOUT != 0 {
                return Err(GmbusError::HardwareTimeout);
            }
            if status & mask != 0 {
                return Ok(status);
            }
            if budget == 0 {
                return Err(GmbusError::Timeout);
            }
            budget -= 1;
            core::hint::spin_loop();
        }
    }

    /// Poll `GMBUS2` until the bus goes idle (`ACTIVE` clear).
    fn wait_idle(&self) -> Result<(), GmbusError> {
        let mut budget = GMBUS_POLL_BUDGET;
        loop {
            let status = self.mmio.read32(GMBUS2);
            if status & GMBUS2_ACTIVE == 0 {
                return Ok(());
            }
            if budget == 0 {
                return Err(GmbusError::Timeout);
            }
            budget -= 1;
            core::hint::spin_loop();
        }
    }

    /// The post-NAK recovery (i915 `clear_err`): wait for the
    /// bus to idle *before* clearing the NAK — clearing while
    /// the bus is still active leaves it active and poisons
    /// the next transfer — then toggle `SW_CLR_INT` to reset
    /// the controller, and park the bus. If the idle wait
    /// itself times out, that timeout replaces the NAK as the
    /// reported error, exactly as in the reference driver.
    fn nak_recovery(&self) -> Result<(), GmbusError> {
        let idle = self.wait_idle();
        self.mmio.write32(GMBUS1, GMBUS1_SW_CLR_INT);
        self.mmio.write32(GMBUS1, 0);
        compiler_fence(Ordering::SeqCst);
        self.idle_bus();
        idle
    }

    /// One message's data phases (`gmbus_xfer_read`/`gmbus_xfer_write`):
    /// one per [`GMBUS_CHUNK_MAX`] bytes, each with the optional `GMBUS1`
    /// index field.
    fn message(&self, msg: &mut I2cMsg<'_>, gmbus1_index: u32) -> Result<(), GmbusError> {
        match msg {
            I2cMsg::Read { addr, buf } => {
                for chunk in buf.chunks_mut(GMBUS_CHUNK_MAX) {
                    let gmbus1 = self.program(*addr, chunk.len(), true, gmbus1_index);
                    self.read_data_phase(gmbus1, chunk)?;
                }
                Ok(())
            }
            I2cMsg::Write { addr, data } => {
                for chunk in data.chunks(GMBUS_CHUNK_MAX) {
                    let gmbus1 = self.program(*addr, chunk.len(), false, gmbus1_index);
                    self.write_data_phase(gmbus1, chunk)?;
                }
                Ok(())
            }
        }
    }

    /// `gmbus_index_xfer`: `pair[0]` is the 1- or 2-byte index write,
    /// `pair[1]` the message it indexes.
    fn index_message(&self, pair: &mut [I2cMsg<'_>]) -> Result<(), GmbusError> {
        let (index, rest) = pair.split_at_mut(1);
        let index = match &index[0] {
            I2cMsg::Write { data, .. } => *data,
            I2cMsg::Read { .. } => return Err(GmbusError::TooManyBytes),
        };
        let (gmbus5, gmbus1_index) = match index.len() {
            2 => (gmbus5_two_byte_index(index[0], index[1]), 0),
            _ => (0, GMBUS1_CYCLE_INDEX | gmbus1_index_byte(index[0])),
        };
        if gmbus5 != 0 {
            self.mmio.write32(GMBUS5, gmbus5);
            compiler_fence(Ordering::SeqCst);
        }
        let result = self.message(&mut rest[0], gmbus1_index);
        if gmbus5 != 0 {
            self.mmio.write32(GMBUS5, 0);
            compiler_fence(Ordering::SeqCst);
        }
        result
    }

    /// `do_gmbus_xfer`: run `msgs` as one combined transfer (see the
    /// module header): each message (or index pair) ends in the wait
    /// phase so the next one starts with a repeated START; one STOP
    /// follows the last. A NAK on the first message is retried once.
    /// Messages must be 1..=511 bytes and the pin a real pin; both are
    /// checked before any register access.
    pub fn xfer(&self, msgs: &mut [I2cMsg<'_>]) -> Result<(), GmbusError> {
        self.xfer_with_source(msgs, 0)
    }

    /// [`GmbusBus::xfer`] with `GMBUS0`'s data source (`do_gmbus_xfer`'s
    /// `gmbus0_source`).
    pub fn xfer_with_source(&self, msgs: &mut [I2cMsg<'_>], source: u32) -> Result<(), GmbusError> {
        if self.pin == PinPair::Disabled {
            return Err(GmbusError::InvalidPinPair);
        }
        for msg in msgs.iter() {
            Self::check_len(msg.len())?;
        }
        if msgs.is_empty() {
            return Ok(());
        }
        // Gen9 LP: GMBUS is a DC_off domain (`bxt_pwdoms_dc_off`,
        // `glk_pwdoms_dc_off`); exit DC5 before the bus select and hold it
        // off across the transfer. Inert on display 9 and every other
        // display.
        let _dc = crate::intel_gpu_gen9_dc_states::acquire(
            crate::intel_gpu_gen9_dc_states::Gen9DcUser::Gmbus,
        )
        .map_err(|_| GmbusError::Timeout)?;
        // `display->gmbus.mutex`: the in-kernel DDC users and the i2c-dev
        // adapters (`intel_gpu_gmbus_i2c`) share the one controller.
        // Polled transfer, no IRQ wait: holding the lock across it is safe.
        let _bus = GMBUS_MUTEX.lock();
        let mut retried = false;
        'retry: loop {
            self.select_bus(source);
            let mut i = 0;
            while i < msgs.len() {
                let (result, inc) = if is_index_xfer(msgs, i) {
                    (self.index_message(&mut msgs[i..i + 2]), 2)
                } else {
                    (self.message(&mut msgs[i], 0), 1)
                };
                match result.and_then(|()| self.wait_bits(GMBUS2_HW_WAIT_PHASE).map(|_| ())) {
                    Ok(()) => i += inc,
                    Err(GmbusError::SlaveNack) => {
                        let err = match self.nak_recovery() {
                            Ok(()) => GmbusError::SlaveNack,
                            Err(e) => e,
                        };
                        if err == GmbusError::SlaveNack && i == 0 && !retried {
                            retried = true;
                            continue 'retry;
                        }
                        return Err(err);
                    }
                    Err(e) => {
                        self.idle_bus();
                        return Err(e);
                    }
                }
            }
            self.mmio.write32(GMBUS1, GMBUS1_CYCLE_STOP | GMBUS1_SW_RDY);
            compiler_fence(Ordering::SeqCst);
            let idle = self.wait_idle();
            self.idle_bus();
            return idle;
        }
    }

    /// The read data phase for an already-selected bus: issue
    /// `gmbus1`, then drain `GMBUS3` per `HW_RDY`, little-endian
    /// (first-received byte in bits `[7:0]`).
    fn read_data_phase(&self, gmbus1: u32, out: &mut [u8]) -> Result<(), GmbusError> {
        self.mmio.write32(GMBUS1, gmbus1);
        compiler_fence(Ordering::SeqCst);
        let mut received = 0usize;
        while received < out.len() {
            self.wait_bits(GMBUS2_HW_RDY)?;
            let dword = self.mmio.read32(GMBUS3);
            for b in 0..4 {
                if received < out.len() {
                    out[received] = (dword >> (8 * b)) as u8;
                    received += 1;
                }
            }
        }
        Ok(())
    }

    /// The write data phase for an already-selected bus: the
    /// first `GMBUS3` dword is preloaded *before* the program
    /// (the controller needs data in hand to start the write);
    /// each subsequent dword is written, then awaited.
    fn write_data_phase(&self, gmbus1: u32, data: &[u8]) -> Result<(), GmbusError> {
        let mut sent = 0usize;
        let mut dword = 0u32;
        for b in 0..4 {
            if sent < data.len() {
                dword |= (data[sent] as u32) << (8 * b);
                sent += 1;
            }
        }
        self.mmio.write32(GMBUS3, dword);
        compiler_fence(Ordering::SeqCst);
        self.mmio.write32(GMBUS1, gmbus1);
        compiler_fence(Ordering::SeqCst);
        while sent < data.len() {
            let mut dword = 0u32;
            for b in 0..4 {
                if sent < data.len() {
                    dword |= (data[sent] as u32) << (8 * b);
                    sent += 1;
                }
            }
            self.mmio.write32(GMBUS3, dword);
            compiler_fence(Ordering::SeqCst);
            self.wait_bits(GMBUS2_HW_RDY)?;
        }
        Ok(())
    }

    /// Read `out.len()` bytes from `slave`, starting at the
    /// slave's current internal pointer.
    pub fn read(&self, slave: u8, out: &mut [u8]) -> Result<(), GmbusError> {
        self.xfer(&mut [I2cMsg::Read {
            addr: slave,
            buf: out,
        }])
    }

    /// Read `out.len()` bytes from `slave` at byte `index`: the
    /// offset write and the read as one index transfer (the
    /// controller emits `index` as the write segment, then
    /// repeated-STARTs into the read). This is the EDID
    /// block-offset and SCDC register-address mechanism
    /// (`drm_scdc_readb`).
    pub fn read_indexed(&self, slave: u8, index: u8, out: &mut [u8]) -> Result<(), GmbusError> {
        self.xfer(&mut [
            I2cMsg::Write {
                addr: slave,
                data: &[index],
            },
            I2cMsg::Read {
                addr: slave,
                buf: out,
            },
        ])
    }

    /// Read `out.len()` bytes from `slave` at the 2-byte index
    /// `index` (first-emitted byte first), via `GMBUS5`, which is
    /// cleared right after the data phase whatever its outcome.
    pub fn read_indexed2(
        &self,
        slave: u8,
        index: [u8; 2],
        out: &mut [u8],
    ) -> Result<(), GmbusError> {
        self.xfer(&mut [
            I2cMsg::Write {
                addr: slave,
                data: &index,
            },
            I2cMsg::Read {
                addr: slave,
                buf: out,
            },
        ])
    }

    /// Write `data` to `slave`.
    pub fn write(&self, slave: u8, data: &[u8]) -> Result<(), GmbusError> {
        self.xfer(&mut [I2cMsg::Write { addr: slave, data }])
    }

    /// `intel_gmbus_output_aksv`: an index write of `DRM_HDCP_DDC_AKSV`
    /// (0x10) to the HDCP slave 0x3A whose five data bytes the controller
    /// takes from the hardware Aksv ([`GMBUS0_AKSV_SELECT`]); software
    /// never sees them.
    pub fn output_aksv(&self) -> Result<(), GmbusError> {
        self.xfer_with_source(
            &mut [
                I2cMsg::Write {
                    addr: 0x3A,
                    data: &[0x10],
                },
                I2cMsg::Write {
                    addr: 0x3A,
                    data: &[0; 5],
                },
            ],
            GMBUS0_AKSV_SELECT,
        )
    }

    /// Write `data` to `slave` at byte `index` (an index transfer
    /// whose second message is a write).
    pub fn write_indexed(&self, slave: u8, index: u8, data: &[u8]) -> Result<(), GmbusError> {
        self.xfer(&mut [
            I2cMsg::Write {
                addr: slave,
                data: &[index],
            },
            I2cMsg::Write { addr: slave, data },
        ])
    }

    /// Read one 128-byte E-EDID base block from this bus's pin
    /// pair with the codec's own [`build_edid_read`] program shape
    /// (a plain `CYCLE_WAIT` read at the slave's current pointer).
    pub fn read_edid(&self, out: &mut [u8; 128]) -> Result<(), GmbusError> {
        build_edid_read(self.pin, 128)?;
        self.read(DDC_SLAVE_EDID, out)
    }

    /// `drm_do_probe_ddc_edid` for EDID `block`: the E-DDC segment
    /// pointer (`block >> 1`, only when non-zero), the offset
    /// (`block * 128` truncated to a byte) and the 128-byte read as one
    /// combined transfer, so the segment write reaches the read across
    /// repeated STARTs. Retried up to five times; a NAK (no such
    /// adapter/slave) ends the retries at once.
    pub fn read_edid_block(&self, block: u8, out: &mut [u8; 128]) -> Result<(), GmbusError> {
        let segment = [block >> 1];
        let start = [block.wrapping_mul(128)];
        let mut retries = 5;
        loop {
            let result = if segment[0] != 0 {
                self.xfer(&mut [
                    I2cMsg::Write {
                        addr: DDC_SLAVE_SEGMENT,
                        data: &segment,
                    },
                    I2cMsg::Write {
                        addr: DDC_SLAVE_EDID,
                        data: &start,
                    },
                    I2cMsg::Read {
                        addr: DDC_SLAVE_EDID,
                        buf: &mut out[..],
                    },
                ])
            } else {
                self.xfer(&mut [
                    I2cMsg::Write {
                        addr: DDC_SLAVE_EDID,
                        data: &start,
                    },
                    I2cMsg::Read {
                        addr: DDC_SLAVE_EDID,
                        buf: &mut out[..],
                    },
                ])
            };
            match result {
                Ok(()) => return Ok(()),
                Err(GmbusError::SlaveNack) => return Err(GmbusError::SlaveNack),
                Err(e) => {
                    retries -= 1;
                    if retries == 0 {
                        return Err(e);
                    }
                }
            }
        }
    }
}

/// Read `out.len()` bytes from DDC `slave` at byte `index`
/// over the pin pair `pin` — the free-function transfer shape
/// session code composes with. `index` up to `0xFF` rides a
/// [`GMBUS1_CYCLE_INDEX`] program; a wider index goes through
/// `GMBUS5` as a 2-byte index.
pub fn gmbus_read<M: MmioWindow + ?Sized>(
    mmio: &M,
    pin: PinPair,
    slave: u8,
    index: u16,
    out: &mut [u8],
) -> Result<(), GmbusError> {
    let bus = GmbusBus::new(mmio, pin);
    if index > 0xFF {
        bus.read_indexed2(slave, [(index >> 8) as u8, index as u8], out)
    } else {
        bus.read_indexed(slave, index as u8, out)
    }
}

/// Write `data` to DDC `slave` over the pin pair `pin` (an
/// SCDC register write is `[register, value]`; the E-DDC
/// segment pointer is one byte).
pub fn gmbus_write<M: MmioWindow + ?Sized>(
    mmio: &M,
    pin: PinPair,
    slave: u8,
    data: &[u8],
) -> Result<(), GmbusError> {
    GmbusBus::new(mmio, pin).write(slave, data)
}

/// Largest EDID the DDC readers keep: the base block plus three
/// extensions.
pub const EDID_MAX_BYTES: usize = 512;

/// Read a sink's EDID over DDC the way `drm_edid.c` does: the base
/// block, then each extension block `edid[126]` announces (bounded by
/// [`EDID_MAX_BYTES`]), every block through
/// [`GmbusBus::read_edid_block`] (E-DDC segments for blocks 2 and 3).
/// Returns the valid byte count.
pub fn read_edid_eddc<M: MmioWindow + ?Sized>(
    mmio: &M,
    pin: PinPair,
    out: &mut [u8; EDID_MAX_BYTES],
) -> Result<usize, GmbusError> {
    let bus = GmbusBus::new(mmio, pin);
    let mut block = [0u8; 128];
    bus.read_edid_block(0, &mut block)?;
    out[..128].copy_from_slice(&block);
    let blocks = 1 + (out[126] as usize).min(EDID_MAX_BYTES / 128 - 1);
    for index in 1..blocks {
        bus.read_edid_block(index as u8, &mut block)?;
        out[index * 128..(index + 1) * 128].copy_from_slice(&block);
    }
    Ok(blocks * 128)
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    extern crate alloc;

    use super::*;
    use alloc::vec::Vec;
    use core::cell::RefCell;
    use narf_kernel_test::{kernel_test_in, TestResult};

    // ── Codec smokes ─────────────────────────────────────────

    fn smoke_pin_pair_round_trip() -> TestResult {
        // intel_gmbus.h b90c984d: GMBUS_PIN_DISABLED, GMBUS_PIN_1_BXT..
        // GMBUS_PIN_5_MTP, GMBUS_PIN_9_TC1_ICP..GMBUS_PIN_14_TC6_TGP. The
        // former 0..=7 range encoded DDI A..F as 2..7, which is wrong.
        for v in [0u32, 1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14] {
            let pp = PinPair::try_from(v).expect("GMBUS_PIN_* value");
            if pp.encode() != v {
                return TestResult::Fail("pin pair encode round-trip");
            }
        }
        for v in [7u32, 8, 15, 0x202] {
            if PinPair::try_from(v) != Err(GmbusError::InvalidPinPair) {
                return TestResult::Fail("non-GMBUS_PIN values must not decode");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_gmbus", smoke_pin_pair_round_trip);

    fn smoke_edid_read_program_layout() -> TestResult {
        let p = match build_edid_read(PinPair::Pin2Bxt, 128) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("clean inputs rejected"),
        };
        // reg0 = pin | GMBUS_RATE_100KHZ (intel_gmbus.c gmbus setup).
        if p.gmbus0 != GMBUS0_RATE_100KHZ | 2 {
            return TestResult::Fail("GMBUS0 must be GMBUS_RATE_100KHZ | pin");
        }
        if p.gmbus1 & GMBUS1_DIR_READ == 0 {
            return TestResult::Fail("read direction not set");
        }
        if p.gmbus1 & GMBUS1_SW_RDY == 0 {
            return TestResult::Fail("SW_RDY not set");
        }
        // The data program is a CYCLE_WAIT chunk in the
        // reference protocol's shape: no SW_CLR_INT (that is
        // the post-NAK recovery toggle), no ENT, and no STOP
        // cycle folded in (STOP is a trailing program).
        if p.gmbus1 & (0b111 << 25) != GMBUS1_CYCLE_WAIT {
            return TestResult::Fail("data program must select CYCLE_WAIT");
        }
        if p.gmbus1 & GMBUS1_SW_CLR_INT != 0 {
            return TestResult::Fail("SW_CLR_INT must not ride the data program");
        }
        if p.gmbus1 & GMBUS1_ENT != 0 {
            return TestResult::Fail("ENT must not ride the data program");
        }
        if (p.gmbus1 >> 16) & 0x1FF != 128 {
            return TestResult::Fail("byte count not encoded");
        }
        if (p.gmbus1 >> 1) & 0x7F != DDC_SLAVE_EDID as u32 {
            return TestResult::Fail("slave address not encoded");
        }
        if p.fifo_reads() != 32 {
            return TestResult::Fail("fifo_reads should round 128 → 32");
        }
        // The whole program, pinned against the value composed
        // by hand from intel_gmbus_regs.h field encodings:
        // SW_RDY | CYCLE_WAIT | 128<<16 | 0x50<<1 | READ.
        if p.gmbus1 != 0x4280_00A1 {
            return TestResult::Fail("program differs from the pinned reference shape");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gmbus",
        smoke_edid_read_program_layout
    );

    fn smoke_edid_read_rejects_disabled_pin_pair() -> TestResult {
        match build_edid_read(PinPair::Disabled, 128) {
            Err(GmbusError::InvalidPinPair) => TestResult::Pass,
            _ => TestResult::Fail("disabled pin pair must be rejected"),
        }
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gmbus",
        smoke_edid_read_rejects_disabled_pin_pair
    );

    fn smoke_edid_read_rejects_oversize() -> TestResult {
        match build_edid_read(PinPair::Pin2Bxt, 600) {
            Err(GmbusError::TooManyBytes) => TestResult::Pass,
            _ => TestResult::Fail("oversize byte count must be rejected"),
        }
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gmbus",
        smoke_edid_read_rejects_oversize
    );

    fn smoke_status_classify() -> TestResult {
        if GmbusStatus::classify(GMBUS2_SATOER) != GmbusStatus::SlaveNack {
            return TestResult::Fail("SATOER not classified");
        }
        if GmbusStatus::classify(GMBUS2_HW_RDY | GMBUS2_ACTIVE) != GmbusStatus::DataReady {
            return TestResult::Fail("HW_RDY not classified");
        }
        if GmbusStatus::classify(GMBUS2_ACTIVE) != GmbusStatus::Pending {
            return TestResult::Fail("ACTIVE alone is pending");
        }
        if GmbusStatus::classify(0) != GmbusStatus::Done {
            return TestResult::Fail("idle bus is done");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_gmbus", smoke_status_classify);

    // ── Register-map pins (the #1018 corrections) ────────────

    fn smoke_gmbus_base_points_at_prm_block() -> TestResult {
        // TGL PRM Vol. 12: the GMBUS block starts at 0xC5100;
        // GMBUS5 is at +0x20, not +0x14.
        if GMBUS_BASE != 0x000C_5100 {
            return TestResult::Fail("GMBUS_BASE must be 0xC5100 (PRM Vol. 12)");
        }
        if GMBUS0 != GMBUS_BASE
            || GMBUS1 != GMBUS_BASE + 0x04
            || GMBUS2 != GMBUS_BASE + 0x08
            || GMBUS3 != GMBUS_BASE + 0x0C
            || GMBUS4 != GMBUS_BASE + 0x10
            || GMBUS5 != GMBUS_BASE + 0x20
        {
            return TestResult::Fail("register offsets differ from the PRM block layout");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gmbus",
        smoke_gmbus_base_points_at_prm_block
    );

    fn smoke_gmbus_bit_map_matches_reference() -> TestResult {
        // Every value below is transcribed from
        // intel_gmbus_regs.h (the i915 register header), not
        // read back from the transport that consumes them.
        if GMBUS2_INUSE != 1 << 15 {
            return TestResult::Fail("INUSE is GMBUS2[15]");
        }
        if GMBUS2_HW_WAIT_PHASE != 1 << 14 {
            return TestResult::Fail("HW_WAIT_PHASE is GMBUS2[14] (not a HW_DONE bit)");
        }
        if GMBUS2_STALL_TIMEOUT != 1 << 13 || GMBUS2_INT != 1 << 12 {
            return TestResult::Fail("STALL_TIMEOUT / INT are GMBUS2[13] / [12]");
        }
        if GMBUS2_HW_RDY != 1 << 11 || GMBUS2_SATOER != 1 << 10 || GMBUS2_ACTIVE != 1 << 9 {
            return TestResult::Fail("HW_RDY / SATOER / ACTIVE are GMBUS2[11] / [10] / [9]");
        }
        if GMBUS0_HOLD_EXT != 1 << 7 || GMBUS0_BYTE_CNT_OVERRIDE != 1 << 6 {
            return TestResult::Fail("HOLD_EXT is GMBUS0[7]; bit 6 is BYTE_CNT_OVERRIDE");
        }
        if GMBUS1_CYCLE_WAIT != 1 << 25
            || GMBUS1_CYCLE_INDEX != 2 << 25
            || GMBUS1_CYCLE_STOP != 4 << 25
            || GMBUS1_STO != GMBUS1_CYCLE_STOP
        {
            return TestResult::Fail("cycle-select field [27:25]: WAIT=1, INDEX=2, STOP=4");
        }
        if GMBUS5_2BYTE_INDEX_EN != 1 << 31 || gmbus5_two_byte_index(0x01, 0x80) != 0x8000_0180 {
            return TestResult::Fail("GMBUS5 2-byte index packing wrong");
        }
        if gmbus1_index_byte(0x80) != 0x8000 {
            return TestResult::Fail("GMBUS1 index byte sits at [15:8]");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gmbus",
        smoke_gmbus_bit_map_matches_reference
    );

    fn smoke_xe3_gpio_mask_workaround_images() -> TestResult {
        for identity in [(30, 0), (30, 2), (35, 0)] {
            if !wa_16025573575(identity.0, identity.1) {
                return TestResult::Fail("Xe3 display identity lost Wa_16025573575");
            }
        }
        for identity in [(20, 0), (30, 1), (35, 1), (14, 0)] {
            if wa_16025573575(identity.0, identity.1) {
                return TestResult::Fail("non-source identity inherited Wa_16025573575");
            }
        }
        if GPIO_XE3_MASK_BITS != 0x505 || GPIO_PULLUP_DISABLE_BITS != 0x2020 {
            return TestResult::Fail("GPIO mask/pull-up fields diverge from Linux");
        }
        let current = 0xffff_ffff;
        let reserved = gpio_reserved(current, true);
        if reserved != 0x2525
            || gpio_reserved(current, false) != 0x2020
            || gpio_xe3_mask_image(0x2020, true) != 0x2525
            || gpio_xe3_mask_image(0x2525, false) != 0x2020
        {
            return TestResult::Fail("Xe3 GPIO mask pre/preserve/post image diverges");
        }
        if gpio_clock_image(reserved, true) != reserved
            || gpio_clock_image(reserved, false)
                != reserved | GPIO_CLOCK_DIR_OUT | GPIO_CLOCK_VAL_MASK
            || gpio_data_image(reserved, true) != reserved
            || gpio_data_image(reserved, false) != reserved | GPIO_DATA_DIR_OUT | GPIO_DATA_VAL_MASK
        {
            return TestResult::Fail("Xe3 GPIO line image failed to preserve all mask bits");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gmbus",
        smoke_xe3_gpio_mask_workaround_images
    );

    // ── Simulated GMBUS controller + DDC slaves ──────────────
    //
    // The fake models the *hardware side* of the PRM
    // conversation: it latches a transfer on a SW_RDY program,
    // ACKs or SATOERs the address phase by slave presence,
    // serves / sinks the data phase per the latched byte
    // count, enters the wait phase when the count is met,
    // and releases the bus (ACTIVE clear) only on the STOP
    // cycle. A SATOER latch keeps ACTIVE up for a few polls
    // (the aborted transfer quiescing) and then drops it,
    // staying latched until the SW_CLR_INT recovery toggle.

    /// SCDC slave address (HDMI SCDC, via `drm_scdc_helper`).
    const SCDC_ADDR: u8 = 0x54;

    #[derive(Copy, Clone, PartialEq, Eq, Debug)]
    enum Phase {
        Idle,
        Data,
        Wait,
        Nak,
        Wedged,
        Stalled,
    }

    #[derive(Debug)]
    struct FakeState {
        gmbus0: u32,
        gmbus5: u32,
        phase: Phase,
        nak_active_polls: u32,
        serve: Vec<u8>,
        serve_pos: usize,
        sink: Vec<u8>,
        sink_addr: u8,
        sink_expected: usize,
        edid: [u8; 512],
        edid_present: bool,
        segment: usize,
        scdc: [u8; 256],
        scdc_present: bool,
        answer_pin: Option<u32>,
        wedge: bool,
        stall: bool,
        writes: Vec<(u64, u32)>,
        gmbus3_reads: usize,
        /// The running program selected `CYCLE_WAIT`: its completion
        /// enters the wait phase. Without it the controller releases the
        /// bus and `HW_WAIT_PHASE` never rises.
        wait_cycle: bool,
    }

    impl FakeState {
        fn new() -> Self {
            Self {
                gmbus0: 0,
                gmbus5: 0,
                phase: Phase::Idle,
                nak_active_polls: 0,
                serve: Vec::new(),
                serve_pos: 0,
                sink: Vec::new(),
                sink_addr: 0,
                sink_expected: 0,
                edid: test_edid_image(),
                edid_present: true,
                segment: 0,
                scdc: [0u8; 256],
                scdc_present: true,
                answer_pin: None,
                wedge: false,
                stall: false,
                writes: Vec::new(),
                gmbus3_reads: 0,
                wait_cycle: false,
            }
        }

        fn status(&mut self) -> u32 {
            match self.phase {
                Phase::Idle => 0,
                Phase::Data => GMBUS2_ACTIVE | GMBUS2_HW_RDY,
                // HW_RDY reads as still latched in the wait
                // phase: it pulses when the controller consumes
                // the final GMBUS3 dword, and the transport's
                // post-write wait on it (the reference driver's
                // per-chunk wait) must observe it before the
                // wait-phase wait begins.
                Phase::Wait => GMBUS2_ACTIVE | GMBUS2_HW_WAIT_PHASE | GMBUS2_HW_RDY,
                Phase::Nak => {
                    // The aborted transfer quiesces over a few
                    // polls; SATOER itself stays latched until
                    // the SW_CLR_INT toggle.
                    if self.nak_active_polls > 0 {
                        self.nak_active_polls -= 1;
                        GMBUS2_ACTIVE | GMBUS2_SATOER
                    } else {
                        GMBUS2_SATOER
                    }
                }
                Phase::Wedged => GMBUS2_ACTIVE,
                Phase::Stalled => GMBUS2_ACTIVE | GMBUS2_STALL_TIMEOUT,
            }
        }

        fn complete_write(&mut self) {
            match self.sink_addr {
                DDC_SLAVE_SEGMENT => {
                    if !self.sink.is_empty() {
                        self.segment = self.sink[0] as usize;
                    }
                }
                SCDC_ADDR => {
                    // Only the programmed byte count reaches the slave;
                    // the rest of the last GMBUS3 dword is padding.
                    let n = self.sink_expected.min(self.sink.len());
                    if n >= 2 {
                        let base = self.sink[0] as usize;
                        for (i, v) in self.sink[1..n].iter().enumerate() {
                            self.scdc[(base + i) & 0xFF] = *v;
                        }
                    }
                }
                _ => {}
            }
            self.sink.clear();
            self.sink_expected = 0;
            self.phase = self.after_data();
        }

        fn after_data(&self) -> Phase {
            if self.wait_cycle {
                Phase::Wait
            } else {
                Phase::Idle
            }
        }

        fn on_gmbus1(&mut self, val: u32) {
            if val & GMBUS1_SW_CLR_INT != 0 && val & GMBUS1_SW_RDY == 0 {
                // Recovery toggle: clears a latched SATOER.
                if self.phase == Phase::Nak {
                    self.phase = Phase::Idle;
                }
                return;
            }
            if val & GMBUS1_SW_RDY == 0 {
                return;
            }
            let count = ((val >> 16) & 0x1FF) as usize;
            if val & GMBUS1_CYCLE_STOP != 0 && count == 0 {
                if self.phase == Phase::Wait {
                    self.phase = Phase::Idle;
                }
                // E-DDC: the segment pointer only reaches the read that
                // follows it within one transfer; a STOP resets it.
                self.segment = 0;
                return;
            }
            let indexed = val & GMBUS1_CYCLE_INDEX != 0;
            self.wait_cycle = val & GMBUS1_CYCLE_WAIT != 0;
            // A data program.
            let addr = ((val >> 1) & 0x7F) as u8;
            let read = val & GMBUS1_DIR_READ != 0;
            let wired = self.answer_pin.is_none_or(|pin| self.gmbus0 & 0x3F == pin);
            let present = wired
                && match addr {
                    DDC_SLAVE_EDID => self.edid_present,
                    DDC_SLAVE_SEGMENT => true,
                    SCDC_ADDR => self.scdc_present,
                    _ => false,
                };
            if !present {
                self.sink.clear();
                self.phase = Phase::Nak;
                self.nak_active_polls = 3;
                return;
            }
            if self.wedge {
                self.sink.clear();
                self.phase = Phase::Wedged;
                return;
            }
            if self.stall {
                self.sink.clear();
                self.phase = Phase::Stalled;
                return;
            }
            if read {
                self.sink.clear();
                let index_byte = ((val >> 8) & 0xFF) as usize;
                let start = match addr {
                    DDC_SLAVE_EDID => {
                        if self.gmbus5 & GMBUS5_2BYTE_INDEX_EN != 0 {
                            (((self.gmbus5 >> 8) & 0xFF) as usize) * 256
                                + (self.gmbus5 & 0xFF) as usize
                        } else if indexed {
                            self.segment * 256 + index_byte
                        } else {
                            self.segment * 256
                        }
                    }
                    _ => {
                        if indexed {
                            index_byte
                        } else {
                            0
                        }
                    }
                };
                let mut serve = Vec::new();
                for i in 0..count {
                    serve.push(match addr {
                        DDC_SLAVE_EDID => self.edid[(start + i) % 512],
                        _ => self.scdc[(start + i) & 0xFF],
                    });
                }
                self.serve = serve;
                self.serve_pos = 0;
                self.phase = Phase::Data;
            } else {
                self.sink_addr = addr;
                self.sink_expected = count;
                if self.sink.len() >= count {
                    self.complete_write();
                } else {
                    self.phase = Phase::Data;
                }
            }
        }

        fn on_gmbus3_write(&mut self, val: u32) {
            for b in 0..4 {
                self.sink.push((val >> (8 * b)) as u8);
            }
            if self.phase == Phase::Data
                && self.sink_expected > 0
                && self.sink.len() >= self.sink_expected
            {
                self.complete_write();
            }
        }

        fn on_gmbus3_read(&mut self) -> u32 {
            self.gmbus3_reads += 1;
            let mut dword = 0u32;
            for b in 0..4 {
                if self.serve_pos + b < self.serve.len() {
                    dword |= (self.serve[self.serve_pos + b] as u32) << (8 * b);
                }
            }
            self.serve_pos += 4;
            if self.serve_pos >= self.serve.len() && self.phase == Phase::Data {
                self.phase = self.after_data();
            }
            dword
        }

        fn read(&mut self, off: u64) -> u32 {
            match off {
                GMBUS0 => self.gmbus0,
                GMBUS2 => self.status(),
                GMBUS3 => self.on_gmbus3_read(),
                GMBUS5 => self.gmbus5,
                _ => 0,
            }
        }

        fn write(&mut self, off: u64, val: u32) {
            self.writes.push((off, val));
            match off {
                GMBUS0 => {
                    self.gmbus0 = val;
                    if val == 0 {
                        // Parking the bus abandons any latched
                        // transfer (but not a latched SATOER —
                        // that needs the recovery toggle).
                        if self.phase != Phase::Nak {
                            self.phase = Phase::Idle;
                        }
                        self.sink.clear();
                        self.sink_expected = 0;
                    }
                }
                GMBUS1 => self.on_gmbus1(val),
                GMBUS3 => self.on_gmbus3_write(val),
                GMBUS5 => self.gmbus5 = val,
                _ => {}
            }
        }
    }

    /// The fake controller + slaves behind the shared
    /// `MmioWindow` interface.
    #[derive(Debug)]
    pub struct FakeGmbus {
        state: RefCell<FakeState>,
    }

    impl Default for FakeGmbus {
        fn default() -> Self {
            Self::new()
        }
    }

    impl FakeGmbus {
        /// The default device image: EDID and SCDC slaves present.
        pub fn new() -> Self {
            Self {
                state: RefCell::new(FakeState::new()),
            }
        }
        /// A bus whose EDID slave serves `edid` (zero-padded to 512).
        pub fn with_edid(edid: &[u8]) -> Self {
            let fake = Self::new();
            {
                let mut st = fake.state.borrow_mut();
                st.edid = [0u8; 512];
                let n = edid.len().min(512);
                st.edid[..n].copy_from_slice(&edid[..n]);
            }
            fake
        }
        /// A bus with no slave behind any pin (every address NAKs).
        pub fn absent() -> Self {
            let fake = Self::new();
            fake.set_edid_present(false);
            fake.set_scdc_present(false);
            fake
        }
        /// Only answer on this GMBUS0 pin number (the bits below
        /// `GMBUS_BYTE_CNT_OVERRIDE`); any other pin NAKs.
        pub fn set_pin(&self, pin: u32) {
            self.state.borrow_mut().answer_pin = Some(pin);
        }
        /// Whether the SCDC slave (0x54) answers.
        pub fn set_scdc_present(&self, present: bool) {
            self.state.borrow_mut().scdc_present = present;
        }
        /// Preload one SCDC register.
        pub fn set_scdc(&self, reg: u8, value: u8) {
            self.state.borrow_mut().scdc[reg as usize] = value;
        }
        /// Every recorded GMBUS register write.
        pub fn writes(&self) -> Vec<(u64, u32)> {
            self.state.borrow().writes.clone()
        }
        /// Recorded writes to one GMBUS register.
        pub fn writes_to(&self, off: u64) -> Vec<u32> {
            self.state
                .borrow()
                .writes
                .iter()
                .filter(|(o, _)| *o == off)
                .map(|(_, v)| *v)
                .collect()
        }
        fn gmbus3_reads(&self) -> usize {
            self.state.borrow().gmbus3_reads
        }
        /// One SCDC register's current value.
        pub fn scdc_at(&self, reg: u8) -> u8 {
            self.state.borrow().scdc[reg as usize]
        }
        /// Whether the EDID slave (0x50) answers.
        pub fn set_edid_present(&self, present: bool) {
            self.state.borrow_mut().edid_present = present;
        }
        fn set_wedge(&self, wedge: bool) {
            self.state.borrow_mut().wedge = wedge;
        }
        fn set_stall(&self, stall: bool) {
            self.state.borrow_mut().stall = stall;
        }
    }

    impl MmioWindow for FakeGmbus {
        fn read32(&self, off: u64) -> u32 {
            self.state.borrow_mut().read(off)
        }
        fn write32(&self, off: u64, val: u32) {
            self.state.borrow_mut().write(off, val)
        }
    }

    /// Set a 128-byte block's checksum byte (E-EDID rule: the
    /// block's bytes sum to 0 mod 256).
    fn fix_checksum(block: &mut [u8]) {
        let sum: u32 = block[..127].iter().map(|&b| b as u32).sum();
        block[127] = 0u8.wrapping_sub((sum % 256) as u8);
    }

    /// A spec-shaped 512-byte EDID device image: a valid
    /// E-EDID 1.4 base block (manufacturer "NAR", one CTA-861
    /// extension declared), the extension, and two raw blocks
    /// of distinct pattern bytes. Field layout per VESA
    /// E-EDID 1.4 §3.
    fn test_edid_image() -> [u8; 512] {
        let mut img = [0u8; 512];
        img[0..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
        // Manufacturer ID, packed (letter << shift) per §3.4:
        // 'N'=14 << 10 | 'A'=1 << 5 | 'R'=18, big-endian.
        img[8] = 0x38;
        img[9] = 0x32;
        img[10] = 0x34;
        img[11] = 0x12; // product code 0x1234, little-endian
        img[12] = 0x01; // serial, little-endian LSB
        img[16] = 42; // manufacture week
        img[17] = 36; // year = 1990 + 36
        img[18] = 1;
        img[19] = 4; // EDID structure 1.4
        img[20] = 0x80; // digital input
        img[21] = 52;
        img[22] = 30; // 52 cm × 30 cm
        img[23] = 0x78; // gamma 2.20
        img[24] = 0x0A; // feature support
        for (off, byte) in img[25..126].iter_mut().enumerate() {
            *byte = ((25 + off) as u8) ^ 0xA5;
        }
        img[126] = 1; // one extension follows
        fix_checksum(&mut img[0..128]);
        // CTA-861 extension block.
        img[128] = 0x02; // CTA extension tag
        img[129] = 0x03; // revision 3
        img[130] = 0x04; // first DTD offset (no DTDs)
        img[131] = 0x00; // underscan / audio flags
        for (off, byte) in img[132..255].iter_mut().enumerate() {
            *byte = ((132 + off) as u8) ^ 0x3C;
        }
        fix_checksum(&mut img[128..256]);
        // Blocks 2–3: raw device space with distinct bytes.
        for (off, byte) in img[256..512].iter_mut().enumerate() {
            *byte = ((256 + off) as u8) ^ 0x5A;
        }
        img
    }

    // ── Transport smokes ─────────────────────────────────────

    fn smoke_transport_edid_base_block_read() -> TestResult {
        let fake = FakeGmbus::new();
        let bus = GmbusBus::new(&fake, PinPair::Pin2Bxt);
        let mut out = [0u8; 128];
        if bus.read_edid(&mut out).is_err() {
            return TestResult::Fail("base EDID read must succeed against the fake sink");
        }
        let image = test_edid_image();
        if out != image[0..128] {
            return TestResult::Fail("base block bytes must arrive unmolested");
        }
        // E-EDID checksum rule, checked independently of the
        // transport: the block sums to 0 mod 256.
        if out.iter().map(|&b| b as u32).sum::<u32>() % 256 != 0 {
            return TestResult::Fail("base block fails the E-EDID checksum rule");
        }
        if fake.gmbus3_reads() != 32 {
            return TestResult::Fail("128 bytes must drain as exactly 32 GMBUS3 reads");
        }
        // The complete register conversation, pinned:
        // select (100 kHz | GMBUS_PIN_2_BXT) → program → STOP cycle →
        // park. (The select used to be pinned as 3, DDI B's number before
        // the GMBUS_PIN_* correction.)
        let expected: [(u64, u32); 4] = [
            (GMBUS0, 2),
            (GMBUS1, 0x4280_00A1),
            (GMBUS1, 0x4800_0000),
            (GMBUS0, 0),
        ];
        if fake.writes() != expected {
            return TestResult::Fail("EDID read conversation differs from the pinned sequence");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gmbus",
        smoke_transport_edid_base_block_read
    );

    fn smoke_transport_segment_and_index_reads() -> TestResult {
        // E-DDC (drm_do_probe_ddc_edid): the segment pointer, the offset
        // and the read are ONE i2c_transfer, so do_gmbus_xfer chains them
        // with wait phases (repeated STARTs) and a single trailing STOP.
        // The fake resets the segment pointer on STOP, so a transport
        // that stops after the segment write lands on segment 0.
        let fake = FakeGmbus::new();
        let image = test_edid_image();
        if gmbus_write(&fake, PinPair::Pin2Bxt, DDC_SLAVE_SEGMENT, &[1]).is_err() {
            return TestResult::Fail("segment pointer write must succeed");
        }
        let mut stale = [0u8; 128];
        if gmbus_read(&fake, PinPair::Pin2Bxt, DDC_SLAVE_EDID, 0, &mut stale).is_err()
            || stale != image[0..128]
        {
            return TestResult::Fail("a STOP between segment and read must reset the segment");
        }
        let fake = FakeGmbus::new();
        let bus = GmbusBus::new(&fake, PinPair::Pin2Bxt);
        let mut block2 = [0u8; 128];
        if bus.read_edid_block(2, &mut block2).is_err() || block2 != image[256..384] {
            return TestResult::Fail("block 2 must come from segment 1 + offset 0");
        }
        // The pinned conversation: select, segment write (preload, WAIT
        // program), offset+read as one INDEX|WAIT program, STOP, park.
        let expected: [(u64, u32); 6] = [
            (GMBUS0, 2),
            (GMBUS3, 0x0000_0001),
            (GMBUS1, 0x4201_0060),
            (GMBUS1, 0x4680_00A1),
            (GMBUS1, 0x4800_0000),
            (GMBUS0, 0),
        ];
        if fake.writes() != expected {
            return TestResult::Fail("E-DDC conversation differs from do_gmbus_xfer");
        }
        // Block 3: segment 1, offset 128 (block * 128 truncated to a byte).
        let mut block3 = [0u8; 128];
        if bus.read_edid_block(3, &mut block3).is_err() || block3 != image[384..512] {
            return TestResult::Fail("block 3 must come from segment 1 + offset 128");
        }
        if !fake.writes_to(GMBUS1).contains(&0x4680_80A1) {
            return TestResult::Fail("block 3 must index offset 128 in GMBUS1[15:8]");
        }
        // Blocks 0/1 send no segment write ("avoid sending the segment
        // addr to not upset non-compliant DDC monitors").
        let fake = FakeGmbus::new();
        let mut block1 = [0u8; 128];
        if GmbusBus::new(&fake, PinPair::Pin2Bxt)
            .read_edid_block(1, &mut block1)
            .is_err()
            || block1 != image[128..256]
            || fake
                .writes_to(GMBUS1)
                .iter()
                .any(|p| (p >> 1) & 0x7F == 0x30)
        {
            return TestResult::Fail("blocks 0/1 must not write the segment pointer");
        }
        // The whole EDID: base block announces one extension.
        let fake = FakeGmbus::new();
        let mut edid = [0u8; EDID_MAX_BYTES];
        match read_edid_eddc(&fake, PinPair::Pin2Bxt, &mut edid) {
            Ok(256) if edid[..256] == image[..256] => {}
            _ => return TestResult::Fail("read_edid_eddc must read base + announced extension"),
        }
        // 1-byte indices never touch GMBUS5.
        if !fake.writes_to(GMBUS5).is_empty() {
            return TestResult::Fail("1-byte indexed reads must not write GMBUS5");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gmbus",
        smoke_transport_segment_and_index_reads
    );

    fn smoke_transport_eddc_four_blocks_survive_stop_reset() -> TestResult {
        // A 4-block EDID image: the base announces three extensions; the
        // last two need the segment pointer across a repeated START.
        let mut image = test_edid_image();
        image[126] = 3;
        fix_checksum(&mut image[0..128]);
        let fake = FakeGmbus::with_edid(&image);
        let mut edid = [0u8; EDID_MAX_BYTES];
        match read_edid_eddc(&fake, PinPair::Pin2Bxt, &mut edid) {
            Ok(512) if edid == image => {}
            _ => return TestResult::Fail("all four EDID blocks must arrive verbatim"),
        }
        // Every segment-pointer program is followed by the EDID program
        // with no STOP in between.
        let programs = fake.writes_to(GMBUS1);
        let mut segment_writes = 0;
        for (i, p) in programs.iter().enumerate() {
            if (p >> 1) & 0x7F == u32::from(DDC_SLAVE_SEGMENT) {
                segment_writes += 1;
                match programs.get(i + 1) {
                    Some(next) if next & GMBUS1_CYCLE_STOP == 0 && (next >> 1) & 0x7F == 0x50 => {}
                    _ => return TestResult::Fail("segment write must chain into the read"),
                }
            }
        }
        if segment_writes != 2 {
            return TestResult::Fail("blocks 2 and 3 each write the segment pointer");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gmbus",
        smoke_transport_eddc_four_blocks_survive_stop_reset
    );

    fn smoke_transport_two_byte_index_uses_gmbus5() -> TestResult {
        let fake = FakeGmbus::new();
        let bus = GmbusBus::new(&fake, PinPair::Pin2Bxt);
        let image = test_edid_image();
        let mut out = [0u8; 64];
        if bus
            .read_indexed2(DDC_SLAVE_EDID, [0x01, 0x80], &mut out)
            .is_err()
        {
            return TestResult::Fail("2-byte indexed read must succeed");
        }
        if out != image[0x180..0x180 + 64] {
            return TestResult::Fail("2-byte index 0x0180 must address device byte 0x180");
        }
        // GMBUS5 carries EN + the index before the program;
        // the program itself is a plain CYCLE_WAIT (no
        // CYCLE_INDEX); gmbus_index_xfer clears GMBUS5 right
        // after the data phase, before the STOP.
        let expected: [(u64, u32); 6] = [
            (GMBUS0, 2),
            (GMBUS5, 0x8000_0180),
            (GMBUS1, 0x4240_00A1),
            (GMBUS5, 0),
            (GMBUS1, 0x4800_0000),
            (GMBUS0, 0),
        ];
        if fake.writes() != expected {
            return TestResult::Fail("2-byte index conversation differs from the pinned sequence");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gmbus",
        smoke_transport_two_byte_index_uses_gmbus5
    );

    fn smoke_transport_nak_refusal_and_recovery() -> TestResult {
        let fake = FakeGmbus::new();
        fake.set_edid_present(false);
        let bus = GmbusBus::new(&fake, PinPair::Pin2Bxt);
        let mut out = [0u8; 128];
        match bus.read_edid(&mut out) {
            Err(GmbusError::SlaveNack) => {}
            _ => return TestResult::Fail("an absent slave must refuse as SlaveNack"),
        }
        // The recovery conversation, pinned: program, then —
        // after the idle wait — the SW_CLR_INT toggle, then
        // park; do_gmbus_xfer retries a NAK on the first
        // message once from the bus select. No STOP cycle is
        // issued on the error path.
        let expected: [(u64, u32); 10] = [
            (GMBUS0, 2),
            (GMBUS1, 0x4280_00A1),
            (GMBUS1, GMBUS1_SW_CLR_INT),
            (GMBUS1, 0),
            (GMBUS0, 0),
            (GMBUS0, 2),
            (GMBUS1, 0x4280_00A1),
            (GMBUS1, GMBUS1_SW_CLR_INT),
            (GMBUS1, 0),
            (GMBUS0, 0),
        ];
        if fake.writes() != expected {
            return TestResult::Fail("NAK recovery conversation differs from the pinned sequence");
        }
        // The controller is usable again after recovery.
        fake.set_edid_present(true);
        if bus.read_edid(&mut out).is_err() {
            return TestResult::Fail("a read after NAK recovery must succeed");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gmbus",
        smoke_transport_nak_refusal_and_recovery
    );

    fn smoke_transport_bus_timeout() -> TestResult {
        let fake = FakeGmbus::new();
        fake.set_wedge(true);
        let bus = GmbusBus::new(&fake, PinPair::Pin2Bxt);
        let mut out = [0u8; 16];
        match bus.read(DDC_SLAVE_EDID, &mut out) {
            Err(GmbusError::Timeout) => {}
            _ => return TestResult::Fail("a wedged bus must refuse as Timeout"),
        }
        // Timeout exit path: the bus is parked, and no STOP
        // cycle was issued.
        let writes = fake.writes();
        if writes.last() != Some(&(GMBUS0, 0)) {
            return TestResult::Fail("timeout path must park the bus (GMBUS0 = 0)");
        }
        if writes.contains(&(GMBUS1, 0x4800_0000)) {
            return TestResult::Fail("timeout path must not issue a STOP cycle");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_gmbus", smoke_transport_bus_timeout);

    fn smoke_transport_stall_timeout() -> TestResult {
        let fake = FakeGmbus::new();
        fake.set_stall(true);
        let bus = GmbusBus::new(&fake, PinPair::Pin2Bxt);
        let mut out = [0u8; 16];
        match bus.read(DDC_SLAVE_EDID, &mut out) {
            Err(GmbusError::HardwareTimeout) => {}
            _ => return TestResult::Fail("a latched STALL_TIMEOUT must refuse as HardwareTimeout"),
        }
        if fake.writes().last() != Some(&(GMBUS0, 0)) {
            return TestResult::Fail("stall path must park the bus (GMBUS0 = 0)");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_gmbus", smoke_transport_stall_timeout);

    fn smoke_transport_scdc_write_then_read() -> TestResult {
        // An SCDC-shaped conversation (slave 0x54, register
        // 0x20 TMDS_CONFIG — the drm_scdc_helper map the HDMI
        // session consumes): write [0x20, 0x03], read back.
        let fake = FakeGmbus::new();
        if gmbus_write(&fake, PinPair::Pin2Bxt, SCDC_ADDR, &[0x20, 0x03]).is_err() {
            return TestResult::Fail("SCDC register write must succeed");
        }
        if fake.scdc_at(0x20) != 0x03 {
            return TestResult::Fail("SCDC register 0x20 must hold the written value");
        }
        // Preload order pinned: the GMBUS3 dword (LE-packed
        // [0x20, 0x03]) is written BEFORE the GMBUS1 program.
        let writes = fake.writes();
        let preload_at = writes.iter().position(|&w| w == (GMBUS3, 0x0000_0320));
        let program_at = writes.iter().position(|&w| w == (GMBUS1, 0x4202_00A8));
        match (preload_at, program_at) {
            (Some(p), Some(g)) if p < g => {}
            _ => return TestResult::Fail("write preload must precede the GMBUS1 program"),
        }
        let mut out = [0u8; 1];
        if gmbus_read(&fake, PinPair::Pin2Bxt, SCDC_ADDR, 0x20, &mut out).is_err() {
            return TestResult::Fail("SCDC register read must succeed");
        }
        if out != [0x03] {
            return TestResult::Fail("SCDC readback must return the written value");
        }
        if !fake.writes_to(GMBUS1).contains(&0x4601_20A9) {
            return TestResult::Fail("SCDC read must program CYCLE_INDEX | CYCLE_WAIT, index 0x20");
        }
        // Without CYCLE_WAIT the controller never enters the wait phase:
        // a hand-composed INDEX-only program stalls the completion wait.
        let fake = FakeGmbus::new();
        fake.write32(GMBUS0, 2);
        fake.write32(
            GMBUS1,
            GMBUS1_SW_RDY
                | GMBUS1_CYCLE_INDEX
                | gmbus1_index_byte(0x20)
                | gmbus1_byte_count(1)
                | gmbus1_slave_addr(SCDC_ADDR)
                | GMBUS1_DIR_READ,
        );
        let _ = fake.read32(GMBUS3);
        if fake.read32(GMBUS2) & GMBUS2_HW_WAIT_PHASE != 0 {
            return TestResult::Fail("an INDEX-only program has no wait phase");
        }
        // A multi-chunk write (6 bytes = a preloaded dword plus
        // a waited dword) lands its payload across consecutive
        // SCDC registers.
        if gmbus_write(
            &fake,
            PinPair::Pin2Bxt,
            SCDC_ADDR,
            &[0x20, 0x03, 0xAA, 0xBB, 0xCC, 0xDD],
        )
        .is_err()
        {
            return TestResult::Fail("multi-chunk SCDC write must succeed");
        }
        if fake.scdc_at(0x20) != 0x03
            || fake.scdc_at(0x21) != 0xAA
            || fake.scdc_at(0x22) != 0xBB
            || fake.scdc_at(0x23) != 0xCC
            || fake.scdc_at(0x24) != 0xDD
        {
            return TestResult::Fail("multi-chunk write payload must land byte-exact");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gmbus",
        smoke_transport_scdc_write_then_read
    );

    fn smoke_transport_pin_pair_selection() -> TestResult {
        // Corrected against Linux b90c984d intel_hdmi.c
        // intel_hdmi_default_ddc_pin (was DDI A..F = 2..7):
        // icl_encoder_to_ddc_pin on TGL/ADL-P/ADL-N (combo A/B =
        // GMBUS_PIN_1_BXT + port, TC = GMBUS_PIN_9_TC1_ICP + tc),
        // adls_encoder_to_ddc_pin on ADL-S (A = 1, TC1..4 = 9..12).
        use Gen12Platform::{AlderLakeN, AlderLakeP, AlderLakeS, RocketLake, TigerLake};
        let ddis = [
            Ddi::A,
            Ddi::B,
            Ddi::C,
            Ddi::D,
            Ddi::E,
            Ddi::F,
            Ddi::G,
            Ddi::H,
            Ddi::I,
        ];
        let rows: [(Gen12Platform, [Option<u32>; 9]); 5] = [
            (
                TigerLake,
                [
                    Some(1),
                    Some(2),
                    None,
                    Some(9),
                    Some(10),
                    Some(11),
                    Some(12),
                    Some(13),
                    Some(14),
                ],
            ),
            (
                AlderLakeP,
                [
                    Some(1),
                    Some(2),
                    None,
                    Some(9),
                    Some(10),
                    Some(11),
                    Some(12),
                    None,
                    None,
                ],
            ),
            (
                AlderLakeN,
                [
                    Some(1),
                    Some(2),
                    None,
                    Some(9),
                    Some(10),
                    Some(11),
                    Some(12),
                    None,
                    None,
                ],
            ),
            (
                AlderLakeS,
                [
                    Some(1),
                    None,
                    None,
                    Some(9),
                    Some(10),
                    Some(11),
                    Some(12),
                    None,
                    None,
                ],
            ),
            (
                RocketLake,
                [Some(1), Some(2), None, None, None, None, None, None, None],
            ),
        ];
        for (family, want) in rows {
            for (ddi, pin) in ddis.iter().zip(want) {
                let got = gen12_ddc_pin(family, *ddi);
                if got.map(PinPair::encode) != pin {
                    return TestResult::Fail("Gen12 DDI -> DDC pin differs from Linux");
                }
                // Every resolved pin exists in gmbus_pins_icp.
                if got.is_some_and(|p| !GmbusPinTable::Icp.is_valid(p)) {
                    return TestResult::Fail("Gen12 DDC pin must be valid in gmbus_pins_icp");
                }
            }
        }
        // The select write carries rate | pin: TC4 (12) at the
        // default rate is 0x0C; DDI B ("dpb", 2) at 400 kHz is 0x202.
        let fake = FakeGmbus::new();
        fake.set_pin(12);
        let bus = GmbusBus::new(&fake, PinPair::Pin12Tc4);
        let mut out = [0u8; 4];
        if bus.read(DDC_SLAVE_EDID, &mut out).is_err() {
            return TestResult::Fail("TC4 DDC read must succeed on pin 12");
        }
        if fake.writes().first() != Some(&(GMBUS0, 0x0C)) {
            return TestResult::Fail("select write must be rate | GMBUS_PIN_12_TC4_ICP");
        }
        let fake2 = FakeGmbus::new();
        fake2.set_pin(2);
        let bus2 = GmbusBus::with_rate(&fake2, PinPair::Pin2Bxt, GMBUS0_RATE_400KHZ);
        if bus2.read(DDC_SLAVE_EDID, &mut out).is_err() {
            return TestResult::Fail("DDI B DDC read must succeed on pin 2");
        }
        if fake2.writes().first() != Some(&(GMBUS0, 0x202)) {
            return TestResult::Fail("select write must be 400 kHz | GMBUS_PIN_2_BXT");
        }
        // The old encoding (DDI B = 3) drives "dpc": nothing answers.
        let fake3 = FakeGmbus::new();
        fake3.set_pin(2);
        if GmbusBus::new(&fake3, PinPair::Pin3Bxt).read(DDC_SLAVE_EDID, &mut out)
            != Err(GmbusError::SlaveNack)
        {
            return TestResult::Fail("a sink wired to dpb must not answer on dpc");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gmbus",
        smoke_transport_pin_pair_selection
    );

    fn smoke_gmbus_pin_tables_match_linux() -> TestResult {
        // intel_gmbus.c b90c984d gmbus_pins_icp/dg1/dg2/mtp/spt/cnp.
        let all = [0u32, 1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14];
        let tables: [(GmbusPinTable, &[(u32, &str)]); 6] = [
            (
                GmbusPinTable::Icp,
                &[
                    (1, "dpa"),
                    (2, "dpb"),
                    (3, "dpc"),
                    (9, "tc1"),
                    (10, "tc2"),
                    (11, "tc3"),
                    (12, "tc4"),
                    (13, "tc5"),
                    (14, "tc6"),
                ],
            ),
            (
                GmbusPinTable::Dg1,
                &[(1, "dpa"), (2, "dpb"), (3, "dpc"), (4, "dpd")],
            ),
            (
                GmbusPinTable::Dg2,
                &[(1, "dpa"), (2, "dpb"), (3, "dpc"), (4, "dpd"), (9, "tc1")],
            ),
            (
                GmbusPinTable::Mtp,
                &[
                    (1, "dpa"),
                    (2, "dpb"),
                    (3, "dpc"),
                    (4, "dpd"),
                    (5, "dpe"),
                    (9, "tc1"),
                    (10, "tc2"),
                    (11, "tc3"),
                    (12, "tc4"),
                ],
            ),
            (GmbusPinTable::Spt, &[(4, "dpc"), (5, "dpb"), (6, "dpd")]),
            (
                GmbusPinTable::Cnp,
                &[(1, "dpb"), (2, "dpc"), (3, "misc"), (4, "dpd")],
            ),
        ];
        for (table, named) in tables {
            for v in all {
                let pin = match PinPair::try_from(v) {
                    Ok(pin) if pin.encode() == v => pin,
                    _ => return TestResult::Fail("GMBUS_PIN_* values must round-trip"),
                };
                let want = named.iter().find(|(n, _)| *n == v).map(|(_, name)| *name);
                if table.name(pin) != want || table.is_valid(pin) != want.is_some() {
                    return TestResult::Fail("pin table differs from intel_gmbus.c");
                }
            }
        }
        // get_gmbus_pin table selection by display generation.
        use crate::intel_gpu::Generation;
        if GmbusPinTable::for_generation(Generation::TigerLake) != GmbusPinTable::Icp
            || GmbusPinTable::for_generation(Generation::AlderLake) != GmbusPinTable::Icp
            || GmbusPinTable::for_generation(Generation::IceLake) != GmbusPinTable::Icp
            || GmbusPinTable::for_generation(Generation::Skylake) != GmbusPinTable::Spt
            || GmbusPinTable::for_generation(Generation::MeteorLake) != GmbusPinTable::Mtp
            || GmbusPinTable::for_generation(Generation::LunarLake) != GmbusPinTable::Mtp
        {
            return TestResult::Fail("table selection must follow get_gmbus_pin");
        }
        // The SPT table is transcribed now (old pin numbering):
        // pins 4/5/6 are valid, pins 1-3 and 9-14 are not.
        // The CNP table admits pins 1-4 only.
        if !GmbusPinTable::Spt.is_valid(PinPair::Pin4Cnp)
            || !GmbusPinTable::Spt.is_valid(PinPair::Pin5Mtp)
            || !GmbusPinTable::Spt.is_valid(PinPair::Pin6SptDpd)
            || GmbusPinTable::Spt.is_valid(PinPair::Pin1Bxt)
            || GmbusPinTable::Spt.is_valid(PinPair::Pin9Tc1)
            || !GmbusPinTable::Cnp.is_valid(PinPair::Pin1Bxt)
            || !GmbusPinTable::Cnp.is_valid(PinPair::Pin4Cnp)
            || GmbusPinTable::Cnp.is_valid(PinPair::Pin5Mtp)
            || GmbusPinTable::Cnp.is_valid(PinPair::Pin9Tc1)
        {
            return TestResult::Fail("SPT/CNP table validity wrong");
        }
        // Gen9 DDC pins: SPT B→5, C→4, D→6, A→5 (fallback);
        // CNP B→1, C→2, D→4, A→1 (fallback); E and above: none.
        if gen9_ddc_pin(GmbusPinTable::Spt, Ddi::A) != Some(PinPair::Pin5Mtp)
            || gen9_ddc_pin(GmbusPinTable::Spt, Ddi::B) != Some(PinPair::Pin5Mtp)
            || gen9_ddc_pin(GmbusPinTable::Spt, Ddi::C) != Some(PinPair::Pin4Cnp)
            || gen9_ddc_pin(GmbusPinTable::Spt, Ddi::D) != Some(PinPair::Pin6SptDpd)
            || gen9_ddc_pin(GmbusPinTable::Spt, Ddi::E).is_some()
            || gen9_ddc_pin(GmbusPinTable::Cnp, Ddi::A) != Some(PinPair::Pin1Bxt)
            || gen9_ddc_pin(GmbusPinTable::Cnp, Ddi::B) != Some(PinPair::Pin1Bxt)
            || gen9_ddc_pin(GmbusPinTable::Cnp, Ddi::C) != Some(PinPair::Pin2Bxt)
            || gen9_ddc_pin(GmbusPinTable::Cnp, Ddi::D) != Some(PinPair::Pin4Cnp)
            || gen9_ddc_pin(GmbusPinTable::Cnp, Ddi::E).is_some()
            || gen9_ddc_pin(GmbusPinTable::Icp, Ddi::B).is_some()
        {
            return TestResult::Fail("Gen9 DDC pin mapping wrong");
        }
        // Every Gen9 DDC pin is valid in its own table.
        for table in [GmbusPinTable::Spt, GmbusPinTable::Cnp] {
            for ddi in [Ddi::A, Ddi::B, Ddi::C, Ddi::D] {
                let Some(pin) = gen9_ddc_pin(table, ddi) else {
                    return TestResult::Fail("Gen9 DDC pin must exist");
                };
                if !table.is_valid(pin) {
                    return TestResult::Fail("Gen9 DDC pin must be valid in its table");
                }
            }
        }
        if PinPair::type_c(0) != Some(PinPair::Pin9Tc1)
            || PinPair::type_c(5) != Some(PinPair::Pin14Tc6)
            || PinPair::type_c(6).is_some()
        {
            return TestResult::Fail("Type-C pin must be GMBUS_PIN_9_TC1_ICP + tc");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gmbus",
        smoke_gmbus_pin_tables_match_linux
    );
}
