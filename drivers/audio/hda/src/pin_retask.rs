// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HDA pin retasking surface (#3758 remainder): the
//! `user_pin_configs` / `init_pin_configs` / `hints` sysfs
//! payloads of Linux `sound/hda/core/sysfs.c` plus the
//! Auto-Mute / loopback admission decisions of
//! `sound/hda/codecs/generic.c`.
//!
//! Linux format: one pin per line, `0xNN 0xXXXXXXXX` (nid and
//! pin default config), optionally followed by nothing else;
//! `hints` lines are `key=value`. Parsing is strict: a bad
//! line refuses the whole write (`-EINVAL` in Linux), never a
//! partial apply. Applying a retask re-runs generic parsing
//! with the overridden pin defaults; that consumer takes
//! [`PinRetask::apply`] over the BIOS defaults.

extern crate alloc;

use alloc::vec::Vec;

/// One retasked pin: widget nid + replacement pin default
/// config (`AC_DEFCFG_*` dword).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PinOverride {
    pub nid: u8,
    pub defcfg: u32,
}

/// A parsed `user_pin_configs` write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinRetask {
    pub overrides: Vec<PinOverride>,
}

fn parse_hex(s: &str) -> Option<u32> {
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    if s.is_empty() || s.len() > 8 {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

impl PinRetask {
    /// Parse a `user_pin_configs` / `init_pin_configs` payload.
    /// Empty payload clears the retask (Linux accepts a bare
    /// newline). Duplicate nids: last wins, as Linux's
    /// `snd_hda_add_pin_fixup` replacement does.
    pub fn parse(payload: &str) -> Option<Self> {
        let mut out = PinRetask::default();
        for line in payload.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let mut it = line.split_whitespace();
            let nid = parse_hex(it.next()?)?;
            let defcfg = parse_hex(it.next()?)?;
            if it.next().is_some() || nid > 0xff || nid == 0 {
                return None;
            }
            let nid = nid as u8;
            out.overrides.retain(|o| o.nid != nid);
            out.overrides.push(PinOverride { nid, defcfg });
        }
        Some(out)
    }

    /// Render back in Linux sysfs format (`0xNN 0xXXXXXXXX\n`).
    pub fn render(&self) -> alloc::string::String {
        use core::fmt::Write as _;
        let mut s = alloc::string::String::new();
        for o in &self.overrides {
            let _ = writeln!(s, "{:#04x} {:#010x}", o.nid, o.defcfg);
        }
        s
    }

    /// Apply over BIOS pin defaults `(nid, defcfg)`: overridden
    /// nids take the retask value, unknown nids are appended
    /// (a retask may name a pin BIOS left unconnected).
    pub fn apply(&self, defaults: &[(u8, u32)]) -> Vec<(u8, u32)> {
        let mut out: Vec<(u8, u32)> = defaults.to_vec();
        for o in &self.overrides {
            match out.iter_mut().find(|(n, _)| *n == o.nid) {
                Some(slot) => slot.1 = o.defcfg,
                None => out.push((o.nid, o.defcfg)),
            }
        }
        out
    }
}

/// One `hints` entry (`key=value`, Linux `hda_hints`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hint {
    pub key: alloc::string::String,
    pub value: alloc::string::String,
}

/// Parse a `hints` write; keys are `[a-z0-9_]+`, values are
/// non-empty and whitespace-free (Linux stores them verbatim
/// for `snd_hda_get_hint` consumers).
pub fn parse_hints(payload: &str) -> Option<Vec<Hint>> {
    let mut out = Vec::new();
    for line in payload.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once('=')?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || value.is_empty()
            || value.bytes().any(|b| b.is_ascii_whitespace())
        {
            return None;
        }
        out.retain(|h: &Hint| h.key != key);
        out.push(Hint {
            key: key.into(),
            value: value.into(),
        });
    }
    Some(out)
}

/// Auto-Mute Mode admission (Linux generic: speaker mutes when
/// a headphone jack is present and the mode is enabled; the
/// control exists only when both speaker and HP pins exist).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AutoMute {
    /// No speaker+HP pair: control absent.
    Absent,
    Disabled,
    /// Speaker muted (HP plugged).
    Muted,
    /// Enabled, speaker live (HP unplugged).
    Live,
}

pub fn auto_mute(has_speaker: bool, has_hp: bool, enabled: bool, hp_plugged: bool) -> AutoMute {
    if !has_speaker || !has_hp {
        return AutoMute::Absent;
    }
    if !enabled {
        return AutoMute::Disabled;
    }
    if hp_plugged {
        AutoMute::Muted
    } else {
        AutoMute::Live
    }
}

/// Analog multichannel admission (#3758 remainder): channel
/// count from the number of usable output pins (Linux generic
/// pairs pins into 2/4/6/8-channel PCMs; an odd pin count
/// drops the unpaired pin, never invents a channel).
pub fn analog_channels(output_pins: usize) -> u8 {
    match output_pins {
        0 => 0,
        1..=2 => 2,
        3..=4 => 4,
        5..=6 => 6,
        _ => 8,
    }
}

/// Generic HDA class-fallback admission (#3758 remainder 4):
/// Linux `azx_ids[]` vendor+class entries claim any
/// `PCI_CLASS_MULTIMEDIA_HD_AUDIO` (040300) function from
/// Intel/ATI/AMD/NVIDIA/Creative, plus DSP-class 040380
/// functions as legacy HDA. Unknown vendors are not claimed.
pub fn class_fallback_claim(vendor: u16, class: u32) -> bool {
    let class = class >> 8;
    if class != 0x0403 {
        return false;
    }
    matches!(vendor, 0x8086 | 0x1002 | 0x1022 | 0x10de | 0x1102)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_render_apply_roundtrip() {
        let r = PinRetask::parse("0x12 0x90a60130\n0x14 0x99130110\n").unwrap();
        assert_eq!(r.render(), "0x12 0x90a60130\n0x14 0x99130110\n");
        let applied = r.apply(&[(0x12, 0), (0x15, 7)]);
        assert_eq!(
            applied,
            alloc::vec![(0x12, 0x90a60130), (0x15, 7), (0x14, 0x99130110)]
        );
        // Duplicate nid: last wins. Bad lines refuse whole write.
        let r = PinRetask::parse("0x12 0x1\n0x12 0x2\n").unwrap();
        assert_eq!(r.overrides.len(), 1);
        assert_eq!(r.overrides[0].defcfg, 2);
        assert!(PinRetask::parse("0x12\n").is_none());
        assert!(PinRetask::parse("0x100 0x1\n").is_none());
        assert!(PinRetask::parse("garbage\n").is_none());
        assert_eq!(PinRetask::parse("\n").unwrap().overrides.len(), 0);
    }

    #[test]
    fn hints_and_decisions() {
        let h = parse_hints("jack_detect=0\npower_save=1\n").unwrap();
        assert_eq!(h.len(), 2);
        assert!(parse_hints("Bad Key=1\n").is_none());
        assert!(parse_hints("k=\n").is_none());
        assert_eq!(auto_mute(true, true, true, true), AutoMute::Muted);
        assert_eq!(auto_mute(true, false, true, true), AutoMute::Absent);
        assert_eq!(analog_channels(3), 4);
        assert_eq!(analog_channels(9), 8);
        assert!(class_fallback_claim(0x10de, 0x040300));
        assert!(class_fallback_claim(0x8086, 0x040380));
        assert!(!class_fallback_claim(0x1234, 0x040300));
        assert!(!class_fallback_claim(0x8086, 0x040100));
    }
}
