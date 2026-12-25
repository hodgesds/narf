// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/ac97/ac97_proc.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ac97/ac97_proc.c
// Modified 2026-12-24: rewritten in Rust; the modem part is left out.
// Linux kernel credits: see LICENSES.md.

//! The text of `/proc/asound/cardN/codec97#0/ac97#A-N` and its `+regs`.

use alloc::string::String;
use core::fmt::Write as _;

use crate::codec::{flag, Codec};
use crate::regs::{self, caps, ea, ei, id, sc};

const ENHANCEMENTS: [&str; 32] = [
    "No 3D Stereo Enhancement",
    "Analog Devices Phat Stereo",
    "Creative Stereo Enhancement",
    "National Semi 3D Stereo Enhancement",
    "YAMAHA Ymersion",
    "BBE 3D Stereo Enhancement",
    "Crystal Semi 3D Stereo Enhancement",
    "Qsound QXpander",
    "Spatializer 3D Stereo Enhancement",
    "SRS 3D Stereo Enhancement",
    "Platform Tech 3D Stereo Enhancement",
    "AKM 3D Audio",
    "Aureal Stereo Enhancement",
    "Aztech 3D Enhancement",
    "Binaura 3D Audio Enhancement",
    "ESS Technology Stereo Enhancement",
    "Harman International VMAx",
    "Nvidea/IC Ensemble/KS Waves 3D Stereo Enhancement",
    "Philips Incredible Sound",
    "Texas Instruments 3D Stereo Enhancement",
    "VLSI Technology 3D Stereo Enhancement",
    "TriTech 3D Stereo Enhancement",
    "Realtek 3D Stereo Enhancement",
    "Samsung 3D Stereo Enhancement",
    "Wolfson Microelectronics 3D Enhancement",
    "Delta Integration 3D Enhancement",
    "SigmaTel 3D Enhancement",
    "IC Ensemble/KS Waves",
    "Rockwell 3D Stereo Enhancement",
    "Reserved 29",
    "Reserved 30",
    "Reserved 31",
];

const FUNCTIONS: [&str; 12] = [
    "Master Out",
    "AUX Out",
    "Center/LFE Out",
    "SPDIF Out",
    "Phone In",
    "Mic 1",
    "Mic 2",
    "Line In",
    "CD In",
    "Video In",
    "Aux In",
    "Mono Out",
];

const LOCATIONS: [&str; 8] = [
    "Rear I/O Panel",
    "Front Panel",
    "Motherboard",
    "Dock/External",
    "reserved",
    "reserved",
    "reserved",
    "NC/unused",
];

const SPDIF_SLOTS: [&str; 4] = [" SPDIF=3/4", " SPDIF=7/8", " SPDIF=6/9", " SPDIF=10/11"];
const SPDIF_RATES: [&str; 4] = [" Rate=44.1kHz", " Rate=res", " Rate=48kHz", " Rate=32kHz"];
const SPDIF_RATES_CIRRUS: [&str; 4] = [" Rate=48kHz", " Rate=44.1kHz", " Rate=res", " Rate=res"];

/// The labels of the bits that are set.
fn flags(out: &mut String, v: u16, list: &[(u16, &str)]) {
    for (bit, name) in list {
        if v & bit != 0 {
            out.push_str(name);
        }
    }
}

fn on(v: u16, bit: u16) -> &'static str {
    if v & bit != 0 {
        "on"
    } else {
        "off"
    }
}

fn boost(v: u16) -> &'static str {
    if v & 0x0040 != 0 {
        "+20dB"
    } else {
        "+0dB"
    }
}

fn resolution(bits: u16) -> &'static str {
    ["16-bit", "18-bit", "20-bit", "???"][usize::from(bits & 3)]
}

impl Codec {
    /// The file's name, "ac97#0-0": the address, then the number.
    pub fn proc_name(&self) -> String {
        alloc::format!("ac97#{}-{}", self.addr, self.num)
    }

    /// Up to three chained Analog Devices codecs answer one at a time.
    fn each_chip(&mut self, mut f: impl FnMut(&mut Self, usize)) -> bool {
        let chained = self.id & 0xffff_ff40 == id::AD1881;
        if !chained {
            f(self, 0);
            return false;
        }
        for i in (0..3)
            .filter(|i| self.ad.id[*i] != 0)
            .collect::<alloc::vec::Vec<_>>()
        {
            let select = self.ad.unchained[i] | self.ad.chained[i];
            let _ = self.update_bits(regs::AD_SERIAL_CFG, 0x7000, select);
            f(self, i);
        }
        let _ = self.update_bits(regs::AD_SERIAL_CFG, 0x7000, 0x7000);
        true
    }

    pub fn proc_text(&mut self) -> String {
        let mut out = String::new();
        let chained = self.each_chip(|c, i| {
            c.describe(&mut out, i);
            if c.id & 0xffff_ff40 == id::AD1881 {
                out.push_str("\n\n");
            }
        });
        if chained {
            let (u, c) = (self.ad.unchained, self.ad.chained);
            let _ = writeln!(out, "\nAD18XX configuration");
            for (name, v) in [("Unchained        ", u), ("Chained          ", c)] {
                let _ = writeln!(out, "{name}: {:#06x},{:#06x},{:#06x}", v[0], v[1], v[2]);
            }
        }
        out
    }

    pub fn proc_regs(&mut self) -> String {
        let mut out = String::new();
        let _ = self.each_chip(|c, i| {
            for reg in (0..0x80u8).step_by(2) {
                let v = c.read(reg);
                let _ = writeln!(out, "{i}:{reg:02x} = {v:04x}");
            }
        });
        out
    }

    fn describe(&mut self, out: &mut String, chip: usize) {
        let (vendor, device) = self.subsystem;
        let _ = write!(
            out,
            "{}-{}/{chip}: {}\n\n\
             PCI Subsys Vendor: {vendor:#06x}\n\
             PCI Subsys Device: {device:#06x}\n\n\
             Flags: {:x}\n",
            self.addr,
            self.num,
            self.name(),
            self.flags,
        );
        if self.has_pages() {
            let page = self.select_page(regs::PAGE_1);
            let class = self.read(regs::CODEC_CLASS_REV);
            let (svid, sid) = (self.read(regs::PCI_SVID), self.read(regs::PCI_SID));
            let _ = write!(
                out,
                "Revision         : {:#04x}\n\
                 Compat. Class    : {:#04x}\n\
                 Subsys. Vendor ID: {svid:#06x}\n\
                 Subsys. ID       : {sid:#06x}\n\n",
                class & 0xff,
                (class >> 8) & 0x1f,
            );
            self.restore_page(page);
        }
        out.push_str("Capabilities     :");
        flags(
            out,
            self.caps,
            &[
                (caps::DEDICATED_MIC, " -dedicated MIC PCM IN channel-"),
                (caps::RESERVED1, " -reserved1-"),
                (caps::BASS_TREBLE, " -bass & treble-"),
                (caps::SIM_STEREO, " -simulated stereo-"),
                (caps::HEADPHONE, " -headphone out-"),
                (caps::LOUDNESS, " -loudness-"),
            ],
        );
        let _ = write!(
            out,
            "\nDAC resolution   : {}\n\
             ADC resolution   : {}\n\
             3D enhancement   : {}\n\
             \nCurrent setup\n",
            resolution(self.caps >> 6),
            resolution(self.caps >> 8),
            ENHANCEMENTS[usize::from((self.caps >> 10) & 0x1f)],
        );
        let mic = self.read(regs::MIC);
        let gp = self.read(regs::GENERAL_PURPOSE);
        let _ = write!(
            out,
            "Mic gain         : {} [{}]\n\
             POP path         : {} 3D\n\
             Sim. stereo      : {}\n\
             3D enhancement   : {}\n\
             Loudness         : {}\n\
             Mono output      : {}\n\
             Mic select       : {}\n\
             ADC/DAC loopback : {}\n",
            boost(mic),
            boost(self.cached(regs::MIC)),
            if gp & 0x8000 != 0 { "post" } else { "pre" },
            on(gp, 0x4000),
            on(gp, 0x2000),
            on(gp, 0x1000),
            if gp & 0x0200 != 0 { "Mic" } else { "MIX" },
            if gp & 0x0100 != 0 { "Mic2" } else { "Mic1" },
            on(gp, 0x0080),
        );
        if self.ext_id & ei::DRA != 0 {
            let _ = writeln!(
                out,
                "Double rate slots: {}",
                ["10/11", "7/8", "reserved", "reserved"][usize::from((gp >> 10) & 3)]
            );
        }
        let ext = self.read(regs::EXTENDED_ID);
        if ext == 0 {
            return;
        }
        self.describe_extended(out, ext);
        if self.has_pages() {
            let page = self.select_page(regs::PAGE_1);
            self.describe_functions(out);
            self.restore_page(page);
        }
    }

    fn describe_extended(&mut self, out: &mut String, ext: u16) {
        let _ = write!(
            out,
            "Extended ID      : codec={} rev={}",
            ext >> ei::ADDR_SHIFT,
            (ext & ei::REV_MASK) >> ei::REV_SHIFT,
        );
        flags(
            out,
            ext,
            &[
                (ei::AMAP, " AMAP"),
                (ei::LDAC, " LDAC"),
                (ei::SDAC, " SDAC"),
                (ei::CDAC, " CDAC"),
            ],
        );
        let _ = write!(
            out,
            " DSA={}",
            (ext & ei::DACS_SLOT_MASK) >> ei::DACS_SLOT_SHIFT
        );
        flags(
            out,
            ext,
            &[
                (ei::VRM, " VRM"),
                (ei::SPDIF, " SPDIF"),
                (ei::DRA, " DRA"),
                (ei::VRA, " VRA"),
            ],
        );
        let status = self.read(regs::EXTENDED_STATUS);
        out.push_str("\nExtended status  :");
        flags(
            out,
            status,
            &[
                (ea::PRL, " PRL"),
                (ea::PRK, " PRK"),
                (ea::PRJ, " PRJ"),
                (ea::PRI, " PRI"),
                (ea::SPCV, " SPCV"),
                (ea::MDAC, " MADC"),
                (ea::LDAC, " LDAC"),
                (ea::SDAC, " SDAC"),
                (ea::CDAC, " CDAC"),
            ],
        );
        if ext & ei::SPDIF != 0 {
            out.push_str(SPDIF_SLOTS[usize::from((status & ea::SPSA_MASK) >> ea::SPSA_SHIFT)]);
        }
        flags(
            out,
            status,
            &[
                (ea::VRM, " VRM"),
                (ea::SPDIF, " SPDIF"),
                (ea::DRA, " DRA"),
                (ea::VRA, " VRA"),
            ],
        );
        out.push('\n');
        for (needs, name, reg) in [
            (ei::VRA, "PCM front DAC    ", regs::PCM_FRONT_DAC_RATE),
            (
                ei::VRA | ei::SDAC,
                "PCM Surr DAC     ",
                regs::PCM_SURR_DAC_RATE,
            ),
            (
                ei::VRA | ei::LDAC,
                "PCM LFE DAC      ",
                regs::PCM_LFE_DAC_RATE,
            ),
            (ei::VRA, "PCM ADC          ", regs::PCM_LR_ADC_RATE),
            (ei::VRM, "PCM MIC ADC      ", regs::PCM_MIC_ADC_RATE),
        ] {
            if ext & needs == needs {
                let hz = self.read(reg);
                let _ = writeln!(out, "{name}: {hz}Hz");
            }
        }
        let cirrus = self.flags & flag::CS_SPDIF != 0;
        if ext & ei::SPDIF != 0 || cirrus || self.id == id::YMF743 {
            self.describe_spdif(out, cirrus);
        }
    }

    fn describe_spdif(&mut self, out: &mut String, cirrus: bool) {
        let v = if cirrus {
            self.read(regs::CSR_SPDIF)
        } else if self.id == id::YMF743 {
            let v = self.read(regs::YMF7X3_DIT_CTRL);
            0x2000 | (v & 0xff00) >> 4 | (v & 0x38) >> 2
        } else {
            self.read(regs::SPDIF)
        };
        let kind = |v: u16, emphasis: u16| {
            [
                if v & sc::PRO != 0 {
                    " PRO"
                } else {
                    " Consumer"
                },
                if v & sc::NAUDIO != 0 {
                    " Non-audio"
                } else {
                    " PCM"
                },
                if v & sc::COPY != 0 { "" } else { " Copyright" },
                if v & emphasis != 0 {
                    " Preemph50/15"
                } else {
                    ""
                },
            ]
            .concat()
        };
        let rate = usize::from((v & sc::SPSR_MASK) >> sc::SPSR_SHIFT);
        let _ = write!(
            out,
            "SPDIF Control    :{} Category={:#x} Generation={}{}",
            kind(v, sc::PRE),
            (v & sc::CC_MASK) >> sc::CC_SHIFT,
            (v & sc::L) >> 11,
            if cirrus {
                SPDIF_RATES_CIRRUS[rate]
            } else {
                SPDIF_RATES[rate]
            },
        );
        let names = if cirrus {
            [" Validity", " Enabled"]
        } else {
            [" DRS", " Validity"]
        };
        flags(out, v, &[(sc::DRS, names[0]), (sc::V, names[1])]);
        out.push('\n');
        // The ALC650's digital input.
        if self.id & 0xffff_fff0 != id::ALC650 || self.read(regs::ALC650_CLOCK) & 1 == 0 {
            return;
        }
        let state = self.read(regs::ALC650_SPDIF_INPUT_STATUS2);
        if state & 0x4000 == 0 {
            out.push_str("SPDIF In Status  : Not Locked\n");
            return;
        }
        let v = self.read(regs::ALC650_SPDIF_INPUT_STATUS1);
        let _ = writeln!(
            out,
            "SPDIF In Status  :{} Category={:#x} Generation={}{} Accuracy={} Locked{}",
            kind(v, 0x0038),
            (v >> 8) & 0x7f,
            v >> 15,
            SPDIF_RATES[usize::from((state >> 8) & 3)],
            (state >> 12) & 3,
            if state & 0x8000 != 0 {
                " Validity?"
            } else {
                ""
            },
        );
    }

    /// Revision 2.3: what is behind each jack.
    fn describe_functions(&mut self, out: &mut String) {
        let mut header = false;
        for (i, name) in FUNCTIONS.iter().enumerate() {
            self.write(regs::FUNC_SELECT, (i as u16) << 1);
            let info = self.read(regs::FUNC_INFO);
            if info & 1 == 0 {
                continue;
            }
            if !header {
                header = true;
                out.push_str("\n                    Gain     Inverted  Buffer delay  Location\n");
            }
            let sense = self.read(regs::SENSE_INFO);
            let gain = i32::from((info & 0x7000) >> 12) * 3 / 2;
            let _ = writeln!(
                out,
                "{name:<17}: {:3}.{} dBV    {}      {:2}/fs         {}",
                if info & 0x8000 != 0 { -gain } else { gain },
                ((info & 0x0800) >> 11) * 5,
                if info & 0x0400 != 0 { 'X' } else { '-' },
                (info & 0x03e0) >> 5,
                LOCATIONS[usize::from(sense >> 13)],
            );
        }
    }
}
