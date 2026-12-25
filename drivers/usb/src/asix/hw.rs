// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2003-2006 David Hollis <dhollis@davehollis.com>
// Copyright (C) 2005 Phil Chang <pchang23@sbcglobal.net>
// Copyright (C) 2006 James Painter <jamie.painter@iname.com>
// Copyright (c) 2002-2003 TiVo Inc.
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/usb/asix.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/usb/asix_common.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/usb/asix_devices.c
// Modified 2026-12-24: rewritten in Rust for NARF; frames are put together in
// a buffer of the framer's, and jumbo frames are measured with the whole
// length field.
// Linux kernel credits: see LICENSES.md.

//! What an AX88x72 or AX88178 understands: vendor requests, register bits,
//! the framing of its bulk transfers, and the adapters built with it.

use alloc::vec::Vec;

// ── vendor requests ───────────────────────────────────────────────────

/// `AX_CMD_*`.
pub mod cmd {
    pub const SET_SW_MII: u8 = 0x06;
    pub const READ_MII_REG: u8 = 0x07;
    pub const WRITE_MII_REG: u8 = 0x08;
    pub const STATMNGSTS_REG: u8 = 0x09;
    pub const SET_HW_MII: u8 = 0x0a;
    pub const READ_EEPROM: u8 = 0x0b;
    pub const WRITE_EEPROM: u8 = 0x0c;
    pub const WRITE_ENABLE: u8 = 0x0d;
    pub const WRITE_DISABLE: u8 = 0x0e;
    pub const READ_RX_CTL: u8 = 0x0f;
    pub const WRITE_RX_CTL: u8 = 0x10;
    pub const WRITE_IPG0: u8 = 0x12;
    pub const READ_NODE_ID: u8 = 0x13;
    pub const WRITE_NODE_ID: u8 = 0x14;
    pub const WRITE_MULTI_FILTER: u8 = 0x16;
    /// `AX88172_CMD_READ_NODE_ID`.
    pub const READ_NODE_ID_172: u8 = 0x17;
    pub const READ_PHY_ID: u8 = 0x19;
    pub const READ_MEDIUM_STATUS: u8 = 0x1a;
    pub const WRITE_MEDIUM_MODE: u8 = 0x1b;
    pub const READ_MONITOR_MODE: u8 = 0x1c;
    pub const WRITE_MONITOR_MODE: u8 = 0x1d;
    pub const READ_GPIOS: u8 = 0x1e;
    pub const WRITE_GPIOS: u8 = 0x1f;
    pub const SW_RESET: u8 = 0x20;
    pub const SW_PHY_STATUS: u8 = 0x21;
    pub const SW_PHY_SELECT: u8 = 0x22;
    pub const QCTCTRL: u8 = 0x2a;
}

/// `AX_HOST_EN`: the MII bus is the host's.
pub const HOST_EN: u8 = 0x01;
pub const CHIPCODE_MASK: u8 = 0x70;
pub const CHIPCODE_AX88772: u8 = 0x00;
pub const CHIPCODE_AX88772A: u8 = 0x10;
pub const CHIPCODE_AX88772B: u8 = 0x20;

/// `AX_PHYSEL_SSEN`.
pub const PHYSEL_SSEN: u16 = 0x10;
/// `AX_PHY_SELECT_*`, in the answer to `SW_PHY_STATUS`.
pub const PHY_SELECT_MASK: u8 = 0x0c;
pub const PHY_SELECT_INTERNAL: u8 = 0x00;
pub const PHY_SELECT_EXTERNAL: u8 = 0x04;

/// `AX_MONITOR_*`: what wakes the host.
pub const MONITOR_LINK: u8 = 0x02;
pub const MONITOR_MAGIC: u8 = 0x04;

/// `AX_SWRESET_*`.
pub mod swreset {
    pub const CLEAR: u16 = 0x00;
    pub const PRL: u16 = 0x08;
    pub const IPRL: u16 = 0x20;
    pub const IPPD: u16 = 0x40;
}

/// `AX_GPIO_*`.
pub mod gpio {
    pub const GPO1EN: u16 = 0x04;
    pub const GPO_1: u16 = 0x08;
    pub const GPO2EN: u16 = 0x10;
    pub const GPO_2: u16 = 0x20;
    pub const RSE: u16 = 0x80;
}

/// `AX88772_IPG0_DEFAULT | AX88772_IPG1_DEFAULT`, and `IPG2`.
pub const IPG01_DEFAULT: u16 = 0x15 | 0x0c;
pub const IPG2_DEFAULT: u16 = 0x12;

/// `AX_MEDIUM_*`: the medium mode of all but the AX88172.
pub mod medium {
    pub const JFE: u16 = 0x0040;
    pub const TFC: u16 = 0x0020;
    pub const RFC: u16 = 0x0010;
    pub const ENCK: u16 = 0x0008;
    pub const AC: u16 = 0x0004;
    pub const FD: u16 = 0x0002;
    pub const GM: u16 = 0x0001;
    pub const PS: u16 = 0x0200;
    pub const RE: u16 = 0x0100;
    /// `AX88178_MEDIUM_DEFAULT`.
    pub const DEFAULT_178: u16 = PS | FD | AC | RFC | TFC | JFE | RE;
    /// `AX88772_MEDIUM_DEFAULT`.
    pub const DEFAULT_772: u16 = FD | PS | AC | RE;
    /// `AX88172_MEDIUM_FD`, and `AX88172_MEDIUM_DEFAULT` with it.
    pub const FD_172: u16 = 0x02;
    pub const DEFAULT_172: u16 = FD_172 | 0x04 | 0x10;
}

/// `AX_RX_CTL_*`.
pub mod rx_ctl {
    pub const SO: u16 = 0x0080;
    pub const AM: u16 = 0x0010;
    pub const AB: u16 = 0x0008;
    pub const AMALL: u16 = 0x0002;
    pub const PRO: u16 = 0x0001;
    /// `AX_RX_CTL_MFB_*`, which is also the mask.
    pub const MFB_2048: u16 = 0x0000;
    pub const MFB_4096: u16 = 0x0100;
    pub const MFB_8192: u16 = 0x0200;
    pub const MFB_16384: u16 = 0x0300;
    /// `AX_DEFAULT_RX_CTL`.
    pub const DEFAULT: u16 = SO | AB;
    /// What `ax88172_set_multicast` starts from.
    pub const DEFAULT_172: u16 = 0x8c;
}

/// `AX_MAX_MCAST`: more groups than this are not filtered.
pub const MAX_MCAST: usize = 64;

pub const EEPROM_MAGIC: u32 = 0xdead_beef;
/// Bytes of EEPROM (`AX_EEPROM_LEN`).
pub const EEPROM_LEN: u32 = 0x200;
/// What an AX88178 can send in its largest transfer, less the headers.
pub const MAX_MTU_178: u32 = 16384 - (14 + 4);

/// `AX_EMBD_PHY_ADDR`: where the PHY inside the chip answers.
pub const EMBD_PHY_ADDR: u8 = 0x10;

// ── filters ───────────────────────────────────────────────────────────

/// What the stack wants to receive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub promiscuous: bool,
    pub all_multicast: bool,
    pub multicast: Vec<[u8; 6]>,
}

/// `asix_set_multicast` and `ax88172_set_multicast`: the bits to add to the
/// receive control, and the hash to load first if there is one.
pub fn filter_program(filter: &Filter) -> (u16, Option<[u8; 8]>) {
    if filter.promiscuous {
        (rx_ctl::PRO, None)
    } else if filter.all_multicast || filter.multicast.len() > MAX_MCAST {
        (rx_ctl::AMALL, None)
    } else if filter.multicast.is_empty() {
        (0, None)
    } else {
        let mut hash = [0u8; 8];
        for group in &filter.multicast {
            let bit = crate::lan95xx::multicast_hash(group);
            hash[(bit >> 3) as usize] |= 1 << (bit & 7);
        }
        (rx_ctl::AM, Some(hash))
    }
}

// ── framing ───────────────────────────────────────────────────────────

/// `asix_tx_fixup`: the frame behind its length and the length's complement.
/// A transfer that would end on a packet boundary gets an empty header, so
/// that a short packet ends it.
pub fn wrap(frame: &[u8], max_packet: usize) -> Vec<u8> {
    const HEADER: usize = 4;
    let len = frame.len() as u32;
    let pad = (frame.len() + HEADER) % max_packet.max(1) == 0;
    let mut out = Vec::with_capacity(frame.len() + 2 * HEADER);
    out.extend_from_slice(&(((len ^ 0xffff) << 16) + len).to_le_bytes());
    out.extend_from_slice(frame);
    if pad {
        out.extend_from_slice(&0xffff_0000u32.to_le_bytes());
    }
    out
}

/// A transfer of an AX88172, which has no headers: `usbnet_start_xmit` adds a
/// byte where a packet would end the frame exactly.
pub fn bare(frame: &[u8], max_packet: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(frame.len() + 1);
    out.extend_from_slice(frame);
    if frame.len() % max_packet.max(1) == 0 {
        out.push(0);
    }
    out
}

/// Why a received transfer was given up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadTransfer {
    /// The length and its complement disagree.
    Header,
    /// Longer than a frame may be.
    TooLong,
    /// It ends in the middle of the padding.
    Length,
}

/// `struct asix_rx_fixup_info`: frames taken out of transfers, which need
/// not begin and end where the frames do.
#[derive(Debug, Default)]
pub struct Framer {
    frame: Vec<u8>,
    header: u32,
    remaining: usize,
    split: bool,
}

impl Framer {
    /// `reset_asix_rx_fixup_info`.
    pub fn reset(&mut self) {
        *self = Self {
            frame: core::mem::take(&mut self.frame),
            ..Self::default()
        };
        self.frame.clear();
    }

    /// The length a header names, or `None` if it isn't one. The lengths are
    /// 11 bits wide; `jumbo` takes all sixteen.
    fn length(header: u32, jumbo: bool) -> Option<usize> {
        // The chip sets bits above the length of an ordinary frame.
        let mask = if jumbo { 0xffff } else { 0x07ff };
        let len = header & mask;
        (len == (!header >> 16) & mask).then_some(len as usize)
    }

    /// `asix_rx_fixup_internal`: hand every frame `data` completes to
    /// `deliver`. `most` is the longest there can be.
    pub fn feed(
        &mut self,
        data: &[u8],
        most: usize,
        jumbo: bool,
        mut deliver: impl FnMut(&mut [u8]),
    ) -> Result<(), BadTransfer> {
        let word = |at: usize| u32::from(u16::from_le_bytes([data[at], data[at + 1]]));
        // The rest of a frame is followed by a header. If it is not, a
        // transfer went missing, and this one starts anew.
        if self.remaining != 0 && self.remaining + 4 <= data.len() {
            let next = (self.remaining + 1) & !1;
            let header = (next + 4 <= data.len()).then(|| word(next) | word(next + 2) << 16);
            if header.is_some_and(|h| Self::length(h, jumbo).is_none()) {
                self.reset();
            }
        }
        let mut at = 0;
        while at + 2 <= data.len() {
            if self.remaining == 0 {
                if data.len() - at == 2 {
                    self.header = word(at);
                    self.split = true;
                    at += 2;
                    break;
                }
                if self.split {
                    self.header |= word(at) << 16;
                    self.split = false;
                    at += 2;
                } else if at + 4 <= data.len() {
                    self.header = word(at) | word(at + 2) << 16;
                    at += 4;
                } else {
                    // Three bytes are no header.
                    self.reset();
                    return Err(BadTransfer::Length);
                }
                let Some(len) = Self::length(self.header, jumbo) else {
                    self.reset();
                    return Err(BadTransfer::Header);
                };
                if len > most {
                    self.reset();
                    return Err(BadTransfer::TooLong);
                }
                self.frame.clear();
                self.remaining = len;
            }
            let n = self.remaining.min(data.len() - at);
            self.frame.extend_from_slice(&data[at..at + n]);
            self.remaining -= n;
            if self.remaining == 0 && !self.frame.is_empty() {
                deliver(&mut self.frame);
            }
            at += (n + 1) & !1;
        }
        // The frames above are good; what is wrong is the end of the
        // transfer, where an odd frame lacks its padding byte.
        if at != data.len() {
            self.reset();
            return Err(BadTransfer::Length);
        }
        Ok(())
    }
}

// ── adapters ──────────────────────────────────────────────────────────

/// The four programming models.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// AX88172, first of the line: no framing, 8-bit registers.
    Ax88172,
    /// AX88772, A, B and C.
    Ax88772,
    /// AX88172A, which can also use a PHY next to it.
    Ax88172a,
    /// AX88178, with a gigabit PHY next to it.
    Ax88178,
}

/// `struct driver_info`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Model {
    pub description: &'static str,
    pub family: Family,
    /// The GPIO writes that power an AX88172 up, last one lowest.
    pub gpios: u32,
    /// `FLAG_EEPROM_MAC`: the station address is in the EEPROM.
    pub eeprom_mac: bool,
    /// Opening does not reset it (`lyconsys_fibergecko100_info`).
    pub keep_on_open: bool,
}

const fn model(description: &'static str, family: Family) -> Model {
    Model {
        description,
        family,
        gpios: 0,
        eeprom_mac: false,
        keep_on_open: false,
    }
}

const AX8817X: Model = Model {
    gpios: 0x0013_0103,
    ..model("ASIX AX8817x USB 2.0 Ethernet", Family::Ax88172)
};
const DUB_E100: Model = Model {
    gpios: 0x009f_9d9f,
    ..model("DLink DUB-E100 USB Ethernet", Family::Ax88172)
};
const FA120: Model = Model {
    gpios: 0x0013_0103,
    ..model("Netgear FA-120 USB Ethernet", Family::Ax88172)
};
const UF200: Model = Model {
    gpios: 0x001f_1d1f,
    ..model("Hawking UF200 USB Ethernet", Family::Ax88172)
};
const AX88772: Model = model("ASIX AX88772 USB 2.0 Ethernet", Family::Ax88772);
const AX88772B: Model = Model {
    eeprom_mac: true,
    ..model("ASIX AX88772B USB 2.0 Ethernet", Family::Ax88772)
};
const LXAUSB_T1L: Model = Model {
    eeprom_mac: true,
    ..model("Linux Automation GmbH USB 10Base-T1L", Family::Ax88772)
};
const HG20F9: Model = Model {
    eeprom_mac: true,
    ..model("HG20F9 USB 2.0 Ethernet", Family::Ax88772)
};
const AX88172A: Model = model("ASIX AX88172A USB 2.0 Ethernet", Family::Ax88172a);
const AX88178: Model = model("ASIX AX88178 USB 2.0 Ethernet", Family::Ax88178);
const FIBERGECKO100: Model = Model {
    keep_on_open: true,
    ..model(
        "LyconSys FiberGecko 100 USB 2.0 to SFP Adapter",
        Family::Ax88178,
    )
};

/// `products`: vendor, product, and what is inside.
pub const DEVICES: [(u16, u16, Model); 39] = [
    (0x077b, 0x2226, AX8817X),       // Linksys USB200M
    (0x0846, 0x1040, FA120),         // Netgear FA120
    (0x2001, 0x1a00, DUB_E100),      // DLink DUB-E100
    (0x0b95, 0x1720, AX8817X),       // Intellinet, ST Lab USB Ethernet
    (0x07b8, 0x420a, UF200),         // Hawking UF200, TrendNet TU2-ET100
    (0x08dd, 0x90ff, AX8817X),       // Billionton Systems, USB2AR
    (0x08dd, 0x0114, AX88178),       // Billionton Systems, GUSB2AM-1G-B
    (0x0557, 0x2009, AX8817X),       // ATEN UC210T
    (0x0411, 0x003d, AX8817X),       // Buffalo LUA-U2-KTX
    (0x0411, 0x006e, AX88178),       // Buffalo LUA-U2-GT 10/100/1000
    (0x6189, 0x182d, AX8817X),       // Sitecom LN-029
    (0x0df6, 0x0056, AX88178),       // Sitecom LN-031
    (0x0df6, 0x061c, AX88178),       // Sitecom LN-028
    (0x07aa, 0x0017, AX8817X),       // corega FEther USB2-TX
    (0x1189, 0x0893, AX8817X),       // Surecom EP-1427X-2
    (0x1631, 0x6200, AX8817X),       // goodway corp usb gwusb2e
    (0x04f1, 0x3008, AX8817X),       // JVC MP-PRX1 Port Replicator
    (0x17ef, 0x7203, AX88772B),      // Lenovo U2L100P 10/100
    (0x0b95, 0x772b, AX88772B),      // ASIX AX88772B 10/100
    (0x0b95, 0x7720, AX88772),       // ASIX AX88772 10/100
    (0x0b95, 0x1780, AX88178),       // ASIX AX88178 10/100/1000
    (0x0789, 0x0160, AX88178),       // Logitec LAN-GTJ/U2A
    (0x13b1, 0x0018, AX88772),       // Linksys USB200M Rev 2
    (0x1557, 0x7720, AX88772),       // 0Q0 cable ethernet
    (0x07d1, 0x3c05, AX88772),       // DLink DUB-E100 H/W Ver B1
    (0x2001, 0x3c05, AX88772),       // DLink DUB-E100 H/W Ver B1 Alternate
    (0x2001, 0x1a02, AX88772),       // DLink DUB-E100 H/W Ver C1
    (0x1737, 0x0039, AX88178),       // Linksys USB1000
    (0x04bb, 0x0930, AX88178),       // IO-DATA ETG-US2
    (0x050d, 0x5055, AX88178),       // Belkin F5D5055
    (0x05ac, 0x1402, AX88772),       // Apple USB Ethernet Adapter
    (0x0b95, 0x772a, AX88772),       // Cables-to-Go USB Ethernet Adapter
    (0x14ea, 0xab11, AX88178),       // ABOCOM for pci
    (0x0db0, 0xa877, AX88772),       // ASIX 88772a
    (0x0b95, 0x7e2b, AX88772B),      // Asus USB Ethernet Adapter
    (0x0b95, 0x172a, AX88172A),      // ASIX 88172a demo board
    (0x066b, 0x20f9, HG20F9),        // USBLINK HG20F9 "USB 2.0 LAN"
    (0x33f7, 0x0004, LXAUSB_T1L),    // Linux Automation GmbH USB 10Base-T1L
    (0x1d2a, 0x0801, FIBERGECKO100), // LyconSys FiberGecko 100
];

/// The model of a device, by its numbers.
pub fn model_of(vendor: u16, product: u16) -> Option<Model> {
    DEVICES
        .iter()
        .find(|(v, p, _)| (*v, *p) == (vendor, product))
        .map(|(_, _, m)| *m)
}
