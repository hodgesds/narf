// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RTL8152-family wire codec, shared by both builds.
//!
//! Pure fixed-buffer parsing/encoding, no I/O and no
//! allocation. Register/descriptor facts follow Linux
//! `drivers/net/usb/r8152.c` (see the built-in module docs);
//! the built-in driver (`narf-drivers-usb`'s `r8152`)
//! re-exports the core constants/types here and keeps its
//! version-switched init tables, while the `.ko`
//! (`crate::module_probe`) drives the datapath subset.

/// Admitted VID/PID table (built-in `MATCHES` parity, in
/// order). No id is added here that the built-in does not
/// already bind.
pub const DEVICE_IDS: &[(u16, u16)] = &[
    (0x0BDA, 0x8050),
    (0x0BDA, 0x8053),
    (0x0BDA, 0x8152),
    (0x0BDA, 0x8153),
    (0x0BDA, 0x8155),
    (0x0BDA, 0x8156),
    (0x0BDA, 0x8157),
    (0x045E, 0x07AB),
    (0x045E, 0x07C6),
    (0x045E, 0x0927),
    (0x045E, 0x0C5E),
    (0x04E8, 0xA101),
    (0x17EF, 0x304F),
    (0x17EF, 0x3054),
    (0x17EF, 0x3062),
    (0x17EF, 0x3069),
    (0x2357, 0x0601),
    (0x13B1, 0x0041),
    (0x0955, 0x09FF),
];

// ── OCP vendor-request protocol ────────────────────────────────

/// MCU window selector for `wIndex` (high byte).
pub const MCU_TYPE_PLA: u16 = 0x0100;
pub const MCU_TYPE_USB: u16 = 0x0000;
pub const REQT_READ: u8 = 0xC0;
pub const REQT_WRITE: u8 = 0x40;
pub const REQ_GET_REGS: u8 = 0x05;
pub const REQ_SET_REGS: u8 = 0x05;
/// Byte-enable patterns in `wIndex` low byte, shifted to the
/// accessed byte lanes.
pub const BYTE_EN_DWORD: u16 = 0xFF;
pub const BYTE_EN_WORD: u16 = 0x33;
pub const BYTE_EN_BYTE: u16 = 0x11;
pub const OCP_READ_CHUNK: usize = 64;

// ── PLA registers (datapath subset) ────────────────────────────

pub const PLA_IDR: u16 = 0xC000;
pub const PLA_RCR: u16 = 0xC010;
pub const PLA_RMS: u16 = 0xC016;
pub const PLA_MAR: u16 = 0xCD00;
pub const PLA_BACKUP: u16 = 0xD000;
pub const PLA_TCR1: u16 = 0xE612;
pub const PLA_CR: u16 = 0xE813;
pub const PLA_PHYSTATUS: u16 = 0xE908;
pub const TCR1_VERSION_MASK: u16 = 0x7CF0;
/// `PLA_CR` bits.
pub const CR_RST: u8 = 0x10;
pub const CR_RE: u8 = 0x08;
pub const CR_TE: u8 = 0x04;
/// `PLA_RCR` accept-filter bits.
pub const RCR_AAP: u32 = 1 << 0;
pub const RCR_APM: u32 = 1 << 1;
pub const RCR_AM: u32 = 1 << 2;
pub const RCR_AB: u32 = 1 << 3;
/// `PLA_PHYSTATUS` bits.
pub const PHYSTAT_1000M: u8 = 0x10;
pub const PHYSTAT_100M: u8 = 0x08;
pub const PHYSTAT_10M: u8 = 0x04;
pub const PHYSTAT_LINK: u8 = 0x02;
pub const PHYSTAT_FULL_DUP: u8 = 0x01;
/// The length of a report of the interrupt endpoint (`INTBUFSIZE`).
pub const INTR_LEN: usize = 2;
const INTR_LINK: u16 = 0x0004;
/// Failed reports in a row after which a driver stops to ask for more.
pub const MAX_INTR_ERRORS: u32 = 16;
/// RX VLAN enable registers (Linux `rtl_rx_vlan_en`).
pub const PLA_CPCR: u16 = 0xE854;
pub const CPCR_RX_VLAN: u16 = 0x0040;
pub const PLA_RCR1: u16 = 0xC012;
pub const RCR1_OUTER_VLAN: u16 = 0x0080;
pub const RCR1_INNER_VLAN: u16 = 0x0040;

// ── Descriptor formats ─────────────────────────────────────────

pub const RX_DESC_LEN: usize = 24;
pub const RX_DESC_ALIGN: usize = 8;
pub const RX_FCS_LEN: usize = 4;
pub const RX_LEN_MASK: u32 = 0x7FFF;
pub const RX_MIN_FRAME: u32 = 60;
pub const TX_FS: u32 = 1 << 31;
pub const TX_LS: u32 = 1 << 30;
pub const TX_LEN_MASK: u32 = 0x3FFFF;
pub const RX_BUF_LEN: usize = 16 * 1024;
/// v1 RX checksum report/fail bits.
pub const RX_VLAN_TAG_BIT: u32 = 1 << 16;
pub const RD_IPV4_CS: u32 = 1 << 19;
pub const RD_IPV6_CS: u32 = 1 << 20;
pub const RD_TCP_CS: u32 = 1 << 22;
pub const RD_UDP_CS: u32 = 1 << 23;
pub const RX_IPF: u32 = 1 << 23;
pub const RX_UDPF: u32 = 1 << 22;
pub const RX_TCPF: u32 = 1 << 21;
/// RTL8157 v2 descriptor geometry/bits.
pub const RX_DESC_V2_LEN: usize = 16;
pub const RX_DESC_V2_ALIGN: usize = 16;
pub const RX_V2_LEN_MASK: u32 = 0xFFFE_0000;
pub const RX_V2_LEN_SHIFT: u32 = 17;
pub const RX_V2_VLAN_TAG_BIT: u32 = 1 << 3;
pub const RX_V2_VER_MASK: u32 = 0x3;
pub const RD_IPV4_CS_V2: u32 = 1 << 14;
pub const RD_IPV6_CS_V2: u32 = 1 << 15;
pub const RD_TCP_CS_V2: u32 = 1 << 10;
pub const RD_UDP_CS_V2: u32 = 1 << 11;
pub const RX_IPF_V2: u32 = 1 << 26;
pub const RX_UDPF_V2: u32 = 1 << 25;
pub const RX_TCPF_V2: u32 = 1 << 24;
pub const TX_DESC_V2_LEN: usize = 16;
pub const TX_DESC_V2_ALIGN: usize = 16;
pub const TX_V2_LEN_SHIFT: u32 = 4;
pub const TX_V2_SIG: u32 = 0x15 << 27;

// ── SETUP packing ──────────────────────────────────────────────

pub fn ocp_read_setup(mcu: u16, addr: u16) -> (u8, u8, u16, u16) {
    (REQT_READ, REQ_GET_REGS, addr, mcu)
}
pub fn ocp_write_dword_pack(mcu: u16, addr: u16, value: u32) -> (u8, u8, u16, u16, [u8; 4]) {
    (
        REQT_WRITE,
        REQ_SET_REGS,
        addr,
        mcu | BYTE_EN_DWORD,
        value.to_le_bytes(),
    )
}
pub fn ocp_write_word_pack(mcu: u16, addr: u16, value: u16) -> (u8, u8, u16, u16, [u8; 4]) {
    let shift = addr & 2;
    let packed = (value as u32) << (shift * 8);
    (
        REQT_WRITE,
        REQ_SET_REGS,
        addr & !3,
        mcu | (BYTE_EN_WORD << shift),
        packed.to_le_bytes(),
    )
}
pub fn ocp_write_byte_pack(mcu: u16, addr: u16, value: u8) -> (u8, u8, u16, u16, [u8; 4]) {
    let shift = addr & 3;
    let packed = (value as u32) << (shift * 8);
    (
        REQT_WRITE,
        REQ_SET_REGS,
        addr & !3,
        mcu | (BYTE_EN_BYTE << shift),
        packed.to_le_bytes(),
    )
}

// ── Chip version / generation ──────────────────────────────────

/// Chip version from the `PLA_TCR1` version field (Linux
/// `rtl_version` names).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RtlVersion {
    Unknown,
    Ver01,
    Ver02,
    Ver03,
    Ver04,
    Ver05,
    Ver06,
    Ver07,
    Ver08,
    Ver09,
    Test01,
    Ver10,
    Ver11,
    Ver12,
    Ver13,
    Ver14,
    Ver15,
    Ver16,
    Ver17,
}

/// Decode a raw `PLA_TCR1` word (Linux `__rtl_get_hw_ver`
/// switch, mask applied here).
pub fn version_from_tcr1(raw: u16) -> RtlVersion {
    match raw & TCR1_VERSION_MASK {
        0x4C00 => RtlVersion::Ver01,
        0x4C10 => RtlVersion::Ver02,
        0x5C00 => RtlVersion::Ver03,
        0x5C10 => RtlVersion::Ver04,
        0x5C20 => RtlVersion::Ver05,
        0x5C30 => RtlVersion::Ver06,
        0x4800 => RtlVersion::Ver07,
        0x6000 => RtlVersion::Ver08,
        0x6010 => RtlVersion::Ver09,
        0x7010 => RtlVersion::Test01,
        0x7020 => RtlVersion::Ver10,
        0x7030 => RtlVersion::Ver11,
        0x7400 => RtlVersion::Ver12,
        0x7410 => RtlVersion::Ver13,
        0x6400 => RtlVersion::Ver14,
        0x7420 => RtlVersion::Ver15,
        0x1030 => RtlVersion::Ver16,
        0x2020 => RtlVersion::Ver17,
        _ => RtlVersion::Unknown,
    }
}

/// Chip generation. The built-in derives it from the PID
/// (`generation_for_pid`: only 0x8152 is FE); a module probe
/// is not handed the PID, so the `.ko` derives the same
/// split from the version — VER_01/02/07 are the RTL8152
/// family in every version-switched table the built-in
/// carries. Selects station-address source order + RMS.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RtlGen {
    Fe,
    GbE,
}

pub fn generation_for_version(version: RtlVersion) -> RtlGen {
    match version {
        RtlVersion::Ver01 | RtlVersion::Ver02 | RtlVersion::Ver07 => RtlGen::Fe,
        _ => RtlGen::GbE,
    }
}

/// Largest frame the generation accepts (`PLA_RMS` value).
pub fn rx_max_size(gen: RtlGen) -> u16 {
    match gen {
        RtlGen::Fe => 1522,
        RtlGen::GbE => 9216,
    }
}

/// Station-address register order for the generation.
pub fn station_address_order(gen: RtlGen) -> [u16; 2] {
    match gen {
        RtlGen::Fe => [PLA_IDR, PLA_BACKUP],
        RtlGen::GbE => [PLA_BACKUP, PLA_IDR],
    }
}

/// Validate an 8-byte station-address register read. `None`
/// for unprogrammed (all-zero/all-ones) or multicast — the
/// caller tries the other register, then fails the bind.
/// No address is ever invented.
pub fn mac_from_station_bytes(raw: &[u8; 8]) -> Option<[u8; 6]> {
    let mac: [u8; 6] = raw[..6].try_into().ok()?;
    if mac.iter().all(|&b| b == 0) || mac.iter().all(|&b| b == 0xFF) || mac[0] & 1 != 0 {
        return None;
    }
    Some(mac)
}

/// Normal-operation `PLA_RCR`: drop promiscuous, accept
/// unicast-to-us + multicast + broadcast, keep the rest.
pub fn rcr_with_accept_filters(old: u32) -> u32 {
    (old & !RCR_AAP) | RCR_APM | RCR_AM | RCR_AB
}

/// `PLA_CR` with receiver + transmitter enabled.
pub fn cr_with_datapath_enabled(old: u8) -> u8 {
    (old & !CR_RST) | CR_RE | CR_TE
}

/// Whether a report of the interrupt endpoint says something new to a driver
/// whose last `PLA_PHYSTATUS` was `last`, `None` before the first
/// (`intr_callback`).
pub fn link_changed(report: &[u8], last: Option<u8>) -> bool {
    let carrier = last.is_some_and(|byte| decode_link_status(byte).0);
    report
        .first_chunk()
        .is_some_and(|&word| (u16::from_le_bytes(word) & INTR_LINK != 0) != carrier)
}

/// Decode `PLA_PHYSTATUS` → (carrier, speed Mbps, full duplex).
pub fn decode_link_status(byte: u8) -> (bool, Option<u32>, Option<bool>) {
    if byte & PHYSTAT_LINK == 0 {
        return (false, None, None);
    }
    let speed = if byte & PHYSTAT_1000M != 0 {
        Some(1000)
    } else if byte & PHYSTAT_100M != 0 {
        Some(100)
    } else if byte & PHYSTAT_10M != 0 {
        Some(10)
    } else {
        None
    };
    (true, speed, Some(byte & PHYSTAT_FULL_DUP != 0))
}

/// RX VLAN enable (register, bits) for the version (Linux
/// `rtl_rx_vlan_en`).
pub fn rx_vlan_enable(version: RtlVersion) -> (u16, u16) {
    match version {
        RtlVersion::Ver01
        | RtlVersion::Ver02
        | RtlVersion::Ver03
        | RtlVersion::Ver04
        | RtlVersion::Ver05
        | RtlVersion::Ver06
        | RtlVersion::Ver07
        | RtlVersion::Ver08
        | RtlVersion::Ver09
        | RtlVersion::Ver14 => (PLA_CPCR, CPCR_RX_VLAN),
        _ => (PLA_RCR1, RCR1_OUTER_VLAN | RCR1_INNER_VLAN),
    }
}

pub fn uses_rx_desc_v2(version: RtlVersion) -> bool {
    matches!(version, RtlVersion::Ver16)
}

// ── RX checksum verdict ────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RxCsumResult {
    NotChecked,
    Good,
    Bad { ip: bool, l4: bool },
}

/// v1 verdict (Linux `r8152_rx_csum`, fail-closed deviation
/// documented in the built-in: checked-and-failed is `Bad`,
/// never conflated with not-checked).
pub fn rx_csum_result(opts2: u32, opts3: u32) -> RxCsumResult {
    if opts2 & (RD_IPV4_CS | RD_IPV6_CS) == 0 {
        return RxCsumResult::NotChecked;
    }
    let ip_fail = opts2 & RD_IPV4_CS != 0 && opts3 & RX_IPF != 0;
    let l4_fail = (opts2 & RD_UDP_CS != 0 && opts3 & RX_UDPF != 0)
        || (opts2 & RD_TCP_CS != 0 && opts3 & RX_TCPF != 0);
    if ip_fail || l4_fail {
        return RxCsumResult::Bad {
            ip: ip_fail,
            l4: l4_fail,
        };
    }
    let l4_ok = (opts2 & RD_UDP_CS != 0 && opts3 & RX_UDPF == 0)
        || (opts2 & RD_TCP_CS != 0 && opts3 & RX_TCPF == 0);
    if l4_ok {
        RxCsumResult::Good
    } else {
        RxCsumResult::NotChecked
    }
}

/// v2 verdict (Linux `r8157_rx_csum`, same deviation).
pub fn rx_csum_result_v2(opts3: u32) -> RxCsumResult {
    if opts3 & (RD_IPV4_CS_V2 | RD_IPV6_CS_V2) == 0 {
        return RxCsumResult::NotChecked;
    }
    let ip_fail = opts3 & RD_IPV4_CS_V2 != 0 && opts3 & RX_IPF_V2 != 0;
    let l4_fail = (opts3 & RD_UDP_CS_V2 != 0 && opts3 & RX_UDPF_V2 != 0)
        || (opts3 & RD_TCP_CS_V2 != 0 && opts3 & RX_TCPF_V2 != 0);
    if ip_fail || l4_fail {
        return RxCsumResult::Bad {
            ip: ip_fail,
            l4: l4_fail,
        };
    }
    let l4_ok = (opts3 & RD_UDP_CS_V2 != 0 && opts3 & RX_UDPF_V2 == 0)
        || (opts3 & RD_TCP_CS_V2 != 0 && opts3 & RX_TCPF_V2 == 0);
    if l4_ok {
        RxCsumResult::Good
    } else {
        RxCsumResult::NotChecked
    }
}

/// IPv4/UDP zero-checksum exception (RFC 768): legal even
/// when the device flagged UDPF.
pub fn ipv4_udp_zero_checksum(frame: &[u8]) -> bool {
    let read_u16 = |off: usize| -> Option<u16> {
        frame
            .get(off..off + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
    };
    let mut et_off = 12usize;
    let Some(mut ethertype) = read_u16(et_off) else {
        return false;
    };
    if ethertype == 0x8100 || ethertype == 0x88A8 {
        et_off = 16;
        let Some(inner) = read_u16(et_off) else {
            return false;
        };
        ethertype = inner;
    }
    if ethertype != 0x0800 {
        return false;
    }
    let l3 = et_off + 2;
    let Some(&vihl) = frame.get(l3) else {
        return false;
    };
    if vihl >> 4 != 4 {
        return false;
    }
    let ihl = (vihl & 0x0F) as usize * 4;
    if ihl < 20 || frame.len() < l3 + ihl + 8 {
        return false;
    }
    if frame[l3 + 9] != 17 {
        return false;
    }
    let csum_off = l3 + ihl + 6;
    frame[csum_off] == 0 && frame[csum_off + 1] == 0
}

/// Whether a segment reaches the stack (built-in rule).
pub fn rx_segment_deliverable(csum: RxCsumResult, frame: &[u8]) -> bool {
    match csum {
        RxCsumResult::Good | RxCsumResult::NotChecked => true,
        RxCsumResult::Bad { ip: true, .. } => false,
        RxCsumResult::Bad {
            ip: false,
            l4: true,
        } => ipv4_udp_zero_checksum(frame),
        RxCsumResult::Bad { .. } => false,
    }
}

// ── RX aggregation walks ───────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RxSegment {
    pub offset: usize,
    /// Delivered length (descriptor + FCS excluded).
    pub len: usize,
    pub vlan_tag: Option<u16>,
    pub csum: RxCsumResult,
}

pub fn rx_vlan_tag_from_opts2(opts2: u32) -> Option<u16> {
    if opts2 & RX_VLAN_TAG_BIT != 0 {
        Some(((opts2 & 0xFFFF) as u16).swap_bytes())
    } else {
        None
    }
}
pub fn rx_len_v2(opts1: u32) -> u32 {
    (opts1 & RX_V2_LEN_MASK) >> RX_V2_LEN_SHIFT
}
pub fn rx_vlan_tag_v2(opts1: u32, opts2: u32) -> Option<u16> {
    if opts1 & RX_V2_VLAN_TAG_BIT != 0 {
        Some((((opts2 >> 16) & 0xFFFF) as u16).swap_bytes())
    } else {
        None
    }
}

/// Fixed-buffer RX walk (v1 or v2 geometry): stops at the
/// first implausible length — the stream cannot resync past
/// a bad descriptor (built-in parity).
#[derive(Debug)]
pub struct RxWalk<'a> {
    buf: &'a [u8],
    off: usize,
    v2: bool,
}

impl<'a> RxWalk<'a> {
    pub fn new(buf: &'a [u8], v2: bool) -> Self {
        Self { buf, off: 0, v2 }
    }
}

impl Iterator for RxWalk<'_> {
    type Item = RxSegment;
    fn next(&mut self) -> Option<RxSegment> {
        let (desc_len, align) = if self.v2 {
            (RX_DESC_V2_LEN, RX_DESC_V2_ALIGN)
        } else {
            (RX_DESC_LEN, RX_DESC_ALIGN)
        };
        if self.off + desc_len > self.buf.len() {
            return None;
        }
        let word = |o: usize| {
            u32::from_le_bytes([
                self.buf[o],
                self.buf[o + 1],
                self.buf[o + 2],
                self.buf[o + 3],
            ])
        };
        let opts1 = word(self.off);
        let opts2 = word(self.off + 4);
        let opts3 = word(self.off + 8);
        let pkt_len = if self.v2 {
            rx_len_v2(opts1) as usize
        } else {
            (opts1 & RX_LEN_MASK) as usize
        };
        if pkt_len < RX_MIN_FRAME as usize || self.off + desc_len + pkt_len > self.buf.len() {
            return None;
        }
        let seg = RxSegment {
            offset: self.off + desc_len,
            len: pkt_len - RX_FCS_LEN,
            vlan_tag: if self.v2 {
                rx_vlan_tag_v2(opts1, opts2)
            } else {
                rx_vlan_tag_from_opts2(opts2)
            },
            csum: if self.v2 {
                rx_csum_result_v2(opts3)
            } else {
                rx_csum_result(opts2, opts3)
            },
        };
        self.off = (self.off + desc_len + pkt_len + align - 1) & !(align - 1);
        Some(seg)
    }
}

// ── TX descriptor encode (plain, no offloads) ──────────────────

/// Total segment length for `frame_len` (descriptor + frame
/// + padding), or `None` over the descriptor length cap.
pub fn tx_segment_len(frame_len: usize, v2: bool) -> Option<usize> {
    if frame_len > TX_LEN_MASK as usize {
        return None;
    }
    let (desc, align) = if v2 {
        (TX_DESC_V2_LEN, TX_DESC_V2_ALIGN)
    } else {
        (8, 4)
    };
    Some((desc + frame_len + align - 1) & !(align - 1))
}

/// Write the plain TX descriptor into `out[..desc_len]`
/// (opts2 = 0: no checksum/TSO/VLAN offload requested).
pub fn tx_descriptor(frame_len: usize, v2: bool, out: &mut [u8]) -> Option<usize> {
    let total = tx_segment_len(frame_len, v2)?;
    let opts1 = (frame_len as u32 & TX_LEN_MASK) | TX_FS | TX_LS;
    out.get_mut(..4)?.copy_from_slice(&opts1.to_le_bytes());
    out.get_mut(4..8)?.copy_from_slice(&0u32.to_le_bytes());
    if v2 {
        out.get_mut(8..12)?
            .copy_from_slice(&((frame_len as u32) << TX_V2_LEN_SHIFT).to_le_bytes());
        out.get_mut(12..16)?
            .copy_from_slice(&TX_V2_SIG.to_le_bytes());
    }
    Some(total)
}

/// Put an 802.1Q tag back into the stripped frame at `offset` of `buf`, as
/// `skb_vlan_push` does: the addresses move 4 bytes down, over the end of the
/// descriptor in front of the frame. Returns where the tagged frame starts; it
/// is 4 bytes longer. `None` if there is no such room, or no whole header.
pub fn push_vlan_tag(buf: &mut [u8], offset: usize, len: usize, tag: u16) -> Option<usize> {
    let start = offset.checked_sub(4)?;
    if len < 14 || buf.len() < offset.checked_add(len)? {
        return None;
    }
    buf.copy_within(offset..offset + 12, start);
    buf[start + 12..start + 14].copy_from_slice(&[0x81, 0x00]);
    buf[start + 14..start + 16].copy_from_slice(&tag.to_be_bytes());
    Some(start)
}

// ── Descriptor walk ────────────────────────────────────────────

/// Vendor-interface (0xFF) bulk pair and interrupt endpoint
/// (built-in finder rule, last descriptor wins per slot).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub config_value: u8,
    pub bulk_in_ep: u8,
    pub bulk_out_ep: u8,
    pub intr_ep: u8,
}

pub fn find_function(cfg: &[u8]) -> Option<Function> {
    let config_value = if cfg.len() >= 9 && cfg[1] == 0x02 {
        cfg[5]
    } else {
        1
    };
    let mut in_vendor = false;
    let mut bulk_in = 0u8;
    let mut bulk_out = 0u8;
    let mut intr = 0u8;
    let mut i = 0usize;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        let desc = &cfg[i..i + len];
        match desc[1] {
            0x04 if len >= 9 => in_vendor = desc[5] == 0xFF,
            0x05 if in_vendor && len >= 7 && desc[3] & 0x03 == 2 => {
                if desc[2] & 0x80 != 0 {
                    bulk_in = desc[2];
                } else {
                    bulk_out = desc[2];
                }
            }
            0x05 if in_vendor && len >= 7 && desc[3] & 0x03 == 3 && desc[2] & 0x80 != 0 => {
                intr = desc[2];
            }
            _ => {}
        }
        i += len;
    }
    if bulk_in == 0 || bulk_out == 0 || intr == 0 {
        return None;
    }
    Some(Function {
        config_value,
        bulk_in_ep: bulk_in,
        bulk_out_ep: bulk_out,
        intr_ep: intr,
    })
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn ocp_packing_and_version() {
        assert_eq!(
            ocp_read_setup(MCU_TYPE_PLA, PLA_IDR),
            (0xC0, 5, 0xC000, 0x0100)
        );
        let (_, _, wv, wi, data) = ocp_write_byte_pack(MCU_TYPE_PLA, PLA_CR, CR_RST);
        assert_eq!((wv, wi), (0xE810, 0x0100 | (0x11 << 3)));
        assert_eq!(data, [0, 0, 0, CR_RST]);
        let (_, _, wv, wi, _) = ocp_write_word_pack(MCU_TYPE_PLA, PLA_RMS, 9216);
        assert_eq!((wv, wi), (0xC014, 0x0100 | (0x33 << 2)));
        assert_eq!(version_from_tcr1(0x4C00), RtlVersion::Ver01);
        assert_eq!(version_from_tcr1(0x1030), RtlVersion::Ver16);
        assert_eq!(version_from_tcr1(0xFFFF), RtlVersion::Unknown);
        assert_eq!(generation_for_version(RtlVersion::Ver07), RtlGen::Fe);
        assert_eq!(generation_for_version(RtlVersion::Ver08), RtlGen::GbE);
        assert_eq!(rx_max_size(RtlGen::Fe), 1522);
        assert!(uses_rx_desc_v2(RtlVersion::Ver16));
        assert!(!uses_rx_desc_v2(RtlVersion::Ver17));
    }

    #[test]
    fn mac_and_filters() {
        assert_eq!(
            mac_from_station_bytes(&[0, 0x0B, 0xDA, 1, 2, 3, 0, 0]),
            Some([0, 0x0B, 0xDA, 1, 2, 3])
        );
        assert_eq!(mac_from_station_bytes(&[0; 8]), None);
        assert_eq!(mac_from_station_bytes(&[0xFF; 8]), None);
        assert_eq!(mac_from_station_bytes(&[1, 0, 0, 0, 0, 1, 0, 0]), None);
        assert_eq!(rcr_with_accept_filters(RCR_AAP), RCR_APM | RCR_AM | RCR_AB);
        assert_eq!(cr_with_datapath_enabled(CR_RST), CR_RE | CR_TE);
        assert_eq!(
            decode_link_status(PHYSTAT_LINK | PHYSTAT_1000M | PHYSTAT_FULL_DUP),
            (true, Some(1000), Some(true))
        );
        assert_eq!(decode_link_status(0), (false, None, None));
        assert_eq!(station_address_order(RtlGen::GbE), [PLA_BACKUP, PLA_IDR]);
    }

    fn aggregate(v2: bool, frames: &[usize]) -> Vec<u8> {
        let (desc, align) = if v2 { (16, 16) } else { (24, 8) };
        let mut buf = Vec::new();
        for &flen in frames {
            let pkt_len = flen + RX_FCS_LEN;
            let start = buf.len();
            buf.resize(start + desc, 0);
            let opts1 = if v2 {
                (pkt_len as u32) << RX_V2_LEN_SHIFT
            } else {
                pkt_len as u32
            };
            buf[start..start + 4].copy_from_slice(&opts1.to_le_bytes());
            buf.resize(start + desc + pkt_len, 0x5A);
            while buf.len() % align != 0 {
                buf.push(0);
            }
        }
        buf
    }

    #[test]
    fn rx_walks_v1_and_v2() {
        for v2 in [false, true] {
            let buf = aggregate(v2, &[60, 100]);
            let segs: Vec<RxSegment> = RxWalk::new(&buf, v2).collect();
            assert_eq!(segs.len(), 2, "v2={v2}");
            assert_eq!(segs[0].len, 60);
            assert_eq!(segs[1].len, 100);
            assert_eq!(segs[0].csum, RxCsumResult::NotChecked);
        }
        // Corrupt length stops the walk.
        let mut buf = aggregate(false, &[60]);
        buf[0..4].copy_from_slice(&10u32.to_le_bytes());
        assert_eq!(RxWalk::new(&buf, false).count(), 0);
    }

    #[test]
    fn tx_descriptor_and_vlan_splice() {
        let mut out = [0u8; 16];
        assert_eq!(tx_descriptor(60, false, &mut out), Some(68));
        assert_eq!(
            u32::from_le_bytes([out[0], out[1], out[2], out[3]]),
            TX_FS | TX_LS | 60
        );
        assert_eq!(tx_descriptor(60, true, &mut out), Some(80));
        assert_eq!(
            u32::from_le_bytes([out[12], out[13], out[14], out[15]]),
            TX_V2_SIG
        );
        assert_eq!(tx_segment_len(TX_LEN_MASK as usize + 1, false), None);
    }

    #[test]
    fn a_vlan_tag_goes_back_in_front_of_the_ethertype() {
        // A descriptor, then the stripped frame.
        let mut buf = [0u8; RX_DESC_LEN + 60];
        for (i, byte) in buf[RX_DESC_LEN..].iter_mut().enumerate() {
            *byte = i as u8 + 1;
        }
        let stripped = buf[RX_DESC_LEN..].to_vec();
        let start = push_vlan_tag(&mut buf, RX_DESC_LEN, 60, 0x0064).expect("room");
        assert_eq!(start, RX_DESC_LEN - 4);
        let tagged = &buf[start..start + 64];
        assert_eq!(tagged[..12], stripped[..12]);
        assert_eq!(tagged[12..16], [0x81, 0x00, 0x00, 0x64]);
        assert_eq!(tagged[16..], stripped[12..]);
        // No room in front of it, no whole header, or past the end.
        assert_eq!(push_vlan_tag(&mut buf, 3, 60, 1), None);
        assert_eq!(push_vlan_tag(&mut buf, RX_DESC_LEN, 13, 1), None);
        assert_eq!(push_vlan_tag(&mut buf, RX_DESC_LEN, 61, 1), None);
    }

    #[test]
    fn find_function_and_csum_verdict() {
        #[rustfmt::skip]
        let cfg: &[u8] = &[
            9, 2, 0, 0, 1, 1, 0, 0x80, 0x32,
            9, 4, 0, 0, 3, 0xFF, 0xFF, 0, 0,
            7, 5, 0x81, 2, 0, 4, 0,
            7, 5, 0x02, 2, 0, 4, 0,
            7, 5, 0x83, 3, 2, 0, 8,
        ];
        let f = find_function(cfg).expect("function");
        assert_eq!((f.bulk_in_ep, f.bulk_out_ep, f.intr_ep), (0x81, 0x02, 0x83));
        assert_eq!(find_function(&cfg[..cfg.len() - 7]), None);
        assert_eq!(
            rx_csum_result(RD_IPV4_CS | RD_TCP_CS, RX_TCPF),
            RxCsumResult::Bad {
                ip: false,
                l4: true
            }
        );
        assert_eq!(
            rx_csum_result(RD_IPV4_CS | RD_TCP_CS, 0),
            RxCsumResult::Good
        );
        assert_eq!(rx_csum_result(0, RX_TCPF), RxCsumResult::NotChecked);
        assert!(!rx_segment_deliverable(
            RxCsumResult::Bad {
                ip: true,
                l4: false
            },
            &[0u8; 60]
        ));
    }
}
