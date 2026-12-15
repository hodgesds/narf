// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pure NHI ring-0 / control-channel codec shared by both builds.
//!
//! No allocation, no I/O: the loadable `.ko` programs ring 0 with
//! exactly the register offsets, descriptor flags and CRC the
//! built-in `ring.rs` uses (Linux `drivers/thunderbolt/nhi_regs.h`
//! and `nhi.c`), and classifies firmware ownership with the built-in
//! `icm.rs` rule. The built-in CM remains the full implementation;
//! this is the fixed subset a module needs to bring ring 0 up,
//! exchange control packets, and stand down safely.

/// `REG_CAPS` (nhi_regs.h): hop count low 10 bits, version bits 23:16.
pub const REG_CAPS: u64 = 0x39640;
/// `REG_FW_STS` (nhi_regs.h): bit 0 ICM_EN, bit 31 NVM_AUTH_DONE.
pub const REG_FW_STS: u64 = 0x39944;
/// Firmware connection manager owns the fabric.
pub const FW_STS_ICM_EN: u32 = 1 << 0;
/// Smallest BAR covering every register this codec names.
pub const MIN_BAR_LEN: u64 = 0x39948;
/// Ring-0 TX descriptor base register.
pub const REG_TX_BASE: u64 = 0;
/// Ring-0 RX descriptor base register.
pub const REG_RX_BASE: u64 = 0x8000;
/// TX ring options register.
pub const REG_TX_OPT: u64 = 0x19800;
/// RX ring options register.
pub const REG_RX_OPT: u64 = 0x29800;
/// Descriptor count per ring (built-in `ring::COUNT`).
pub const RING_COUNT: usize = 16;
/// Control frame size.
pub const FRAME_LEN: usize = 256;
/// Descriptor flag: posted to hardware.
pub const DESC_POSTED: u32 = 4 << 20;
/// Descriptor flag: completed by hardware.
pub const DESC_COMPLETED: u32 = 2 << 20;
/// Intel NHI vendor id.
pub const INTEL_VENDOR: u16 = 0x8086;
/// NHI device ids (Linux `nhi_ids[]`, pci.c); mirrors `nhi::TB_DEVICE_IDS`.
pub const DEVICE_IDS: [u16; 19] = [
    0x9A1B, 0x9A1D, 0x9A1F, 0x9A21, 0x463E, 0x466D, 0xA73E, 0xA76D, 0x7EB2, 0x7EC2, 0x7EC3, 0xA833,
    0xA834, 0xE333, 0xE334, 0xE433, 0xE434, 0x4D33, 0x5781,
];
/// Barlow Ridge 40G NHI (kept separate so the table above stays a
/// plain copy of the first 19; both are registered).
pub const DEVICE_ID_BARLOW_40G: u16 = 0x5784;

/// Decoded `REG_CAPS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    /// Silicon version byte.
    pub version: u8,
    /// Hop (adapter port) count.
    pub hops: u16,
}

/// Decode `REG_CAPS`; `None` for an all-ones (absent) read or a hop
/// count outside the range the register banks can describe
/// (built-in `Ring::new` bound).
pub fn decode_caps(raw: u32) -> Option<Caps> {
    if raw == u32::MAX {
        return None;
    }
    let hops = (raw & 0x3FF) as u16;
    if hops == 0 || hops > 256 {
        return None;
    }
    Some(Caps {
        version: ((raw >> 16) & 0xFF) as u8,
        hops,
    })
}

/// Who owns the fabric, from two consecutive `REG_FW_STS` samples
/// (built-in `icm::classify` settle rule, two-sample form).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmMode {
    /// Settled with ICM_EN clear: native CM may proceed.
    Native,
    /// Settled with ICM_EN set: firmware owns it; stand down.
    FirmwareManaged,
    /// Samples disagree or are unreadable: stand down.
    Unsettled,
}

/// Classify two firmware-status samples. Ambiguity fails toward
/// standing down, never toward fighting firmware.
pub fn classify_fw(a: Option<u32>, b: Option<u32>) -> CmMode {
    match (a, b) {
        (Some(x), Some(y)) if x == y && x != u32::MAX => {
            if x & FW_STS_ICM_EN != 0 {
                CmMode::FirmwareManaged
            } else {
                CmMode::Native
            }
        }
        _ => CmMode::Unsettled,
    }
}

/// Descriptor flag word for a posted slot (built-in `Ring::post`,
/// polled form: no INTERRUPT bit — the module polls).
pub fn desc_flags(rx: bool, length: usize, kind: u8) -> u32 {
    DESC_POSTED
        | if rx {
            0
        } else {
            (length as u32 & 0xFFF) | (u32::from(kind & 0xF) << 12) | (u32::from(kind & 0xF) << 16)
        }
}

/// Completed descriptor's (length, kind), when COMPLETED is set.
pub fn desc_completed(flags: u32) -> Option<(usize, u8)> {
    (flags & DESC_COMPLETED != 0).then_some(((flags & 0xFFF) as usize, ((flags >> 12) & 0xF) as u8))
}

/// CRC32C as the control channel frames it (built-in `ring::crc`).
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for b in bytes {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82F6_3B78 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// Encode control words big-endian + CRC trailer into `out`
/// (built-in `ring::encode`); returns frame length.
pub fn encode_frame(words: &[u32], out: &mut [u8; FRAME_LEN]) -> Option<usize> {
    if words.is_empty() || words.len() > 63 {
        return None;
    }
    let len = words.len() * 4;
    for (i, word) in words.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    let crc = crc32c(&out[..len]);
    out[len..len + 4].copy_from_slice(&crc.to_be_bytes());
    Some(len + 4)
}

/// Verify a received frame's CRC and return its word count
/// (built-in `ring::decode` acceptance rule).
pub fn decode_frame_len(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 8 || bytes.len() > FRAME_LEN || bytes.len() % 4 != 0 {
        return None;
    }
    let (body, trailer) = bytes.split_at(bytes.len() - 4);
    let want = u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    (crc32c(body) == want).then_some(body.len() / 4)
}

/// Word `i` of a decoded frame.
pub fn frame_word(bytes: &[u8], i: usize) -> u32 {
    match bytes.get(i * 4..i * 4 + 4) {
        Some(b) => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        None => 0,
    }
}

/// Host-router SWITCH-space config read request words: route 0,
/// port 0, offset 0, `length` dwords, sequence `seq`
/// (`cm::Header`/`Address` encoding; kind 1 = TB_CFG_PKG_READ).
/// Switch offset 0 is the router header (max port / depth), the
/// first read every CM issues to the host router.
pub fn host_router_read_words(seq: u8, length: u8) -> [u32; 3] {
    // Header: route 0 in both dwords.
    // Address: offset[12:0]=0 | length[18:13] | port[24:19]=0 |
    // space[26:25]=2 (SWITCH) | seq[28:27].
    let addr = (u32::from(length & 0x3F) << 13) | (2 << 25) | (u32::from(seq & 3) << 27);
    [0, 0, addr]
}

/// Whether a received frame answers the host-router read with
/// sequence `seq`: kind 1, route 0 (reply bit masked), SWITCH space,
/// matching sequence, at least the address word plus one data word.
/// Mirrors `control::match_reply` for this one transaction shape.
pub fn is_host_router_reply(kind: u8, bytes: &[u8], seq: u8) -> bool {
    if kind != 1 || decode_frame_len(bytes).is_none_or(|w| w < 4) {
        return false;
    }
    let route_hi = frame_word(bytes, 0) & 0x003F_FFFF;
    let route_lo = frame_word(bytes, 1);
    let addr = frame_word(bytes, 2);
    route_hi == 0 && route_lo == 0 && (addr >> 25) & 3 == 2 && ((addr >> 27) & 3) as u8 == seq & 3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_decode_and_bounds() {
        assert_eq!(
            decode_caps((0x40 << 16) | 18),
            Some(Caps {
                version: 0x40,
                hops: 18
            })
        );
        assert_eq!(decode_caps(u32::MAX), None);
        assert_eq!(decode_caps(0x40 << 16), None);
        assert_eq!(decode_caps(300), None);
    }

    #[test]
    fn icm_classify_fails_toward_stand_down() {
        assert_eq!(
            classify_fw(Some(0x8000_0000), Some(0x8000_0000)),
            CmMode::Native
        );
        assert_eq!(
            classify_fw(Some(0x8000_0001), Some(0x8000_0001)),
            CmMode::FirmwareManaged
        );
        assert_eq!(classify_fw(Some(0), Some(1)), CmMode::Unsettled);
        assert_eq!(classify_fw(None, Some(0)), CmMode::Unsettled);
        assert_eq!(
            classify_fw(Some(u32::MAX), Some(u32::MAX)),
            CmMode::Unsettled
        );
    }

    #[test]
    fn frame_roundtrip_and_reply_match() {
        let words = host_router_read_words(2, 4);
        assert_eq!(words[2], (4 << 13) | (2 << 25) | (2 << 27));
        let mut frame = [0u8; FRAME_LEN];
        // Reply shape: header + address + 4 data words.
        let reply = [0, 0, words[2], 0x0001_0203, 0, 0, 0];
        let n = encode_frame(&reply, &mut frame).unwrap();
        assert_eq!(decode_frame_len(&frame[..n]), Some(7));
        assert!(is_host_router_reply(1, &frame[..n], 2));
        assert!(!is_host_router_reply(1, &frame[..n], 3));
        assert!(!is_host_router_reply(5, &frame[..n], 2));
        frame[12] ^= 0xFF;
        assert_eq!(decode_frame_len(&frame[..n]), None);
    }

    #[test]
    fn descriptor_flags() {
        assert_eq!(desc_flags(true, 0, 0), DESC_POSTED);
        let tx = desc_flags(false, 16, 1);
        assert_eq!(tx & DESC_POSTED, DESC_POSTED);
        assert_eq!(desc_completed(tx | DESC_COMPLETED), Some((16, 1)));
        assert_eq!(desc_completed(tx), None);
    }
}
