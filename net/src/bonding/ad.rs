// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The LACPDU codec of `drivers/net/bonding/bond_3ad.c`. The state machines
//! that send and answer LACPDUs are not here yet: a received one is checked
//! and consumed.

/// One LACP actor/partner information set (IEEE 802.3ad
/// §43.4.2.2): the identity a bond slave advertises and the
/// partner state it records. Pure codec for the 802.3ad
/// remainder (#4074); the aggregator state machine and slow-
/// protocol socket wiring are the next slice.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LacpInfo {
    pub system_priority: u16,
    pub system: [u8; 6],
    pub key: u16,
    pub port_priority: u16,
    pub port: u16,
    /// State bits: activity/timeout/aggregation/sync/
    /// collecting/distributing/defaulted/expired.
    pub state: u8,
}

/// LACP state bits (802.3ad §43.4.2.2).
pub const LACP_STATE_ACTIVITY: u8 = 1 << 0;
pub const LACP_STATE_TIMEOUT: u8 = 1 << 1;
pub const LACP_STATE_AGGREGATION: u8 = 1 << 2;
pub const LACP_STATE_SYNC: u8 = 1 << 3;
pub const LACP_STATE_COLLECTING: u8 = 1 << 4;
pub const LACP_STATE_DISTRIBUTING: u8 = 1 << 5;
pub const LACP_STATE_DEFAULTED: u8 = 1 << 6;
pub const LACP_STATE_EXPIRED: u8 = 1 << 7;

/// Encoded LACPDU length: subtype+version, actor TLV (20),
/// partner TLV (20), collector TLV (16), terminator (2).
pub const LACP_PDU_LEN: usize = 2 + 20 + 20 + 16 + 2;

fn lacp_write_info(out: &mut [u8], tlv_type: u8, info: &LacpInfo) {
    out[0] = tlv_type;
    out[1] = 20;
    out[2..4].copy_from_slice(&info.system_priority.to_be_bytes());
    out[4..10].copy_from_slice(&info.system);
    out[10..12].copy_from_slice(&info.key.to_be_bytes());
    out[12..14].copy_from_slice(&info.port_priority.to_be_bytes());
    out[14..16].copy_from_slice(&info.port.to_be_bytes());
    out[16] = info.state;
    out[17..20].fill(0);
}

fn lacp_read_info(bytes: &[u8], tlv_type: u8) -> Option<LacpInfo> {
    if bytes.len() < 20 || bytes[0] != tlv_type || bytes[1] != 20 {
        return None;
    }
    Some(LacpInfo {
        system_priority: u16::from_be_bytes([bytes[2], bytes[3]]),
        system: bytes[4..10].try_into().ok()?,
        key: u16::from_be_bytes([bytes[10], bytes[11]]),
        port_priority: u16::from_be_bytes([bytes[12], bytes[13]]),
        port: u16::from_be_bytes([bytes[14], bytes[15]]),
        state: bytes[16],
    })
}

/// Encode an LACPDU (slow-protocols subtype 1, version 1)
/// with actor, partner and a zero collector TLV.
pub fn lacp_pdu_encode(actor: &LacpInfo, partner: &LacpInfo) -> [u8; LACP_PDU_LEN] {
    let mut out = [0u8; LACP_PDU_LEN];
    out[0] = 1;
    out[1] = 1;
    lacp_write_info(&mut out[2..22], 1, actor);
    lacp_write_info(&mut out[22..42], 2, partner);
    out[42] = 3;
    out[43] = 16;
    out
}

/// Decode an LACPDU; `None` on wrong subtype/version, TLV
/// type/length, or a missing terminator — a malformed PDU
/// must never update partner state.
pub fn lacp_pdu_decode(bytes: &[u8]) -> Option<(LacpInfo, LacpInfo)> {
    if bytes.len() < LACP_PDU_LEN || bytes[0] != 1 || bytes[1] != 1 {
        return None;
    }
    if bytes[42] != 3 || bytes[43] != 16 || bytes[58] != 0 || bytes[59] != 0 {
        return None;
    }
    Some((
        lacp_read_info(&bytes[2..22], 1)?,
        lacp_read_info(&bytes[22..42], 2)?,
    ))
}

#[cfg(test)]
mod w2l5_lacp_tests {
    use super::*;

    #[test]
    fn lacp_pdu_round_trip_and_rejects() {
        let actor = LacpInfo {
            system_priority: 0x8000,
            system: [0x02, 0, 0, 0, 0, 1],
            key: 7,
            port_priority: 0x8000,
            port: 3,
            state: LACP_STATE_ACTIVITY | LACP_STATE_AGGREGATION | LACP_STATE_SYNC,
        };
        let partner = LacpInfo {
            system: [0x02, 0, 0, 0, 0, 2],
            port: 9,
            ..actor
        };
        let pdu = lacp_pdu_encode(&actor, &partner);
        assert_eq!(lacp_pdu_decode(&pdu), Some((actor, partner)));
        let mut bad = pdu;
        bad[0] = 2;
        assert!(lacp_pdu_decode(&bad).is_none());
        bad = pdu;
        bad[22] = 1;
        assert!(lacp_pdu_decode(&bad).is_none());
        assert!(lacp_pdu_decode(&pdu[..40]).is_none());
    }
}
