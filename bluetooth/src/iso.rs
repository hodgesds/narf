// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! LE Isochronous Channels (LE Audio kernel slice, #4062): CIG/CIS
//! HCI command builders (Bluetooth Core Vol 4 Part E §7.8.97–§7.8.103,
//! §7.8.109–§7.8.110).
//!
//! Present before this slice: the ISO data packet codec
//! (`hci::IsoData`) and raw ISO delivery to the hci_sock queue.
//! This module adds the command side a CIS central/peripheral needs
//! to ask the controller for isochronous streams: Set CIG
//! Parameters, Create CIS, Remove CIG, Accept/Reject CIS Request,
//! plus the Setup/Remove ISO Data Path opcodes. Builders are pure
//! encoders with range validation; issuing them, tracking the LE
//! CIS Established / CIS Request subevents in the pump, the ISO
//! socket type, and BIG remain the #4062 remainder. No hardware
//! claim: fixture-validated against the spec layouts only.

extern crate alloc;

use alloc::vec::Vec;

/// One CIS within a CIG (`HCI_LE_Set_CIG_Parameters` per-CIS block,
/// §7.8.97): 9 bytes on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CisParams {
    pub cis_id: u8,
    /// Max SDU central→peripheral, 0..=4095.
    pub max_sdu_c_to_p: u16,
    /// Max SDU peripheral→central, 0..=4095.
    pub max_sdu_p_to_c: u16,
    /// PHY bitmask central→peripheral (bit 0 = 1M, 1 = 2M, 2 = Coded).
    pub phy_c_to_p: u8,
    /// PHY bitmask peripheral→central.
    pub phy_p_to_c: u8,
    /// Retransmission number central→peripheral, 0..=15.
    pub rtn_c_to_p: u8,
    /// Retransmission number peripheral→central, 0..=15.
    pub rtn_p_to_c: u8,
}

/// `HCI_LE_Set_CIG_Parameters` parameters (§7.8.97).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CigParams<'a> {
    pub cig_id: u8,
    /// SDU interval central→peripheral in µs, 255..=0x0F_FFFF (24-bit).
    pub sdu_interval_c_to_p: u32,
    /// SDU interval peripheral→central in µs, 255..=0x0F_FFFF.
    pub sdu_interval_p_to_c: u32,
    /// Worst-case sleep clock accuracy, 0..=7 (0 = 251–500 ppm …
    /// 7 = 0–20 ppm).
    pub worst_case_sca: u8,
    /// 0 = sequential, 1 = interleaved.
    pub packing: u8,
    /// 0 = unframed, 1 = framed.
    pub framing: u8,
    /// Max transport latency central→peripheral in ms, 5..=4000.
    pub max_transport_latency_c_to_p: u16,
    /// Max transport latency peripheral→central in ms, 5..=4000.
    pub max_transport_latency_p_to_c: u16,
    /// 1..=31 CISes.
    pub cis: &'a [CisParams],
}

fn phy_valid(phy: u8) -> bool {
    phy != 0 && phy & !0x07 == 0
}

/// Encode `HCI_LE_Set_CIG_Parameters`. `None` on any out-of-range
/// field (the controller would answer Invalid HCI Command
/// Parameters; refusing locally keeps a bad CIG from half-applying).
pub fn encode_set_cig_parameters(p: &CigParams<'_>) -> Option<Vec<u8>> {
    if !(255..=0x0f_ffff).contains(&p.sdu_interval_c_to_p)
        || !(255..=0x0f_ffff).contains(&p.sdu_interval_p_to_c)
        || p.worst_case_sca > 7
        || p.packing > 1
        || p.framing > 1
        || !(5..=4000).contains(&p.max_transport_latency_c_to_p)
        || !(5..=4000).contains(&p.max_transport_latency_p_to_c)
        || p.cis.is_empty()
        || p.cis.len() > 31
    {
        return None;
    }
    let mut out = Vec::with_capacity(15 + 9 * p.cis.len());
    out.push(p.cig_id);
    out.extend_from_slice(&p.sdu_interval_c_to_p.to_le_bytes()[..3]);
    out.extend_from_slice(&p.sdu_interval_p_to_c.to_le_bytes()[..3]);
    out.push(p.worst_case_sca);
    out.push(p.packing);
    out.push(p.framing);
    out.extend_from_slice(&p.max_transport_latency_c_to_p.to_le_bytes());
    out.extend_from_slice(&p.max_transport_latency_p_to_c.to_le_bytes());
    out.push(p.cis.len() as u8);
    for cis in p.cis {
        if cis.max_sdu_c_to_p > 4095
            || cis.max_sdu_p_to_c > 4095
            || !phy_valid(cis.phy_c_to_p)
            || !phy_valid(cis.phy_p_to_c)
            || cis.rtn_c_to_p > 15
            || cis.rtn_p_to_c > 15
        {
            return None;
        }
        out.push(cis.cis_id);
        out.extend_from_slice(&cis.max_sdu_c_to_p.to_le_bytes());
        out.extend_from_slice(&cis.max_sdu_p_to_c.to_le_bytes());
        out.push(cis.phy_c_to_p);
        out.push(cis.phy_p_to_c);
        out.push(cis.rtn_c_to_p);
        out.push(cis.rtn_p_to_c);
    }
    Some(out)
}

/// Encode `HCI_LE_Create_CIS` (§7.8.99): CIS_Count, then per CIS
/// the CIS connection handle and the ACL connection handle it rides
/// on. 1..=31 pairs; handles are 12-bit.
pub fn encode_create_cis(pairs: &[(u16, u16)]) -> Option<Vec<u8>> {
    if pairs.is_empty() || pairs.len() > 31 {
        return None;
    }
    let mut out = Vec::with_capacity(1 + 4 * pairs.len());
    out.push(pairs.len() as u8);
    for &(cis_handle, acl_handle) in pairs {
        if cis_handle > 0x0fff || acl_handle > 0x0fff {
            return None;
        }
        out.extend_from_slice(&cis_handle.to_le_bytes());
        out.extend_from_slice(&acl_handle.to_le_bytes());
    }
    Some(out)
}

/// Encode `HCI_LE_Remove_CIG` (§7.8.100): the CIG_ID alone.
pub fn encode_remove_cig(cig_id: u8) -> [u8; 1] {
    [cig_id]
}

/// Encode `HCI_LE_Accept_CIS_Request` (§7.8.101): the CIS
/// connection handle from the LE CIS Request subevent.
pub fn encode_accept_cis_request(cis_handle: u16) -> Option<[u8; 2]> {
    (cis_handle <= 0x0fff).then(|| cis_handle.to_le_bytes())
}

/// Encode `HCI_LE_Reject_CIS_Request` (§7.8.102): handle + reason
/// (an HCI error code, e.g. 0x0D Connection Rejected due to Limited
/// Resources).
pub fn encode_reject_cis_request(cis_handle: u16, reason: u8) -> Option<[u8; 3]> {
    if cis_handle > 0x0fff {
        return None;
    }
    let h = cis_handle.to_le_bytes();
    Some([h[0], h[1], reason])
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;
    use crate::opcode as op;

    fn smoke_iso_cig_cis_builders() -> TestResult {
        // Opcodes (Vol 4 Part E §7.8.97+): OGF 0x08.
        if op::HCI_LE_SET_CIG_PARAMETERS != 0x2062
            || op::HCI_LE_CREATE_CIS != 0x2064
            || op::HCI_LE_REMOVE_CIG != 0x2065
            || op::HCI_LE_ACCEPT_CIS_REQUEST != 0x2066
            || op::HCI_LE_REJECT_CIS_REQUEST != 0x2067
            || op::HCI_LE_SETUP_ISO_DATA_PATH != 0x206e
            || op::HCI_LE_REMOVE_ISO_DATA_PATH != 0x206f
        {
            return TestResult::Fail("ISO HCI opcodes wrong");
        }
        // One CIS, 10 ms SDU interval both ways (LC3 10 ms frame),
        // 40-byte SDUs on 2M PHY.
        let cis = [CisParams {
            cis_id: 0,
            max_sdu_c_to_p: 40,
            max_sdu_p_to_c: 40,
            phy_c_to_p: 0x02,
            phy_p_to_c: 0x02,
            rtn_c_to_p: 2,
            rtn_p_to_c: 2,
        }];
        let params = CigParams {
            cig_id: 1,
            sdu_interval_c_to_p: 10_000,
            sdu_interval_p_to_c: 10_000,
            worst_case_sca: 0,
            packing: 0,
            framing: 0,
            max_transport_latency_c_to_p: 10,
            max_transport_latency_p_to_c: 10,
            cis: &cis,
        };
        let Some(enc) = encode_set_cig_parameters(&params) else {
            return TestResult::Fail("valid CIG parameters refused");
        };
        // 15-byte header + one 9-byte CIS block.
        if enc.len() != 24
            || enc[0] != 1
            || enc[1..4] != [0x10, 0x27, 0x00]
            || enc[14] != 1
            || enc[15] != 0
            || enc[16..18] != [40, 0]
            || enc[20] != 0x02
            || enc[22] != 2
        {
            return TestResult::Fail("Set CIG Parameters encoding wrong");
        }
        // Out-of-range fields refuse, never truncate.
        let mut bad = params;
        bad.sdu_interval_c_to_p = 254;
        if encode_set_cig_parameters(&bad).is_some() {
            return TestResult::Fail("SDU interval below 255 accepted");
        }
        let mut bad_cis = cis;
        bad_cis[0].max_sdu_c_to_p = 4096;
        bad = params;
        bad.cis = &bad_cis;
        if encode_set_cig_parameters(&bad).is_some() {
            return TestResult::Fail("Max SDU above 4095 accepted");
        }
        bad = params;
        bad.cis = &[];
        if encode_set_cig_parameters(&bad).is_some() {
            return TestResult::Fail("empty CIG accepted");
        }
        // Create CIS: count + (CIS, ACL) handle pairs.
        let Some(create) = encode_create_cis(&[(0x0040, 0x0001), (0x0041, 0x0001)]) else {
            return TestResult::Fail("valid Create CIS refused");
        };
        if create != [2, 0x40, 0, 1, 0, 0x41, 0, 1, 0] {
            return TestResult::Fail("Create CIS encoding wrong");
        }
        if encode_create_cis(&[]).is_some() || encode_create_cis(&[(0x1000, 1)]).is_some() {
            return TestResult::Fail("Create CIS accepted bad handles/count");
        }
        if encode_remove_cig(1) != [1]
            || encode_accept_cis_request(0x40) != Some([0x40, 0])
            || encode_accept_cis_request(0x1000).is_some()
            || encode_reject_cis_request(0x40, 0x0d) != Some([0x40, 0, 0x0d])
        {
            return TestResult::Fail("Remove/Accept/Reject CIS encoding wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/iso", smoke_iso_cig_cis_builders);
}

/// `HCI_LE_Create_BIG` parameters (Bluetooth Core Vol 4 Part E
/// §7.8.103, #4062 BIG remainder): a broadcast isochronous
/// group on an advertising handle. Encoders are pure with
/// range validation, like the CIG builders above; issuing
/// them and tracking LE BIG Complete remain the remainder.
/// No hardware claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BigParams {
    pub big_handle: u8,
    pub adv_handle: u8,
    /// 1..=31 broadcast isochronous streams.
    pub num_bis: u8,
    /// SDU interval in µs, 255..=0x0F_FFFF (24-bit).
    pub sdu_interval: u32,
    /// Max SDU, 1..=4095.
    pub max_sdu: u16,
    /// Max transport latency in ms, 5..=4000.
    pub max_transport_latency: u16,
    /// Retransmission number, 0..=30.
    pub rtn: u8,
    /// PHY: exactly one of 1M (1), 2M (2), Coded (4).
    pub phy: u8,
    /// 0 = sequential, 1 = interleaved.
    pub packing: u8,
    /// 0 = unframed, 1 = framed.
    pub framing: u8,
    /// Broadcast code; all-zero when unencrypted.
    pub broadcast_code: [u8; 16],
    pub encrypted: bool,
}

/// Encode `HCI_LE_Create_BIG` (31 bytes). `None` on any
/// out-of-range field, including an encryption flag whose
/// broadcast code is all zero (the controller would accept a
/// guessable code; refusing locally is the honest failure).
pub fn encode_create_big(p: &BigParams) -> Option<[u8; 31]> {
    if !(1..=31).contains(&p.num_bis)
        || !(255..=0x0f_ffff).contains(&p.sdu_interval)
        || !(1..=4095).contains(&p.max_sdu)
        || !(5..=4000).contains(&p.max_transport_latency)
        || p.rtn > 30
        || !matches!(p.phy, 1 | 2 | 4)
        || p.packing > 1
        || p.framing > 1
        || (p.encrypted && p.broadcast_code == [0; 16])
        || (!p.encrypted && p.broadcast_code != [0; 16])
    {
        return None;
    }
    let mut out = [0u8; 31];
    out[0] = p.big_handle;
    out[1] = p.adv_handle;
    out[2] = p.num_bis;
    out[3..6].copy_from_slice(&p.sdu_interval.to_le_bytes()[..3]);
    out[6..8].copy_from_slice(&p.max_sdu.to_le_bytes());
    out[8..10].copy_from_slice(&p.max_transport_latency.to_le_bytes());
    out[10] = p.rtn;
    out[11] = p.phy;
    out[12] = p.packing;
    out[13] = p.framing;
    out[14] = u8::from(p.encrypted);
    out[15..31].copy_from_slice(&p.broadcast_code);
    Some(out)
}

/// Encode `HCI_LE_Terminate_BIG` (§7.8.104): handle + reason
/// (an HCI error code, e.g. 0x16 Connection Terminated by
/// Local Host).
pub fn encode_terminate_big(big_handle: u8, reason: u8) -> [u8; 2] {
    [big_handle, reason]
}

#[cfg(test)]
mod w2l5_big_tests {
    use super::*;

    fn params() -> BigParams {
        BigParams {
            big_handle: 1,
            adv_handle: 2,
            num_bis: 2,
            sdu_interval: 10_000,
            max_sdu: 100,
            max_transport_latency: 50,
            rtn: 2,
            phy: 2,
            packing: 0,
            framing: 0,
            broadcast_code: [0; 16],
            encrypted: false,
        }
    }

    #[test]
    fn create_big_layout_and_ranges() {
        let out = encode_create_big(&params()).expect("valid BIG");
        assert_eq!(out[0], 1);
        assert_eq!(out[2], 2);
        assert_eq!(&out[3..6], &[0x10, 0x27, 0x00]);
        assert_eq!(out[11], 2);
        let mut bad = params();
        bad.num_bis = 0;
        assert!(encode_create_big(&bad).is_none());
        bad = params();
        bad.phy = 3;
        assert!(encode_create_big(&bad).is_none());
        bad = params();
        bad.encrypted = true;
        assert!(encode_create_big(&bad).is_none());
        assert_eq!(encode_terminate_big(1, 0x16), [1, 0x16]);
    }
}
