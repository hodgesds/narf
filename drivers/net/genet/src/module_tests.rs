// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Host fixtures for the module datapath's pure decoders. Expected
//! values are Linux `mii_nway_result` priority and the `bcmgenet`
//! descriptor encodings, not round trips of the driver's encoders.

use crate::defs::*;
use crate::module_probe::resolve_aneg;

#[test]
fn aneg_priority_matches_mii_nway_result() {
    // Everything advertised and answered: 1000FD wins.
    assert_eq!(
        resolve_aneg(0x01e1, 0x01e1, 0x0300, 0x0c00),
        Some((1000, true))
    );
    // Partner answers 1000HD only.
    assert_eq!(
        resolve_aneg(0x01e1, 0x01e1, 0x0300, 0x0400),
        Some((1000, false))
    );
    // No gigabit: 100FD > 100HD > 10FD > 10HD.
    assert_eq!(resolve_aneg(0x01e1, 0x01e1, 0, 0), Some((100, true)));
    assert_eq!(resolve_aneg(0x00a1, 0x00a1, 0, 0), Some((100, false)));
    assert_eq!(resolve_aneg(0x0061, 0x0061, 0, 0), Some((10, true)));
    assert_eq!(resolve_aneg(0x0021, 0x0021, 0, 0), Some((10, false)));
    // Disjoint advertisements prove nothing.
    assert_eq!(resolve_aneg(0x0100, 0x0080, 0x0200, 0x0400), None);
    assert_eq!(resolve_aneg(0, 0, 0, 0), None);
}

#[test]
fn descriptor_encodings_match_bcmgenet() {
    // TX: length+64 status block in the high half, qtag 0x3f,
    // APPEND_CRC 0x40, SOP 0x2000, EOP 0x4000.
    assert_eq!(
        tx_desc_status(60, false),
        Some((124 << 16) | (0x3f << 7) | 0x40 | 0x2000 | 0x4000)
    );
    // DO_CSUM is 0x0010.
    assert_eq!(
        tx_desc_status(60, true),
        Some((124 << 16) | (0x3f << 7) | 0x40 | 0x10 | 0x2000 | 0x4000)
    );
    assert_eq!(tx_desc_status(0, false), None);
    assert_eq!(tx_desc_status(BUF_LENGTH - STATUS_64_LEN + 1, false), None);
    // RX arming: BUF_LENGTH with OWN 0x8000.
    assert_eq!(rx_desc_status(), (2048 << 16) | 0x8000);
    // Completed RX: length includes status block + 2-byte prefix.
    assert_eq!(rx_frame_len((126 << 16) | 0x6000), Some(60));
    // Error bits and runt lengths drop.
    assert_eq!(rx_frame_len((126 << 16) | 0x6000 | 0x0002), None);
    assert_eq!(rx_frame_len((66 << 16) | 0x6000), None);
    assert_eq!(rx_frame_len((126 << 16) | 0x2000), None);
}
