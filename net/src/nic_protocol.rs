// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Version 1 copy-mode NIC control protocol, shared with loadable drivers.
//! All integers are little endian; buffers are borrowed for one synchronous
//! call. Errors are positive errno internally and negative at the C boundary.
pub const GET: u32 = 1;
pub const SET: u32 = 2;
pub const CONFIGURE: u32 = 3;
pub const STATS: u32 = 4;
pub const REGS: u32 = 5;
pub const RESTART: u32 = 6;
pub const PERMANENT: u32 = 7;
pub const STATE_LEN: usize = 48;
pub const AN: u32 = 1;
pub const FULL: u32 = 2;
pub const PAUSE_AN: u32 = 4;
pub const PAUSE_RX: u32 = 8;
pub const PAUSE_TX: u32 = 16;
pub const EEE: u32 = 32;
pub fn get(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
pub fn put(b: &mut [u8], off: usize, value: u32) {
    b[off..off + 4].copy_from_slice(&value.to_le_bytes());
}
// Linux rtl8169_counters, including the RTL8125 extended counters. Widths
// are explicit: the DMA layout contains unaligned little-endian fields.
pub const COUNTERS: &[(&str, usize, usize)] = &[
    ("tx_packets", 0, 8),
    ("rx_packets", 8, 8),
    ("tx_errors", 16, 8),
    ("rx_errors", 24, 4),
    ("rx_missed", 28, 2),
    ("align_errors", 30, 2),
    ("tx_single_collisions", 32, 4),
    ("tx_multi_collisions", 36, 4),
    ("rx_unicast", 40, 8),
    ("rx_broadcast", 48, 8),
    ("rx_multicast", 56, 4),
    ("tx_aborted", 60, 2),
    ("tx_underrun", 62, 2),
    ("tx_octets", 64, 8),
    ("rx_octets", 72, 8),
    ("rx_multicast64", 80, 8),
    ("tx_unicast64", 88, 8),
    ("tx_broadcast64", 96, 8),
    ("tx_multicast64", 104, 8),
    ("tx_pause_on", 112, 4),
    ("tx_pause_off", 116, 4),
    ("tx_pause_all", 120, 4),
    ("tx_deferred", 124, 4),
    ("tx_late_collision", 128, 4),
    ("tx_all_collision", 132, 4),
    ("tx_aborted32", 136, 4),
    ("align_errors32", 140, 4),
    ("rx_frame_too_long", 144, 4),
    ("rx_runt", 148, 4),
    ("rx_pause_on", 152, 4),
    ("rx_pause_off", 156, 4),
    ("rx_pause_all", 160, 4),
    ("rx_unknown_opcode", 164, 4),
    ("rx_mac_error", 168, 4),
    ("tx_underrun32", 172, 4),
    ("rx_mac_missed", 176, 4),
    ("rx_tcam_dropped", 180, 4),
    ("tdu", 184, 4),
    ("rdu", 188, 4),
];
