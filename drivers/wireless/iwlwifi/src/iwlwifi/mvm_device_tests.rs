// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Native API77 interface conversations after ALIVE/unified init. The real
//! configure/scan/MLME/power/RSNA/packet/retirement paths run through TFH/RFH.
use super::super::{firmware_parser_tests, runtime::model, rx_rfh::CompletionFormat};
use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;
use narf_wifi_fixtures::{udp_ipv4, DhcpServer, FakeAp, NetworkPlan};
use narf_wireless::reg::{db::Database, RegFlags, RegRule};
#[path = "mvm_active_scan_tests.rs"]
mod active_scan_tests;
#[path = "mvm_ap_device_tests.rs"]
mod ap_tests;
#[path = "mvm_he_tests.rs"]
mod he_tests;
#[path = "mvm_p2p_device_tests.rs"]
mod p2p_tests;
#[path = "mvm_rx_multi_tests.rs"]
mod rx_multi_tests;
#[path = "mvm_scheduled_tests.rs"]
mod scheduled_tests;
#[path = "mvm_smem_tests.rs"]
mod smem_tests;
#[path = "mvm_tx_amsdu_tests.rs"]
mod tx_amsdu_tests;
const OWN: [u8; 6] = [2; 6];
const AP: [u8; 6] = [2, 4, 6, 8, 10, 12];
const PMK: [u8; 32] = [0x55; 32];
const BINDING: [u8; 32] = [0xa5; 32];
const NETWORK: NetworkPlan = NetworkPlan {
    station: OWN,
    bssid: AP,
    server_ip: [10, 1, 1, 1],
    lease_ip: [10, 1, 1, 2],
    netmask: [255, 255, 255, 0],
    lease_seconds: 60,
};
fn domain() -> RegulatoryDomain {
    RegulatoryDomain {
        country_code: *b"US",
        rules: vec![RegRule {
            freq_start_mhz: 2402,
            freq_end_mhz: 2422,
            max_bandwidth_mhz: 20,
            max_power_dbm: 10,
            flags: RegFlags::empty(),
            dfs_cac_ms: 0,
        }],
    }
}
fn frequency(channel: u8) -> u32 {
    if channel <= 14 {
        2407 + 5 * u32::from(channel)
    } else {
        5000 + 5 * u32::from(channel)
    }
}
fn tlv(bytes: &mut Vec<u8>, tag: u32, body: &[u8]) {
    bytes.extend_from_slice(&tag.to_le_bytes());
    bytes.extend_from_slice(&(body.len() as u32).to_le_bytes());
    bytes.extend_from_slice(body);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
}
fn image() -> Vec<u8> {
    let mut bytes = firmware_parser_tests::mvm_image();
    bytes[72..76].copy_from_slice(&77u32.to_le_bytes());
    let parsed = super::super::parse_ucode(&bytes).unwrap();
    let mut versions = parsed.api.commands.to_vec();
    versions.extend_from_slice(&[
        2, 12, 1, 4, 0x98, 1, 1, 0, 0x9b, 1, 6, 0, 1, 2, 2, 0, 0x77, 1, 6, 0, 0x1c, 1, 9, 6, 0xc1,
        0, 0, 4, 0xf7, 5, 0, 3, 15, 5, 3, 0, 0x17, 1, 3, 0, 2, 5, 1, 0, 0xff, 5, 0, 1,
    ]);
    // Installed API77 WoWLAN/D3 inventory (`mvm_d3::D3Api::admit`).
    versions.extend_from_slice(&[
        0xe1, 1, 6, 0, 0xe0, 1, 3, 0, 0xe2, 1, 5, 0, 0xe4, 1, 4, 0, 0xd4, 1, 4, 0, 0xd3, 1, 4, 0,
        0xfd, 0xb, 99, 1, 0xfc, 0xb, 99, 1, 0xfe, 0xb, 99, 1,
    ]);
    let flags = parsed.api.flags | 1 << 16; // NEW_NSOFFL_LARGE
    tlv(&mut bytes, 48, &versions);
    tlv(&mut bytes, 29, &[0, 0, 0, 0, 0, 0, 0x10, 0x20]);
    // TLV29 API 53: TCP-SYN wake. TLV30 capabilities 17 (consolidated
    // D3/D0 image) and 41 (D0I3_END_FIRST), as every installed -77 image.
    tlv(&mut bytes, 29, &[1, 0, 0, 0, 0, 0, 0x20, 0]);
    tlv(&mut bytes, 30, &[0, 0, 0, 0, 0, 0, 2, 0]);
    tlv(&mut bytes, 30, &[1, 0, 0, 0, 0, 2, 0, 0]);
    tlv(&mut bytes, 18, &flags.to_le_bytes());
    bytes
}
fn asset(name: &'static str, bytes: &[u8], signed: bool) -> Result<Asset, &'static str> {
    let (write, read) = narf_firmware::bootstrap_authority();
    crate::firmware_asset::tests::install(&write, name, bytes, signed)
        .map_err(|_| "MVM interface fixture source install")?;
    crate::firmware_asset::load(&read, name, 16 * 1024 * 1024, signed)
        .map_err(|_| "MVM interface fixture source copy")
}
fn power() -> Vec<u8> {
    let mut b = vec![0; 64];
    b[..8].copy_from_slice(b"NIPW\x01\0\x40\0");
    b[8..40].copy_from_slice(&BINDING);
    b[40..46].copy_from_slice(&OWN);
    b[46] = 1;
    b[48..58].copy_from_slice(&[80, 81, 82, 83, 84, 85, 86, 87, 88, 89]);
    b[58..60].copy_from_slice(&128i16.to_le_bytes());
    b[60..62].copy_from_slice(&16i16.to_le_bytes());
    b
}
fn nvm() -> Vec<u8> {
    let mut b = vec![0; 28 + 110 * 4];
    b[12] = 3;
    b[16] = 3;
    b[24] = 1;
    b[28..32].copy_from_slice(&0x10bu32.to_le_bytes());
    b
}
fn envelope(frame: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 48];
    b[..2].copy_from_slice(&(frame.len() as u16).to_le_bytes());
    b[12] = 3;
    // No BA agreement exists in this native fixture. API4 encodes an
    // unaggregated packet with INVALID_BAID0x7f, including initial M1.
    b[16..20].copy_from_slice(&0x7f000000u32.to_le_bytes());
    b[32] = 40;
    b[34] = 1;
    b.extend_from_slice(frame);
    b
}
fn from_ap(ethernet: &[u8], sequence: u16) -> Vec<u8> {
    let mut b = vec![8, 2, 0, 0];
    b.extend_from_slice(&ethernet[..6]);
    b.extend_from_slice(&AP);
    b.extend_from_slice(&ethernet[6..12]);
    b.extend_from_slice(&(sequence << 4).to_le_bytes());
    b.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0]);
    b.extend_from_slice(&ethernet[12..]);
    b
}
fn ap(protected: bool) -> Result<FakeAp, &'static str> {
    if protected {
        FakeAp::wpa2(NETWORK, b"net", 1, 7, PMK, [0x22; 32])
    } else {
        FakeAp::open(NETWORK, b"net", 1, 7)
    }
    .map_err(|_| "MVM interface AP config")?
    .with_basic_1mbps()
    .map_err(|_| "MVM interface AP rate")
}
fn ht_ies() -> Vec<u8> {
    let mut ht = [0; 26];
    ht[0] = 0x2c;
    ht[2] = 19;
    ht[3] = 0xff;
    ht[15] = 1;
    let mut op = [0; 22];
    op[0] = 1;
    op[6] = 1;
    let mut out = vec![45, 26];
    out.extend_from_slice(&ht);
    out.extend_from_slice(&[61, 22]);
    out.extend_from_slice(&op);
    out.extend_from_slice(&[
        221, 24, 0, 0x50, 0xf2, 2, 1, 1, 0, 0, 3, 0xa4, 0, 0, 0x27, 0xa4, 0, 0, 0x42, 0x43, 94, 0,
        0x62, 0x32, 47, 0,
    ]);
    out
}
struct Actor {
    client: bool,
    client_mac: u8,
    client_prefix_sync: u32,
    client_public: Vec<Vec<u8>>,
    hold_client_public: bool,
    native_ap: Option<Box<ap_tests::Model>>,
    native_p2p: Option<Box<p2p_tests::Model>>,
    pno: Option<Box<scheduled_tests::Model>>,
    multi_receive: bool,
    rx_configuration: Vec<rx_multi_tests::Receipt>,
    rx_queues: Vec<model::ReceiveFirmware>,
    hold_rx_queue: Option<u8>,
    held_markers: Vec<(u8, Vec<u8>)>,
    ht: bool,
    he: bool,
    ba: bool,
    /// BAID_ML_SUPPORT selects CONFIG v1/v2 instead of ADD_STA48.
    ml_baid_version: u8,
    tx_amsdu: bool,
    amsdu_packets: Vec<Vec<u8>>,
    hold_amsdu: bool,
    nested_downlink: bool,
    rx_ba: [Option<(u8, u16, u16)>; 8],
    retiring_baid: Option<u8>,
    tx_ba_enabled: bool,
    tx_dialog: Option<(Vec<u8>, Vec<u8>)>,
    tx_ba_refuse: bool,
    hold_batch: bool,
    batch: Vec<u16>,
    batch_dma: Vec<(u64, u16)>,
    action_responses: Vec<Vec<u8>>,
    hold_action: bool,
    rx_rate: u32,
    tlc_version: u8,
    stopped: bool,
    firmware: model::Firmware,
    trace: model::TxTrace,
    security: super::super::mvm_boot::SecurityModel,
    protected: bool,
    server: DhcpServer,
    ap_pn: u64,
    data_added: bool,
    m1_sent: bool,
    commands: Vec<(u8, u8, Vec<u8>)>,
    hold_m4: bool,
    hold_close: bool,
    held: Option<(u8, u8, u16, Vec<u8>)>,
    closing: bool,
    scan_clock: Option<(Arc<AtomicU64>, u64)>,
    hold_phy: Option<u8>,
    fail_phy: Option<u8>,
    beacon_ies: Option<Vec<u8>>,
    response_ies: Option<Vec<u8>>,
    deauths: Vec<(usize, Vec<u8>)>,
    deauth_status: u8,
    hold_deauth: bool,
    /// Tag5 QOS_TIDS fixture: DQA queues 25..=31 for TIDs 1..=7.
    qos_tids: bool,
    /// Independent receiver view of Open QoS data: (TID, queue, Ethernet).
    tid_frames: Vec<(u8, u16, Vec<u8>)>,
    /// NVM profile: 1 marks channels 1 and 5 NVM_CHANNEL_40MHZ (HT40
    /// fixtures); 2 reports VHT and marks 36..=48 40/80MHz (VHT fixtures).
    wide_nvm: u8,
    /// Operating channel of the fixture BSS (RX descriptor, PHY, scan).
    channel: u8,
    /// Expected PHY_CONTEXT width and control position bytes.
    phy_width: [u8; 2],
}
// SAFETY: fixture-only device-side pointers refer to the retained Owner's
// posted coherent buffers. CURRENT retains both endpoints; every device-side
// access is serialized by Actor's IRQ-safe lock and uses RFH release ordering.
// Teardown closes admission/removes CURRENT, then sets stopped and destroys
// the native owner while holding that same lock. A stale endpoint cannot
// inject into retired DMA. No production pointer type gains Send here.
unsafe impl Send for Actor {}
impl Actor {
    fn inject(&mut self, command: u8, group: u8, sequence: u16, body: &[u8]) {
        if command == 0xc1 && group == 0 && body.len() >= 48 && (self.channel != 1 || self.client) {
            // The API77 MPDU descriptor channel (energy offset + 2).
            let mut body = body.to_vec();
            body[34] = self.channel;
            if self.client {
                // fw/api/rs.h rates-v2: legacy OFDM format 1, index 0 = 6 Mbps.
                // This peer advertises OFDM only; CCK 1 Mbps is not its RX rate.
                body[28..32].copy_from_slice(&0x100u32.to_le_bytes());
            }
            return self.firmware.inject(command, group, sequence, &body);
        }
        self.firmware.inject(command, group, sequence, body)
    }
    fn reply(&mut self, command: u8, group: u8, sequence: u16, mut body: Vec<u8>) {
        let stage = self.commands.last().and_then(|(g, c, b)| match (*g, *c) {
            (1, 0x18) if b[17] == 6 => Some(1),
            (3, 9) if b[24] == 8 && b[56] == 3 => Some(2),
            (5, 15) if b[5] == 1 => Some(3),
            (1, 0x18) if b[17] == 8 => Some(4),
            (1, 0x18) if b[17] == 2 => Some(5),
            (1, 0x18) if b[17] == 16 => Some(6),
            (1, 0x9f) if b[0] == 2 => Some(10),
            // AP uses SET_LINK0; active scan uses SET_DEVICE1. Both retain
            // their actual distinct payloads and share the power-wait fault.
            (1, 0x9f) if matches!(b[0], 0 | 1) => Some(11),
            (1, 0xd) => Some(12),
            (1, 0x91) => Some(15),
            (5, 0x16) if b[0] == 0 => Some(1),
            (5, 0x16) if b[0] == 2 => Some(5),
            (2, 0) | (1, 0x25) => Some(13),
            (5, 7) => Some(14),
            _ => None,
        });
        if stage.is_some() && self.fail_phy == stage {
            body = vec![0];
            self.fail_phy = None;
        }
        if stage.is_some() && self.hold_phy == stage {
            self.held = Some((command, group, sequence, body));
            self.hold_phy = None;
            return;
        }
        if self.hold_close && self.closing && command == 0x18 && group == 0 {
            self.held = Some((command, group, sequence, body));
            self.hold_close = false;
        } else {
            self.inject(command, group, sequence, &body);
        }
    }
    fn release(&mut self) {
        self.hold_m4 = false;
        if let Some((c, g, s, b)) = self.held.take() {
            self.inject(c, g, s, &b);
        }
        self.security.release(&mut self.firmware);
    }
    fn downlink(&mut self, ethernet: &[u8]) -> Result<(), &'static str> {
        self.ap_pn += 1;
        if self.nested_downlink {
            let (id, sn, window) = self.rx_ba[0].ok_or("AP nested BA session absent")?;
            let mut packets = if self.protected {
                self.security
                    .encrypted_amsdu(&[ethernet.to_vec()], self.ap_pn, 0)?
            } else {
                let mut frame = from_ap(ethernet, sn);
                frame[0] = 0x88;
                frame.splice(24..24, [0x80, 0]);
                let mut p = envelope(&frame);
                p[3] |= 0x40;
                p[4] = 0x80;
                vec![p]
            };
            for p in &mut packets {
                p[48 + 22..48 + 24].copy_from_slice(&(sn << 4).to_le_bytes());
                p[16..20].copy_from_slice(
                    &((u32::from(id) << 24) | (u32::from(sn) << 12) | u32::from((sn + 1) & 4095))
                        .to_le_bytes(),
                );
                p[28..32].copy_from_slice(&self.rx_rate.to_le_bytes());
                self.inject(0xc1, 0, 0x8000, p);
            }
            self.rx_ba[0] = Some((id, (sn + 1) & 4095, window));
            return Ok(());
        }
        let mut packet = if self.protected {
            self.security
                .encrypted_rx_profile(ethernet, self.ap_pn, false, self.ht.then_some(0))?
        } else {
            let mut frame = from_ap(ethernet, self.ap_pn as u16);
            if self.ht {
                frame[0] = 0x88;
                frame.splice(24..24, [0, 0]);
            }
            envelope(&frame)
        };
        if self.ht {
            packet[16..20].copy_from_slice(&0x7f000000u32.to_le_bytes());
            packet[28..32].copy_from_slice(&self.rx_rate.to_le_bytes());
        }
        if let Some((id, sn, window)) = self.rx_ba[0] {
            packet[48 + 22..48 + 24].copy_from_slice(&(sn << 4).to_le_bytes());
            packet[16..20].copy_from_slice(
                &((u32::from(id) << 24) | (u32::from(sn) << 12) | u32::from((sn + 1) & 4095))
                    .to_le_bytes(),
            );
            self.rx_ba[0] = Some((id, (sn + 1) & 4095, window));
        }
        self.inject(0xc1, 0, 0x8000, &packet);
        Ok(())
    }
    fn serve(&mut self) -> Result<bool, &'static str> {
        if self.stopped {
            return Ok(false);
        }
        let mut progress = self.capture_receive_queues()?;
        for _ in 0..128 {
            progress |= self.capture_receive_queues()?;
            let Some(p) = self.trace.take() else { break };
            progress = true;
            self.react(p)?;
        }
        if !self.hold_batch {
            self.finish_batch()?;
        }
        Ok(progress)
    }
    fn finish_batch(&mut self) -> Result<(), &'static str> {
        if self.batch.is_empty() {
            return Ok(());
        }
        if !self.tx_ba_enabled {
            return Err("model aggregated without native TID0 receipt");
        }
        if self.tx_dialog.is_none() {
            // TLC43's firmware manager exchanges this actual dialog with the
            // model AP. Host code never sends ADDBA or invents its SSN.
            let request = vec![3, 0, 71, 2, 8, 0, 0, 0x50, 0x73]; // window32, SSN0x735
            if request[0..3] != [3, 0, 71]
                || request[3..5] != [2, 8]
                || request[7..] != [0x50, 0x73]
            {
                return Err("independent firmware-manager ADDBA geometry");
            }
            let response = vec![
                3,
                1,
                71,
                if self.tx_ba_refuse { 37 } else { 0 },
                0,
                2,
                8,
                0,
                0,
            ];
            if response[2] != request[2] || response[5..7] != request[3..5] {
                return Err("independent AP BA response binding");
            }
            self.tx_dialog = Some((request, response));
        }
        if self.tx_ba_refuse || self.batch.len() == 1 {
            for pointer in core::mem::take(&mut self.batch) {
                self.firmware.tx_complete(24, pointer);
            }
        } else {
            let mut notification = vec![0; 40];
            notification[14..16].copy_from_slice(&(self.batch.len() as u16).to_le_bytes());
            notification[16..18].copy_from_slice(&(self.batch.len() as u16).to_le_bytes());
            notification[28] = 1;
            notification[32] = 24;
            notification[34..36].copy_from_slice(&self.batch.last().unwrap().to_le_bytes());
            self.inject(0xc5, 0, 0x8000, &notification);
            self.batch.clear();
        }
        Ok(())
    }
    fn react(&mut self, p: model::Published) -> Result<(), &'static str> {
        if p.queue == 0 {
            if p.bytes.len() < 8 || p.bytes[7] != 0 {
                return Err("MVM interface native control header");
            }
            let c = p.bytes[0];
            let g = p.bytes[1];
            let s = u16::from_le_bytes([p.bytes[2], p.bytes[3]]);
            let b = &p.bytes[8..];
            self.commands.push((g, c, b.to_vec()));
            if let Some(p2p) = &mut self.native_p2p {
                if let Some(body) = p2p.command(g, c, b, &mut self.firmware)? {
                    self.reply(c, if g == 1 && c == 0x18 { 0 } else { g }, s, body);
                    return Ok(());
                }
            }
            if let Some(ap) = &mut self.native_ap {
                if let Some(body) = ap.command(g, c, b)? {
                    if let Some(noa) = ap.take_initial_noa() {
                        self.inject(0xfc, 3, 0x8000, &noa);
                    }
                    if (g, c) == (5, 2) {
                        let mut marker = vec![8, 0, 0, 0, 0, 0, 1, 0];
                        marker.extend_from_slice(&b[16..20]);
                        self.inject(0xff, 5, 0x8000, &marker);
                    }
                    self.reply(c, if g == 1 && c == 0x18 { 0 } else { g }, s, body);
                    return Ok(());
                }
            }
            if self.pno.is_some() && self.scheduled_command(g, c, s, b)? {
                return Ok(());
            }
            if self.multi_receive && self.receive_command(g, c, s, b)? {
                return Ok(());
            }
            if self.client && !self.data_added && (g, c) == (5, 2) {
                // Runtime's old-MAC receive prefix and the later RSNA key
                // receiver have separate cookie owners. Both begin at1.
                // This prefix belongs strictly between MAC5 REMOVE and MAC7
                // ADD, before a DATA queue or SecurityModel transaction.
                let cookie = self
                    .client_prefix_sync
                    .checked_add(1)
                    .ok_or("CLIENT startup RX cookie overflow")?;
                let mut expected = [0u8; 20];
                expected[4] = 1;
                expected[8] = 8;
                expected[14] = 1;
                expected[16..20].copy_from_slice(&cookie.to_le_bytes());
                if self.client_mac != 1 || !self.security.events.is_empty() || b != expected {
                    return Err("CLIENT original pre-MAC7 RX prefix bytes/order");
                }
                self.client_prefix_sync = cookie;
                let mut marker = vec![8, 0, 0, 0, 0, 0, 1, 0];
                marker.extend_from_slice(&cookie.to_le_bytes());
                self.inject(0xff, 5, 0x8000, &marker);
                self.reply(c, g, s, vec![]);
                return Ok(());
            }
            if self.ba && g == 5 && c == 2 && b.get(12) == Some(&1) {
                if b.len() != 24 || self.retiring_baid != Some(b[20]) {
                    return Err("DEL_BA fence without exact native removed BAID");
                }
                self.retiring_baid = None;
                let hold = (self.hold_phy == Some(7)).then_some(self.security.events.len());
                self.hold_phy = None;
                self.security.react(p, &mut self.firmware, hold, None)?;
                return Ok(());
            }
            if self.protected
                && (g == 1 && c == 0x17
                    || g == 5 && c == 2
                    || self.data_added && g == 1 && c == 0x18 && b.len() == 48 && b[24] == 16
                    || self.data_added
                        && g == 5
                        && c == 0x17
                        && b.get(4) == Some(&1)
                        && b.get(8) == Some(&0))
            {
                let enable = g == 1 && c == 0x18 && b[20] == 0;
                let marker = self.closing && self.hold_phy == Some(9) && g == 5 && c == 2;
                if marker {
                    self.hold_phy = None;
                }
                let hold = (self.hold_close && self.closing && g == 1 && c == 0x18 || marker)
                    .then_some(self.security.events.len());
                if hold.is_some() {
                    self.hold_close = false;
                }
                self.security.react(p, &mut self.firmware, hold, None)?;
                if enable && !self.m1_sent {
                    self.m1_sent = true;
                    let m1 = self.security.m1.clone();
                    self.inject(0xc1, 0, 0x8000, &envelope(&m1));
                }
                return Ok(());
            }
            let body = match (g, c) {
                (12, 2) => {
                    if b != [0; 4] {
                        return Err("MVM configure NVM body");
                    }
                    let mut nvm = nvm();
                    if self.native_ap.is_some() || self.native_p2p.is_some() {
                        nvm[20] = 1; // actual NVM LAR, not an AP-role boolean
                    }
                    if self.ht {
                        nvm[8] = 4;
                    }
                    if self.he {
                        nvm[8] |= 16;
                    }
                    if self.wide_nvm >= 2 {
                        // NVM_SKU_CAP_11N | 11AC; channels 36..=48 (indices
                        // 14..=17) VALID|IBSS|ACTIVE|20|40|80MHZ; profile 3
                        // marks 36..=64 (14..=21) 160MHZ as well.
                        let (count, flags) = if self.wide_nvm == 3 {
                            (22, 0xf0bu32)
                        } else {
                            (18, 0x70b)
                        };
                        nvm[8] = 12;
                        nvm[24] = count;
                        for index in 14..usize::from(count) {
                            nvm[28 + 4 * index..32 + 4 * index]
                                .copy_from_slice(&flags.to_le_bytes());
                        }
                    }
                    if self.wide_nvm == 1 {
                        // Channels 1..=5 described; 1 and 5 VALID|IBSS|
                        // ACTIVE|20MHZ|40MHZ (iwl-nvm-parse.h).
                        nvm[24] = 5;
                        nvm[28..32].copy_from_slice(&0x30bu32.to_le_bytes());
                        nvm[44..48].copy_from_slice(&0x30bu32.to_le_bytes());
                    }
                    nvm
                }
                (1, 0x98) => {
                    if b != 3u32.to_le_bytes() {
                        return Err("MVM configure chains");
                    }
                    vec![]
                }
                (1, 0x9b) => {
                    // coex.rs: SYNC2SCO | HIGH_BAND_RET; the model firmware
                    // has no BT_MPLUT_SUPPORT.
                    if b != [1, 0, 0, 0, 0x14, 0, 0, 0] {
                        return Err("MVM configure coexistence");
                    }
                    vec![]
                }
                (2, 1) => {
                    if b != [10, 0, 0, 0, 0xe0, 0x2e, 0, 0] {
                        return Err("MVM configure native SoC");
                    }
                    vec![]
                }
                (1, 0x7e) => {
                    // thermal.rs: host thermal management's minimal TX
                    // backoff (no CT_KILL_BY_FW/TEMP_THS_REPORT capability).
                    if b != [0; 4] {
                        return Err("MVM configure thermal TX backoff");
                    }
                    vec![]
                }
                (1, 0x77) => {
                    // mvm/power.c iwl_mvm_power_update_device under BPS.
                    if b != [1, 0, 0, 0] {
                        return Err("MVM configure device power save");
                    }
                    vec![]
                }
                (1, 0xc) => {
                    if b.len() != 12 || b[4..12] != [3, 0, 0, 0, 3, 0, 0, 0] {
                        return Err("MVM native reduced scan config extent");
                    }
                    vec![]
                }
                (3, 8) => {
                    if b.len() != 52 {
                        return Err("MVM native MAC extent");
                    }
                    if self.client {
                        self.client_mac =
                            crate::iwlwifi::p2p_client_fixture::mac(self.client_mac, b)?;
                    }
                    vec![]
                }
                (1, 0xd2) => {
                    // Disabled at scan preparation; enabled with the
                    // IWL_BF_CMD_CONFIG_DEFAULTS once the port opens (ps.rs).
                    let enabled = b.len() == 60
                        && b[..12] == [5, 0, 0, 0, 1, 0, 0, 0, 72, 0, 0, 0]
                        && b[24..28] == [1, 0, 0, 0];
                    if b.len() != 60 || (b.iter().any(|v| *v != 0) && !enabled) {
                        return Err("MVM native beacon filter extent");
                    }
                    vec![]
                }
                (1, 0xd1) => {
                    if b.len() != 92 {
                        return Err("MVM native SF extent");
                    }
                    vec![]
                }
                (3, 9) => {
                    if b.len() != 208 {
                        return Err("MVM native LINK extent");
                    }
                    vec![]
                }
                (1, 0xa9) => {
                    if b.len() != 40 {
                        return Err("MVM native MAC power extent");
                    }
                    vec![]
                }
                (2, 0) | (1, 0x25) => {
                    if !b.is_empty() {
                        return Err("shared-memory query has a payload");
                    }
                    let mut memory = vec![0; 260];
                    memory[32] = 2;
                    memory[44..64].copy_from_slice(&[
                        0, 12, 0, 0, 0, 16, 0, 0, 0, 20, 0, 0, 0, 24, 0, 0, 0, 28, 0, 0,
                    ]);
                    memory[116..132]
                        .copy_from_slice(&[0, 4, 0, 0, 0, 8, 0, 0, 0, 12, 0, 0, 0, 16, 0, 0]);
                    memory
                }
                (1, 0xd) => {
                    if b.len() != 1940 {
                        return Err("MVM native scan request extent");
                    }
                    if b[8] & 0x08 == 0 && b[9] & 0x08 == 0 {
                        // Active v15: PASS_ALL, dwell30TU, SSID bitmap1,
                        // initial channel1, native probe SA and direct SSID.
                        if b[8..10] != [2, 0]
                            || b[12..14] != [30, 30]
                            || b[48..52] != [1, 0, 0, 0]
                            || b[52] != 1
                            || b[626..632] != OWN
                            || b[1132..1137] != [0, 3, b'n', b'e', b't']
                            || self.data_added
                        {
                            return Err("MVM active probe template/default-power profile");
                        }
                        let previous = self
                            .commands
                            .iter()
                            .rev()
                            .nth(1)
                            .ok_or("MVM scan lacks device power")?;
                        if previous.0 != 1 || previous.1 != 0x9f || previous.2[0] != 1 {
                            return Err("MVM active scan preceded global power programming");
                        }
                    }
                    let mut beacon = self.security.ap.beacon();
                    if self.client {
                        beacon = crate::iwlwifi::p2p_client_fixture::beacon(beacon, 1, Some(0xa0));
                    }
                    if self.ht {
                        beacon.extend_from_slice(self.beacon_ies.as_ref().unwrap_or(&ht_ies()));
                    }
                    self.inject(0xc1, 0, 0x8000, &envelope(&beacon));
                    if let Some((clock, elapsed)) = self.scan_clock.take() {
                        clock.fetch_add(elapsed, Ordering::AcqRel);
                    }
                    let mut done = [0; 16];
                    done[6] = 1;
                    self.inject(0xf, 0, 0x8000, &done);
                    vec![]
                }
                (1, 8) => {
                    if b.len() != 36
                        || b[17] != self.channel
                        || b[18..20] != self.phy_width
                        || !matches!(b[4], 1 | 3)
                    {
                        return Err("MVM native PHY identity/extent");
                    }
                    vec![]
                }
                (1, 0x18) => {
                    if b.len() != 48 || b[16] != 0 {
                        return Err("MVM native station0 identity/extent");
                    }
                    if self.ba && b[17] == 8 {
                        let tid = usize::from(b[28]);
                        if tid > 7 || self.rx_ba[tid].is_some() || b[0] != 1 {
                            return Err("native RX BA duplicate/foreign reservation");
                        }
                        let ssn = u16::from_le_bytes([b[30], b[31]]);
                        let window = u16::from_le_bytes([b[44], b[45]]);
                        let mut expected = [0; 48];
                        expected[0] = 1;
                        expected[17] = 8;
                        expected[28] = tid as u8;
                        expected[30..32].copy_from_slice(&ssn.to_le_bytes());
                        expected[44..46].copy_from_slice(&window.to_le_bytes());
                        // The recipient tests negotiate HT: mac80211 admits up to
                        // IEEE80211_MAX_AMPDU_BUF_HT (64) and mvm passes it on.
                        if b != expected || ssn >= 4096 || !(1..=64).contains(&window) {
                            return Err("native ADD_STA48 BA field/mask");
                        }
                        let id = tid as u8 + 1;
                        self.rx_ba[tid] = Some((id, ssn, window));
                        vec![1, id | 0x80, 0, 0]
                    } else if self.ba && b[17] == 16 {
                        let tid = usize::from(b[29]);
                        let mut expected = [0; 48];
                        expected[0] = 1;
                        expected[17] = 16;
                        expected[29] = tid as u8;
                        if tid > 7 || b != expected || self.rx_ba[tid].is_none() {
                            return Err("native RX BA remove ownership");
                        }
                        self.retiring_baid = self.rx_ba[tid].take().map(|s| s.0);
                        vec![1, 0, 0, 0]
                    } else if self.ba && b[17] == 2 {
                        let mut expected = [0; 48];
                        expected[0] = 1;
                        expected[17] = 2;
                        expected[2..4].copy_from_slice(if b[2] == 254 {
                            &[254, 255]
                        } else {
                            &[255, 255]
                        });
                        if b != expected {
                            return Err("native TX BA permission changed other peer fields");
                        }
                        self.tx_ba_enabled = b[2] == 254;
                        vec![1, 0, 0, 0]
                    } else {
                        vec![1, 0, 0, 0]
                    }
                }
                (5, 0x16) => {
                    if !self.ba || !matches!(self.ml_baid_version, 1 | 2) || b.len() != 16 {
                        return Err("ML BAID command profile or extent");
                    }
                    if b[..4] == [0; 4] {
                        let tid = usize::from(b[8]);
                        let ssn = u16::from_le_bytes([b[12], b[13]]);
                        let window = u16::from_le_bytes([b[14], b[15]]);
                        let mut expected = [0; 16];
                        expected[4] = 1; // exact AP station0 mask.
                        expected[8] = tid as u8;
                        expected[12..14].copy_from_slice(&ssn.to_le_bytes());
                        expected[14..16].copy_from_slice(&window.to_le_bytes());
                        if b != expected
                            || tid > 7
                            || self.rx_ba[tid].is_some()
                            || ssn >= 4096
                            || !(1..=32).contains(&window)
                        {
                            return Err("ML BAID ADD native masks/identity/window");
                        }
                        let id = tid as u8 + 1;
                        self.rx_ba[tid] = Some((id, ssn, window));
                        u32::from(id).to_le_bytes().to_vec()
                    } else if b[..4] == [2, 0, 0, 0] {
                        let tid = if self.ml_baid_version == 1 {
                            let id = u32::from_le_bytes(b[4..8].try_into().unwrap());
                            self.rx_ba
                                .iter()
                                .position(|entry| {
                                    entry.is_some_and(|entry| u32::from(entry.0) == id)
                                })
                                .ok_or("ML BAID v1 REMOVE unknown identity")?
                        } else {
                            usize::try_from(u32::from_le_bytes(b[8..12].try_into().unwrap()))
                                .map_err(|_| "ML BAID v2 REMOVE TID width")?
                        };
                        if tid > 7 {
                            return Err("ML BAID REMOVE TID outside map");
                        }
                        let id = self.rx_ba[tid]
                            .ok_or("ML BAID REMOVE without allocation")?
                            .0;
                        let mut expected = [0; 16];
                        expected[0] = 2;
                        if self.ml_baid_version == 1 {
                            expected[4] = id;
                        } else {
                            expected[4] = 1;
                            expected[8] = tid as u8;
                        }
                        if b != expected {
                            return Err("ML BAID REMOVE native geometry");
                        }
                        self.retiring_baid = self.rx_ba[tid].take().map(|entry| entry.0);
                        vec![0; 4]
                    } else {
                        return Err("unsupported ML BAID operation");
                    }
                }
                (5, 2) if self.ba && !self.protected => {
                    if b.len() != 20 || b[..16] != [0, 0, 0, 0, 1, 0, 0, 0, 8, 0, 0, 0, 0, 0, 1, 0]
                    {
                        return Err("Open BA RX marker command");
                    }
                    let mut marker = vec![8, 0, 0, 0, 0, 0, 1, 0];
                    marker.extend_from_slice(&b[16..20]);
                    self.inject(0xff, 5, 0x8000, &marker);
                    vec![]
                }
                (5, 0x17) => {
                    if b.len() != 36
                        || b[4..8] != [1, 0, 0, 0]
                        || !(matches!(b[8], 0 | 15) || self.qos_tids && (1..8).contains(&b[8]))
                    {
                        return Err("MVM native queue identity/extent");
                    }
                    let id = if b[8] == 15 {
                        23u16
                    } else {
                        24 + u16::from(b[8])
                    };
                    if b[0] == 0 {
                        if b[8] == 0 {
                            self.data_added = true;
                        }
                        let mut r = vec![0; 8];
                        r[..2].copy_from_slice(&id.to_le_bytes());
                        r[4..6].copy_from_slice(
                            &(if id == 23 { 0x45u16 } else { 0x91u16 }).to_le_bytes(),
                        );
                        r
                    } else if b[0] == 1 {
                        let mut r = vec![0; 8];
                        r[..2].copy_from_slice(&id.to_le_bytes());
                        r
                    } else {
                        return Err("MVM queue action");
                    }
                }
                (1, 0x9f) => {
                    if b.len() != 44 {
                        return Err("MVM native v5 power extent");
                    }
                    if b[0] == 2 {
                        for (i, value) in (80u16..90).enumerate() {
                            if b[16 + i * 2..18 + i * 2] != value.to_le_bytes() {
                                return Err("MVM real signed SAR limit differs");
                            }
                        }
                    } else if !matches!(b[0], 0 | 1) || b[8..10] != 64i16.to_le_bytes() {
                        return Err("MVM real link power ceiling differs");
                    }
                    vec![]
                }
                (5, 15) => {
                    if b.len() != if self.tlc_version == 2 { 24 } else { 28 }
                        || b[6]
                            != if b[8] & 1 != 0 || b[16..20] != [0; 4] {
                                3
                            } else {
                                1
                            }
                        || self.channel <= 14
                            && b[10..12] != if self.client { [0x50, 1] } else { [1, 0] }
                    {
                        return Err("MVM native response-bound TLC profile");
                    }
                    if self.tx_amsdu {
                        let at = if self.tlc_version == 4 { 24 } else { 20 };
                        if b[at..at + 2] != 3839u16.to_le_bytes()
                            || self.tlc_version < 4 && b[7] != 1
                        {
                            return Err("TLC did not enable the qualified TX A-MSDU profile");
                        }
                        self.inject(
                            0xf7,
                            5,
                            0x8000,
                            &[
                                0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xe, 0, 0, 0xff, 0, 0, 0,
                            ],
                        );
                    }
                    vec![]
                }
                (5, 7) => {
                    if !self.he || b.len() != 80 || b[..4] != [0, 1, 0, 0] {
                        return Err("MVM HE station context native identity/extent");
                    }
                    vec![]
                }
                (1, 0x19) => {
                    if b != [0; 4] {
                        return Err("MVM native peer retirement identity");
                    }
                    vec![]
                }
                // WoWLAN/D3 (`mvm_d3`): exact API77 extents only.
                (1, 0xe2) if b.len() == 200 => vec![],
                (1, 0xe4) if b.len() == 96 => vec![],
                (1, 0xe1) if b.len() == 28 => vec![],
                (1, 0xe0) if b.len() >= 4 && b.len() == 4 + usize::from(b[0]) * 152 => vec![],
                (1, 0xd4) if b.len() == 428 => vec![],
                (1, 0xd3) if b.len() == 12 => vec![],
                (1, 0xed) if b.is_empty() => vec![],
                // The P2P model's NVM sets LAR, so every P2P operation
                // requeries the current regulatory profile with MCC_UPDATE_CMD
                // "ZZ" (mvm/nvm.c iwl_mvm_update_mcc); answer with a v3
                // response (world "00") whose 110 channels are
                // VALID|ACTIVE|20MHZ.
                (1, 0xc8) if self.native_p2p.is_some() && b.len() == 28 && b[..2] == *b"ZZ" => {
                    let mut r = vec![0; 16 + 110 * 4];
                    r[4..6].copy_from_slice(b"00");
                    r[12..16].copy_from_slice(&110u32.to_le_bytes());
                    for word in r[16..].chunks_exact_mut(4) {
                        word.copy_from_slice(&0x109u32.to_le_bytes());
                    }
                    r
                }
                _ => return Err("unexpected MVM interface control publication"),
            };
            self.reply(c, if g == 1 && c == 0x18 { 0 } else { g }, s, body);
            return Ok(());
        }
        if let Some(ap) = &mut self.native_ap {
            return ap.transmit(&p, &mut self.firmware);
        }
        if let Some(p2p) = &mut self.native_p2p {
            return p2p.transmit(&p, &mut self.firmware);
        }
        if !(matches!(p.queue, 23 | 24) || self.qos_tids && (25..32).contains(&p.queue))
            || p.bytes.len() < 48
        {
            return Err("MVM native interface packet queue/header");
        }
        let frame = &p.bytes[24..];
        if self.client
            && p.queue == 23
            && frame[0] == 0xd0
            && frame.get(24..30) == Some(&[4, 9, 0x50, 0x6f, 0x9a, 9])
        {
            if !(self.client_mac == 2
                && self.security.ap.phase() == narf_wifi_fixtures::ApPhase::Authorized
                && self.data_added
                && self.m1_sent)
            {
                return Err("API77 P2P FRAME lacked actual MAC7/key/port/management queue");
            }
            crate::iwlwifi::p2p_client_fixture::check_public(frame, &p.bytes, OWN, AP, true)?;
            self.client_public.push(frame.to_vec());
            if self.hold_client_public {
                self.hold_client_public = false;
                let mut receipt = vec![0; 48];
                receipt[0] = 1;
                receipt[36] = 23;
                receipt[40] = 1;
                receipt[44..48].copy_from_slice(&u32::from(p.pointer).to_le_bytes());
                self.held = Some((0x1c, 0, 0x8000, receipt));
            } else {
                self.firmware.tx_complete(p.queue, p.pointer);
            }
            return Ok(());
        }
        if p.queue == 23 && matches!(frame[0], 0 | 0xb0) {
            if self.client {
                crate::iwlwifi::p2p_client_fixture::check_request(frame)?;
            }
            let replies = self
                .security
                .ap
                .receive(frame)
                .map_err(|_| "independent AP rejected actual native MLME")?;
            self.firmware.tx_complete(23, p.pointer);
            for mut reply in replies {
                if self.client {
                    crate::iwlwifi::p2p_client_fixture::response(&mut reply);
                }
                if reply.first() == Some(&8) {
                    self.security.m1 = reply;
                } else {
                    if self.ht && reply.first() == Some(&0x10) {
                        reply.extend_from_slice(self.response_ies.as_ref().unwrap_or(&ht_ies()));
                    }
                    self.inject(0xc1, 0, 0x8000, &envelope(&reply));
                }
            }
            return Ok(());
        }
        if p.queue == 23 && frame[0] == 0xc0 {
            // Independent receiver view of an unprotected leaving
            // Deauthentication (IEEE 802.11-2020 9.3.3.12, reason 3).
            if frame.len() != 26
                || frame[1] != 0
                || frame[4..10] != AP
                || frame[10..16] != OWN
                || frame[16..22] != AP
                || frame[22] & 15 != 0
                || frame[24..26] != [3, 0]
            {
                return Err("native over-air deauthentication bytes");
            }
            self.deauths.push((self.commands.len(), frame.to_vec()));
            let mut receipt = vec![0; 48];
            receipt[0] = 1;
            receipt[36] = 23;
            receipt[40] = self.deauth_status;
            receipt[44..48].copy_from_slice(&u32::from(p.pointer).to_le_bytes());
            if self.hold_deauth {
                self.hold_deauth = false;
                self.held = Some((0x1c, 0, 0x8000, receipt));
            } else {
                self.inject(0x1c, 0, 0x8000, &receipt);
            }
            return Ok(());
        }
        if self.ht && p.queue == 23 && frame[0] == 0xd0 {
            if self.ba {
                let body = frame.get(24..).ok_or("BA management frame truncated")?;
                if body.len() != 9 && body.len() != 6 {
                    return Err("BA response extent");
                }
                self.action_responses.push(body.to_vec());
            } else if frame.get(24..) != Some(&[3, 1, 9, 37, 0, 2, 0, 0, 0]) {
                return Err("native ADDBA decline bytes");
            }
            if self.hold_action {
                self.hold_action = false;
                let mut receipt = vec![0; 48];
                receipt[0] = 1;
                receipt[36] = 23;
                receipt[40] = 1;
                receipt[44..48].copy_from_slice(&u32::from(p.pointer).to_le_bytes());
                self.held = Some((0x1c, 0, 0x8000, receipt));
            } else {
                self.firmware.tx_complete(23, p.pointer);
            }
            return Ok(());
        }
        if self.protected {
            if p.queue != 23 && frame[0] == 0x88 && frame.get(24).is_some_and(|qos| qos & 0x80 != 0)
            {
                if !self.tx_amsdu {
                    return Err("unqualified A-MSDU in native fixture");
                }
                self.amsdu_packets.push(p.bytes.clone());
            }
            let m4 = p.queue == 23
                && frame
                    .get(36..)
                    .and_then(|b| narf_wireless::eapol::KeyFrame::decode(b, 16))
                    .is_some_and(|k| {
                        k.key_information == 0x30a
                            && k.key_nonce == [0; 32]
                            && k.key_data.is_empty()
                    });
            let held = (m4 && self.hold_m4).then_some(self.security.events.len());
            let before = self.security.data.len();
            if self.ba && p.queue == 24 && self.tx_ba_enabled {
                self.batch_dma.push((p.dma_base, p.pointer));
                self.batch.push(p.pointer);
                self.security.aggregate_packet(p, &mut self.firmware)?;
            } else {
                self.security.react(p, &mut self.firmware, held, None)?;
            }
            if self.security.data.len() > before {
                let received = self.security.data[before..].to_vec();
                for frame in received {
                    if let Some(reply) = self.server.receive(&frame) {
                        self.downlink(&reply)?;
                    }
                }
            }
        } else {
            let mut frame = frame.to_vec();
            let header = if self.ht { 26 } else { 24 };
            let mut tid = 0;
            let mut amsdu = false;
            if self.ht {
                let qc = frame.get(24).copied().unwrap_or(0xff);
                tid = qc & 15;
                amsdu = qc & 0x80 != 0;
                if !amsdu && frame.get(26..28) != Some(&[0, 0])
                    || frame.get(25) != Some(&0)
                    || tid > 7
                    || qc & 0x70 != 0
                    || amsdu && !self.tx_amsdu
                    || tid != 0 && !self.qos_tids
                {
                    return Err("Open QoS padding/TID");
                }
                if !amsdu {
                    frame.drain(26..28);
                }
            }
            if p.queue != 24 + u16::from(tid)
                || frame[0..2] != [if self.ht { 0x88 } else { 8 }, 1]
                || frame[4..10] != AP
                || frame[10..16] != OWN
                || !amsdu && frame.get(header..header + 6) != Some(&[0xaa, 0xaa, 3, 0, 0, 0])
            {
                return Err("MVM actual Open Ethernet header");
            }
            let ethernet = if amsdu {
                if p.bytes[6..8] != [0, 0x4d] {
                    return Err("native A-MSDU TX offload flag");
                }
                self.amsdu_packets.push(p.bytes.clone());
                super::super::mvm_boot::SecurityModel::decode_amsdu(&frame[header..])?
            } else {
                let mut ethernet = frame[16..22].to_vec();
                ethernet.extend_from_slice(&OWN);
                ethernet.extend_from_slice(&frame[header + 6..]);
                vec![ethernet]
            };
            for frame in &ethernet {
                self.security.data.push(frame.clone());
                if self.qos_tids {
                    self.tid_frames.push((tid, p.queue, frame.clone()));
                }
            }
            if amsdu && self.hold_amsdu {
                self.hold_amsdu = false;
                let mut receipt = vec![0; 48];
                receipt[0] = 1;
                receipt[36..38].copy_from_slice(&p.queue.to_le_bytes());
                receipt[40] = 1;
                receipt[44..48].copy_from_slice(&u32::from(p.pointer).to_le_bytes());
                self.held = Some((0x1c, 0, 0x8000, receipt));
            } else if tid != 0 {
                self.firmware.tx_complete(p.queue, p.pointer);
            } else if self.ba && self.tx_ba_enabled {
                self.batch_dma.push((p.dma_base, p.pointer));
                self.batch.push(p.pointer);
            } else {
                self.firmware.tx_complete(24, p.pointer);
            }
            for frame in ethernet {
                if let Some(reply) = self.server.receive(&frame) {
                    self.downlink(&reply)?;
                }
            }
        }
        Ok(())
    }
}
struct Harness {
    device: TcbArc<Device>,
    actor: Arc<IrqSafeSpinLock<Actor>>,
    db: Arc<Database>,
    firmware: Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>,
    power: Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>,
    scan_power: Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>,
    available: Arc<AtomicBool>,
    clock: Arc<AtomicU64>,
    ap_power:
        Arc<IrqSafeSpinLock<Option<Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>>>>,
}
type Endpoint = (TcbArc<Device>, Arc<IrqSafeSpinLock<Actor>>);
static CURRENT: IrqSafeSpinLock<Option<Endpoint>> = IrqSafeSpinLock::new(None);
fn send(bytes: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let device = CURRENT.lock().as_ref().map(|p| p.0.clone()).ok_or(())?;
    device.enqueue(bytes, meta)
}
fn drain() -> bool {
    let current = CURRENT.lock().clone();
    if let Some((device, actor)) = current {
        let before = actor.lock().serve().unwrap_or(false);
        let data = device.drain();
        let after = actor.lock().serve().unwrap_or(false);
        before || data || after
    } else {
        false
    }
}
fn once<T>(future: Pin<&mut impl Future<Output = T>>) -> Poll<T> {
    let value = future.poll(&mut Context::from_waker(Waker::noop()));
    if value.is_pending() {
        narf_scheduler::block_on_spin(narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(
            2_000_000,
        )));
    }
    value
}
fn run<T>(future: impl Future<Output = T>) -> Result<T, &'static str> {
    let mut future = Box::pin(future);
    for _ in 0..1024 {
        let result = once(future.as_mut());
        let current = CURRENT.lock().clone();
        if let Some((_, actor)) = current {
            actor.lock().serve()?;
        }
        if let Poll::Ready(value) = result {
            return Ok(value);
        }
    }
    Err("MVM native interface fixture progress budget")
}
impl Harness {
    fn new(protected: bool) -> Result<Self, &'static str> {
        Self::profile(protected, false)
    }
    fn profile(protected: bool, ht: bool) -> Result<Self, &'static str> {
        Self::qualified_profile(protected, ht, if ht { 2 } else { 1 })
    }
    fn qualified_profile(protected: bool, ht: bool, emission: u8) -> Result<Self, &'static str> {
        Self::version_profile(protected, ht, emission, 3)
    }
    fn version_profile(
        protected: bool,
        ht: bool,
        emission: u8,
        tlc_version: u8,
    ) -> Result<Self, &'static str> {
        Self::build_profile(protected, ht, emission, tlc_version, false)
    }
    fn build_profile(
        protected: bool,
        ht: bool,
        emission: u8,
        tlc_version: u8,
        ba: bool,
    ) -> Result<Self, &'static str> {
        Self::build_profile_caps(protected, ht, emission, tlc_version, ba, false)
    }
    fn build_profile_caps(
        protected: bool,
        ht: bool,
        emission: u8,
        tlc_version: u8,
        ba: bool,
        ml_baid: bool,
    ) -> Result<Self, &'static str> {
        Self::build_features(protected, ht, emission, tlc_version, ba, ml_baid, 0)
    }
    /// `emission == 5` stages a tag5 feature program for exactly `features`.
    fn build_features(
        protected: bool,
        ht: bool,
        emission: u8,
        tlc_version: u8,
        ba: bool,
        ml_baid: bool,
        features: u16,
    ) -> Result<Self, &'static str> {
        Self::build_nvm(
            protected,
            ht,
            emission,
            tlc_version,
            ba,
            ml_baid,
            features,
            0,
        )
    }
    /// [`Self::build_features`] with the `wide_nvm` NVM profile (see
    /// `Actor::wide_nvm`).
    #[allow(clippy::too_many_arguments)]
    fn build_nvm(
        protected: bool,
        ht: bool,
        emission: u8,
        tlc_version: u8,
        ba: bool,
        ml_baid: bool,
        features: u16,
        wide_nvm: u8,
    ) -> Result<Self, &'static str> {
        Self::build_nvm_baid(
            protected,
            ht,
            emission,
            tlc_version,
            ba,
            ml_baid,
            features,
            wide_nvm,
            1,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn build_nvm_baid(
        protected: bool,
        ht: bool,
        emission: u8,
        tlc_version: u8,
        ba: bool,
        ml_baid: bool,
        features: u16,
        wide_nvm: u8,
        ml_baid_version: u8,
    ) -> Result<Self, &'static str> {
        Self::build_nvm_he(
            protected,
            ht,
            emission,
            tlc_version,
            ba,
            ml_baid,
            features,
            wide_nvm,
            ml_baid_version,
            features & super::super::mvm_boot::feature_bits::HE != 0,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn build_nvm_he(
        protected: bool,
        ht: bool,
        emission: u8,
        tlc_version: u8,
        ba: bool,
        ml_baid: bool,
        features: u16,
        wide_nvm: u8,
        ml_baid_version: u8,
        he_enabled: bool,
    ) -> Result<Self, &'static str> {
        Self::build_nvm_receive(
            protected,
            ht,
            emission,
            tlc_version,
            ba,
            ml_baid,
            features,
            wide_nvm,
            ml_baid_version,
            he_enabled,
            false,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn build_nvm_receive(
        protected: bool,
        ht: bool,
        emission: u8,
        tlc_version: u8,
        ba: bool,
        ml_baid: bool,
        features: u16,
        wide_nvm: u8,
        ml_baid_version: u8,
        he_enabled: bool,
        multi_receive: bool,
    ) -> Result<Self, &'static str> {
        Self::build_nvm_scheduled(
            protected,
            ht,
            emission,
            tlc_version,
            ba,
            ml_baid,
            features,
            wide_nvm,
            ml_baid_version,
            he_enabled,
            multi_receive,
            None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn build_nvm_scheduled(
        protected: bool,
        ht: bool,
        emission: u8,
        tlc_version: u8,
        ba: bool,
        ml_baid: bool,
        features: u16,
        wide_nvm: u8,
        ml_baid_version: u8,
        he_enabled: bool,
        multi_receive: bool,
        pno: Option<scheduled_tests::Model>,
    ) -> Result<Self, &'static str> {
        if CURRENT.lock().is_some() {
            return Err("MVM interface fixture already owned");
        }
        let mut image = image();
        let parsed = super::super::parse_ucode(&image).unwrap();
        let mut versions = parsed.api.commands.to_vec();
        versions.extend_from_slice(&[7, 5, 1, 0]);
        if let Some(model) = &pno {
            if let Some(version) = model.profile.command {
                versions.extend_from_slice(&[0x6e, 1, version, 0]);
            }
        }
        // Real API77 reports capability68 and omits the fixed-layout
        // RFH/RSS command entries. Native tests must exercise that default.
        if ba {
            versions.extend_from_slice(&[0xc2, 0, 0, 1, 0xc3, 0, 0, 1, 0xc5, 0, 0, 7]);
        }
        if ml_baid {
            versions.extend_from_slice(&[0x16, 5, ml_baid_version, 0]);
        }
        for entry in versions.chunks_exact_mut(4) {
            if entry[0] == 15 && entry[1] == 5 {
                entry[2] = tlc_version;
            }
        }
        if matches!(emission, 7..=10) {
            ap_tests::profile(&mut image, &mut versions)?;
        }
        if emission == 8 {
            p2p_tests::profile(&mut image, &mut versions)?;
        }
        tlv(&mut image, 48, &versions);
        if let Some(model) = &pno {
            let flags = 0xfbfb4b7fu32 | if model.profile.short { 1 << 7 } else { 0 };
            tlv(&mut image, 18, &flags.to_le_bytes());
        }
        if multi_receive {
            tlv(&mut image, 30, &[2, 0, 0, 0, 0x10, 0, 0, 0]);
        }
        if ht {
            tlv(
                &mut image,
                30,
                &[1, 0, 0, 0, 0, 8, 0, if ml_baid { 128 } else { 0 }],
            );
        }
        let executable = asset("narf-test/mvm-interface/executable", &image, true)?;
        let parsed = super::super::parse_ucode(&executable.bytes).unwrap();
        let (mut hardware, firmware, trace) =
            model::station_model_for_format(CompletionFormat::Qu)?;
        if matches!(emission, 7..=10) {
            model::native_station_identity(&mut hardware, 0xa0f0, 0x351, 0x10c000)?;
        }
        model::firmware_profile(&mut hardware, &parsed)?;
        let mut owner = Owner::model_after_alive(hardware, &executable.bytes);
        let mut security = super::super::mvm_boot::SecurityModel::new(3)?;
        security.ap = if emission == 10 {
            ap(protected)?
                .with_legacy_rates(&[0x8c, 0x98, 0xb0])
                .map_err(|_| "MVM P2P client GO OFDM rates")?
        } else {
            ap(protected)?
        };
        if emission == 10 {
            security.use_legacy_ofdm_rx();
        }
        let mut actor = Actor {
            client: emission == 10,
            client_mac: 0,
            client_prefix_sync: 0,
            client_public: Vec::new(),
            hold_client_public: false,
            native_ap: matches!(emission, 7 | 9).then(|| Box::new(ap_tests::Model::new())),
            native_p2p: (emission == 8).then(|| Box::new(p2p_tests::Model::new())),
            pno: pno.map(Box::new),
            multi_receive,
            rx_configuration: Vec::new(),
            rx_queues: Vec::new(),
            hold_rx_queue: None,
            held_markers: Vec::new(),
            ht,
            he: he_enabled,
            ba,
            ml_baid_version: if ml_baid { ml_baid_version } else { 0 },
            tx_amsdu: features & super::super::mvm_boot::feature_bits::TX_AMSDU != 0,
            amsdu_packets: Vec::new(),
            hold_amsdu: false,
            nested_downlink: false,
            rx_ba: [None; 8],
            retiring_baid: None,
            tx_ba_enabled: false,
            tx_dialog: None,
            tx_ba_refuse: false,
            hold_batch: false,
            batch: Vec::new(),
            batch_dma: Vec::new(),
            action_responses: Vec::new(),
            hold_action: false,
            rx_rate: if ht { 0x00100207 } else { 0 },
            tlc_version,
            stopped: false,
            firmware,
            trace,
            security,
            protected,
            server: DhcpServer::new(NETWORK),
            ap_pn: 1,
            data_added: false,
            m1_sent: false,
            commands: Vec::new(),
            hold_m4: false,
            hold_close: false,
            held: None,
            closing: false,
            scan_clock: None,
            hold_phy: None,
            fail_phy: None,
            beacon_ies: None,
            response_ies: None,
            deauths: Vec::new(),
            deauth_status: 1,
            hold_deauth: false,
            qos_tids: features & super::super::mvm_boot::feature_bits::QOS_TIDS != 0,
            tid_frames: Vec::new(),
            wide_nvm,
            channel: 1,
            phy_width: [0, 0],
        };
        {
            let mut configure = Box::pin(owner.model_configure());
            let mut complete = false;
            for _ in 0..64 {
                let result = once(configure.as_mut());
                actor.serve()?;
                if let Poll::Ready(result) = result {
                    result?;
                    complete = true;
                    break;
                }
            }
            if !complete {
                return Err("MVM actual NVM/default configure did not complete");
            }
        }
        let source = owner.station_source(executable.cap, true);
        let mut limits = power();
        limits[46] = emission;
        if emission == 5 {
            limits[62..64].copy_from_slice(&features.to_le_bytes());
        }
        let signed = asset("narf-test/mvm-interface/power", &limits, true)?;
        let mut scan_limits = power();
        scan_limits[46] = 6;
        let scan_signed = asset("narf-test/mvm-interface/scan-power", &scan_limits, true)?;
        let scan_cap = scan_signed.cap;
        let cap = signed.cap;
        let digest = signed.digest;
        let signer = signed.signer;
        let bytes = signed.bytes;
        let db = Arc::new(Database::new());
        db.install(domain());
        let policy = db.clone();
        let nonce = Arc::new(AtomicU64::new(0));
        let available = Arc::new(AtomicBool::new(true));
        let staged = available.clone();
        let scan_staged = available.clone();
        let clock = Arc::new(AtomicU64::new(narf_time::now_cycles()));
        let observation_clock = clock.clone();
        let ap_power = Arc::new(IrqSafeSpinLock::new(None));
        let ap_cap = ap_power.clone();
        let ap_staged = available.clone();
        let environment = Environment {
            // These fixtures stage signed programs (§3.11); the Linux
            // default is Environment::linux.
            signed_power: true,
            p2p_power: Arc::new(move |request| {
                if emission != 8 {
                    return Err("fixture has no staged tag8 P2P source");
                }
                let mut bytes = power();
                bytes[8..40].copy_from_slice(&request.binding);
                bytes[40..46].copy_from_slice(&p2p_tests::NODE);
                bytes[46] = 8;
                asset("narf-test/mvm-interface/p2p-power", &bytes, true)
            }),
            ap_power: Arc::new(move |request| {
                if !matches!(emission, 7 | 9) || !ap_staged.load(Ordering::Acquire) {
                    return Err("fixture has no staged tag7 AP source");
                }
                let mut bytes = power();
                bytes[8..40].copy_from_slice(&request.binding);
                bytes[46] = emission;
                let signed = asset("narf-test/mvm-interface/ap-power", &bytes, true)?;
                *ap_cap.lock() = Some(signed.cap);
                Ok(signed)
            }),
            ap_policy: super::super::mld_policy::Source::database(db.clone()),
            scan_power: Arc::new(move |_, _| {
                if !scan_staged.load(Ordering::Acquire) {
                    return Err("fixture measured scan power asset not staged");
                }
                Ok(TxPowerSource::Signed(
                    Asset {
                        bytes: scan_signed.bytes.clone(),
                        cap: scan_signed.cap,
                        signer: scan_signed.signer,
                        digest: scan_signed.digest,
                    },
                    BINDING,
                ))
            }),
            observation_clock: Arc::new(move || observation_clock.load(Ordering::Acquire)),
            policy: Arc::new(move || {
                policy
                    .snapshot()
                    .map(|d| d.as_ref().clone())
                    .ok_or("MVM fixture current policy cleared")
            }),
            nonce: Arc::new(move || {
                Ok([0x11
                    + u8::try_from(nonce.fetch_add(1, Ordering::Relaxed))
                        .map_err(|_| "fixture nonce exhausted")?; 32])
            }),
            power: Arc::new(move |owner| {
                if !staged.load(Ordering::Acquire) {
                    return Err("fixture measured power asset not staged");
                }
                if emission == 10 {
                    let request = owner.station_power_request()?;
                    let mut record = bytes.to_vec();
                    record[8..40].copy_from_slice(&request.binding);
                    return Ok(TxPowerSource::Signed(
                        asset("narf-test/mvm-client/power-tag10", &record, true)?,
                        request.binding,
                    ));
                }
                let asset = Asset {
                    bytes: bytes.clone(),
                    cap,
                    signer,
                    digest,
                };
                if emission == 4 {
                    owner.select_nested_power(&asset, BINDING)?;
                }
                if emission == 5 {
                    owner.select_feature_power(&asset, BINDING, features)?;
                }
                Ok(TxPowerSource::Signed(asset, BINDING))
            }),
        };
        let device = Device::configured(owner, source, environment)?;
        let name = narf_net::iface::reserve_name("iwlmvm%d");
        *device.test_name.lock() = Some(name);
        {
            let mut state = device.state.try_lock().unwrap();
            let (rxp, rxc) = narf_ipc::channel::<Frame, RX_RING_N>();
            let (txp, txc) = narf_ipc::channel::<Frame, TX_RING_N>();
            state.receive = Some(rxp);
            state.transmit = Some(txc);
            *device.rx.lock() = Some(rxc);
            *device.tx.lock() = Some(txp);
        }
        let actor = Arc::new(IrqSafeSpinLock::new(actor));
        *CURRENT.lock() = Some((device.clone(), actor.clone()));
        if emission == 8 {
            // This path uses the actual publication frontend and retains
            // its exact returned parent Write before any callbacks.
            device.publish(&narf_net::bootstrap_authority(), false)?;
        } else {
            device.publication.store(true, Ordering::Release);
            narf_net::iface::register(name, OWN, send);
            narf_net::iface::set_link_state(name, true);
            narf_net::iface::set_link_metadata(name, false, None, None);
            narf_net::iface::install_rx_handler(narf_net::tcp_stack::rx_handler);
            narf_net::iface::install_rx_drain(drain);
        }
        Ok(Self {
            device,
            actor,
            db,
            firmware: executable.cap,
            power: cap,
            scan_power: scan_cap,
            available,
            clock,
            ap_power,
        })
    }
    fn scan(&self) -> Result<(), &'static str> {
        let channel = self.actor.lock().channel;
        let results = run(self.device.scan(ScanRequest {
            ssids: vec![],
            frequencies_mhz: vec![frequency(channel)],
            channels: vec![channel.into()],
            active: false,
            random_mac: None,
            colocated_6ghz: false,
            duration_tu: None,
            duration_mandatory: false,
            extra_ies: vec![],
        }))?
        .map_err(|_| "MVM native public passive scan failed")?;
        if results.len() != 1 || results[0].bssid != AP {
            return Err("MVM actual scan observation not retained");
        }
        Ok(())
    }
    fn request(&self) -> AssociateRequest {
        let channel = self.actor.lock().channel;
        AssociateRequest {
            bssid: AP,
            ssid: b"net".to_vec(),
            frequency_mhz: frequency(channel),
            channel: channel.into(),
            security: if self.actor.lock().protected {
                narf_wireless::SecurityConfig::Wpa2 { psk: PMK }
            } else {
                narf_wireless::SecurityConfig::Open
            },
            ie: vec![],
        }
    }
    fn join(&self) -> Result<(), &'static str> {
        self.scan()?;
        run(self.device.associate(self.request()))?
            .map_err(|error| dma_or(error, "MVM native public association failed"))?;
        if !self.device.link_up() || self.device.connected_bssid() != Some(AP) {
            return Err("MVM interface carrier not actual completed port");
        }
        Ok(())
    }
    fn pump(&self) -> Result<(), &'static str> {
        for _ in 0..128 {
            self.actor.lock().serve()?;
            self.device.drain();
            self.actor.lock().serve()?;
            narf_scheduler::block_on_spin(narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(
                2_000_000,
            )));
        }
        Ok(())
    }
    fn retained(&self) -> (usize, usize, usize) {
        self.device
            .state
            .try_lock()
            .unwrap()
            .owner
            .as_ref()
            .unwrap()
            .model_retained()
    }
}
impl Drop for Harness {
    fn drop(&mut self) {
        if self.device.p2p_capable && self.device.p2p.active() {
            // A failed new control-child fixture retains its actual worker,
            // posted buffers and inert peer. Never destroy Hardware while
            // a native command/uncertain DMA owner can still reference it.
            return;
        }
        if self.device.p2p_capable {
            let old = {
                let mut active = ACTIVE.lock();
                if active
                    .as_ref()
                    .is_some_and(|device| TcbArc::ptr_eq(device, &self.device))
                {
                    active.take()
                } else {
                    None
                }
            };
            drop(old);
        }
        self.device.down(true);
        CURRENT.lock().take();
        narf_net::iface::unregister(self.device.name());
        let mut actor = self.actor.lock();
        actor.stopped = true;
        self.device.control.try_lock().unwrap().take();
        let owner = self.device.state.try_lock().unwrap().owner.take();
        if let Some(owner) = owner {
            // SAFETY: private RAM device only; CURRENT is removed and Actor's
            // lock is held with stopped=true, so no producer can touch DMA.
            // The retained Work was dropped before destroying its owner.
            unsafe { owner.model_destroy() };
        }
    }
}
/// Preserve an association-time DMA failure as the raw DMA string so the
/// test funnels Skip it; every other error keeps its test-specific label.
/// See the `dma_or` in `dhcp_composition_tests.rs` for the same helper in
/// the DHCP-composition subtree. Key-op call sites pass `ap::error(error)`:
/// those trait fns return raw errno (`i32`), and `ap::error` maps ENOMEM
/// (12) to `DmaAllocationFailed`.
fn dma_or(error: narf_wireless::WirelessError, fallback: &'static str) -> &'static str {
    if error == narf_wireless::WirelessError::DmaAllocationFailed {
        "iwlwifi DMA allocation failed"
    } else {
        fallback
    }
}

/// Map a fixture/association result to a test verdict, Skipping when
/// the only fault is an exhausted DMA32 pool at fixture build time.
fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err("iwlwifi DMA allocation failed") => {
            TestResult::Skip("iwlwifi fixture DMA allocation failed")
        }
        Err(reason) => TestResult::Fail(reason),
    }
}

fn check(test: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    if super::super::OWNED.lock().is_some() {
        return TestResult::Skip("physical Intel PCI owner exists");
    }
    if CURRENT.lock().is_some() {
        return TestResult::Skip("MVM native fixture already owns endpoint");
    }
    match test() {
        Ok(()) => TestResult::Pass,
        Err("iwlwifi DMA allocation failed") => {
            TestResult::Skip("iwlwifi fixture DMA allocation failed")
        }
        Err(error) => TestResult::Fail(error),
    }
}
/// Exactly one leaving Deauthentication reached the AP before any native
/// close command (disable-TX, key removal, BA/queue/peer retirement).
fn leaving_deauthentication_preceded_teardown(
    h: &Harness,
    start: usize,
) -> Result<(), &'static str> {
    let actor = h.actor.lock();
    match actor.deauths.as_slice() {
        [(at, _)] if *at == start && actor.commands.len() > start => Ok(()),
        [] => Err("MVM local disconnect sent no over-air deauthentication"),
        _ => Err("MVM deauthentication duplicated or followed native teardown"),
    }
}
fn conversation(protected: bool) -> Result<(), &'static str> {
    conversation_profile(protected, false)
}
fn conversation_profile(protected: bool, ht: bool) -> Result<(), &'static str> {
    let h = Harness::profile(protected, ht)?;
    h.join()?;
    let lease = narf_net::dhcp::dhcp_acquire(h.device.name(), 0)
        .map_err(|_| "MVM actual kernel DORA failed")?;
    if !NETWORK.matches_lease(&lease) {
        return Err("MVM native DORA leased wrong address");
    }
    let uplink = udp_ipv4(
        AP,
        OWN,
        NETWORK.lease_ip,
        NETWORK.server_ip,
        49152,
        7,
        b"MVM native uplink",
    );
    narf_net::iface::send_on(h.device.name(), &uplink)
        .map_err(|_| "MVM public Ethernet enqueue")?;
    h.pump()?;
    if !h.actor.lock().security.data.contains(&uplink) {
        return Err("MVM actual native TX bytes differ");
    }
    let downlink = udp_ipv4(
        OWN,
        AP,
        NETWORK.server_ip,
        NETWORK.lease_ip,
        7,
        49152,
        b"MVM native downlink",
    );
    h.actor.lock().downlink(&downlink)?;
    h.pump()?;
    let mut seen = false;
    {
        let mut rx = h.device.rx.lock();
        while let Ok(Some(frame)) = rx.as_mut().unwrap().try_recv() {
            seen |= frame.payload() == downlink;
        }
    }
    if !seen {
        return Err("MVM actual native Ethernet absent from RX IPC");
    }
    let start = {
        let mut actor = h.actor.lock();
        actor.closing = true;
        actor.commands.len()
    };
    run(h.device.disassociate())?.map_err(|_| "MVM actual ordered station close")?;
    leaving_deauthentication_preceded_teardown(&h, start)?;
    if h.device.link_up()
        || h.retained() != (0, 0, 0)
        || h.device
            .state
            .try_lock()
            .unwrap()
            .owner
            .as_ref()
            .unwrap()
            .phase()
            != Phase::Configured
    {
        return Err("MVM close did not retire exact queue/peer/PHY receipts");
    }
    if narf_net::iface::send_on(h.device.name(), &uplink).is_ok() {
        return Err("MVM closed interface admitted Ethernet");
    }
    h.scan()?;
    Ok(())
}
fn smoke_mvm_interface_native_open_scan_join_dhcp_ip_and_retire() -> TestResult {
    check(|| conversation(false))
}
fn smoke_mvm_interface_native_wpa2_m4_keys_dhcp_ip_and_retire() -> TestResult {
    check(|| conversation(true))
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_native_open_scan_join_dhcp_ip_and_retire
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_native_wpa2_m4_keys_dhcp_ip_and_retire
);

fn held_join(h: &Harness) -> Result<(), &'static str> {
    h.scan()?;
    h.actor.lock().hold_m4 = true;
    {
        let mut join = Box::pin(h.device.associate(h.request()));
        let mut held = false;
        for _ in 0..512 {
            if once(join.as_mut()).is_ready() {
                return Err("MVM join skipped held native M4 receipt");
            }
            h.actor.lock().serve()?;
            if h.actor.lock().security.holding() {
                held = true;
                break;
            }
        }
        if !held {
            return Err("MVM native M4 hold not reached");
        }
    }
    if h.device.link_up()
        || h.device.control.try_lock().unwrap().is_none()
        || h.device.state.try_lock().is_some()
    {
        return Err("cancelled MVM waiter lost retained native future/state or opened port");
    }
    Ok(())
}
fn smoke_mvm_interface_cancelled_m4_waiter_synchronous_drain_finishes_same_owner() -> TestResult {
    check(|| {
        let h = Harness::new(true)?;
        held_join(&h)?;
        h.actor.lock().release();
        h.pump()?;
        if !h.device.link_up() || h.retained() != (0, 2, 0) {
            return Err("retained M4/native-key owner did not complete through sync drain");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_cancelled_m4_waiter_synchronous_drain_finishes_same_owner
);
fn smoke_mvm_interface_current_executable_power_policy_fence_late_m4() -> TestResult {
    check(|| {
        for fault in 0..3 {
            let h = Harness::new(true)?;
            held_join(&h)?;
            match fault {
                0 => h.firmware.revoke(),
                1 => h.power.revoke(),
                _ => h.db.clear(),
            };
            h.actor.lock().release();
            h.pump()?;
            if h.device.link_up()
                || !h.device.terminal.load(Ordering::Acquire)
                || h.retained().1 != 2
            {
                return Err("MVM late M4 revived denied source/policy or dropped DMA");
            }
            h.db.install(domain());
            h.pump()?;
            if h.device.link_up() {
                return Err("MVM reinstall revived terminal native owner");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_current_executable_power_policy_fence_late_m4
);
fn smoke_mvm_interface_cancelled_close_retains_and_finishes_native_keys_queues_phy() -> TestResult {
    check(|| {
        let h = Harness::new(true)?;
        h.join()?;
        {
            let mut actor = h.actor.lock();
            actor.closing = true;
            actor.hold_close = true;
        }
        {
            let mut close = Box::pin(h.device.disassociate());
            // The leaving deauthentication's receipt precedes the held
            // native disable; drive the close until that hold is reached.
            let mut held = false;
            for _ in 0..64 {
                if !once(close.as_mut()).is_pending() {
                    return Err("MVM close skipped native disable wait");
                }
                h.actor.lock().serve()?;
                let actor = h.actor.lock();
                if actor.held.is_some() || actor.security.holding() {
                    held = true;
                    break;
                }
            }
            if !held || h.actor.lock().deauths.len() != 1 {
                return Err("MVM close did not reach held native disable");
            }
        }
        if h.device.link_up()
            || !h.device.stopping.load(Ordering::Acquire)
            || h.device.control.try_lock().unwrap().is_none()
        {
            return Err("cancelled MVM close discarded cleanup intent");
        }
        h.actor.lock().release();
        h.pump()?;
        if h.device.stopping.load(Ordering::Acquire) || h.retained() != (0, 0, 0) {
            return Err("MVM dropped close waiter lost ordered native retirement");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_cancelled_close_retains_and_finishes_native_keys_queues_phy
);
fn closed_configured(h: &Harness) -> bool {
    !h.device.link_up()
        && !h.device.terminal.load(Ordering::Acquire)
        && h.retained() == (0, 0, 0)
        && h.device
            .state
            .try_lock()
            .is_some_and(|s| s.owner.as_ref().unwrap().phase() == Phase::Configured)
}
/// A terminal TX_CMD without ACK (TX_STATUS_FAIL_LONG_LIMIT) retires the
/// frame; mac80211 then tears down locally exactly as after an ACK.
fn smoke_mvm_interface_unacknowledged_deauthentication_still_retires_locally() -> TestResult {
    check(|| {
        for protected in [false, true] {
            let h = Harness::new(protected)?;
            h.join()?;
            let start = {
                let mut actor = h.actor.lock();
                actor.closing = true;
                actor.deauth_status = 0x83;
                actor.commands.len()
            };
            run(h.device.disassociate())?.map_err(|_| "MVM NACKed deauthentication close")?;
            leaving_deauthentication_preceded_teardown(&h, start)?;
            if !closed_configured(&h) {
                return Err("MVM NACKed deauthentication left native owner");
            }
            h.scan()?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_unacknowledged_deauthentication_still_retires_locally
);
/// No current emission authority: the disconnect stays local (Linux
/// `tx=false`) and no frame is published, but the native close completes.
fn smoke_mvm_interface_revoked_policy_close_is_local_without_emission() -> TestResult {
    check(|| {
        let h = Harness::new(true)?;
        h.join()?;
        h.actor.lock().closing = true;
        h.db.clear();
        run(h.device.disassociate())?.map_err(|_| "MVM revoked-policy local close")?;
        if !h.actor.lock().deauths.is_empty() {
            return Err("MVM emitted deauthentication without current policy");
        }
        if !closed_configured(&h) {
            return Err("MVM revoked-policy close left native owner");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_revoked_policy_close_is_local_without_emission
);
/// Policy revoked while the published frame's receipt is outstanding: the
/// in-flight emission is uncertain, so the owner is quarantined with its
/// queues/keys/DMA retained rather than torn down around the frame.
fn smoke_mvm_interface_revoked_in_flight_deauthentication_quarantines_owner() -> TestResult {
    check(|| {
        let h = Harness::new(true)?;
        h.join()?;
        {
            let mut actor = h.actor.lock();
            actor.closing = true;
            actor.hold_deauth = true;
        }
        {
            let mut close = Box::pin(h.device.disassociate());
            for _ in 0..64 {
                if once(close.as_mut()).is_ready() {
                    return Err("MVM close skipped held deauthentication receipt");
                }
                h.actor.lock().serve()?;
                if h.actor.lock().held.is_some() {
                    break;
                }
            }
        }
        if h.actor.lock().deauths.len() != 1 || h.actor.lock().held.is_none() {
            return Err("MVM deauthentication not published before hold");
        }
        h.db.clear();
        h.actor.lock().release();
        h.pump()?;
        if !h.device.terminal.load(Ordering::Acquire)
            || h.retained() == (0, 0, 0)
            || h.actor.lock().deauths.len() != 1
        {
            return Err("MVM revoked in-flight deauthentication reconstructed close");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_revoked_in_flight_deauthentication_quarantines_owner
);

fn smoke_mvm_interface_native_rekey_worker_real_key_epoch_and_encrypted_data() -> TestResult {
    check(|| {
        let h = Harness::new(true)?;
        h.join()?;
        {
            let mut actor = h.actor.lock();
            let Actor {
                security, firmware, ..
            } = &mut *actor;
            security.challenge(firmware, None, 3, [0x88; 16], 20)?;
        }
        h.pump()?;
        if !h.device.link_up() {
            return Err("MVM native group rekey did not republish actual port");
        }
        {
            let mut actor = h.actor.lock();
            let Actor {
                security, firmware, ..
            } = &mut *actor;
            security.challenge(firmware, Some([0x44; 32]), 4, [0x88; 16], 20)?;
        }
        h.pump()?;
        let ethernet = udp_ipv4(
            AP,
            OWN,
            NETWORK.lease_ip,
            NETWORK.server_ip,
            49152,
            7,
            b"MVM after native pairwise rekey",
        );
        h.device
            .enqueue(&ethernet, narf_net::TxMeta::default())
            .map_err(|_| "MVM rekeyed native enqueue")?;
        h.pump()?;
        if !h.device.link_up()
            || !h.actor.lock().security.data.contains(&ethernet)
            || h.retained() != (0, 2, 0)
        {
            return Err("MVM worker rekey changed owner/DMA or failed actual new-key TX");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_native_rekey_worker_real_key_epoch_and_encrypted_data
);

fn smoke_mvm_interface_current_grants_deny_ipc_and_queued_rx_permanently() -> TestResult {
    check(|| {
        for fault in 0..3 {
            for outgoing in [false, true] {
                let h = Harness::new(true)?;
                h.join()?;
                let ethernet = if outgoing {
                    udp_ipv4(
                        AP,
                        OWN,
                        NETWORK.lease_ip,
                        NETWORK.server_ip,
                        49152,
                        7,
                        b"denied native TX",
                    )
                } else {
                    udp_ipv4(
                        OWN,
                        AP,
                        NETWORK.server_ip,
                        NETWORK.lease_ip,
                        7,
                        49152,
                        b"denied native RX",
                    )
                };
                if !outgoing {
                    h.actor.lock().downlink(&ethernet)?;
                }
                match fault {
                    0 => h.firmware.revoke(),
                    1 => h.power.revoke(),
                    _ => h.db.clear(),
                };
                if outgoing
                    && h.device
                        .enqueue(&ethernet, narf_net::TxMeta::default())
                        .is_ok()
                {
                    return Err("MVM revoked source/policy enqueued native IPC frame");
                }
                h.pump()?;
                h.db.install(domain());
                h.pump()?;
                if h.device.link_up()
                    || !h.device.terminal.load(Ordering::Acquire)
                    || !h.actor.lock().security.data.is_empty()
                    || h.device
                        .rx
                        .lock()
                        .as_mut()
                        .unwrap()
                        .try_recv()
                        .ok()
                        .flatten()
                        .is_some()
                    || h.retained().1 != 2
                {
                    return Err(
                        "MVM queued publication escaped current grant or reopened after reinstall",
                    );
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_current_grants_deny_ipc_and_queued_rx_permanently
);

fn smoke_mvm_interface_bound_beacon_liveness_and_native_ap_close_are_terminal() -> TestResult {
    check(|| {
        for close in [false, true] {
            let h = Harness::new(true)?;
            h.join()?;
            h.device
                .state
                .try_lock()
                .unwrap()
                .owner
                .as_mut()
                .unwrap()
                .model_expire_peer();
            {
                let mut actor = h.actor.lock();
                let beacon = actor.security.ap.beacon();
                actor.inject(0xc1, 0, 0x8000, &envelope(&beacon));
            }
            h.device.drain();
            if !h.device.link_up() {
                return Err("MVM current native beacon did not refresh liveness");
            }
            if close {
                let mut frame = vec![0xc0, 0, 0, 0];
                frame.extend_from_slice(&OWN);
                frame.extend_from_slice(&AP);
                frame.extend_from_slice(&AP);
                frame.extend_from_slice(&[0, 0, 3, 0]);
                h.actor.lock().inject(0xc1, 0, 0x8000, &envelope(&frame));
            } else {
                h.device
                    .state
                    .try_lock()
                    .unwrap()
                    .owner
                    .as_mut()
                    .unwrap()
                    .model_expire_peer();
            }
            h.pump()?;
            if h.device.link_up()
                || !h.device.terminal.load(Ordering::Acquire)
                || h.retained().1 != 2
            {
                return Err("MVM native AP close/liveness loss released DMA or left carrier");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_bound_beacon_liveness_and_native_ap_close_are_terminal
);

fn smoke_mvm_interface_caller_shapes_busy_and_missing_power_are_pre_io() -> TestResult {
    check(|| {
        let h = Harness::new(false)?;
        h.scan()?;
        let before = h.actor.lock().commands.len();
        h.available.store(false, Ordering::Release);
        if run(h.device.associate(h.request()))?.is_ok()
            || h.device.terminal.load(Ordering::Acquire)
            || h.actor.lock().commands.len() != before
        {
            return Err("MVM absent measured input consumed native lifecycle");
        }
        h.available.store(true, Ordering::Release);
        let mut request = h.request();
        request.ie = vec![221, 7, 0, 0x50, 0xf2, 2, 0, 1, 0];
        if run(h.device.associate(request))?.is_ok() || h.actor.lock().commands.len() != before {
            return Err("MVM caller WMM was ignored or emitted native commands");
        }
        run(h.device.associate(h.request()))?
            .map_err(|_| "MVM same owner retry after staged power")?;
        let before = h.actor.lock().commands.len();
        let scan = ScanRequest {
            ssids: vec![],
            frequencies_mhz: vec![2412],
            channels: vec![1],
            active: false,
            random_mac: None,
            colocated_6ghz: false,
            duration_tu: None,
            duration_mandatory: false,
            extra_ies: vec![],
        };
        if !matches!(run(h.device.scan(scan))?, Err(WirelessError::Busy))
            || !h.device.link_up()
            || h.actor.lock().commands.len() != before
        {
            return Err("MVM connected scan destroyed active owner instead of Busy");
        }
        let mut eapol = vec![0; 18];
        eapol[6..12].copy_from_slice(&OWN);
        eapol[12..14].copy_from_slice(&[0x88, 0x8e]);
        if h.device
            .enqueue(&eapol, narf_net::TxMeta::default())
            .is_ok()
        {
            return Err("MVM ordinary caller injected EAPOL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_caller_shapes_busy_and_missing_power_are_pre_io
);

fn smoke_mvm_interface_native_scan_start_bounds_observation_age() -> TestResult {
    check(|| {
        let h = Harness::new(false)?;
        let start = h.clock.load(Ordering::Acquire);
        // The early beacon precedes15s of scan work; only the host observation
        // clock advances, while genuine RFH/TFH receipts still complete scan.
        h.actor.lock().scan_clock = Some((
            h.clock.clone(),
            narf_time::wall::ns_to_cycles(15_000_000_000),
        ));
        h.scan()?;
        if h.device.state.try_lock().unwrap().scan_time != Some(start) {
            return Err("MVM native scan completion refreshed its early beacon timestamp");
        }
        let before = h.actor.lock().commands.len();
        if run(h.device.associate(h.request()))?.is_ok()
            || h.actor.lock().commands.len() != before
            || h.device.terminal.load(Ordering::Acquire)
        {
            return Err("MVM long scan admitted stale observation or consumed native ownership");
        }
        h.scan()?;
        h.clock.fetch_add(
            narf_time::wall::ns_to_cycles(10_000_000_000) + 1,
            Ordering::AcqRel,
        );
        let before = h.actor.lock().commands.len();
        if run(h.device.associate(h.request()))?.is_ok() || h.actor.lock().commands.len() != before
        {
            return Err("MVM observation beyond ten-second boundary emitted native commands");
        }
        h.scan()?;
        h.clock.fetch_add(
            narf_time::wall::ns_to_cycles(10_000_000_000),
            Ordering::AcqRel,
        );
        run(h.device.associate(h.request()))?
            .map_err(|_| "MVM exact ten-second observation boundary rejected")?;
        if !h.device.link_up() {
            return Err("MVM fresh scan retry did not finish native station admission");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_native_scan_start_bounds_observation_age
);

fn smoke_mvm_interface_one_shot_publication_requires_actual_network_capability() -> TestResult {
    check(|| {
        if ACTIVE.lock().is_some() {
            return Err("unexpected live native MVM publisher");
        }
        let h = Harness::new(false)?;
        // The private harness endpoint is removed before exercising the same
        // configured owner's real one-shot production registration entry.
        narf_net::iface::unregister(h.device.name());
        h.device.publication.store(false, Ordering::Release);
        let cap = Cap::<narf_net::NetIface, Grant>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
        cap.revoke();
        if h.device.publish(&cap, false).is_ok()
            || ACTIVE.lock().is_some()
            || narf_net::iface::lookup(h.device.name()).is_some()
        {
            return Err("MVM revoked network cap published endpoints/carrier");
        }
        let fresh = Cap::<narf_net::NetIface, Grant>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
        if h.device.publish(&fresh, false).is_ok()
            || ACTIVE.lock().is_some()
            || h.retained() != (0, 0, 0)
        {
            return Err("MVM failed one-shot publication replaced live ownership");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_one_shot_publication_requires_actual_network_capability
);

fn smoke_mvm_interface_retired_publication_token_cannot_follow_new_station() -> TestResult {
    check(|| {
        let h = Harness::new(true)?;
        h.join()?;
        let ethernet = udp_ipv4(
            OWN,
            AP,
            NETWORK.server_ip,
            NETWORK.lease_ip,
            7,
            49152,
            b"retired RX",
        );
        h.actor.lock().downlink(&ethernet)?;
        let output = h.device.step(None);
        if output.len() != 1 || output[0].0 != ethernet {
            return Err("MVM old native encrypted RX was not captured before close");
        }
        let old = h
            .device
            .fence
            .lock()
            .clone()
            .ok_or("MVM completed publication token absent")?;
        h.actor.lock().closing = true;
        run(h.device.disassociate())?.map_err(|_| "MVM old station retirement")?;
        if h.device
            .rx
            .lock()
            .as_mut()
            .unwrap()
            .try_recv()
            .ok()
            .flatten()
            .is_some()
        {
            return Err("MVM retired station left an Ethernet packet in RX IPC");
        }
        {
            let mut actor = h.actor.lock();
            actor.protected = false;
            actor.security.ap = ap(false)?;
            actor.closing = false;
            actor.data_added = false;
            actor.m1_sent = false;
        }
        h.join()?;
        h.device.dispatch(output);
        if !h.device.link_up()
            || old.invoke(&domain(), || Ok(())).is_ok()
            || h.device.terminal.load(Ordering::Acquire)
            || h.retained() != (0, 2, 0)
        {
            return Err("MVM retired publication token followed new current power/PCI station");
        }
        let current = h
            .device
            .fence
            .lock()
            .clone()
            .ok_or("MVM successor publication absent")?;
        current.invoke(&domain(), || Ok(()))?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/interface",
    smoke_mvm_interface_retired_publication_token_cannot_follow_new_station
);
#[path = "mvm_ba_tests.rs"]
mod ba_tests;
#[path = "mvm_coding_tests.rs"]
mod coding_tests;
#[path = "mvm_ht40_tests.rs"]
mod ht40_tests;
#[path = "mvm_ht_tests.rs"]
mod ht_tests;
#[path = "mvm_nss2_tests.rs"]
mod nss2_tests;
#[path = "mvm_qos_tests.rs"]
mod qos_tests;
#[path = "mvm_reconnect_tests.rs"]
mod reconnect_tests;
#[path = "mvm_recovery_tests.rs"]
mod recovery_tests;
#[path = "mvm_vht_tests.rs"]
mod vht_tests;
#[path = "mvm_wowlan_tests.rs"]
mod wowlan_tests;
