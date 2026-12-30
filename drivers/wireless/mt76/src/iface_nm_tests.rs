// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! NetworkManager's Wi-Fi device discovery against the MT7922 interface.
//!
//! NetworkManager creates no device at all for a wireless link whose
//! `nm_wifi_utils_nl80211_new()` fails or whose `wifi_nl80211_get_mode()` is
//! unknown (`nm-wifi-factory.c: create_device` sets `*out_ignore`), and for
//! most causes logs nothing above debug level when that happens. The client
//! below repeats the exchange of NetworkManager 1.58 — libnm-platform's
//! `nl_send_auto` / `nl_recvmsgs` sequence bookkeeping included — over the
//! same generic-netlink entry point a socket uses, with the radio identity
//! the hardware reported.
use super::*;
use crate::mt7921::firmware_transport::{NicCapabilities, PhyCapabilities, Report};
use alloc::collections::VecDeque;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;
use narf_net::netlink_generic::{build_replies_with_context, ReplyOptions, RequestContext};

const NLM_F_REQUEST: u16 = 1;
const NLM_F_MULTI: u16 = 2;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_OVERRUN: u16 = 4;
const GENL_ID_CTRL: u16 = 0x10;
const NL_OK: i32 = 0;
const NL_SKIP: i32 = 1;
const NL_STOP: i32 = 2;
/// libnm's `-NME_NL_SEQ_MISMATCH`, and a marker for a read that would block.
const SEQ_MISMATCH: i32 = -100_016;
const WOULD_BLOCK: i32 = -100_011;

fn align(len: usize) -> usize {
    (len + 3) & !3
}
fn put(body: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    body.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(payload);
    body.resize(align(body.len()), 0);
}
/// libnl `nla_for_each_attr` with `nla_type()` (which masks the flag bits).
fn attrs(mut raw: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while raw.len() >= 4 {
        let len = u16::from_ne_bytes([raw[0], raw[1]]) as usize;
        if len < 4 || len > raw.len() {
            break;
        }
        out.push((u16::from_ne_bytes([raw[2], raw[3]]) & 0x3fff, &raw[4..len]));
        raw = &raw[align(len).min(raw.len())..];
    }
    out
}
fn find<'a>(list: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    list.iter().find(|(k, _)| *k == kind).map(|(_, v)| *v)
}
fn u32_of(raw: &[u8]) -> Option<u32> {
    raw.get(..4)?.try_into().ok().map(u32::from_ne_bytes)
}

/// libnm-platform's `struct nl_sock` (`s_auto_ack` set, as `nl_socket_new`
/// always does) in front of the generic-netlink reply builder. Each reply is
/// its own datagram, as the socket layer queues them.
struct NlSock {
    seq_next: u32,
    seq_expect: u32,
    queue: VecDeque<Vec<u8>>,
}
impl NlSock {
    fn new() -> Self {
        Self {
            seq_next: 0x6b2a_0001,
            seq_expect: 0x6b2a_0001,
            queue: VecDeque::new(),
        }
    }
    /// `nl_send_auto`: NL_AUTO_SEQ, NLM_F_REQUEST and, with auto-ack, NLM_F_ACK.
    fn send_auto(&mut self, family: u16, flags: u16, command: u8, version: u8, body: &[u8]) {
        let mut message = Vec::new();
        message.extend_from_slice(&((16 + 4 + body.len()) as u32).to_ne_bytes());
        message.extend_from_slice(&family.to_ne_bytes());
        message.extend_from_slice(&(flags | NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        message.extend_from_slice(&self.seq_next.to_ne_bytes());
        message.extend_from_slice(&0x1234u32.to_ne_bytes());
        message.extend_from_slice(&[command, version, 0, 0]);
        message.extend_from_slice(body);
        self.seq_next += 1;
        let replies = build_replies_with_context(
            &message,
            ReplyOptions::default(),
            RequestContext {
                init_net_admin: true,
                net_admin: true,
                portid: 0x1234,
                ..RequestContext::default()
            },
        )
        .unwrap_or_default();
        self.queue.extend(replies);
    }
    /// `nl_recvmsgs`. Callbacks return NL_OK / NL_SKIP / NL_STOP or a
    /// negative error; `err` absent means the default (return the errno).
    fn recvmsgs(
        &mut self,
        valid: &mut dyn FnMut(&[u8]) -> i32,
        finish: &mut dyn FnMut() -> i32,
        ack: &mut dyn FnMut() -> i32,
        mut err: Option<&mut dyn FnMut(i32) -> i32>,
    ) -> i32 {
        let mut multipart = false;
        let mut nrecv = 0;
        loop {
            let Some(datagram) = self.queue.pop_front() else {
                return WOULD_BLOCK;
            };
            let mut off = 0;
            while off + 16 <= datagram.len() {
                let len = u32::from_ne_bytes(datagram[off..off + 4].try_into().unwrap()) as usize;
                if len < 16 || off + len > datagram.len() {
                    break;
                }
                let message = &datagram[off..off + len];
                off += align(len);
                let kind = u16::from_ne_bytes([message[4], message[5]]);
                let flags = u16::from_ne_bytes([message[6], message[7]]);
                let seq = u32::from_ne_bytes(message[8..12].try_into().unwrap());
                nrecv += 1;
                if seq != self.seq_expect {
                    return SEQ_MISMATCH;
                }
                if matches!(kind, NLMSG_DONE | NLMSG_ERROR | NLMSG_NOOP | NLMSG_OVERRUN) {
                    self.seq_expect += 1;
                }
                if flags & NLM_F_MULTI != 0 {
                    multipart = true;
                }
                let verdict = match kind {
                    NLMSG_DONE => {
                        multipart = false;
                        finish()
                    }
                    NLMSG_NOOP => NL_SKIP,
                    NLMSG_OVERRUN => return -75,
                    NLMSG_ERROR => {
                        let errno = message
                            .get(16..20)
                            .map_or(-5, |raw| i32::from_ne_bytes(raw.try_into().unwrap()));
                        if errno == 0 {
                            ack()
                        } else {
                            match err.as_mut() {
                                Some(callback) => match callback(errno) {
                                    NL_STOP => return errno,
                                    other => other,
                                },
                                None => return errno,
                            }
                        }
                    }
                    _ => valid(message),
                };
                match verdict {
                    NL_OK | NL_SKIP => {}
                    NL_STOP => return nrecv,
                    error => return error,
                }
            }
            if !multipart {
                return nrecv;
            }
        }
    }
    /// `genl_ctrl_resolve`: one doit, its reply, then `nl_wait_for_ack`.
    fn genl_ctrl_resolve(&mut self, name: &str) -> Result<u16, i32> {
        let mut body = Vec::new();
        let mut value = name.as_bytes().to_vec();
        value.push(0);
        put(&mut body, 2, &value); // CTRL_ATTR_FAMILY_NAME
        self.send_auto(GENL_ID_CTRL, 0, 3, 1, &body); // CTRL_CMD_GETFAMILY
        let mut id = None;
        let result = self.recvmsgs(
            &mut |message: &[u8]| {
                id = find(&attrs(&message[20..]), 1)
                    .filter(|raw| raw.len() >= 2)
                    .map(|raw| u16::from_ne_bytes([raw[0], raw[1]]));
                NL_STOP
            },
            &mut || NL_OK,
            &mut || NL_OK,
            None,
        );
        if result < 0 {
            return Err(result);
        }
        let result = self.recvmsgs(&mut |_: &[u8]| NL_OK, &mut || NL_OK, &mut || NL_STOP, None);
        if result < 0 {
            return Err(result);
        }
        id.ok_or(-1)
    }
    /// nm-wifi-utils-nl80211.c `nl80211_send_and_recv`.
    fn nl80211(
        &mut self,
        family: u16,
        flags: u16,
        command: u8,
        body: &[u8],
        valid: &mut dyn FnMut(&[u8]),
    ) -> Result<(), i32> {
        self.send_auto(family, flags, command, 0, body);
        let done = core::cell::Cell::new(0i32);
        while done.get() == 0 {
            let result = self.recvmsgs(
                &mut |message: &[u8]| {
                    valid(message);
                    NL_SKIP
                },
                &mut || {
                    done.set(1);
                    NL_SKIP
                },
                &mut || {
                    done.set(1);
                    NL_STOP
                },
                Some(&mut |errno: i32| {
                    done.set(errno);
                    NL_SKIP
                }),
            );
            if result < 0 {
                return Err(result);
            }
        }
        if done.get() < 0 {
            Err(done.get())
        } else {
            Ok(())
        }
    }
}

/// `struct nl80211_device_info` after `nl80211_wiphy_info_handler`.
#[derive(Default)]
struct DeviceInfo {
    phy: Option<u32>,
    success: bool,
    supported: bool,
    can_scan_ssid: bool,
    freqs: Vec<u32>,
    ciphers: Vec<u32>,
    raw_band_types: Vec<u16>,
    /// NL80211_ATTR_EXT_FEATURES, one bit per `enum nl80211_ext_feature_index`.
    ext_features: Vec<u8>,
}
fn wiphy_info(message: &[u8], info: &mut DeviceInfo) {
    let top = attrs(&message[20..]);
    let Some(phy) = find(&top, 1).and_then(u32_of) else {
        return;
    };
    info.phy = Some(phy);
    if let Some(max) = find(&top, 43) {
        info.can_scan_ssid = max.first().is_some_and(|max| *max > 0);
    }
    if let Some(commands) = find(&top, 50) {
        for (_, raw) in attrs(commands) {
            // NL80211_CMD_CONNECT / NL80211_CMD_AUTHENTICATE.
            if matches!(u32_of(raw), Some(46 | 37)) {
                info.supported = true;
            }
        }
    }
    if let Some(bands) = find(&top, 22) {
        let mut raw = bands;
        while raw.len() >= 4 {
            let len = u16::from_ne_bytes([raw[0], raw[1]]) as usize;
            if len < 4 || len > raw.len() {
                break;
            }
            info.raw_band_types
                .push(u16::from_ne_bytes([raw[2], raw[3]]));
            raw = &raw[align(len).min(raw.len())..];
        }
        for (_, band) in attrs(bands) {
            let Some(freqs) = find(&attrs(band), 1) else {
                continue;
            };
            for (_, freq) in attrs(freqs) {
                if let Some(mhz) = find(&attrs(freq), 1).and_then(u32_of) {
                    info.freqs.push(mhz);
                }
            }
        }
    }
    if let Some(features) = find(&top, 217) {
        info.ext_features = features.to_vec();
    }
    if let Some(suites) = find(&top, 57) {
        info.ciphers
            .extend(suites.chunks_exact(4).filter_map(u32_of));
    }
    info.success = true;
}

/// The identity and capabilities the MT7922 (14c3:0616) reported on the
/// hardware this was diagnosed on.
fn mt7922() -> RadioInfo {
    RadioInfo {
        chip_id: 0x7922,
        firmware: Report {
            version: *b"____000000",
            build_date: [0; 15],
            patch_already_loaded: false,
            bytes_transferred: 892_816,
        },
        capabilities: NicCapabilities {
            mac: [0xf0, 0xa6, 0x54, 0x13, 0x95, 0x7b],
            phy: PhyCapabilities {
                ht: true,
                vht: true,
                he: true,
                max_bandwidth: 3,
                spatial_streams: 2,
                bands: 3,
                tx_ldpc: true,
                rx_ldpc: true,
                tx_stbc: true,
                rx_stbc: true,
            },
            has_6ghz: true,
            chip_capabilities: 51,
        },
        hardware_type: 0,
        world_limit_commands: 4,
        channel_configuration: Some(30),
    }
}

fn reject(_: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
    Err(())
}
struct Published(String);
impl Drop for Published {
    fn drop(&mut self) {
        narf_wireless::registry::unregister(&self.0);
        narf_net::iface::unregister(&self.0);
    }
}
fn publish() -> Result<(Published, u32), &'static str> {
    let radio = mt7922();
    let name = narf_net::iface::register("mt76-nm%d", radio.capabilities.mac, reject);
    let published = Published(name.clone());
    let iface = TcbArc::new(Mt76Iface::new(name.clone(), radio).map_err(|_| "radio identity")?);
    narf_wireless::registry::register(iface);
    let ifindex =
        narf_net::netlink_route::ifindex_for_name(&name).ok_or("netdev has no ifindex")?;
    Ok((published, ifindex))
}

/// `nm_wifi_utils_nl80211_new` followed by `wifi_nl80211_get_mode`, on the
/// one synchronous generic-netlink socket NetworkManager uses for both.
///
/// With `absent_family_lookup`, the lookup of a family the kernel does not
/// have runs between the two, as `genl_get_family_id` repeats it for every
/// user of an id it still caches as 0 (mptcp_pm, wireguard). That lookup has
/// no log line of its own: when it reads a message the dump left behind it
/// fails silently and leaves its own answer queued for the mode query, which
/// then fails silently too — the device is ignored without a single warning.
fn networkmanager_creates_a_wifi_device(absent_family_lookup: bool) -> Result<(), &'static str> {
    let (_published, ifindex) = publish()?;
    let mut sock = NlSock::new();

    // nm_platform_genl_get_family_id(NMP_GENL_FAMILY_TYPE_NL80211).
    let family = sock
        .genl_ctrl_resolve("nl80211")
        .map_err(|_| "genl_ctrl_resolve(\"nl80211\") failed")?;

    // NL80211_CMD_GET_WIPHY, NLM_F_DUMP, IFINDEX + SPLIT_WIPHY_DUMP.
    let mut request = Vec::new();
    put(&mut request, 3, &ifindex.to_ne_bytes());
    put(&mut request, 174, &[]);
    let mut info = DeviceInfo {
        can_scan_ssid: true,
        ..DeviceInfo::default()
    };
    sock.nl80211(family, NLM_F_DUMP, 1, &request, &mut |message: &[u8]| {
        wiphy_info(message, &mut info)
    })
    .map_err(|error| match error {
        SEQ_MISMATCH => "GET_WIPHY dump: sequence mismatch",
        WOULD_BLOCK => "GET_WIPHY dump: no NLMSG_DONE, NetworkManager blocks",
        _ => "NL80211_CMD_GET_WIPHY request failed",
    })?;
    if !info.success {
        return Err("NL80211_CMD_GET_WIPHY request indicated failure");
    }
    if !info.supported {
        return Err("driver does not fully support nl80211 (no CONNECT/AUTHENTICATE)");
    }
    if !info.can_scan_ssid {
        return Err("driver does not support SSID scans");
    }
    if info.freqs.is_empty() {
        return Err("driver reports no supported frequencies");
    }
    // WLAN_CIPHER_SUITE_CCMP is what gives the device _NM_WIFI_DEVICE_CAP_RSN;
    // a 2.4 or 5 GHz frequency sets the FREQ_VALID capability either way.
    // BIP-CMAC-128 (00-0F-AC:6) gives wpa_supplicant ENC_BIP: with the
    // default `pmf` it then negotiates optional PMF, which the owner runs.
    if !info.ciphers.contains(&0x000f_ac06) {
        return Err("wiphy does not advertise BIP-CMAC-128");
    }
    if !info.ciphers.contains(&0x000f_ac04) {
        return Err("driver does not report CCMP");
    }
    if ![2412, 5180, 5955]
        .iter()
        .all(|mhz| info.freqs.contains(mhz))
    {
        return Err("a firmware-reported band is missing from NL80211_ATTR_WIPHY_BANDS");
    }
    // nl80211_send_wiphy nests each band with nla_nest_start_noflag(msg,
    // band): the attribute type IS enum nl80211_band. iw prints it raw
    // ("Band 32769:" when NLA_F_NESTED leaks into it).
    if info.raw_band_types != [0, 1, 3] {
        return Err("band attribute types are not enum nl80211_band values");
    }
    // What wpa_supplicant keys the offloaded connection on: with
    // 4WAY_HANDSHAKE_STA_PSK (15) it hands over the PMK, with SAE_OFFLOAD
    // (38) it keeps SAE in its AKM selection and hands over the password.
    let ext_feature = |bit: usize| {
        info.ext_features
            .get(bit / 8)
            .is_some_and(|byte| byte & (1 << (bit % 8)) != 0)
    };
    if !ext_feature(15) {
        return Err("wiphy does not advertise 4WAY_HANDSHAKE_STA_PSK");
    }
    if !ext_feature(38) {
        return Err("wiphy does not advertise SAE_OFFLOAD: wpa_supplicant drops SAE");
    }

    if absent_family_lookup {
        match sock.genl_ctrl_resolve("narf-absent-family") {
            // nlctrl's -ENOENT, and nothing else queued.
            Err(-2) => {}
            Err(SEQ_MISMATCH) => {
                return Err("family lookup read a stale message left by the GET_WIPHY dump")
            }
            _ => return Err("lookup of an absent family did not fail with -ENOENT"),
        }
    }

    // wifi_nl80211_get_mode: NL80211_CMD_GET_INTERFACE with IFINDEX and the
    // WIPHY learned above (`_nl80211_alloc_msg` adds it once `phy != -1`).
    let mut request = Vec::new();
    put(&mut request, 3, &ifindex.to_ne_bytes());
    put(&mut request, 1, &info.phy.unwrap_or(u32::MAX).to_ne_bytes());
    let mut iftype = None;
    sock.nl80211(family, 0, 5, &request, &mut |message: &[u8]| {
        iftype = find(&attrs(&message[20..]), 5).and_then(u32_of);
    })
    .map_err(|error| match error {
        // The message NetworkManager trips over is whatever the previous
        // exchange left queued under its sequence number.
        SEQ_MISMATCH => "GET_INTERFACE: stale message from the GET_WIPHY dump (sequence mismatch)",
        WOULD_BLOCK => "GET_INTERFACE: no reply or ACK, NetworkManager blocks",
        _ => "NL80211_CMD_GET_INTERFACE request failed",
    })?;
    if iftype != Some(2) {
        return Err("interface is not NL80211_IFTYPE_STATION: NetworkManager ignores it");
    }
    if !sock.queue.is_empty() {
        return Err("messages left queued after a completed exchange");
    }
    Ok(())
}
fn mt7922_networkmanager_wifi_discovery() -> TestResult {
    match networkmanager_creates_a_wifi_device(false) {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/mt7921/networkmanager",
    mt7922_networkmanager_wifi_discovery
);
fn mt7922_networkmanager_discovery_with_absent_family_lookup() -> TestResult {
    match networkmanager_creates_a_wifi_device(true) {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/mt7921/networkmanager",
    mt7922_networkmanager_discovery_with_absent_family_lookup
);

/// The association elements wpa_supplicant 2.12 hands a CONNECT for a
/// WPA2-PSK network on an AP with WMM: its RSN element advertises sixteen
/// PTKSA replay counters (RSN Capabilities 0x000c, `rsn_supp_capab`), then
/// Supported Operating Classes and Extended Capabilities follow. The native
/// station owner replaces the RSN element with its own, so it must admit
/// this request for the 5200 MHz BSS rather than fail the join validation.
fn mt7922_admits_wpa_supplicant_wpa2_association_elements() -> TestResult {
    let Ok(iface) = Mt76Iface::new(String::from("wlan-wpas"), mt7922()) else {
        return TestResult::Fail("radio identity");
    };
    // What the nl80211 CONNECT parser keys the PMK path on.
    if !iface.supports_handshake_offload()
        || iface.supports_external_supplicant()
        || !iface.supports_ap_authenticator()
    {
        return TestResult::Fail("MT7921 station capability set changed");
    }
    let mut ie = alloc::vec![
        48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2,
        0x0c, 0x00,
    ];
    ie.extend_from_slice(&[59, 4, 115, 115, 116, 117]);
    ie.extend_from_slice(&[127, 10, 0x04, 0, 0x08, 0, 0, 0, 0, 0x40, 0, 0x20]);
    let request = AssociateRequest {
        bssid: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x40],
        ssid: b"narf-transition".to_vec(),
        frequency_mhz: 5200,
        channel: 40,
        security: narf_wireless::SecurityConfig::Wpa2 { psk: [0x5a; 32] },
        ie,
    };
    match iface.validate_join(&request) {
        Ok(false) => TestResult::Pass,
        Ok(true) => TestResult::Fail("5200 MHz classified as 6 GHz"),
        Err(WirelessError::NotSupported) => {
            TestResult::Fail("wpa_supplicant's WPA2-PSK association elements refused")
        }
        Err(_) => TestResult::Fail("WPA2-PSK join to 5200 MHz failed validation"),
    }
}
kernel_test_in!(
    "drivers/wireless/mt7921/networkmanager",
    mt7922_admits_wpa_supplicant_wpa2_association_elements
);

/// The 2.4/5 GHz rules of wireless-regdb's `country US: DFS-FCC`, as
/// `iw reg set US` installs them (`iw reg get` on Linux prints the same
/// rows): U-NII-1 and U-NII-3 carry AUTO-BW, U-NII-2 DFS.
fn us_domain() -> narf_wireless::reg::RegulatoryDomain {
    use narf_wireless::reg::{RegFlags, RegRule};
    let rule = |start, end, bandwidth, power, flags| RegRule {
        freq_start_mhz: start,
        freq_end_mhz: end,
        max_bandwidth_mhz: bandwidth,
        max_power_dbm: power,
        flags,
        dfs_cac_ms: 0,
    };
    narf_wireless::reg::RegulatoryDomain {
        country_code: *b"US",
        rules: alloc::vec![
            rule(2400, 2472, 40, 30, RegFlags::empty()),
            rule(5150, 5250, 80, 23, RegFlags::AUTO_BW),
            rule(5250, 5350, 80, 24, RegFlags::DFS | RegFlags::AUTO_BW),
            rule(5470, 5730, 160, 24, RegFlags::DFS),
            rule(5730, 5850, 80, 30, RegFlags::AUTO_BW),
        ],
    }
}

/// A station may transmit on the non-radar 5 GHz channels of the US domain.
/// AUTO-BW (cfg80211 NL80211_RRF_AUTO_BW) lets a wide channel span adjacent
/// rules; it is on every U-NII-1/U-NII-3 rule and is not a restriction.
/// Reading it as one left an active scan without a single 5 GHz channel and
/// refused the join to a BSS on 5200 MHz with `Denied`.
fn mt7922_us_domain_permits_non_radar_5ghz() -> TestResult {
    use crate::mt7921::association::TxPermission;
    use narf_wireless::reg::RegFlags;
    let us = us_domain();
    for channel in [1u8, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161, 165] {
        if TxPermission::from_domain(&us, channel).is_none() {
            return TestResult::Fail("US domain refused a non-radar channel");
        }
    }
    // The 80 MHz block of channel 40 lies inside the one U-NII-1 rule.
    if TxPermission::from_domain80(&us, 40, 42).is_none() {
        return TestResult::Fail("US domain refused 80 MHz on channel 40");
    }
    // Radar channels stay closed to host-initiated transmission.
    for channel in [52u8, 64, 100, 144] {
        if TxPermission::from_domain(&us, channel).is_some() {
            return TestResult::Fail("DFS channel opened without radar detection");
        }
    }
    // World 00 keeps U-NII-1 passive: NO_IR beside AUTO-BW still refuses.
    let mut world = us_domain();
    world.country_code = *b"00";
    world.rules[1].flags |= RegFlags::NO_IR;
    if TxPermission::from_domain(&world, 40).is_some() {
        return TestResult::Fail("NO_IR channel opened");
    }
    // NO_160MHZ closes 160 MHz only.
    let mut capped = us_domain();
    capped.rules[1].flags |= RegFlags::NO_160MHZ;
    if TxPermission::from_domain(&capped, 40).is_none() {
        return TestResult::Fail("NO_160MHZ closed a 20 MHz channel");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/networkmanager",
    mt7922_us_domain_permits_non_radar_5ghz
);

/// The elements wpa_supplicant 2.12 hands an SAE-offload CONNECT for a
/// NetworkManager `key-mgmt=sae` profile (`ieee80211w=2`): the RSN element
/// with AKM SAE, MFPC | MFPR and sixteen PTKSA replay counters (0x00cc), a
/// zero PMKID count and BIP-CMAC-128, then Supported Operating Classes,
/// Extended Capabilities and the RSNXE with the hash-to-element bit. The
/// native SAE owner sends its own RSNE and RSNXE; it must admit this request
/// for the 5200 MHz BSS, and must not take it for a WPA2-PSK one.
fn mt7922_admits_wpa_supplicant_sae_association_elements() -> TestResult {
    let Ok(iface) = Mt76Iface::new(String::from("wlan-wpas"), mt7922()) else {
        return TestResult::Fail("radio identity");
    };
    if !iface.supports_sae_offload() {
        return TestResult::Fail("MT7921 station does not offer its SAE owner to nl80211");
    }
    let mut ie = alloc::vec![
        48, 26, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8,
        0xcc, 0x00, 0, 0, 0x00, 0x0f, 0xac, 6,
    ];
    ie.extend_from_slice(&[59, 4, 115, 115, 116, 117]);
    ie.extend_from_slice(&[127, 10, 0x04, 0, 0x08, 0, 0, 0, 0, 0x40, 0, 0x20]);
    ie.extend_from_slice(&[244, 1, 0x20]);
    let request = |security| AssociateRequest {
        bssid: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x40],
        ssid: b"narf-transition".to_vec(),
        frequency_mhz: 5200,
        channel: 40,
        security,
        ie: ie.clone(),
    };
    let sae = request(narf_wireless::SecurityConfig::Wpa3 {
        password: b"correct horse battery".to_vec(),
    });
    if iface.validate_join(&sae) != Ok(false) {
        return TestResult::Fail("wpa_supplicant's SAE association elements refused");
    }
    let psk = request(narf_wireless::SecurityConfig::Wpa2 { psk: [0x5a; 32] });
    if iface.validate_join(&psk) != Err(WirelessError::NotSupported) {
        return TestResult::Fail("SAE association elements admitted for a WPA2-PSK join");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/networkmanager",
    mt7922_admits_wpa_supplicant_sae_association_elements
);

/// NetworkManager WPA-PSK with `pmf` optional or required: the MT7922
/// wiphy offers the PMF handshake offload (and MFP_OPTIONAL) and PSK-SHA256,
/// and admits the RSNE wpa_supplicant then sends for both AKMs.
fn mt7922_admits_wpa_supplicant_wpa2_pmf_association_elements() -> TestResult {
    let Ok(iface) = Mt76Iface::new(String::from("wlan-wpas"), mt7922()) else {
        return TestResult::Fail("radio identity");
    };
    if !iface.supports_wpa2_mfp_offload()
        || !iface.supports_optional_mfp()
        || !iface.supports_psk_sha256_offload()
    {
        return TestResult::Fail("MT7921 station does not offer its WPA2 PMF owner");
    }
    for (akm, caps) in [(2u8, 0x8cu8), (2, 0xcc), (6, 0x8c), (6, 0xcc)] {
        let mut ie = alloc::vec![
            48, 26, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac,
            akm, caps, 0x00, 0, 0, 0x00, 0x0f, 0xac, 6,
        ];
        ie.extend_from_slice(&[127, 10, 0x04, 0, 0x08, 0, 0, 0, 0, 0x40, 0, 0x20]);
        let request = AssociateRequest {
            bssid: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x40],
            ssid: b"narf-pmf".to_vec(),
            frequency_mhz: 5200,
            channel: 40,
            security: narf_wireless::SecurityConfig::Wpa2 { psk: [0x5a; 32] },
            ie,
        };
        if iface.validate_join(&request) != Ok(false) {
            return TestResult::Fail("wpa_supplicant's WPA2 PMF association elements refused");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/networkmanager",
    mt7922_admits_wpa_supplicant_wpa2_pmf_association_elements
);

/// wpa_supplicant's bgscan / NetworkManager's roaming threshold on an
/// MT7922: the wiphy takes NL80211_CMD_SET_CQM (one threshold and a list),
/// and the AP's Beacon signal from the receive path drives mac80211's
/// software monitor to one LOW crossing, after four Beacons, at the
/// averaged level. A new association restarts the average.
fn mt7922_cqm_rssi_from_the_aps_beacons() -> TestResult {
    let Ok(iface) = Mt76Iface::new(String::from("wlan-cqm"), mt7922()) else {
        return TestResult::Fail("radio identity");
    };
    let config = narf_wireless::CqmRssiConfig {
        thresholds_dbm: alloc::vec![-70],
        hysteresis_db: 4,
    };
    if !iface.supports_cqm_rssi()
        || !iface.supports_cqm_rssi_list()
        || iface.set_cqm_rssi(Some(config)).is_err()
    {
        return TestResult::Fail("MT7922 does not take NL80211_CMD_SET_CQM");
    }
    let mut link = crate::mt7921::link_stats::LinkStats::default();
    let mut events = Vec::new();
    // Beacons at -80 dBm (RCPI 60), one per packet step.
    for _ in 0..6 {
        link.observe(Some(60), None, false, true);
        events.extend(iface.cqm.lock().beacons(&link));
    }
    if events != [(false, -80)] {
        return TestResult::Fail("not one LOW crossing at the averaged Beacon signal");
    }
    // Data frames are not Beacons; a step without new Beacons feeds nothing.
    link.observe(Some(200), None, true, false);
    if !iface.cqm.lock().beacons(&link).is_empty() {
        return TestResult::Fail("a data frame fed the Beacon monitor");
    }
    // Several Beacons in one step are all counted.
    iface.cqm.lock().restart();
    let mut burst = crate::mt7921::link_stats::LinkStats::default();
    for _ in 0..4 {
        burst.observe(Some(60), None, false, true);
    }
    if iface.cqm.lock().beacons(&burst) != [(false, -80)] {
        return TestResult::Fail("Beacons within one step not all counted");
    }
    if iface.set_cqm_rssi(None).is_err() {
        return TestResult::Fail("disabling CQM");
    }
    iface.cqm.lock().restart();
    let mut quiet = crate::mt7921::link_stats::LinkStats::default();
    for _ in 0..6 {
        quiet.observe(Some(60), None, false, true);
    }
    if !iface.cqm.lock().beacons(&quiet).is_empty() {
        return TestResult::Fail("CQM event after it was disabled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/networkmanager",
    mt7922_cqm_rssi_from_the_aps_beacons
);
