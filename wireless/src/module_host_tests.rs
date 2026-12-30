// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests for the native wireless family host (version 2): wire decoding,
//! operation lifecycle, session flow through the real `submit` / `poll` /
//! `cancel` / `close` entry points, wiphy publication bound to the module's
//! netdev, event delivery through a test-installed call gate, and the shell's
//! scan / connect / disconnect round trips against a scripted module.
//!
//! Sessions are built through the same `new_session` + `insert_session`
//! helpers `open` uses; the broker-level open path is covered by the bus
//! broker tests. The module's netdev comes from the bus test helper, which
//! registers it exactly as `narf_netif_register_with_context` does.
use super::*;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use narf_capabilities::{Cap, Write};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

static NEXT_TEST: AtomicU64 = AtomicU64::new(0);
/// One fresh (owner, token, session id, MAC) per session test.
fn fresh_identity() -> (u64, u64, u64, [u8; 6]) {
    let n = NEXT_TEST.fetch_add(1, Ordering::AcqRel);
    (
        0xffff_ffff_7700 + n * 2,
        0xffff_ffff_7701 + n * 2,
        0x7700_0000 + n,
        [0x02, 0x00, 0x5e, 0x00, 0x53, 0x41 + (n as u8 & 0x3f)],
    )
}

/// A session plus the module netdev its wiphy binds to.
struct Fixture {
    owner: u64,
    token: u64,
    id: u64,
    mac: [u8; 6],
    netdev: String,
    ifindex: u32,
}

/// Closes the session (draining the cleanup task `close` spawns) and removes
/// the netdev's device context on drop, so a failing test leaks nothing.
impl Drop for Fixture {
    fn drop(&mut self) {
        close(self.id);
        narf_scheduler::run_until_empty();
        narf_bus::driver_match::__remove_module_device_for_test(self.token);
    }
}

fn fixture(event: Option<ModuleWirelessEventFn>) -> Option<Fixture> {
    let (owner, token, id, mac) = fresh_identity();
    let (netdev, ifindex) =
        narf_bus::driver_match::__install_module_netif_for_test(owner, token, mac)?;
    let cap: Cap<BusDeviceCap, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if insert_session(new_session(id, owner, token, cap, event)).is_err() {
        narf_bus::driver_match::__remove_module_device_for_test(token);
        return None;
    }
    Some(Fixture {
        owner,
        token,
        id,
        mac,
        netdev,
        ifindex,
    })
}

#[allow(clippy::too_many_arguments)]
fn register_request(
    ifindex: u32,
    mac: [u8; 6],
    modes: u32,
    hw_caps: u8,
    flags: u8,
    max_scan_ssids: u8,
    ciphers: &[u32],
    bands: &[(u32, &[u8])],
) -> Vec<u8> {
    let mut request = Vec::new();
    request.extend_from_slice(&ifindex.to_le_bytes());
    request.extend_from_slice(&mac);
    request.extend_from_slice(&modes.to_le_bytes());
    request.push(hw_caps);
    request.push(ciphers.len() as u8);
    request.push(bands.len() as u8);
    request.push(flags);
    request.push(max_scan_ssids);
    request.push(0);
    request.extend_from_slice(&512u16.to_le_bytes());
    for cipher in ciphers {
        request.extend_from_slice(&cipher.to_le_bytes());
    }
    for (freq_mhz, channels) in bands {
        request.extend_from_slice(&freq_mhz.to_le_bytes());
        request.push(channels.len() as u8);
        request.push(0);
        request.extend_from_slice(channels);
    }
    request
}

fn valid_request(ifindex: u32, mac: [u8; 6]) -> Vec<u8> {
    register_request(
        ifindex,
        mac,
        0x1,
        0x1 | 0x4,
        FLAG_PSK_OFFLOAD | FLAG_SAE_OFFLOAD | FLAG_REPORTS_DISCONNECT,
        4,
        &[crate::CIPHER_SUITE_CCMP, crate::CIPHER_SUITE_AES_CMAC],
        &[(2412, &[1, 6, 11]), (5180, &[36, 40])],
    )
}

/// Poll once with a caller-owned reply buffer, mirroring the broker's final
/// copy gate.
fn poll_with(id: u64, operation: u64, reply: &mut [u8]) -> (i32, usize, usize) {
    let mut len = 0usize;
    let capacity = reply.len();
    let mut publish = |bytes: &[u8]| -> Result<(), i32> {
        if bytes.len() > capacity {
            return Err(-105);
        }
        reply[..bytes.len()].copy_from_slice(bytes);
        len = bytes.len();
        Ok(())
    };
    let (status, required) = poll(id, operation, capacity, &mut publish);
    (status, required, len)
}

/// Submit `opcode` and collect its status the way a module does.
fn report(id: u64, opcode: u32, request: &[u8]) -> i32 {
    match submit(id, opcode, request) {
        Ok(operation) => {
            let mut reply = [0u8; 8];
            poll_with(id, operation, &mut reply).0
        }
        Err(error) => error,
    }
}

fn register(f: &Fixture) -> Option<TcbArc<dyn WirelessNetIface>> {
    if report(f.id, OP_REGISTER_WIPHY, &valid_request(f.ifindex, f.mac)) != 0 {
        return None;
    }
    find_shell(f.mac)
}

/// Like [`register`], but with the caller's mode bits — a monitor-capable
/// module advertises STATION | MONITOR (0x5); a P2P-capable one STATION |
/// MONITOR | P2P (0xD).
fn register_modes(f: &Fixture, modes: u32) -> Option<TcbArc<dyn WirelessNetIface>> {
    let mut request = valid_request(f.ifindex, f.mac);
    request[10..14].copy_from_slice(&modes.to_le_bytes());
    if report(f.id, OP_REGISTER_WIPHY, &request) != 0 {
        return None;
    }
    find_shell(f.mac)
}

fn find_shell(mac: [u8; 6]) -> Option<TcbArc<dyn WirelessNetIface>> {
    registry::list()
        .into_iter()
        .find(|iface| iface.get_wireless_info().base_mac == mac)
}

/// Like [`register_modes`], but advertising AP (modes STATION | AP |
/// MONITOR = 0x7) with `ext::AP`.
fn register_ap(f: &Fixture) -> Option<TcbArc<dyn WirelessNetIface>> {
    let mut request = register_request(
        f.ifindex,
        f.mac,
        0x7,
        0x1 | 0x4,
        FLAG_PSK_OFFLOAD | FLAG_REPORTS_DISCONNECT | FLAG_EXTENDED,
        4,
        &[crate::CIPHER_SUITE_CCMP],
        &[(2412, &[1, 6, 11])],
    );
    request.extend_from_slice(&wire::ext::AP.to_le_bytes());
    if report(f.id, OP_REGISTER_WIPHY, &request) != 0 {
        return None;
    }
    find_shell(f.mac)
}

fn scan_result(bssid: [u8; 6], ssid: &[u8], freq: u32, channel: u8, ies: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&bssid);
    out.push(channel);
    out.push(3); // WPA2
    out.extend_from_slice(&freq.to_le_bytes());
    out.push((-50i8) as u8);
    out.push(0);
    out.push(ssid.len() as u8);
    out.push(0);
    out.extend_from_slice(&(ies.len() as u16).to_le_bytes());
    out.extend_from_slice(ssid);
    out.extend_from_slice(ies);
    out
}

fn connect_result(status: u16, bssid: [u8; 6], freq: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&bssid);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&freq.to_le_bytes());
    out
}

fn disconnected(reason: u16, local: bool) -> Vec<u8> {
    let mut out = reason.to_le_bytes().to_vec();
    out.push(u8::from(local));
    out.push(0);
    out
}

// ── wire decoding ───────────────────────────────────────────────────

fn smoke_module_host_register_wiphy_decode_valid() -> TestResult {
    let mac = [0x02, 0x00, 0x5e, 0x00, 0x53, 0x01];
    let Ok(decoded) = decode_register_wiphy(&valid_request(7, mac)) else {
        return TestResult::Fail("valid REGISTER_WIPHY request failed to decode");
    };
    if decoded.ifindex != 7
        || decoded.mac != mac
        || decoded.modes != WirelessModes::STATION
        || !decoded.hw_caps.ht_supported
        || decoded.hw_caps.vht_supported
        || !decoded.hw_caps.he_supported
        || decoded.flags != FLAG_PSK_OFFLOAD | FLAG_SAE_OFFLOAD | FLAG_REPORTS_DISCONNECT
        || decoded.max_scan_ssids != 4
        || decoded.max_scan_ie_len != 512
        || decoded.ciphers != [crate::CIPHER_SUITE_CCMP, crate::CIPHER_SUITE_AES_CMAC]
        || decoded.bands.len() != 2
        || decoded.bands[0].channels != [1, 6, 11]
        || decoded.bands[1].freq_mhz != 5180
    {
        return TestResult::Fail("valid REGISTER_WIPHY decoded to wrong advertisement");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_register_wiphy_decode_valid
);

fn smoke_module_host_register_wiphy_decode_rejects_malformed() -> TestResult {
    let mac = [0x02, 0x00, 0x5e, 0x00, 0x53, 0x02];
    let valid = valid_request(7, mac);
    let r = |modes, hw, flags, ssids, ciphers: &[u32], bands: &[(u32, &[u8])]| {
        register_request(7, mac, modes, hw, flags, ssids, ciphers, bands)
    };
    // Each case breaks exactly one wire rule; all must fail with -EINVAL.
    let mut cases: Vec<Vec<u8>> = Vec::new();
    cases.push(valid[..21].to_vec()); // truncated header
    let mut trailing = valid.clone();
    trailing.push(0);
    cases.push(trailing);
    let mut reserved = valid.clone();
    reserved[19] = 1; // header reserved byte
    cases.push(reserved);
    let mut ie_len = valid.clone();
    ie_len[20..22].copy_from_slice(&2049u16.to_le_bytes());
    cases.push(ie_len);
    let mut band_reserved = valid.clone();
    // header 22 + 2 ciphers * 4 = 30; freq 4, count 1, reserved at 35.
    band_reserved[35] = 1;
    cases.push(band_reserved);
    cases.push(register_request(0, mac, 1, 1, 0, 0, &[], &[(2412, &[1])])); // ifindex 0
    cases.push(r(0, 0x1, 0, 0, &[], &[(2412, &[1])])); // zero modes
                                                       // The first mode bit the protocol does not define, derived like the
                                                       // flag bits below: a hard-coded 0x10 became WirelessModes::ADHOC.
    let defined = crate::iface::WirelessModes::all().bits();
    let unknown_mode = 1 << (32 - defined.leading_zeros());
    cases.push(r(unknown_mode, 0x1, 0, 0, &[], &[(2412, &[1])])); // unknown mode bit
    cases.push(r(0x1, 0x10, 0, 0, &[], &[(2412, &[1])])); // unknown hw-cap bit
                                                          // Every flag bit the protocol does not define. Derived from
                                                          // KNOWN_FLAGS: a hard-coded "unknown" bit silently becomes valid when
                                                          // a later flag claims it (0x08 did, as FLAG_SCAN_RANDOM_MAC).
    for bit in (0..8)
        .map(|b| 1u8 << b)
        .filter(|bit| KNOWN_FLAGS & bit == 0)
    {
        cases.push(r(0x1, 0x1, bit, 0, &[], &[(2412, &[1])])); // unknown flag
    }
    cases.push(r(0x1, 0x1, 0, 17, &[], &[(2412, &[1])])); // too many scan SSIDs
    cases.push(r(0x1, 0x1, 0, 0, &[0x000f_ac99], &[(2412, &[1])])); // unknown cipher
    let twice = [crate::CIPHER_SUITE_CCMP, crate::CIPHER_SUITE_CCMP];
    cases.push(r(0x1, 0x1, 0, 0, &twice, &[(2412, &[1])])); // duplicate cipher
    let mut ten = KNOWN_CIPHERS.to_vec();
    ten.push(crate::CIPHER_SUITE_CCMP);
    cases.push(r(0x1, 0x1, 0, 0, &ten, &[(2412, &[1])])); // past the known set
    cases.push(r(0x1, 0x1, 0, 0, &[], &[])); // zero bands
    cases.push(r(0x1, 0x1, 0, 0, &[], &[(3000, &[1])])); // unmapped band
    cases.push(r(0x1, 0x1, 0, 0, &[], &[(2412, &[1]), (2437, &[6])])); // duplicate band
    cases.push(r(0x1, 0x1, 0, 0, &[], &[(2412, &[0])])); // channel 0
    cases.push(r(0x1, 0x1, 0, 0, &[], &[(2412, &[1, 1])])); // duplicate channel
    for case in cases.iter() {
        if decode_register_wiphy(case) != Err(-22) {
            return TestResult::Fail("malformed REGISTER_WIPHY was accepted");
        }
    }
    // All nine suites of ath11k's `cipher_suites[]` (mac.c
    // `__ath11k_mac_register`) register, in Linux's order.
    let ath11k = [
        crate::CIPHER_SUITE_TKIP,
        crate::CIPHER_SUITE_CCMP,
        crate::CIPHER_SUITE_AES_CMAC,
        crate::CIPHER_SUITE_BIP_CMAC_256,
        crate::CIPHER_SUITE_BIP_GMAC_128,
        crate::CIPHER_SUITE_BIP_GMAC_256,
        crate::CIPHER_SUITE_GCMP,
        crate::CIPHER_SUITE_GCMP_256,
        crate::CIPHER_SUITE_CCMP_256,
    ];
    if decode_register_wiphy(&r(0x1, 0x1, 0, 0, &ath11k, &[(2412, &[1])]))
        .map(|d| d.ciphers)
        .as_deref()
        != Ok(&ath11k[..])
    {
        return TestResult::Fail("ath11k's nine cipher suites were refused or reordered");
    }
    // The undefined bit is exactly 0x40 today, and every defined flag on
    // its own is accepted (FLAG_EXTENDED with its extension word).
    if KNOWN_FLAGS != 0xbf {
        return TestResult::Fail("REGISTER_WIPHY flag set changed without this test");
    }
    let mut extended = r(0x1, 0x1, FLAG_EXTENDED, 0, &[], &[(2412, &[1])]);
    if decode_register_wiphy(&extended) != Err(-22) {
        return TestResult::Fail("FLAG_EXTENDED without its extension word accepted");
    }
    extended.extend_from_slice(&wire::ext::KNOWN.to_le_bytes());
    if decode_register_wiphy(&extended).map(|d| d.ext) != Ok(wire::ext::KNOWN) {
        return TestResult::Fail("FLAG_EXTENDED with known bits refused");
    }
    let unknown_ext = 1u32 << (32 - wire::ext::KNOWN.leading_zeros());
    let len = extended.len();
    extended[len - 4..].copy_from_slice(&unknown_ext.to_le_bytes());
    if decode_register_wiphy(&extended) != Err(-22) {
        return TestResult::Fail("unknown extension bit accepted");
    }
    for flag in [
        FLAG_PSK_OFFLOAD,
        FLAG_SAE_OFFLOAD,
        FLAG_REPORTS_DISCONNECT,
        FLAG_SCAN_RANDOM_MAC,
        FLAG_POWER_SAVE,
        FLAG_EXTERNAL_SME,
    ] {
        if decode_register_wiphy(&r(0x1, 0x1, flag, 0, &[], &[(2412, &[1])])).is_err() {
            return TestResult::Fail("a defined REGISTER_WIPHY flag was refused");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_register_wiphy_decode_rejects_malformed
);

fn smoke_module_host_report_decoders_enforce_the_wire() -> TestResult {
    let bssid = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let good = scan_result(bssid, b"narf", 2437, 6, &[0x30, 0x02, 0x01, 0x00]);
    let Ok(bss) = decode_scan_result(&good) else {
        return TestResult::Fail("valid SCAN_RESULT rejected");
    };
    if bss.info.bssid != bssid
        || bss.info.ssid != b"narf"
        || bss.info.frequency_mhz != 2437
        || bss.info.rssi != -50
        || bss.ies != [0x30, 0x02, 0x01, 0x00]
    {
        return TestResult::Fail("SCAN_RESULT decoded to the wrong BSS");
    }
    let mut long_ssid = scan_result(bssid, &[b'x'; 33], 2437, 6, &[]);
    let mut bad_freq = scan_result(bssid, b"narf", 3000, 6, &[]);
    let mut bad_security = good.clone();
    bad_security[7] = 5;
    let mut short = good.clone();
    short.pop();
    for case in [&mut long_ssid, &mut bad_freq, &mut bad_security, &mut short] {
        if decode_scan_result(case).is_ok() {
            return TestResult::Fail("malformed SCAN_RESULT accepted");
        }
    }
    if decode_connect_result(&connect_result(0, bssid, 2437)) != Ok((0, bssid, 2437))
        || decode_connect_result(&connect_result(0, [0; 6], 2437)).is_ok()
        || decode_connect_result(&connect_result(17, [0; 6], 0)) != Ok((17, [0; 6], 0))
        || decode_disconnected(&disconnected(7, true)) != Ok((7, true))
        || decode_disconnected(&[7, 0, 2, 0]).is_ok()
        || decode_scan_done(&0i32.to_le_bytes()) != Ok(0)
        || decode_scan_done(&1i32.to_le_bytes()).is_ok()
        || validate(0x99, &[]) != Err(-95)
    {
        return TestResult::Fail("a report decoder misjudged its wire format");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_report_decoders_enforce_the_wire
);

fn smoke_module_host_connect_encoding_follows_the_offloads() -> TestResult {
    let req = |security| AssociateRequest {
        bssid: [0x02, 1, 2, 3, 4, 5],
        ssid: b"narf".to_vec(),
        frequency_mhz: 5180,
        channel: 36,
        security,
        ie: alloc::vec![0xdd, 0x01, 0x00],
    };
    let all = FLAG_PSK_OFFLOAD | FLAG_SAE_OFFLOAD;
    let Ok(psk) = encode_connect(&req(SecurityConfig::Wpa2 { psk: [0x5a; 32] }), all) else {
        return TestResult::Fail("PSK CONNECT refused with the offload advertised");
    };
    // bssid 6 | security | reserved | freq 4 | ssid_len | reserved | ie_len 2
    // | secret_len 2 | reserved 2 = 20, then ssid 4, ie 3, secret 32.
    if psk.len() != 20 + 4 + 3 + 32
        || psk[6] != SECURITY_PSK
        || psk[8..12] != 5180u32.to_le_bytes()
        || psk[14..16] != 3u16.to_le_bytes()
        || psk[16..18] != 32u16.to_le_bytes()
        || psk[20..24] != *b"narf"
        || psk[27..] != [0x5a; 32]
    {
        return TestResult::Fail("PSK CONNECT encoded the wrong record");
    }
    let sae = SecurityConfig::Wpa3 {
        password: b"correct horse".to_vec(),
    };
    let ext = SecurityConfig::External(crate::ExternalSecurity::default());
    if encode_connect(
        &req(SecurityConfig::Wpa2 { psk: [0; 32] }),
        FLAG_SAE_OFFLOAD,
    )
    .is_ok()
        || encode_connect(&req(sae), FLAG_PSK_OFFLOAD).is_ok()
        || encode_connect(&req(ext), all).is_ok()
        || !matches!(encode_connect(&req(SecurityConfig::Open), 0), Ok(ref v) if v[6] == SECURITY_OPEN)
    {
        return TestResult::Fail("CONNECT ignored the advertised SME offloads");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_connect_encoding_follows_the_offloads
);

/// `SCAN_REQUEST` carries `NL80211_SCAN_FLAG_COLOCATED_6GHZ` and, to a
/// module that advertised `FLAG_SCAN_RANDOM_MAC`, the
/// `NL80211_SCAN_FLAG_RANDOM_ADDR` address and mask (cfg80211's
/// `nl80211_parse_random_mac`: addr then mask, six bytes each).
fn smoke_module_host_scan_request_carries_colocated_and_random_addr() -> TestResult {
    let req = |colocated_6ghz, random_mac| ScanRequest {
        ssids: alloc::vec![b"narf".to_vec()],
        frequencies_mhz: alloc::vec![5955],
        channels: Vec::new(),
        active: true,
        random_mac,
        colocated_6ghz,
        duration_tu: None,
        duration_mandatory: false,
        extra_ies: alloc::vec![0xdd, 0x01, 0x00],
    };
    let random = crate::scan::ScanRandomMac {
        addr: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        mask: [0xff, 0xff, 0xff, 0, 0, 0],
    };
    // Header 8 | one freq 4 | ssid 1 + 4 | ies 3 = 20, then addr + mask 12.
    let Ok(plain) = encode_scan_request(&req(false, None), 16, 512, 0) else {
        return TestResult::Fail("plain active scan refused");
    };
    if plain.len() != 20 || plain[0] != SCAN_FLAG_ACTIVE {
        return TestResult::Fail("plain scan carried extra flags or bytes");
    }
    let Ok(colocated) = encode_scan_request(&req(true, None), 16, 512, 0) else {
        return TestResult::Fail("colocated scan refused");
    };
    if colocated.len() != 20 || colocated[0] != SCAN_FLAG_ACTIVE | SCAN_FLAG_COLOCATED_6GHZ {
        return TestResult::Fail("colocated 6 GHz flag not carried");
    }
    let Ok(randomized) =
        encode_scan_request(&req(false, Some(random)), 16, 512, FLAG_SCAN_RANDOM_MAC)
    else {
        return TestResult::Fail("random-address scan refused with the feature advertised");
    };
    if randomized.len() != 32
        || randomized[0] != SCAN_FLAG_ACTIVE | SCAN_FLAG_RANDOM_ADDR
        || randomized[17..20] != [0xdd, 0x01, 0x00]
        || randomized[20..26] != random.addr
        || randomized[26..32] != random.mask
    {
        return TestResult::Fail("random address/mask not appended after the IEs");
    }
    // Without the advertised feature the address never reaches the module.
    if encode_scan_request(&req(false, Some(random)), 16, 512, 0).is_ok() {
        return TestResult::Fail("random address sent to a module without the feature");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_scan_request_carries_colocated_and_random_addr
);

// ── operation lifecycle ─────────────────────────────────────────────

struct Held {
    ready: Arc<AtomicBool>,
    dropped: Arc<AtomicUsize>,
    polls: Arc<AtomicUsize>,
}
impl Future for Held {
    type Output = Result<Vec<u8>, i32>;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        self.polls.fetch_add(1, Ordering::AcqRel);
        if self.ready.load(Ordering::Acquire) {
            Poll::Ready(Ok(alloc::vec![7, 9]))
        } else {
            Poll::Pending
        }
    }
}
impl Drop for Held {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::AcqRel);
    }
}

fn smoke_module_host_operation_cancel_retains_started_work() -> TestResult {
    // Cancel never drops started native work, and a cancelled-but-successful
    // operation reports EALREADY.
    let ready = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicUsize::new(0));
    let polls = Arc::new(AtomicUsize::new(0));
    let held = || {
        Some(Box::pin(Held {
            ready: ready.clone(),
            dropped: dropped.clone(),
            polls: polls.clone(),
        }) as NativeWork)
    };
    let mut operation = Operation {
        id: 9,
        started: false,
        cancelled: false,
        future: held(),
        result: None,
    };
    let mut cx = Context::from_waker(Waker::noop());
    operation.advance(&mut cx);
    operation.request_cancel();
    operation.advance(&mut cx);
    if dropped.load(Ordering::Acquire) != 0 || operation.result.is_some() || !operation.started {
        return TestResult::Fail("cancel dropped or completed held native module work");
    }
    ready.store(true, Ordering::Release);
    operation.advance(&mut cx);
    if dropped.load(Ordering::Acquire) != 1 || !matches!(operation.result, Some(Err(-114))) {
        return TestResult::Fail("started module cancellation invented cancelled success");
    }
    let mut unstarted = Operation {
        id: 10,
        started: false,
        cancelled: false,
        future: held(),
        result: None,
    };
    unstarted.request_cancel();
    unstarted.advance(&mut cx);
    if dropped.load(Ordering::Acquire) != 2
        || polls.load(Ordering::Acquire) != 3
        || !matches!(unstarted.result, Some(Err(-125)))
    {
        return TestResult::Fail("unstarted module cancellation entered native work");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_operation_cancel_retains_started_work
);

// ── sessions and wiphy publication ──────────────────────────────────

fn smoke_module_host_register_wiphy_binds_to_the_module_netdev() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = fixture(None) else {
        return TestResult::Fail("test fixture install failed");
    };
    // A second session for the same probe device is refused.
    let cap2: Cap<BusDeviceCap, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if insert_session(new_session(f.id + 1, f.owner, f.token, cap2, None)) != Err(-16) {
        return TestResult::Fail("duplicate wireless session for one probe device was accepted");
    }
    // A netdev this module does not own (wrong ifindex) is refused, and no
    // report is accepted before a wiphy exists.
    if report(
        f.id,
        OP_REGISTER_WIPHY,
        &valid_request(f.ifindex + 1000, f.mac),
    ) != -19
        || report(f.id, OP_SCAN_DONE, &0i32.to_le_bytes()) != -22
    {
        return TestResult::Fail("wiphy bound to a foreign netdev or report without a wiphy");
    }
    let Ok(operation) = submit(f.id, OP_REGISTER_WIPHY, &valid_request(f.ifindex, f.mac)) else {
        return TestResult::Fail("REGISTER_WIPHY submit failed");
    };
    if submit(f.id, OP_SCAN_DONE, &0i32.to_le_bytes()) != Err(-16) {
        return TestResult::Fail("second in-flight wireless operation was accepted");
    }
    let mut small = [0x77u8; 2];
    if poll_with(f.id, operation, &mut small) != (-105, 4, 0) || small != [0x77, 0x77] {
        return TestResult::Fail("undersized REGISTER_WIPHY poll consumed or corrupted the reply");
    }
    let mut reply = [0u8; 4];
    if poll_with(f.id, operation, &mut reply) != (0, 4, 4) {
        return TestResult::Fail("REGISTER_WIPHY poll did not publish the wiphy index");
    }
    let Some(shell) = find_shell(f.mac) else {
        return TestResult::Fail("REGISTER_WIPHY published no wiphy shell");
    };
    if registry::wiphy_index(shell.wiphy_id()) != Some(u32::from_le_bytes(reply))
        || shell.name() != f.netdev
        || !shell.supports_handshake_offload()
        || !shell.supports_sae_offload()
        || !shell.reports_disconnect_events()
        || shell.max_scan_ssids() != 4
        || shell.cipher_suites() != [crate::CIPHER_SUITE_CCMP, crate::CIPHER_SUITE_AES_CMAC]
    {
        return TestResult::Fail("wiphy shell is not the module netdev's, or lost its caps");
    }
    if report(f.id, OP_REGISTER_WIPHY, &valid_request(f.ifindex, f.mac)) != -16 {
        return TestResult::Fail("second REGISTER_WIPHY did not fail with EBUSY");
    }
    if submit(
        f.id.wrapping_add(0x1000_0000),
        OP_SCAN_DONE,
        &0i32.to_le_bytes(),
    ) != Err(-19)
    {
        return TestResult::Fail("foreign wireless handle entered the host");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_register_wiphy_binds_to_the_module_netdev
);

fn smoke_module_host_close_unpublishes_wiphy_and_ends_session() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = fixture(None) else {
        return TestResult::Fail("test fixture install failed");
    };
    if register(&f).is_none() {
        return TestResult::Fail("REGISTER_WIPHY did not publish before close");
    }
    close(f.id);
    narf_scheduler::run_until_empty();
    if find_shell(f.mac).is_some()
        || report(f.id, OP_SCAN_DONE, &0i32.to_le_bytes()) != -19
        || cancel(f.id, 1) != -19
    {
        return TestResult::Fail("closed wireless session stayed published or usable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_close_unpublishes_wiphy_and_ends_session
);

fn smoke_module_host_revoked_cap_ends_session() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let (owner, token, id, mac) = fresh_identity();
    let cap: Cap<BusDeviceCap, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if insert_session(new_session(id, owner, token, cap, None)).is_err() {
        return TestResult::Fail("test session insert failed");
    }
    cap.revoke();
    let refused = submit(id, OP_REGISTER_WIPHY, &valid_request(1, mac)) == Err(-19);
    close(id);
    narf_scheduler::run_until_empty();
    if !refused {
        return TestResult::Fail("revoked wireless cap kept the session usable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_revoked_cap_ends_session
);

// ── events and the shell's station operations ───────────────────────

static GATE_ENABLED: AtomicBool = AtomicBool::new(false);
static GATE_CALLS: AtomicUsize = AtomicUsize::new(0);

/// Scripted module: what the callback does with each event.
static SCRIPT_SESSION: AtomicU64 = AtomicU64::new(0);
/// 0 = record only; 1 = report a scan and a success; 2 = refuse the connect
/// (status 17); 3 = report nothing (timeouts).
static SCRIPT_MODE: AtomicUsize = AtomicUsize::new(0);
static LAST_EVENT: AtomicU64 = AtomicU64::new(0);
static LAST_LEN: AtomicUsize = AtomicUsize::new(0);
static LAST_BYTE6: AtomicUsize = AtomicUsize::new(0);
/// First four payload bytes as a little-endian u32 (a monitor channel's
/// frequency, or an iftype word).
static LAST_U32: AtomicU32 = AtomicU32::new(0);
/// A CONNECT carried a P2P IE (Wi-Fi Alliance OUI + P2P OUI type).
static LAST_P2P_IE: AtomicBool = AtomicBool::new(false);
static CALLBACK_TOKEN: AtomicU64 = AtomicU64::new(0);
static CALLBACK_CALLS: AtomicUsize = AtomicUsize::new(0);

const AP: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const AP2: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x66];

/// Wi-Fi Alliance OUI + P2P OUI type, the first four bytes of every P2P IE
/// (vendor element 221).
const P2P_OUI_TYPE: &[u8] = &[0x50, 0x6f, 0x9a, 9];
/// One P2P IE in Linux's frame format: vendor element 221, WFA OUI
/// 50:6F:9A, OUI type 9 (P2P), one capability byte — the same literal
/// `mt7921/active_scan_tests.rs` carries as a P2P IE.
const P2P_IE: &[u8] = &[221, 5, 0x50, 0x6f, 0x9a, 9, 0];

extern "C" fn scripted_module(token: u64, event: u32, payload: *const u8, len: usize) -> i32 {
    CALLBACK_TOKEN.store(token, Ordering::Release);
    CALLBACK_CALLS.fetch_add(1, Ordering::AcqRel);
    LAST_EVENT.store(u64::from(event), Ordering::Release);
    LAST_LEN.store(len, Ordering::Release);
    // SAFETY: the gate passes a live payload borrow for the call duration.
    let bytes = unsafe { core::slice::from_raw_parts(payload, len) };
    LAST_BYTE6.store(
        bytes.get(6).copied().unwrap_or(0) as usize,
        Ordering::Release,
    );
    LAST_U32.store(
        bytes
            .get(..4)
            .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap_or([0; 4])))
            .unwrap_or(0),
        Ordering::Release,
    );
    if event == EVENT_CONNECT && bytes.windows(4).any(|w| w == P2P_OUI_TYPE) {
        LAST_P2P_IE.store(true, Ordering::Release);
    }
    let id = SCRIPT_SESSION.load(Ordering::Acquire);
    let mode = SCRIPT_MODE.load(Ordering::Acquire);
    if mode == 0 {
        return 7;
    }
    if mode == 3 {
        return 0;
    }
    match event {
        EVENT_SCAN_REQUEST => {
            let _ = report(
                id,
                OP_SCAN_RESULT,
                &scan_result(AP, b"narf", 2437, 6, &[0x30, 0]),
            );
            let _ = report(id, OP_SCAN_RESULT, &scan_result(AP2, b"lab", 5180, 36, &[]));
            let _ = report(id, OP_SCAN_DONE, &0i32.to_le_bytes());
        }
        EVENT_CONNECT | wire::EVENT_ROAM => {
            let status = if mode == 2 { 17 } else { 0 };
            let _ = report(id, OP_CONNECT_RESULT, &connect_result(status, AP, 2437));
        }
        EVENT_DISCONNECT => {
            let _ = report(id, OP_DISCONNECTED, &disconnected(3, true));
        }
        wire::EVENT_AP_START
        | wire::EVENT_AP_STOP
        | wire::EVENT_AP_SET_BEACON
        | wire::EVENT_AP_ADD_STA
        | wire::EVENT_AP_SET_STA
        | wire::EVENT_AP_DEL_STA
        | wire::EVENT_AP_ADD_KEY
        | wire::EVENT_AP_DEL_KEY
        | wire::EVENT_AP_DEFAULT_KEY
        | wire::EVENT_AP_MGMT_TX
        | wire::EVENT_AP_REGISTER_FRAME
        | wire::EVENT_AP_CONTROL_TX => {
            // The module completes each AP operation at once, echoing the
            // payload's leading `seq u64` in `OP_AP_RESULT`.
            let seq = bytes
                .get(..8)
                .map(|chunk| u64::from_le_bytes(chunk.try_into().unwrap_or([0; 8])))
                .unwrap_or(0);
            if let Some(result) = wire::encode_ap_result(seq, event, 0, false) {
                let _ = report(id, wire::OP_AP_RESULT, &result);
            }
        }
        _ => {}
    }
    0
}

fn test_event_gate(
    _owner: u64,
    callback: ModuleWirelessEventFn,
    token: u64,
    event: u32,
    payload: &[u8],
) -> i32 {
    GATE_CALLS.fetch_add(1, Ordering::AcqRel);
    if !GATE_ENABLED.load(Ordering::Acquire) {
        return -19;
    }
    callback(token, event, payload.as_ptr(), payload.len())
}

fn scripted_fixture(mode: usize) -> Option<Fixture> {
    narf_bus::set_module_wireless_event_call_gate(test_event_gate);
    GATE_ENABLED.store(true, Ordering::Release);
    SCRIPT_MODE.store(mode, Ordering::Release);
    let f = fixture(Some(scripted_module))?;
    SCRIPT_SESSION.store(f.id, Ordering::Release);
    Some(f)
}

fn smoke_module_host_event_delivery() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(0) else {
        return TestResult::Fail("test fixture install failed");
    };
    GATE_ENABLED.store(false, Ordering::Release);
    CALLBACK_CALLS.store(0, Ordering::Release);
    if deliver_event(f.id, EVENT_SCAN_REQUEST, &[1, 2, 3]) != -19
        || CALLBACK_CALLS.load(Ordering::Acquire) != 0
    {
        return TestResult::Fail("wireless event entered a module with no call gate");
    }
    GATE_ENABLED.store(true, Ordering::Release);
    GATE_CALLS.store(0, Ordering::Release);
    if deliver_event(f.id, EVENT_DISCONNECT, &[1, 2, 3]) != 7
        || GATE_CALLS.load(Ordering::Acquire) != 1
        || CALLBACK_CALLS.load(Ordering::Acquire) != 1
        || CALLBACK_TOKEN.load(Ordering::Acquire) != f.token
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_DISCONNECT)
        || LAST_LEN.load(Ordering::Acquire) != 3
    {
        return TestResult::Fail("wireless event did not reach the session callback");
    }
    CALLBACK_CALLS.store(0, Ordering::Release);
    if deliver_event(f.id, 0x99, &[]) != -95
        || deliver_event(f.id, EVENT_CONNECT, &[0u8; 4097]) != -90
        || CALLBACK_CALLS.load(Ordering::Acquire) != 0
    {
        return TestResult::Fail("invalid wireless event reached the session callback");
    }
    let Some(plain) = fixture(None) else {
        return TestResult::Fail("test fixture install failed");
    };
    if deliver_event(plain.id, EVENT_SCAN_REQUEST, &[]) != -19 {
        return TestResult::Fail("wireless event reached a session with no callback");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/module-host", smoke_module_host_event_delivery);

fn smoke_module_host_shell_scan_and_connect_round_trip() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(1) else {
        return TestResult::Fail("test fixture install failed");
    };
    let Some(shell) = register(&f) else {
        return TestResult::Fail("REGISTER_WIPHY failed");
    };
    let scan = ScanRequest {
        ssids: alloc::vec![b"narf".to_vec()],
        frequencies_mhz: alloc::vec![2437, 5180],
        channels: Vec::new(),
        active: true,
        random_mac: None,
        colocated_6ghz: false,
        duration_tu: None,
        duration_mandatory: false,
        extra_ies: Vec::new(),
    };
    let results = match narf_scheduler::block_on_spin(shell.scan(scan)) {
        Ok(results) => results,
        Err(_) => return TestResult::Fail("shell scan failed against a reporting module"),
    };
    // flags 1 | 2 freqs | 1 ssid | reserved | ie_len 2 | reserved 2
    // | 2 * u32 | len 1 + "narf" = 8 + 8 + 5.
    if LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_SCAN_REQUEST)
        || LAST_LEN.load(Ordering::Acquire) != 21
        || results.len() != 2
        || !results.iter().any(|b| b.bssid == AP && b.ssid == b"narf")
        || shell.scan_information_elements(AP) != Some(alloc::vec![0x30, 0])
    {
        return TestResult::Fail("shell scan lost results, IEs, or sent the wrong request");
    }
    let req = AssociateRequest {
        bssid: AP,
        ssid: b"narf".to_vec(),
        frequency_mhz: 2437,
        channel: 6,
        security: SecurityConfig::Wpa2 { psk: [0x42; 32] },
        ie: Vec::new(),
    };
    if narf_scheduler::block_on_spin(shell.associate(req)).is_err()
        || LAST_BYTE6.load(Ordering::Acquire) != usize::from(SECURITY_PSK)
        || shell.connected_bssid() != Some(AP)
        || !shell.link_up()
        || !narf_net::iface::lookup(&f.netdev).is_some_and(|i| i.carrier)
    {
        return TestResult::Fail("shell connect did not reach the module or raise carrier");
    }
    // The module reports link loss on its own: carrier drops.
    if report(f.id, OP_DISCONNECTED, &disconnected(4, false)) != 0
        || shell.link_up()
        || shell.connected_bssid().is_some()
        || narf_net::iface::lookup(&f.netdev).is_none_or(|i| i.carrier)
    {
        return TestResult::Fail("module link loss did not clear the association and carrier");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_shell_scan_and_connect_round_trip
);

/// Station power save (audit PS-5): only a module that advertised
/// `FLAG_POWER_SAVE` gets nl80211's `SET/GET_POWER_SAVE`. The default is
/// on (`WIPHY_FLAG_PS_ON_BY_DEFAULT`, net/wireless/core.c:559) and a change
/// reaches the module as `SET_POWER_SAVE` with the new state. Without the
/// flag the shell keeps the trait default: `None` and `-EOPNOTSUPP`
/// (cfg80211 `nl80211_set_power_save` without `set_power_mgmt`).
fn smoke_module_host_power_save_follows_the_flag() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let with_ps = register_request(
        f.ifindex,
        f.mac,
        0x1,
        0x1,
        FLAG_PSK_OFFLOAD | FLAG_REPORTS_DISCONNECT | FLAG_POWER_SAVE,
        4,
        &[crate::CIPHER_SUITE_CCMP],
        &[(2412, &[1, 6, 11])],
    );
    if report(f.id, OP_REGISTER_WIPHY, &with_ps) != 0 {
        return TestResult::Fail("REGISTER_WIPHY with FLAG_POWER_SAVE refused");
    }
    let Some(shell) = find_shell(f.mac) else {
        return TestResult::Fail("power-save shell not published");
    };
    if shell.power_save_default() != Some(true) {
        return TestResult::Fail("power save not on by default");
    }
    CALLBACK_CALLS.store(0, Ordering::Release);
    if shell.set_power_save(false).is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_SET_POWER_SAVE)
        || LAST_LEN.load(Ordering::Acquire) != 4
        || LAST_U32.load(Ordering::Acquire) != 0
        || CALLBACK_CALLS.load(Ordering::Acquire) != 1
    {
        return TestResult::Fail("SET_POWER_SAVE off did not reach the module");
    }
    if shell.set_power_save(true).is_err() || LAST_U32.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("SET_POWER_SAVE on did not reach the module");
    }
    let Some(g) = scripted_fixture(3) else {
        return TestResult::Fail("second fixture install failed");
    };
    let Some(plain) = register(&g) else {
        return TestResult::Fail("REGISTER_WIPHY without power save failed");
    };
    CALLBACK_CALLS.store(0, Ordering::Release);
    if plain.power_save_default().is_some()
        || plain.set_power_save(false) != Err(crate::EOPNOTSUPP)
        || CALLBACK_CALLS.load(Ordering::Acquire) != 0
    {
        return TestResult::Fail("power save offered without FLAG_POWER_SAVE");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_power_save_follows_the_flag
);

/// The userspace-supplicant surface (audit SEC-2): only with
/// `FLAG_EXTERNAL_SME` does the shell report `supports_external_supplicant`
/// and turn NEW_KEY / DEL_KEY / SET_STATION / CONTROL_PORT_FRAME into
/// module events, mapping the module's refusal to the positive errno
/// nl80211 returns. `CONTROL_PORT_RX` is refused on a wiphy without it and
/// validated on the wire.
fn smoke_module_host_external_sme_follows_the_flag() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let with_ext = register_request(
        f.ifindex,
        f.mac,
        0x1,
        0x1,
        FLAG_REPORTS_DISCONNECT | FLAG_EXTERNAL_SME,
        4,
        &[crate::CIPHER_SUITE_CCMP, crate::CIPHER_SUITE_AES_CMAC],
        &[(2412, &[1, 6, 11])],
    );
    if report(f.id, OP_REGISTER_WIPHY, &with_ext) != 0 {
        return TestResult::Fail("REGISTER_WIPHY with FLAG_EXTERNAL_SME refused");
    }
    let Some(shell) = find_shell(f.mac) else {
        return TestResult::Fail("external-SME shell not published");
    };
    if !shell.supports_external_supplicant() {
        return TestResult::Fail("external supplicant not advertised");
    }
    let key = crate::KeyParams {
        idx: 1,
        pairwise: false,
        peer: None,
        cipher: crate::CIPHER_SUITE_CCMP,
        key: alloc::vec![0x22; 16],
        seq: alloc::vec![0; 6],
        default_mgmt: false,
    };
    CALLBACK_CALLS.store(0, Ordering::Release);
    // idx 1 | pairwise 0 | has_peer 0 | default_mgmt 0 | cipher 4 | peer 6
    // | key_len | seq_len = 16, then key 16, seq 6.
    if shell.add_key(key.clone()).is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_ADD_KEY)
        || LAST_LEN.load(Ordering::Acquire) != 16 + 16 + 6
    {
        return TestResult::Fail("NEW_KEY did not reach the module");
    }
    if shell
        .set_port_authorized([0x02, 1, 2, 3, 4, 5], true)
        .is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_SET_AUTHORIZED)
        || LAST_LEN.load(Ordering::Acquire) != 8
    {
        return TestResult::Fail("SET_STATION AUTHORIZED did not reach the module");
    }
    if shell
        .tx_control_port(
            [0x02, 1, 2, 3, 4, 5],
            0x888e,
            alloc::vec![1, 3, 0, 0],
            false,
        )
        .is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_CONTROL_PORT_TX)
        || LAST_LEN.load(Ordering::Acquire) != 10 + 4
    {
        return TestResult::Fail("CONTROL_PORT_FRAME did not reach the module");
    }
    if shell.del_key(1, false, None).is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_DEL_KEY)
        || LAST_LEN.load(Ordering::Acquire) != 10
    {
        return TestResult::Fail("DEL_KEY did not reach the module");
    }
    // A module refusal (-ENOENT) reaches nl80211 as ENOENT.
    if event_errno(-2) != Err(2) || event_errno(0) != Ok(()) {
        return TestResult::Fail("module errno not mapped to nl80211's");
    }
    // CONTROL_PORT_RX: malformed records refused before any delivery.
    if report(f.id, OP_CONTROL_PORT_RX, &[0u8; 9]) != -22
        || report(
            f.id,
            OP_CONTROL_PORT_RX,
            &[0, 0, 0, 0, 0, 0, 0x88, 0x8e, 2, 0],
        ) != -22
    {
        return TestResult::Fail("malformed CONTROL_PORT_RX accepted");
    }
    // A wiphy without the flag: no external supplicant, no events.
    let Some(g) = scripted_fixture(3) else {
        return TestResult::Fail("second fixture install failed");
    };
    let Some(plain) = register(&g) else {
        return TestResult::Fail("REGISTER_WIPHY without the flag failed");
    };
    CALLBACK_CALLS.store(0, Ordering::Release);
    if plain.supports_external_supplicant()
        || plain.add_key(key) != Err(crate::EOPNOTSUPP)
        || plain.set_port_authorized([0x02, 1, 2, 3, 4, 5], true) != Err(crate::EOPNOTSUPP)
        || CALLBACK_CALLS.load(Ordering::Acquire) != 0
    {
        return TestResult::Fail("external SME offered without FLAG_EXTERNAL_SME");
    }
    if report(
        g.id,
        OP_CONTROL_PORT_RX,
        &[0, 0, 0, 0, 0, 0, 0x88, 0x8e, 0, 0, 1],
    ) != -95
    {
        return TestResult::Fail("CONTROL_PORT_RX accepted without FLAG_EXTERNAL_SME");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_external_sme_follows_the_flag
);

fn smoke_module_host_shell_refusal_disconnect_and_unsupported() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(2) else {
        return TestResult::Fail("test fixture install failed");
    };
    let Some(shell) = register(&f) else {
        return TestResult::Fail("REGISTER_WIPHY failed");
    };
    let req = |security| AssociateRequest {
        bssid: AP,
        ssid: b"narf".to_vec(),
        frequency_mhz: 2437,
        channel: 6,
        security,
        ie: Vec::new(),
    };
    if !matches!(
        narf_scheduler::block_on_spin(shell.associate(req(SecurityConfig::Open))),
        Err(WirelessError::Denied)
    ) || shell.link_up()
    {
        return TestResult::Fail("a refused association was reported as connected");
    }
    CALLBACK_CALLS.store(0, Ordering::Release);
    let external = SecurityConfig::External(crate::ExternalSecurity::default());
    if !matches!(
        narf_scheduler::block_on_spin(shell.associate(req(external))),
        Err(WirelessError::NotSupported)
    ) || CALLBACK_CALLS.load(Ordering::Acquire) != 0
    {
        return TestResult::Fail("an external-supplicant connect reached the module");
    }
    // Requested disconnect: the module's DISCONNECTED completes it.
    SCRIPT_MODE.store(1, Ordering::Release);
    if narf_scheduler::block_on_spin(shell.associate(req(SecurityConfig::Open))).is_err() {
        return TestResult::Fail("open association failed against a reporting module");
    }
    if narf_scheduler::block_on_spin(shell.disassociate()).is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_DISCONNECT)
        || shell.link_up()
    {
        return TestResult::Fail("shell disconnect did not reach the module or drop carrier");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_shell_refusal_disconnect_and_unsupported
);

// ── monitor mode (mt76.ko slice 1) ──────────────────────────────────────

/// A monitor-capable `REGISTER_WIPHY` advertises MONITOR; a station-only
/// one does not. Any explicitly supplied MONITOR_FLAGS mask is refused,
/// exactly as the built-in mt76 driver's trait default refuses it.
fn smoke_module_host_monitor_advertised_and_flags_refused() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(station) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let Some(station_shell) = register(&station) else {
        return TestResult::Fail("REGISTER_WIPHY failed");
    };
    if station_shell.current_iftype() != 2
        || station_shell
            .get_wireless_info()
            .modes
            .contains(WirelessModes::MONITOR)
    {
        return TestResult::Fail("station-only REGISTER_WIPHY advertised MONITOR");
    }
    let Some(monitor) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let Some(shell) = register_modes(&monitor, 0x5) else {
        return TestResult::Fail("monitor REGISTER_WIPHY failed");
    };
    if !shell
        .get_wireless_info()
        .modes
        .contains(WirelessModes::MONITOR)
        || shell.validate_monitor_flags(0).is_ok()
        || shell.validate_monitor_flags(1 << 6).is_ok()
        || shell.validate_monitor_flags(u32::MAX).is_ok()
    {
        return TestResult::Fail("MONITOR advertised without the mode bit, or flags accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_monitor_advertised_and_flags_refused
);

/// `ext::MONITOR_FLAGS` (iwlwifi.ko's fixed listener filter) admits a
/// MONITOR_FLAGS mask of only CONTROL / OTHER_BSS, none included; every
/// other flag stays refused, and so does any mask without the MONITOR mode.
fn smoke_module_host_monitor_flags_follow_ext_flags() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let mut request = register_request(
        f.ifindex,
        f.mac,
        0x5,
        0x1,
        FLAG_PSK_OFFLOAD | FLAG_REPORTS_DISCONNECT | FLAG_EXTENDED,
        4,
        &[crate::CIPHER_SUITE_CCMP],
        &[(2412, &[1, 6, 11])],
    );
    request.extend_from_slice(&wire::ext::MONITOR_FLAGS.to_le_bytes());
    if report(f.id, OP_REGISTER_WIPHY, &request) != 0 {
        return TestResult::Fail("extended monitor REGISTER_WIPHY refused");
    }
    let Some(shell) = find_shell(f.mac) else {
        return TestResult::Fail("extended shell not published");
    };
    let passive = wire::ext::MONITOR_FLAGS_PASSIVE;
    if shell.validate_monitor_flags(0).is_err()
        || shell.validate_monitor_flags(1 << 3).is_err()
        || shell.validate_monitor_flags(passive).is_err()
    {
        return TestResult::Fail("CONTROL / OTHER_BSS refused with ext::MONITOR_FLAGS");
    }
    // FCSFAIL (1), PLCPFAIL (2), COOK_FRAMES (5), ACTIVE (6).
    if [1u32 << 1, 1 << 2, 1 << 5, 1 << 6, passive | 1 << 6]
        .iter()
        .any(|&flags| shell.validate_monitor_flags(flags).is_ok())
    {
        return TestResult::Fail("an active or error-frame flag accepted");
    }
    let Some(g) = scripted_fixture(3) else {
        return TestResult::Fail("second fixture install failed");
    };
    let mut station = register_request(
        g.ifindex,
        g.mac,
        0x1,
        0x1,
        FLAG_PSK_OFFLOAD | FLAG_REPORTS_DISCONNECT | FLAG_EXTENDED,
        4,
        &[crate::CIPHER_SUITE_CCMP],
        &[(2412, &[1, 6, 11])],
    );
    station.extend_from_slice(&wire::ext::MONITOR_FLAGS.to_le_bytes());
    if report(g.id, OP_REGISTER_WIPHY, &station) != 0 {
        return TestResult::Fail("station REGISTER_WIPHY refused");
    }
    let Some(plain) = find_shell(g.mac) else {
        return TestResult::Fail("station shell not published");
    };
    if plain.validate_monitor_flags(0).is_ok() {
        return TestResult::Fail("monitor flags admitted without the MONITOR mode");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_monitor_flags_follow_ext_flags
);

/// `SET_IFTYPE` / `SET_MONITOR_CHANNEL` reach the module as the new events
/// with the documented payloads; unadvertised roles and monitor channel
/// selection while in station mode never reach it.
fn smoke_module_host_monitor_iftype_and_channel_events() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let Some(shell) = register_modes(&f, 0x5) else {
        return TestResult::Fail("monitor REGISTER_WIPHY failed");
    };
    CALLBACK_CALLS.store(0, Ordering::Release);
    let channel = crate::monitor::Channel {
        frequency_mhz: 5180,
        width: 3,
        center1_mhz: 5190,
        center2_mhz: 0,
    };
    if shell.set_monitor_channel(channel).is_ok()
        || CALLBACK_CALLS.load(Ordering::Acquire) != 0
        || shell.set_iftype(3).is_ok()
        || CALLBACK_CALLS.load(Ordering::Acquire) != 0
        || shell.set_iftype(6).is_err()
        || shell.current_iftype() != 6
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_SET_IFTYPE)
        || LAST_LEN.load(Ordering::Acquire) != 4
        || LAST_U32.load(Ordering::Acquire) != 6
    {
        return TestResult::Fail("monitor mode change did not reach the module as SET_IFTYPE");
    }
    if shell.set_monitor_channel(channel).is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_SET_MONITOR_CHANNEL)
        || LAST_LEN.load(Ordering::Acquire) != 16
        || LAST_U32.load(Ordering::Acquire) != 5180
    {
        return TestResult::Fail("monitor channel did not reach the module as SET_MONITOR_CHANNEL");
    }
    if shell.set_iftype(2).is_err()
        || shell.current_iftype() != 2
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_SET_IFTYPE)
        || LAST_U32.load(Ordering::Acquire) != 2
    {
        return TestResult::Fail("return to station mode did not reach the module");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_monitor_iftype_and_channel_events
);

/// A mode change is refused while the module reports an association: the
/// host's carrier guard, not the module, stops it, so no event is sent.
fn smoke_module_host_monitor_iftype_busy_while_associated() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(1) else {
        return TestResult::Fail("test fixture install failed");
    };
    let Some(shell) = register_modes(&f, 0x5) else {
        return TestResult::Fail("monitor REGISTER_WIPHY failed");
    };
    let req = AssociateRequest {
        bssid: AP,
        ssid: b"narf".to_vec(),
        frequency_mhz: 2437,
        channel: 6,
        security: SecurityConfig::Wpa2 { psk: [0x42; 32] },
        ie: Vec::new(),
    };
    if narf_scheduler::block_on_spin(shell.associate(req)).is_err() || !shell.link_up() {
        return TestResult::Fail("association failed against a reporting module");
    }
    CALLBACK_CALLS.store(0, Ordering::Release);
    if shell.set_iftype(6).is_ok()
        || shell.current_iftype() != 2
        || CALLBACK_CALLS.load(Ordering::Acquire) != 0
    {
        return TestResult::Fail("mode change reached the module while associated");
    }
    if narf_scheduler::block_on_spin(shell.disassociate()).is_err()
        || shell.set_iftype(6).is_err()
        || shell.current_iftype() != 6
    {
        return TestResult::Fail("mode change failed after disconnect");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_monitor_iftype_busy_while_associated
);

// ── P2P (mt76.ko slice 2) ───────────────────────────────────────────────

/// A P2P-capable `REGISTER_WIPHY` advertises P2P beside STATION and
/// MONITOR, the P2P device/client/GO interface types, and exactly one
/// interface combination (at most two STATION|P2P_CLIENT, one AP|P2P_GO,
/// one P2P_DEVICE, three interfaces on one channel — the built-in
/// combination). A station-only one advertises none of them. NoA offload
/// stays unadvertised: the wiphy does not claim GO power save.
fn smoke_module_host_p2p_advertised_and_one_combination() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(station) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let Some(station_shell) = register(&station) else {
        return TestResult::Fail("REGISTER_WIPHY failed");
    };
    if station_shell
        .get_wireless_info()
        .modes
        .contains(WirelessModes::P2P)
        || !station_shell.interface_combinations().is_empty()
    {
        return TestResult::Fail("station-only REGISTER_WIPHY advertised P2P or a combination");
    }
    let Some(f) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let Some(shell) = register_modes(&f, 0xD) else {
        return TestResult::Fail("P2P REGISTER_WIPHY failed");
    };
    let mut types = shell.p2p_interface_types();
    types.sort_unstable();
    let expected = InterfaceCombination {
        limits: alloc::vec![
            InterfaceTypeLimit {
                max: 2,
                iftypes: alloc::vec![2, 8],
            },
            InterfaceTypeLimit {
                max: 1,
                iftypes: alloc::vec![3, 9],
            },
            InterfaceTypeLimit {
                max: 1,
                iftypes: alloc::vec![10],
            },
        ],
        max_interfaces: 3,
        max_channels: 1,
        sta_ap_beacon_interval_match: false,
        beacon_interval_min_gcd: None,
        radar_detect_widths: None,
    };
    if !shell.get_wireless_info().modes.contains(WirelessModes::P2P)
        || types != alloc::vec![8, 9, 10]
        || shell.interface_combinations() != alloc::vec![expected]
        || shell.supports_p2p_go_power_save()
    {
        return TestResult::Fail(
            "P2P wiphy did not advertise device/client/GO and one combination, or advertised NoA",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_p2p_advertised_and_one_combination
);

/// `SET_IFTYPE` to P2P client (8) reaches the module as the event with the
/// documented payload; AP (3), P2P GO (9) and P2P device (10) are refused
/// by the host and never reach it — GO needs the AP owner, DEVICE is a
/// control-only interface, never a mode of this netdev.
fn smoke_module_host_p2p_iftype_events() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let Some(shell) = register_modes(&f, 0xD) else {
        return TestResult::Fail("P2P REGISTER_WIPHY failed");
    };
    CALLBACK_CALLS.store(0, Ordering::Release);
    if shell.set_iftype(3).is_ok()
        || shell.set_iftype(9).is_ok()
        || shell.set_iftype(10).is_ok()
        || CALLBACK_CALLS.load(Ordering::Acquire) != 0
        || shell.set_iftype(8).is_err()
        || shell.current_iftype() != 8
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_SET_IFTYPE)
        || LAST_LEN.load(Ordering::Acquire) != 4
        || LAST_U32.load(Ordering::Acquire) != 8
    {
        return TestResult::Fail(
            "P2P client mode change did not reach the module as SET_IFTYPE, or a refused role did",
        );
    }
    if shell.set_iftype(2).is_err()
        || shell.current_iftype() != 2
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_SET_IFTYPE)
        || LAST_U32.load(Ordering::Acquire) != 2
    {
        return TestResult::Fail("return to station mode did not reach the module");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/module-host", smoke_module_host_p2p_iftype_events);

/// A P2P-client join is a multi-event sequence: `SET_IFTYPE` to client,
/// then a `CONNECT` carrying a P2P IE in Linux's frame format, then
/// disconnect and back to station. The scripted module reports the join,
/// and the P2P IE in the CONNECT payload is what the module's P2P-client
/// join keys off. A mode change is refused while the P2P client is
/// associated, exactly as for a station link.
fn smoke_module_host_p2p_client_join_sequence() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(1) else {
        return TestResult::Fail("test fixture install failed");
    };
    let Some(shell) = register_modes(&f, 0xD) else {
        return TestResult::Fail("P2P REGISTER_WIPHY failed");
    };
    if shell.set_iftype(8).is_err() || shell.current_iftype() != 8 {
        return TestResult::Fail("P2P client mode change failed");
    }
    LAST_P2P_IE.store(false, Ordering::Release);
    let req = AssociateRequest {
        bssid: AP,
        ssid: b"narf".to_vec(),
        frequency_mhz: 2437,
        channel: 6,
        security: SecurityConfig::Wpa2 { psk: [0x42; 32] },
        ie: P2P_IE.to_vec(),
    };
    if narf_scheduler::block_on_spin(shell.associate(req)).is_err()
        || !shell.link_up()
        || !LAST_P2P_IE.load(Ordering::Acquire)
    {
        return TestResult::Fail("P2P client join did not reach the module with its P2P IE");
    }
    CALLBACK_CALLS.store(0, Ordering::Release);
    if shell.set_iftype(2).is_ok()
        || shell.current_iftype() != 8
        || CALLBACK_CALLS.load(Ordering::Acquire) != 0
    {
        return TestResult::Fail(
            "mode change reached the module while the P2P client was associated",
        );
    }
    if narf_scheduler::block_on_spin(shell.disassociate()).is_err()
        || shell.set_iftype(2).is_err()
        || shell.current_iftype() != 2
    {
        return TestResult::Fail("P2P client disconnect or return to station mode failed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_p2p_client_join_sequence
);

/// A second P2P interface — a second combination member beside the one
/// netdev — is refused: the module supports no virtual interfaces. NoA
/// offload stays a remainder: the wiphy does not advertise GO power save,
/// so a NoA request has no capability to ask for.
fn smoke_module_host_p2p_second_combination_and_noa_refused() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let Some(shell) = register_modes(&f, 0xD) else {
        return TestResult::Fail("P2P REGISTER_WIPHY failed");
    };
    if shell.supports_virtual_interfaces()
        || shell.new_virtual_interface("p2p0", 8, None).is_ok()
        || shell.new_virtual_interface("p2p1", 9, None).is_ok()
        || shell.supports_p2p_go_power_save()
    {
        return TestResult::Fail("a second P2P interface or NoA offload was admitted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_p2p_second_combination_and_noa_refused
);

/// The station extensions (`FLAG_EXTENDED`): CQM, station statistics and
/// TX power only with their `ext` bits; the reports need the association
/// and reach nl80211, the requests reach the module as events.
fn smoke_module_host_station_extensions_follow_ext_flags() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(1) else {
        return TestResult::Fail("test fixture install failed");
    };
    let mut request = register_request(
        f.ifindex,
        f.mac,
        0x1,
        0x1,
        FLAG_PSK_OFFLOAD | FLAG_REPORTS_DISCONNECT | FLAG_EXTENDED,
        4,
        &[crate::CIPHER_SUITE_CCMP],
        &[(2412, &[1, 6, 11])],
    );
    request.extend_from_slice(&wire::ext::KNOWN.to_le_bytes());
    if report(f.id, OP_REGISTER_WIPHY, &request) != 0 {
        return TestResult::Fail("extended REGISTER_WIPHY refused");
    }
    let Some(shell) = find_shell(f.mac) else {
        return TestResult::Fail("extended shell not published");
    };
    if !shell.supports_cqm_rssi() || shell.supports_cqm_rssi_list() || !shell.supports_survey() {
        return TestResult::Fail("extension capabilities not advertised");
    }
    let rssi = wire::encode_cqm(wire::Cqm::Rssi {
        high: false,
        level_dbm: -80,
    });
    let record = wire::StationRecord {
        bssid: AP,
        info: crate::StationInfo {
            signal_dbm: Some(-55),
            inactive_time_ms: Some(10),
            ..crate::StationInfo::default()
        },
        connected_ms: Some(2_000),
    };
    // Before the association every report describing it is refused.
    if report(f.id, wire::OP_CQM, &rssi) != -107
        || report(
            f.id,
            wire::OP_STATION_INFO,
            &wire::encode_station_record(&record),
        ) != -107
        || report(f.id, wire::OP_TX_POWER, &wire::encode_power(Some(15))) != -107
    {
        return TestResult::Fail("unassociated extension report accepted");
    }
    let req = AssociateRequest {
        bssid: AP,
        ssid: b"narf".to_vec(),
        frequency_mhz: 2437,
        channel: 6,
        security: SecurityConfig::Wpa2 { psk: [0x42; 32] },
        ie: Vec::new(),
    };
    if narf_scheduler::block_on_spin(shell.associate(req)).is_err() {
        return TestResult::Fail("associate failed");
    }
    let switch = wire::ChannelSwitch {
        frequency_mhz: 2462,
        width: 1,
        center1_mhz: 2462,
        center2_mhz: 0,
        count: 3,
        block_tx: false,
        started: true,
    };
    let failure = wire::MichaelFailure {
        source: AP,
        group: false,
        key_idx: Some(0),
    };
    if report(f.id, wire::OP_CQM, &rssi) != 0
        || report(f.id, wire::OP_CQM, &wire::encode_cqm(wire::Cqm::BeaconLoss)) != 0
        || report(
            f.id,
            wire::OP_CHANNEL_SWITCH,
            &wire::encode_channel_switch(&switch),
        ) != 0
        || report(
            f.id,
            wire::OP_MICHAEL_MIC_FAILURE,
            &wire::encode_michael_failure(&failure),
        ) != 0
    {
        return TestResult::Fail("associated event report refused");
    }
    if report(
        f.id,
        wire::OP_STATION_INFO,
        &wire::encode_station_record(&record),
    ) != 0
    {
        return TestResult::Fail("station record refused");
    }
    let info = shell.station_info();
    if info.and_then(|i| i.signal_dbm) != Some(-55)
        || info.and_then(|i| i.connected_time_s).is_none_or(|s| s < 2)
        || info
            .and_then(|i| i.inactive_time_ms)
            .is_none_or(|ms| ms < 10)
    {
        return TestResult::Fail("GET_STATION did not return the module's record");
    }
    let other = wire::StationRecord {
        bssid: AP2,
        ..record
    };
    if report(
        f.id,
        wire::OP_STATION_INFO,
        &wire::encode_station_record(&other),
    ) != -107
    {
        return TestResult::Fail("station record for another BSS accepted");
    }
    let survey = [crate::SurveyInfo {
        frequency_mhz: 2437,
        in_use: true,
        ..crate::SurveyInfo::default()
    }];
    if report(f.id, wire::OP_SURVEY, &wire::encode_survey(&survey)) != 0
        || shell.survey_info() != survey
    {
        return TestResult::Fail("survey not published");
    }
    if report(f.id, wire::OP_TX_POWER, &wire::encode_power(Some(15))) != 0
        || shell.tx_power_dbm() != Some(15)
    {
        return TestResult::Fail("TX power not published");
    }
    SCRIPT_MODE.store(3, Ordering::Release);
    let config = crate::CqmRssiConfig {
        thresholds_dbm: alloc::vec![-70],
        hysteresis_db: 4,
    };
    if shell.set_cqm_rssi(Some(config)).is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(wire::EVENT_SET_CQM_RSSI)
        || LAST_LEN.load(Ordering::Acquire) != 12
        || LAST_U32.load(Ordering::Acquire) != 1
    {
        return TestResult::Fail("SET_CQM_RSSI did not reach the module");
    }
    let list = crate::CqmRssiConfig {
        thresholds_dbm: alloc::vec![-80, -70],
        hysteresis_db: 0,
    };
    if shell.set_cqm_rssi(Some(list)) != Err(crate::EOPNOTSUPP) {
        return TestResult::Fail("CQM threshold list accepted");
    }
    if shell.set_tx_power(2, 1500).is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(wire::EVENT_SET_TX_POWER)
        || LAST_U32.load(Ordering::Acquire) != 15
        || shell.set_tx_power(1, 1550) != Err(crate::EOPNOTSUPP)
    {
        return TestResult::Fail("SET_TX_POWER wrong");
    }
    // Link loss forgets the station record and the link power.
    if report(f.id, OP_DISCONNECTED, &disconnected(4, false)) != 0
        || shell.station_info().is_some()
        || shell.tx_power_dbm().is_some()
    {
        return TestResult::Fail("link loss kept the station record");
    }
    // A plain module offers none of it, and its reports are refused.
    let Some(g) = scripted_fixture(3) else {
        return TestResult::Fail("second fixture install failed");
    };
    let Some(plain) = register(&g) else {
        return TestResult::Fail("plain REGISTER_WIPHY failed");
    };
    if plain.supports_cqm_rssi()
        || plain.supports_survey()
        || plain.set_tx_power(0, 0) != Err(crate::EOPNOTSUPP)
        || plain.set_cqm_rssi(None) != Err(crate::EOPNOTSUPP)
        || report(g.id, wire::OP_SURVEY, &wire::encode_survey(&survey)) != -95
    {
        return TestResult::Fail("extensions offered without FLAG_EXTENDED");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_station_extensions_follow_ext_flags
);

/// `ext::WOWLAN`: `wiphy->wowlan` comes from the module's report, SET_WOWLAN
/// and SET_REKEY_OFFLOAD reach it as events, and a D3 rekey's replay
/// counter needs the association.
fn smoke_module_host_wowlan_follows_ext_flags() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(1) else {
        return TestResult::Fail("test fixture install failed");
    };
    let mut request = register_request(
        f.ifindex,
        f.mac,
        0x1,
        0x1,
        FLAG_PSK_OFFLOAD | FLAG_REPORTS_DISCONNECT | FLAG_EXTENDED,
        4,
        &[crate::CIPHER_SUITE_CCMP],
        &[(2412, &[1, 6, 11])],
    );
    request.extend_from_slice(&wire::ext::WOWLAN.to_le_bytes());
    if report(f.id, OP_REGISTER_WIPHY, &request) != 0 {
        return TestResult::Fail("extended REGISTER_WIPHY refused");
    }
    let Some(shell) = find_shell(f.mac) else {
        return TestResult::Fail("extended shell not published");
    };
    if shell.wowlan_support().is_some() || shell.set_wowlan(None) != Err(crate::EOPNOTSUPP) {
        return TestResult::Fail("WoWLAN offered before the module's report");
    }
    let capability = wire::WowlanCapability {
        support: crate::WowlanSupport {
            disconnect: true,
            magic_packet: true,
            gtk_rekey: true,
            max_patterns: 20,
            min_pattern_len: 16,
            max_pattern_len: 128,
            ..crate::WowlanSupport::default()
        },
        ext_kek_kck: true,
    };
    let support = wire::encode_wowlan_support(&capability);
    if report(f.id, wire::OP_WOWLAN_SUPPORT, &support) != 0
        || report(f.id, wire::OP_WOWLAN_SUPPORT, &support) != -16
        || shell.wowlan_support() != Some(capability.support)
        || !shell.supports_gtk_rekey_offload()
        || !shell.supports_ext_kek_kck()
        || shell.wowlan_net_detect_limits().is_some()
    {
        return TestResult::Fail("WOWLAN_SUPPORT not published once");
    }
    SCRIPT_MODE.store(3, Ordering::Release);
    let config = crate::WowlanConfig {
        magic_packet: true,
        ..crate::WowlanConfig::default()
    };
    if shell.set_wowlan(Some(config.clone())).is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(wire::EVENT_SET_WOWLAN)
        || LAST_LEN.load(Ordering::Acquire) != 4
        || LAST_U32.load(Ordering::Acquire) != u32::from_le_bytes([1, 2, 0, 0])
        || shell.wowlan_config() != Some(config)
    {
        return TestResult::Fail("SET_WOWLAN did not reach the module");
    }
    let Some(material) = crate::GtkRekeyMaterial::new(&[1; 16], &[2; 16], [0; 8], None) else {
        return TestResult::Fail("rekey material refused");
    };
    if shell.set_gtk_rekey_material(material).is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(wire::EVENT_SET_REKEY_DATA)
        || LAST_LEN.load(Ordering::Acquire) != 48
    {
        return TestResult::Fail("SET_REKEY_DATA did not reach the module");
    }
    let rekey = wire::encode_gtk_rekey(AP, [0, 0, 0, 0, 0, 0, 0, 5]);
    if report(f.id, wire::OP_GTK_REKEY, &rekey) != -107 {
        return TestResult::Fail("GTK rekey without the association accepted");
    }
    SCRIPT_MODE.store(1, Ordering::Release);
    let req = AssociateRequest {
        bssid: AP,
        ssid: b"narf".to_vec(),
        frequency_mhz: 2437,
        channel: 6,
        security: SecurityConfig::Wpa2 { psk: [0x42; 32] },
        ie: Vec::new(),
    };
    if narf_scheduler::block_on_spin(shell.associate(req)).is_err()
        || report(f.id, wire::OP_GTK_REKEY, &rekey) != 0
    {
        return TestResult::Fail("GTK rekey for the association refused");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_wowlan_follows_ext_flags
);

/// WoWLAN net-detect: the module's match sets make `wowlan_net_detect_limits`
/// its scheduled-scan limits with that count (the low-power profile
/// without `SCHED_SCAN_SUPPORT`), and an `nd_config` reaches the module as
/// SET_WOWLAN's trailing request record.
fn smoke_module_host_wowlan_net_detect_limits() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let mut request = register_request(
        f.ifindex,
        f.mac,
        0x1,
        0x1,
        FLAG_PSK_OFFLOAD | FLAG_REPORTS_DISCONNECT | FLAG_EXTENDED,
        4,
        &[crate::CIPHER_SUITE_CCMP],
        &[(2412, &[1, 6, 11])],
    );
    request.extend_from_slice(&(wire::ext::WOWLAN | wire::ext::SCHED_SCAN).to_le_bytes());
    if report(f.id, OP_REGISTER_WIPHY, &request) != 0 {
        return TestResult::Fail("extended REGISTER_WIPHY refused");
    }
    let Some(shell) = find_shell(f.mac) else {
        return TestResult::Fail("extended shell not published");
    };
    let capability = wire::WowlanCapability {
        support: crate::WowlanSupport {
            magic_packet: true,
            net_detect_max_match_sets: 11,
            net_detect_random_mac: true,
            ..crate::WowlanSupport::default()
        },
        ext_kek_kck: false,
    };
    if report(
        f.id,
        wire::OP_WOWLAN_SUPPORT,
        &wire::encode_wowlan_support(&capability),
    ) != 0
        || shell.wowlan_support() != Some(capability.support)
    {
        return TestResult::Fail("net-detect WOWLAN_SUPPORT not published");
    }
    let low_power = crate::SchedScanSupport {
        max_match_sets: 11,
        random_mac: true,
        ..crate::SchedScanSupport::NET_DETECT
    };
    if shell.wowlan_net_detect_limits() != Some(low_power) {
        return TestResult::Fail("net-detect limits without SCHED_SCAN_SUPPORT wrong");
    }
    let sched = crate::SchedScanSupport {
        max_match_sets: 8,
        max_ssids: 20,
        max_ie_len: 256,
        max_scan_plans: 2,
        max_plan_interval_secs: 65535,
        max_plan_iterations: 254,
        max_frequencies: 3,
        random_mac: true,
    };
    if report(
        f.id,
        wire::OP_SCHED_SCAN_SUPPORT,
        &wire::encode_sched_scan_support(&sched, true),
    ) != 0
        || shell.wowlan_net_detect_limits()
            != Some(crate::SchedScanSupport {
                max_match_sets: 11,
                ..sched
            })
    {
        return TestResult::Fail("net-detect limits are not the scheduled-scan limits");
    }
    let nd = crate::NetDetectConfig {
        probe_ssids: Vec::new(),
        frequencies_mhz: alloc::vec![2437],
        probe_ies: Vec::new(),
        matches: alloc::vec![crate::NetDetectMatch {
            ssid: b"narf".to_vec(),
            rssi_threshold_dbm: None,
        }],
        plans: alloc::vec![crate::NetDetectScanPlan {
            interval_secs: 30,
            iterations: None,
        }],
        delay_secs: 0,
        random_mac: None,
    };
    let Some(record) = wire::encode_sched_scan_request(&nd) else {
        return TestResult::Fail("net-detect request not encodable");
    };
    let config = crate::WowlanConfig {
        net_detect: Some(nd),
        ..crate::WowlanConfig::default()
    };
    if shell.set_wowlan(Some(config.clone())).is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(wire::EVENT_SET_WOWLAN)
        || LAST_LEN.load(Ordering::Acquire) != 4 + record.len()
        || LAST_U32.load(Ordering::Acquire) != u32::from_le_bytes([1, 0x08, 0, 0])
        || shell.wowlan_config() != Some(config)
    {
        return TestResult::Fail("net-detect SET_WOWLAN did not reach the module");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_wowlan_net_detect_limits
);

/// `ext::ROAM`: a connected station shell offers roaming and sends `ROAM`
/// with the `CONNECT` record; the module's `CONNECT_RESULT` moves the
/// association. Without the bit there is no roam.
fn smoke_module_host_roam_follows_ext_flags() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(1) else {
        return TestResult::Fail("test fixture install failed");
    };
    let mut request = register_request(
        f.ifindex,
        f.mac,
        0x1,
        0x1,
        FLAG_PSK_OFFLOAD | FLAG_REPORTS_DISCONNECT | FLAG_EXTENDED,
        4,
        &[crate::CIPHER_SUITE_CCMP],
        &[(2412, &[1, 6, 11])],
    );
    request.extend_from_slice(&wire::ext::ROAM.to_le_bytes());
    if report(f.id, OP_REGISTER_WIPHY, &request) != 0 {
        return TestResult::Fail("extended REGISTER_WIPHY refused");
    }
    let Some(shell) = find_shell(f.mac) else {
        return TestResult::Fail("extended shell not published");
    };
    if !shell.supports_roam() {
        return TestResult::Fail("roaming not advertised");
    }
    let join = |bssid| AssociateRequest {
        bssid,
        ssid: b"narf".to_vec(),
        frequency_mhz: 2437,
        channel: 6,
        security: SecurityConfig::Wpa2 { psk: [0x42; 32] },
        ie: Vec::new(),
    };
    if narf_scheduler::block_on_spin(shell.associate(join(AP))).is_err() {
        return TestResult::Fail("associate failed");
    }
    // The scripted module answers ROAM like CONNECT; its result names AP.
    LAST_EVENT.store(0, Ordering::Release);
    if narf_scheduler::block_on_spin(shell.roam(join(AP2))).is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(wire::EVENT_ROAM)
        || LAST_BYTE6.load(Ordering::Acquire) != usize::from(SECURITY_PSK)
    {
        return TestResult::Fail("ROAM did not reach the module with the CONNECT record");
    }
    let Some(g) = scripted_fixture(1) else {
        return TestResult::Fail("second fixture install failed");
    };
    let Some(plain) = register(&g) else {
        return TestResult::Fail("plain REGISTER_WIPHY failed");
    };
    if plain.supports_roam()
        || narf_scheduler::block_on_spin(plain.roam(join(AP2))) != Err(WirelessError::NotSupported)
    {
        return TestResult::Fail("roaming offered without ext::ROAM");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_roam_follows_ext_flags
);

/// `RFKILL` reaches `wiphy_rfkill_set_hw_state` for the shell's wiphy, on
/// any registered wiphy and whatever the link state.
fn smoke_module_host_rfkill_report_sets_hw_state() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    if report(f.id, wire::OP_RFKILL, &wire::encode_rfkill(true)) != -22 {
        return TestResult::Fail("RFKILL before REGISTER_WIPHY accepted");
    }
    let Some(shell) = register(&f) else {
        return TestResult::Fail("REGISTER_WIPHY failed");
    };
    let wiphy = shell.wiphy_id();
    if report(f.id, wire::OP_RFKILL, &wire::encode_rfkill(true)) != 0
        || !crate::rfkill::hw_blocked(wiphy)
    {
        return TestResult::Fail("RFKILL did not set the hardware block");
    }
    if report(f.id, wire::OP_RFKILL, &wire::encode_rfkill(false)) != 0
        || crate::rfkill::hw_blocked(wiphy)
        || report(f.id, wire::OP_RFKILL, &[2, 0, 0, 0]) != -22
    {
        return TestResult::Fail("RFKILL release or validation wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_rfkill_report_sets_hw_state
);

/// `ext::SCHED_SCAN`: the limits come from `SCHED_SCAN_SUPPORT`; START and
/// STOP reach the module; results are kept only while a request runs and a
/// module-side end clears it. Without the bit nothing is advertised.
fn smoke_module_host_sched_scan_follows_ext_flags() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let mut request = register_request(
        f.ifindex,
        f.mac,
        0x1,
        0x1,
        FLAG_PSK_OFFLOAD | FLAG_REPORTS_DISCONNECT | FLAG_EXTENDED,
        4,
        &[crate::CIPHER_SUITE_CCMP],
        &[(2412, &[1, 6, 11])],
    );
    request.extend_from_slice(&wire::ext::SCHED_SCAN.to_le_bytes());
    if report(f.id, OP_REGISTER_WIPHY, &request) != 0 {
        return TestResult::Fail("extended REGISTER_WIPHY refused");
    }
    let Some(shell) = find_shell(f.mac) else {
        return TestResult::Fail("extended shell not published");
    };
    if shell.sched_scan_support().is_some() {
        return TestResult::Fail("scheduled scan advertised before its limits");
    }
    let support = crate::SchedScanSupport {
        max_frequencies: 3,
        ..crate::SchedScanSupport::NET_DETECT
    };
    let support = crate::SchedScanSupport {
        max_match_sets: 8,
        ..support
    };
    let record = wire::encode_sched_scan_support(&support, true);
    if report(f.id, wire::OP_SCHED_SCAN_SUPPORT, &record) != 0
        || shell.sched_scan_support() != Some(support)
        || !shell.sched_scan_pass_all()
        || report(f.id, wire::OP_SCHED_SCAN_SUPPORT, &record) != -16
    {
        return TestResult::Fail("SCHED_SCAN_SUPPORT not kept exactly once");
    }
    let bss = scan_result(AP, b"narf", 2437, 6, &[]);
    if report(f.id, wire::OP_SCHED_SCAN_RESULT, &bss) != -22 {
        return TestResult::Fail("a result accepted without a running request");
    }
    let scan = crate::NetDetectConfig {
        probe_ssids: Vec::new(),
        frequencies_mhz: alloc::vec![2437],
        probe_ies: Vec::new(),
        matches: alloc::vec![crate::NetDetectMatch {
            ssid: b"narf".to_vec(),
            rssi_threshold_dbm: None,
        }],
        plans: alloc::vec![crate::NetDetectScanPlan {
            interval_secs: 30,
            iterations: None,
        }],
        delay_secs: 0,
        random_mac: None,
    };
    LAST_EVENT.store(0, Ordering::Release);
    if shell.start_sched_scan(scan.clone()).is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(wire::EVENT_SCHED_SCAN_START)
        || LAST_LEN.load(Ordering::Acquire)
            != wire::encode_sched_scan_request(&scan).map_or(0, |b| b.len())
    {
        return TestResult::Fail("SCHED_SCAN_START did not reach the module");
    }
    if shell.start_sched_scan(scan.clone()) != Err(115) {
        return TestResult::Fail("a second scheduled request accepted");
    }
    if report(f.id, wire::OP_SCHED_SCAN_RESULT, &bss) != 0
        || report(f.id, wire::OP_SCHED_SCAN_RESULTS, &[]) != 0
        || report(f.id, wire::OP_SCHED_SCAN_RESULTS, &[0]) != -22
    {
        return TestResult::Fail("scheduled results not published");
    }
    if report(f.id, wire::OP_SCHED_SCAN_STOPPED, &[]) != 0 || shell.stop_sched_scan() != Err(2) {
        return TestResult::Fail("a module-side end did not clear the request");
    }
    LAST_EVENT.store(0, Ordering::Release);
    if shell.start_sched_scan(scan.clone()).is_err()
        || shell.stop_sched_scan().is_err()
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(wire::EVENT_SCHED_SCAN_STOP)
        || report(f.id, wire::OP_SCHED_SCAN_RESULT, &bss) != -22
        || report(f.id, wire::OP_SCHED_SCAN_STOPPED, &[]) != 0
    {
        return TestResult::Fail("SCHED_SCAN_STOP did not end the request");
    }
    let Some(g) = scripted_fixture(3) else {
        return TestResult::Fail("second fixture install failed");
    };
    let Some(plain) = register(&g) else {
        return TestResult::Fail("plain REGISTER_WIPHY failed");
    };
    if plain.sched_scan_support().is_some()
        || report(g.id, wire::OP_SCHED_SCAN_SUPPORT, &record) != -95
        || plain.start_sched_scan(scan) != Err(crate::EOPNOTSUPP)
    {
        return TestResult::Fail("scheduled scan offered without ext::SCHED_SCAN");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_sched_scan_follows_ext_flags
);

/// AP advertisement: a station-only wiphy advertises no AP role, while an
/// AP wiphy advertises the AP mode bit, the authenticator, a generation
/// and the one interface combination; the AP control serial admits one
/// reservation at a time.
fn smoke_module_host_ap_advertised_and_one_combination() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(station) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let Some(station_shell) = register(&station) else {
        return TestResult::Fail("REGISTER_WIPHY failed");
    };
    if station_shell.supports_ap()
        || station_shell.supports_ap_authenticator()
        || station_shell.ap_control_generation().is_some()
        || !station_shell.interface_combinations().is_empty()
    {
        return TestResult::Fail("station-only REGISTER_WIPHY advertised AP");
    }
    let Some(f) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let Some(shell) = register_ap(&f) else {
        return TestResult::Fail("AP REGISTER_WIPHY failed");
    };
    let expected = InterfaceCombination {
        limits: alloc::vec![
            InterfaceTypeLimit {
                max: 2,
                iftypes: alloc::vec![2, 8],
            },
            InterfaceTypeLimit {
                max: 1,
                iftypes: alloc::vec![3, 9],
            },
            InterfaceTypeLimit {
                max: 1,
                iftypes: alloc::vec![10],
            },
        ],
        max_interfaces: 3,
        max_channels: 1,
        sta_ap_beacon_interval_match: false,
        beacon_interval_min_gcd: None,
        radar_detect_widths: None,
    };
    if !shell.get_wireless_info().modes.contains(WirelessModes::AP)
        || !shell.supports_ap()
        || !shell.supports_ap_authenticator()
        || shell.ap_control_generation().is_none()
        || shell.interface_combinations() != alloc::vec![expected]
    {
        return TestResult::Fail("AP wiphy did not advertise AP and one combination");
    }
    let first = match shell.reserve_ap_control() {
        Ok(Some(reservation)) => reservation,
        _ => return TestResult::Fail("AP control reservation refused"),
    };
    if shell.reserve_ap_control().is_ok() {
        return TestResult::Fail("second AP control reservation admitted");
    }
    drop(first);
    if shell.reserve_ap_control().is_err() {
        return TestResult::Fail("AP control reservation not released");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_ap_advertised_and_one_combination
);

/// `SET_IFTYPE` to AP (3) reaches the module as the event with the
/// documented payload and bumps the AP generation; P2P GO (9) and P2P
/// device (10) are refused by the host and never reach it.
fn smoke_module_host_ap_iftype_events() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    let Some(shell) = register_ap(&f) else {
        return TestResult::Fail("AP REGISTER_WIPHY failed");
    };
    let before = shell.ap_control_generation();
    CALLBACK_CALLS.store(0, Ordering::Release);
    if shell.set_iftype(9).is_ok()
        || shell.set_iftype(10).is_ok()
        || CALLBACK_CALLS.load(Ordering::Acquire) != 0
        || shell.set_iftype(3).is_err()
        || shell.current_iftype() != 3
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_SET_IFTYPE)
        || LAST_LEN.load(Ordering::Acquire) != 4
        || LAST_U32.load(Ordering::Acquire) != 3
    {
        return TestResult::Fail(
            "AP mode change did not reach the module as SET_IFTYPE, or a refused role did",
        );
    }
    if before == shell.ap_control_generation() {
        return TestResult::Fail("AP mode change did not bump the AP generation");
    }
    if shell.set_iftype(2).is_err()
        || shell.current_iftype() != 2
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(EVENT_SET_IFTYPE)
        || LAST_U32.load(Ordering::Acquire) != 2
    {
        return TestResult::Fail("return to station mode did not reach the module");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/module-host", smoke_module_host_ap_iftype_events);

/// AP event wiring: an `EVENT_AP_START` reaches the module through the
/// shell's allow-list and the scripted module completes it at once, but
/// the shell has no in-flight AP operation, so the completion is refused
/// as stale; a native AP event while no AP runs is refused too.
fn smoke_module_host_ap_result_and_event_refused() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let Some(f) = scripted_fixture(3) else {
        return TestResult::Fail("test fixture install failed");
    };
    if register_ap(&f).is_none() {
        return TestResult::Fail("AP REGISTER_WIPHY failed");
    };
    let config = crate::ApConfig {
        ssid: b"narf-ap".to_vec(),
        beacon_head: alloc::vec![],
        beacon_tail: alloc::vec![],
        probe_resp: None,
        beacon_interval: 100,
        dtim_period: 2,
        frequency_mhz: 2437,
        channel_width: 0,
        center_freq1_mhz: None,
        center_freq2_mhz: None,
        hidden_ssid: 0,
        privacy: false,
        mbssid: None,
        mbssid_elems: alloc::vec![],
        ema_rnr_elems: alloc::vec![],
        fils_discovery: None,
        unsol_bcast_probe_resp: None,
        ftm_responder: None,
        twt_responder: false,
        he_obss_pd: None,
        he_bss_color: None,
    };
    let Some(start) = wire::encode_ap_start(42, &config, &crate::ApStartSettings::default()) else {
        return TestResult::Fail("AP START not encodable");
    };
    CALLBACK_CALLS.store(0, Ordering::Release);
    if deliver_event(f.id, wire::EVENT_AP_START, &start) != 0
        || CALLBACK_CALLS.load(Ordering::Acquire) != 1
        || LAST_EVENT.load(Ordering::Acquire) != u64::from(wire::EVENT_AP_START)
    {
        return TestResult::Fail("AP START event did not reach the module");
    }
    let Some(result) = wire::encode_ap_result(999, wire::EVENT_AP_START, 0, false) else {
        return TestResult::Fail("AP RESULT not encodable");
    };
    if report(f.id, wire::OP_AP_RESULT, &result) != -22 {
        return TestResult::Fail("stale AP RESULT accepted");
    }
    let event = wire::ApEvent::Management {
        frequency_mhz: 2437,
        signal_dbm: None,
        frame: alloc::vec![
            0x40, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        ],
    };
    let Some(event_bytes) = wire::encode_ap_event(&event) else {
        return TestResult::Fail("AP event not encodable");
    };
    if report(f.id, wire::OP_AP_EVENT, &event_bytes) != -107 {
        return TestResult::Fail("AP event accepted while no AP runs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-host",
    smoke_module_host_ap_result_and_event_refused
);
