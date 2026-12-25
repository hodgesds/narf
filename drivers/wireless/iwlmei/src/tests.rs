// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! iwlmei smokes: the SAP layouts against Linux's struct sizes, and the
//! `main.c` / `net.c` state machine against a CSME stand-in that reads and
//! writes the shared area the way the firmware does.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::client::{MeiNetdev, MeiOps, Sap, SapTransport};
use crate::net::{self, RxHandlerResult};
use crate::sap::{self, msg, ConnInfo};
use crate::shmem::{self, Layout, SharedArea};

const AREA_ADDR: u64 = 0x1_2345_6000;

struct VecArea(IrqSafeSpinLock<Vec<u8>>);

impl SharedArea for VecArea {
    fn len(&self) -> usize {
        self.0.lock().len()
    }
    fn dma_addr(&self) -> u64 {
        AREA_ADDR
    }
    fn read_u32(&self, off: usize) -> Option<u32> {
        let m = self.0.lock();
        m.get(off..off + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn write_u32(&self, off: usize, v: u32) -> bool {
        let mut m = self.0.lock();
        match m.get_mut(off..off + 4) {
            Some(b) => {
                b.copy_from_slice(&v.to_le_bytes());
                true
            }
            None => false,
        }
    }
    fn read(&self, off: usize, out: &mut [u8]) -> bool {
        let m = self.0.lock();
        match m.get(off..off + out.len()) {
            Some(b) => {
                out.copy_from_slice(b);
                true
            }
            None => false,
        }
    }
    fn write(&self, off: usize, data: &[u8]) -> bool {
        let mut m = self.0.lock();
        match m.get_mut(off..off + data.len()) {
            Some(b) => {
                b.copy_from_slice(data);
                true
            }
            None => false,
        }
    }
}

struct Fake {
    area: VecArea,
    sent: IrqSafeSpinLock<Vec<Vec<u8>>>,
}

impl SapTransport for Fake {
    fn send(&self, m: &[u8]) -> Result<usize, i32> {
        self.sent.lock().push(m.to_vec());
        Ok(m.len())
    }
    fn area(&self) -> &dyn SharedArea {
        &self.area
    }
}

struct Ops {
    calls: IrqSafeSpinLock<Vec<(&'static str, bool, bool)>>,
    conn: IrqSafeSpinLock<Option<ConnInfo>>,
}

impl Ops {
    fn new() -> Self {
        Self {
            calls: IrqSafeSpinLock::new(Vec::new()),
            conn: IrqSafeSpinLock::new(None),
        }
    }
}

impl MeiOps for Ops {
    fn me_conn_status(&self, c: &ConnInfo) {
        *self.conn.lock() = Some(*c);
    }
    fn rfkill(&self, blocked: bool, taking: bool) {
        self.calls.lock().push(("rfkill", blocked, taking));
    }
    fn roaming_forbidden(&self, f: bool) {
        self.calls.lock().push(("roam", f, false));
    }
    fn sap_connected(&self) {
        self.calls.lock().push(("sap", false, false));
    }
    fn nic_stolen(&self) {
        self.calls.lock().push(("stolen", false, false));
    }
}

struct Netdev(IrqSafeSpinLock<Vec<Vec<u8>>>);

impl MeiNetdev for Netdev {
    fn xmit(&self, f: &[u8]) {
        self.0.lock().push(f.to_vec());
    }
}

struct Rig {
    sap: Arc<Sap>,
    fake: Arc<Fake>,
    layout: Layout,
}

fn rig(version: u8) -> Option<Rig> {
    let fake = Arc::new(Fake {
        area: VecArea(IrqSafeSpinLock::new(vec![0; sap::shared_mem_size(version)])),
        sent: IrqSafeSpinLock::new(Vec::new()),
    });
    let sap = Arc::new(Sap::new());
    sap.attach(fake.clone(), version).ok()?;
    Some(Rig {
        sap,
        fake,
        layout: Layout::new(version),
    })
}

impl Rig {
    /// CSME answers `SAP_ME_MSG_START`.
    fn start_ok(&self, version: u8) {
        let mut m = [0u8; sap::ME_MSG_START_OK_LEN];
        m[0..4].copy_from_slice(&sap::SAP_ME_MSG_START_OK.to_le_bytes());
        m[16] = version;
        self.sap.handle_me_msg(&m);
    }

    /// CSME queues SAP messages and signals CHECK_SHARED_AREA.
    fn csme_send(&self, msgs: &[Vec<u8>]) {
        for m in msgs {
            let _ = self.layout.m2h_notif.push(&self.fake.area, &[m]);
        }
        self.sap.handle_me_msg(&sap::me_msg_check_shared_area(9));
    }

    /// What the host queued for CSME, as (type, message).
    fn host_msgs(&self) -> Vec<(u16, Vec<u8>)> {
        match self.layout.h2m_notif.drain(&self.fake.area) {
            Ok(Some(b)) => shmem::split_messages(&b)
                .into_iter()
                .map(|m| (u16::from_le_bytes([m[0], m[1]]), m.to_vec()))
                .collect(),
            _ => Vec::new(),
        }
    }

    fn csa_count(&self) -> usize {
        self.fake
            .sent
            .lock()
            .iter()
            .filter(|m| sap::me_msg_type(m) == Some(sap::SAP_ME_MSG_CHECK_SHARED_AREA))
            .count()
    }

    fn amt(&self, on: bool) {
        self.csme_send(&[sap::sap_msg_dw(msg::AMT_STATE, u32::from(on))]);
    }
}

fn types(v: &[(u16, Vec<u8>)]) -> Vec<u16> {
    v.iter().map(|(t, _)| *t).collect()
}

/// The `__packed` sizes of sap.h / main.c and the shared-area layout.
fn smoke_iwlmei_sap_layouts_match_linux() -> TestResult {
    let sizes = [
        (sap::ME_MSG_START_LEN, 88),
        (sap::ME_MSG_START_OK_LEN, 20),
        (sap::CONNECTION_INFO_LEN, 56),
        (sap::CONN_STATUS_LEN, 72),
        (sap::HOST_LINK_UP_LEN, 76),
        (sap::HOST_LINK_DOWN_LEN, 16),
        (sap::NIC_INFO_LEN, 20),
        (sap::COUNTRY_CODE_LEN, 16),
        (sap::SAR_LIMITS_LEN, 28),
        (sap::NVM_LEN, 468),
        (sap::OOB_FILTERS_LEN, 156),
        (sap::CSME_FILTERS_LEN, 1904),
        (sap::CB_DATA_LEN, 48),
        (sap::CTRL_BLK_LEN, 64),
        (sap::shared_mem_size(sap::SAP_VERSION_3), 139_264),
        (sap::shared_mem_size(sap::SAP_VERSION_4), 172_032),
    ];
    if sizes.iter().any(|&(got, want)| got != want) {
        return TestResult::Fail("a SAP struct size differs from Linux");
    }
    let l = Layout::new(sap::SAP_VERSION_4);
    if (
        l.h2m_notif.head,
        l.h2m_data.head,
        l.m2h_notif.head,
        l.m2h_data.head,
    ) != (
        64,
        64 + 32_768,
        64 + 32_768 + 48_256,
        64 + 32_768 + 48_256 + 62_720,
    ) || sap::trailer_offset(sap::SAP_VERSION_4) != 167_936
        || (
            l.h2m_notif.ctrl,
            l.h2m_data.ctrl,
            l.m2h_notif.ctrl,
            l.m2h_data.ctrl,
        ) != (12, 24, 40, 52)
    {
        return TestResult::Fail("queue order / control block offsets");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mei",
    smoke_iwlmei_sap_layouts_match_linux
);

/// `iwl_mei_probe`: the area initialised, `SAP_ME_MSG_START` sent; the
/// link is up only on a `START_OK` of the exact size and version.
fn smoke_iwlmei_start_handshake() -> TestResult {
    let Some(r) = rig(sap::SAP_VERSION_4) else {
        return TestResult::Fail("attach");
    };
    let a = &r.fake.area;
    if a.read_u32(0) != Some(sap::SAP_CONTROL_BLOCK_ID)
        || a.read_u32(4) != Some(64)
        || a.read_u32(r.layout.h2m_notif.ctrl + 8) != Some(32_768)
        || a.read_u32(r.layout.m2h_data.ctrl + 8) != Some(24_128)
        || a.read_u32(167_936) != Some(sap::SAP_CONTROL_BLOCK_ID)
    {
        return TestResult::Fail("iwl_mei_init_shared_mem");
    }
    let start = r.fake.sent.lock().first().cloned().unwrap_or_default();
    if start != sap::me_msg_start(1, AREA_ADDR, 4)
        || start.len() != 88
        || sap::le32(&start, 8) != 88
        || start[20..24] != [0x00, 0x01, 0x00, 0x08]
        || start[24] != 4
    {
        return TestResult::Fail("SAP_ME_MSG_START encoding");
    }
    r.start_ok(sap::SAP_VERSION_3);
    let mut short = [0u8; sap::ME_MSG_START_OK_LEN + 1];
    short[0] = 2;
    short[16] = 4;
    r.sap.handle_me_msg(&short);
    if r.sap.is_connected() {
        return TestResult::Fail("wrong version or size connected");
    }
    r.start_ok(sap::SAP_VERSION_4);
    if !r.sap.is_connected() {
        return TestResult::Fail("START_OK did not connect");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/wireless/iwlwifi/mei", smoke_iwlmei_start_handshake);

/// The receive task of a removed bind may still hold a message when the next
/// bind is made on another CPU. That START_OK does not connect the new one.
fn smoke_iwlmei_old_bind_does_not_connect_the_next() -> TestResult {
    let Some(r) = rig(sap::SAP_VERSION_4) else {
        return TestResult::Fail("attach");
    };
    r.sap.detach(false);
    let Ok(next) = r.sap.attach(r.fake.clone(), sap::SAP_VERSION_4) else {
        return TestResult::Fail("second attach");
    };
    let mut ok = [0u8; sap::ME_MSG_START_OK_LEN];
    ok[0..4].copy_from_slice(&sap::SAP_ME_MSG_START_OK.to_le_bytes());
    ok[16] = sap::SAP_VERSION_4;
    r.sap.handle_me_msg_of(next - 1, &ok);
    if r.sap.is_connected() {
        return TestResult::Fail("a message of the removed bind connected the new one");
    }
    r.sap.handle_me_msg_of(next, &ok);
    if !r.sap.is_connected() {
        return TestResult::Fail("START_OK of the current bind did not connect");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mei",
    smoke_iwlmei_old_bind_does_not_connect_the_next
);

/// `AMT_STATE` on: `iwl_mei_set_init_conf`'s messages in order, one
/// CHECK_SHARED_AREA, the throttle, and `sap_connected`.
fn smoke_iwlmei_amt_state_sends_init_conf() -> TestResult {
    let Some(r) = rig(sap::SAP_VERSION_4) else {
        return TestResult::Fail("attach");
    };
    let ops = Arc::new(Ops::new());
    if r.sap.register(ops.clone()).is_err() || r.sap.register(ops.clone()).is_ok() {
        return TestResult::Fail("register / -EBUSY");
    }
    r.sap.set_country_code(0x5553);
    r.sap
        .set_nic_info(&[0x02, 1, 2, 3, 4, 5], &[0x02, 9, 9, 9, 9, 9]);
    r.sap.set_rfkill_state(false, true);
    r.start_ok(4);
    if !r.host_msgs().is_empty() {
        return TestResult::Fail("setters sent before AMT was enabled");
    }
    let csa_before = r.csa_count();
    r.amt(true);
    let got = r.host_msgs();
    if types(&got)
        != [
            msg::WIFIDR_UP,
            msg::WHO_OWNS_NIC,
            msg::COUNTRY_CODE,
            msg::NIC_INFO,
            msg::RADIO_STATE,
        ]
    {
        return TestResult::Fail("init conf order");
    }
    let seqs: Vec<u32> = got.iter().map(|(_, m)| sap::le32(m, 4)).collect();
    if seqs != [1, 2, 3, 4, 5]
        || got[2].1[8..10] != 0x5553u16.to_le_bytes()
        || got[4].1[8..12] != sap::SAP_HW_RFKILL_DEASSERTED.to_le_bytes()
    {
        return TestResult::Fail("sequence numbers / payloads");
    }
    if r.csa_count() != csa_before + 1 {
        return TestResult::Fail("one CHECK_SHARED_AREA for the batch");
    }
    if !ops.calls.lock().contains(&("sap", false, false)) {
        return TestResult::Fail("sap_connected not called");
    }
    // Throttled: a new message waits for csa_throttle_end_wk.
    r.sap.set_country_code(0x4445);
    if r.csa_count() != csa_before + 1 {
        return TestResult::Fail("CHECK_SHARED_AREA not throttled");
    }
    r.sap.run_deferred(u64::MAX);
    if r.csa_count() != csa_before + 2 || types(&r.host_msgs()) != [msg::COUNTRY_CODE] {
        return TestResult::Fail("throttle end did not send the pending message");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mei",
    smoke_iwlmei_amt_state_sends_init_conf
);

/// Ownership: the reply grants it (confirm + RF-kill cleared), a request
/// without a reply times out and is retried by `ownership_dwork`, and a
/// CSME takeover is confirmed only once iwlwifi's device is down.
fn smoke_iwlmei_ownership_flows() -> TestResult {
    let Some(r) = rig(sap::SAP_VERSION_4) else {
        return TestResult::Fail("attach");
    };
    let ops = Arc::new(Ops::new());
    let _ = r.sap.register(ops.clone());
    r.start_ok(4);
    r.amt(true);
    let _ = r.host_msgs();
    if narf_scheduler::block_on_spin(r.sap.get_ownership()) != Err(crate::errno::ETIMEDOUT) {
        return TestResult::Fail("unanswered request did not time out");
    }
    if types(&r.host_msgs()) != [msg::HOST_ASKS_FOR_NIC_OWNERSHIP] {
        return TestResult::Fail("HOST_ASKS_FOR_NIC_OWNERSHIP");
    }
    r.sap.run_deferred(u64::MAX);
    if types(&r.host_msgs()) != [msg::HOST_ASKS_FOR_NIC_OWNERSHIP] {
        return TestResult::Fail("ownership_dwork did not ask again");
    }
    r.csme_send(&[sap::sap_msg_dw(msg::CSME_REPLY_TO_HOST_OWNERSHIP_REQ, 1)]);
    if types(&r.host_msgs()) != [msg::HOST_OWNERSHIP_CONFIRMED]
        || !ops.calls.lock().contains(&("rfkill", false, false))
    {
        return TestResult::Fail("grant: confirm + rfkill(false)");
    }
    if narf_scheduler::block_on_spin(r.sap.get_ownership()).is_err() || !r.host_msgs().is_empty() {
        return TestResult::Fail("owner asked again");
    }
    r.sap.device_state(true);
    ops.calls.lock().clear();
    r.csme_send(&[sap::sap_msg(msg::CSME_TAKING_OWNERSHIP, sap::SAP_HDR_LEN)]);
    if !r.host_msgs().is_empty() || *ops.calls.lock() != [("rfkill", true, true)] {
        return TestResult::Fail("takeover with the device up");
    }
    r.sap.device_state(false);
    if types(&r.host_msgs()) != [msg::CSME_OWNERSHIP_CONFIRMED] {
        return TestResult::Fail("takeover not confirmed at device down");
    }
    r.csme_send(&[sap::sap_msg(msg::CSME_TAKING_OWNERSHIP, sap::SAP_HDR_LEN)]);
    if types(&r.host_msgs()) != [msg::CSME_OWNERSHIP_CONFIRMED] {
        return TestResult::Fail("takeover with the device down");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/wireless/iwlwifi/mei", smoke_iwlmei_ownership_flows);

fn conn_status(lp: u32) -> Vec<u8> {
    let mut m = sap::sap_msg(msg::CSME_CONN_STATUS, sap::CONN_STATUS_LEN);
    m[8..12].copy_from_slice(&lp.to_le_bytes());
    let ci = &mut m[16..];
    ci[0..4].copy_from_slice(&4u32.to_le_bytes());
    ci[4..8].copy_from_slice(b"corp");
    ci[36..40].copy_from_slice(&u32::from(sap::akm::RSNA_PSK).to_le_bytes());
    ci[40..44].copy_from_slice(&u32::from(sap::cipher::CCMP).to_le_bytes());
    ci[44] = 36;
    ci[45] = 1;
    ci[48..54].copy_from_slice(&[0, 0x11, 0x22, 0x33, 0x44, 0x55]);
    m
}

/// `CSME_CONN_STATUS`: the connection to iwlwifi, link protection as
/// RF-kill (not owner) or roaming (owner); `PING` → `PONG`; `NVM`.
fn smoke_iwlmei_conn_status_ping_nvm() -> TestResult {
    let Some(r) = rig(sap::SAP_VERSION_3) else {
        return TestResult::Fail("attach");
    };
    let ops = Arc::new(Ops::new());
    let _ = r.sap.register(ops.clone());
    r.start_ok(3);
    r.csme_send(&[conn_status(1)]);
    let c = *ops.conn.lock();
    match c {
        Some(c)
            if c.ssid() == b"corp"
                && c.channel == 36
                && c.band == 1
                && c.auth_mode == sap::akm::RSNA_PSK
                && c.pairwise_cipher == sap::cipher::CCMP
                && c.bssid == [0, 0x11, 0x22, 0x33, 0x44, 0x55]
                && c.lp_state == 1 => {}
        _ => return TestResult::Fail("connection info"),
    }
    if *ops.calls.lock() != [("rfkill", true, false)] {
        return TestResult::Fail("link protection not RF-kill for a non-owner");
    }
    r.csme_send(&[
        sap::sap_msg_dw(msg::NIC_OWNER, sap::SAP_NIC_OWNER_HOST),
        conn_status(0),
    ]);
    if ops.calls.lock().last() != Some(&("roam", false, false)) {
        return TestResult::Fail("owner gets roaming_forbidden");
    }
    let mut bad = conn_status(0);
    bad[16..20].copy_from_slice(&33u32.to_le_bytes());
    let n = ops.calls.lock().len();
    r.csme_send(&[bad, conn_status(0)[..60].to_vec()]);
    if ops.calls.lock().len() != n {
        return TestResult::Fail("oversized SSID / short message handled");
    }
    r.csme_send(&[sap::sap_msg(msg::PING, sap::SAP_HDR_LEN)]);
    if types(&r.host_msgs()) != [msg::PONG] {
        return TestResult::Fail("PING not answered");
    }
    let mut nvm = sap::sap_msg(msg::NVM, sap::NVM_LEN);
    nvm[8..14].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    nvm[14] = 2;
    nvm[20..24].copy_from_slice(&sap::MEI_NVM_CAPS_11AX_SUPPORT.to_le_bytes());
    nvm[28 + 4 * 109..32 + 4 * 109].copy_from_slice(&0x0f0fu32.to_le_bytes());
    r.csme_send(&[nvm]);
    match narf_scheduler::block_on_spin(r.sap.get_nvm()) {
        Some(n)
            if n.hw_addr == [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]
                && n.n_hw_addrs == 2
                && n.caps == sap::MEI_NVM_CAPS_11AX_SUPPORT
                && n.channels[109] == 0x0f0f => {}
        _ => return TestResult::Fail("NVM"),
    }
    if types(&r.host_msgs()) != [msg::GET_NVM] {
        return TestResult::Fail("GET_NVM not sent");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mei",
    smoke_iwlmei_conn_status_ping_nvm
);

fn csme_filters(set: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut m = sap::sap_msg(msg::CSME_FILTERS, sap::CSME_FILTERS_LEN);
    set(&mut m[sap::CSME_FILTERS_OOB_OFFSET..]);
    m
}

fn eth(dest: [u8; 6], ethertype: u16, l3: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&dest);
    f.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(l3);
    f
}

fn ipv4(proto: u8, dst: [u8; 4], l4: &[u8]) -> Vec<u8> {
    let mut h = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0, 10, 0, 0, 1];
    h.extend_from_slice(&dst);
    h.extend_from_slice(l4);
    h
}

/// `net.c`: ARP/ICMP/flex filters, the copy into the host-to-ME data
/// queue, and the DHCP TX copy's CB header.
fn smoke_iwlmei_rx_filters_and_dhcp_copy() -> TestResult {
    let ip = [192, 168, 1, 7];
    let f = csme_filters(|o| {
        // flex_filters[0]: UDP dst port 623 (RMCP), copy to the host too.
        o[2..4].copy_from_slice(&623u16.to_be_bytes());
        o[4] = net::SAP_FLEX_FILTER_ENABLED | net::SAP_FLEX_FILTER_UDP | net::SAP_FLEX_FILTER_COPY;
        // ipv4_filter: address, ARP request pass (consume), ICMP pass.
        let v4 = 84 + 4 + 16 + 35 + 1;
        o[v4..v4 + 4].copy_from_slice(&ip);
        let flags = net::SAP_IPV4_FILTER_ARP_REQ_PASS | net::SAP_IPV4_FILTER_ICMP_PASS;
        o[v4 + 4..v4 + 8].copy_from_slice(&flags.to_le_bytes());
    });
    let filters = net::OobFilters(
        f[sap::CSME_FILTERS_OOB_OFFSET..sap::CSME_FILTERS_LEN]
            .try_into()
            .unwrap_or([0; sap::OOB_FILTERS_LEN]),
    );
    let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
    arp.extend_from_slice(&[0x02, 0, 0, 0, 0, 1, 192, 168, 1, 1, 0, 0, 0, 0, 0, 0]);
    arp.extend_from_slice(&ip);
    let bcast = [0xff; 6];
    let me = [0x02, 1, 2, 3, 4, 5];
    let cases: [(Vec<u8>, RxHandlerResult, bool); 6] = [
        (eth(bcast, 0x0806, &arp), RxHandlerResult::Consumed, true),
        (
            eth(me, 0x0800, &ipv4(17, ip, &[0, 99, 0x02, 0x6f, 0, 8, 0, 0])),
            RxHandlerResult::Pass,
            true,
        ),
        (
            eth(me, 0x0800, &ipv4(17, ip, &[0, 99, 0, 53, 0, 8, 0, 0])),
            RxHandlerResult::Pass,
            false,
        ),
        (
            eth(me, 0x0800, &ipv4(1, ip, &[8, 0, 0, 0, 0, 0, 0, 0])),
            RxHandlerResult::Pass,
            false,
        ),
        (
            eth(me, 0x0800, &ipv4(1, ip, &[0, 0, 0, 0, 0, 0, 0, 0])),
            RxHandlerResult::Consumed,
            true,
        ),
        (
            eth([0x01, 0, 0x5e, 0, 0, 1], 0x0800, &ipv4(1, ip, &[0; 8])),
            RxHandlerResult::Pass,
            false,
        ),
    ];
    for (frame, res, pass) in &cases {
        if net::rx_pass_to_csme(frame, &filters) != (*res, *pass) {
            return TestResult::Fail("iwl_mei_rx_pass_to_csme verdict");
        }
    }
    let Some(r) = rig(sap::SAP_VERSION_4) else {
        return TestResult::Fail("attach");
    };
    let netdev = Arc::new(Netdev(IrqSafeSpinLock::new(Vec::new())));
    r.sap.set_netdev(Some(netdev.clone()));
    r.start_ok(4);
    if r.sap.rx_filter(&cases[0].0) != RxHandlerResult::Pass {
        return TestResult::Fail("filtering before AMT was enabled");
    }
    r.amt(true);
    r.csme_send(&[f]);
    let _ = r.host_msgs();
    if r.sap.rx_filter(&cases[0].0) != RxHandlerResult::Consumed {
        return TestResult::Fail("consumed ARP");
    }
    let data = r
        .layout
        .h2m_data
        .drain(&r.fake.area)
        .ok()
        .flatten()
        .unwrap_or_default();
    if data.len() != 8 + cases[0].0.len()
        || u16::from_le_bytes([data[0], data[1]]) != msg::DATA_PACKET
        || usize::from(u16::from_le_bytes([data[2], data[3]])) != cases[0].0.len()
        || data[8..] != cases[0].0[..]
    {
        return TestResult::Fail("SAP_MSG_DATA_PACKET on the data queue");
    }
    let mut dhcp = ipv4(17, [255; 4], &[0, 68, 0, 67, 0, 8, 0, 0]);
    dhcp.extend_from_slice(&[1, 2, 3]);
    let frame = eth(bcast, 0x0800, &dhcp);
    r.sap.tx_copy_to_csme(&eth(
        bcast,
        0x0800,
        &ipv4(17, [255; 4], &[0, 67, 0, 68, 0, 8, 0, 0]),
    ));
    r.sap.tx_copy_to_csme(&frame);
    let data = r
        .layout
        .h2m_data
        .drain(&r.fake.area)
        .ok()
        .flatten()
        .unwrap_or_default();
    if data.len() != sap::CB_DATA_LEN + frame.len()
        || u16::from_le_bytes([data[0], data[1]]) != msg::CB_DATA_PACKET
        || usize::from(u16::from_le_bytes([data[2], data[3]])) != 40 + frame.len()
        || sap::le32(&data, 36) != 1 << 30
        || sap::le32(&data, 44) as usize != frame.len()
        || data[sap::CB_DATA_LEN..] != frame[..]
    {
        return TestResult::Fail("DHCP CB data copy");
    }
    // CSME's own frames go out through the netdev.
    let mut out = sap::sap_msg(msg::DATA_PACKET, sap::SAP_HDR_LEN + 20);
    out[8..28].copy_from_slice(&[7; 20]);
    let mut short = sap::sap_msg(msg::DATA_PACKET, sap::SAP_HDR_LEN + 10);
    short[8..].copy_from_slice(&[1; 10]);
    let _ = r.layout.m2h_data.push(&r.fake.area, &[&short, &out]);
    r.sap.handle_me_msg(&sap::me_msg_check_shared_area(10));
    if *netdev.0.lock() != [vec![7u8; 20]] {
        return TestResult::Fail("CSME frames not transmitted");
    }
    r.sap.set_netdev(None);
    if r.sap.rx_filter(&cases[0].0) != RxHandlerResult::Pass {
        return TestResult::Fail("filter active without a netdev");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mei",
    smoke_iwlmei_rx_filters_and_dhcp_copy
);

/// `iwl_mei_write_cyclic_buf` wraps and refuses a full queue; a pointer
/// past the queue refuses reads and writes.
fn smoke_iwlmei_cyclic_queue_bounds() -> TestResult {
    let area = VecArea(IrqSafeSpinLock::new(vec![0; sap::shared_mem_size(3)]));
    let l = Layout::new(3);
    if !l.init(&area) {
        return TestResult::Fail("init");
    }
    let q = l.h2m_notif;
    let size = q.size;
    let _ = area.write_u32(q.ctrl, size - 4);
    let _ = area.write_u32(q.ctrl + 4, size - 4);
    if q.push(&area, &[&[1, 2, 3, 4, 5, 6, 7, 8]]).is_err() || area.read_u32(q.ctrl) != Some(4) {
        return TestResult::Fail("wrap-around write");
    }
    let mut head = [0u8; 4];
    let _ = area.read(q.head, &mut head);
    if head != [5, 6, 7, 8] {
        return TestResult::Fail("wrapped bytes");
    }
    match q.drain(&area) {
        Ok(Some(b)) if b == [1, 2, 3, 4, 5, 6, 7, 8] => {}
        _ => return TestResult::Fail("wrap-around read"),
    }
    let big = vec![0u8; size as usize + 1];
    if q.push(&area, &[&big]) != Err(shmem::QueueError::NoRoom) {
        return TestResult::Fail("oversized message");
    }
    let _ = area.write_u32(q.ctrl, size + 1);
    if q.push(&area, &[&[0; 4]]) != Err(shmem::QueueError::BadPointers)
        || q.drain(&area) != Err(shmem::QueueError::BadPointers)
    {
        return TestResult::Fail("pointer past the queue accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mei",
    smoke_iwlmei_cyclic_queue_bounds
);

/// `iwl_mei_remove`: HOST_GOES_DOWN unthrottled, disconnected, RF-kill
/// cleared; afterwards every call only caches.
fn smoke_iwlmei_detach() -> TestResult {
    let Some(r) = rig(sap::SAP_VERSION_4) else {
        return TestResult::Fail("attach");
    };
    let ops = Arc::new(Ops::new());
    let _ = r.sap.register(ops.clone());
    r.start_ok(4);
    r.amt(true);
    let _ = r.host_msgs();
    let csa = r.csa_count();
    r.sap.device_state(false);
    r.sap.detach(true);
    if r.sap.is_connected() || r.csa_count() != csa + 1 {
        return TestResult::Fail("HOST_GOES_DOWN not signalled");
    }
    if ops.calls.lock().last() != Some(&("rfkill", false, false))
        || ops.calls.lock().iter().any(|c| c.0 == "stolen")
    {
        return TestResult::Fail("rfkill cleared without nic_stolen");
    }
    if types(&r.host_msgs()) != [msg::HOST_GOES_DOWN] {
        return TestResult::Fail("HOST_GOES_DOWN message");
    }
    if narf_scheduler::block_on_spin(r.sap.get_ownership()).is_err() {
        return TestResult::Fail("ownership without a bind");
    }
    r.sap.set_country_code(1);
    if !r.host_msgs().is_empty() {
        return TestResult::Fail("sent after detach");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/wireless/iwlwifi/mei", smoke_iwlmei_detach);
