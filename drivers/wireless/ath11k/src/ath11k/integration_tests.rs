// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath11k/. See LICENSES.md.
// Modified 2026-12-05: queued fixture frames explicitly omit host ownership;
// Linux drivers/net/wireless/ath/ath11k/dp_tx.c per-skb completion, reference
// b90c984d615e8ce2af96f5b1411a962d83fed2ad; NARF txq::Queued integration,
// https://github.com/hodgesds/narf at 8e16087caf54b97590fd0bb1ed7710d6ce8f2b80.

//! End-to-end ath11k tests: FW_READY → QMI firmware start → CE / HTC /
//! WMI → DP rings + HTT → mac layer → `wlan%d`, then scan, a WPA2-PSK
//! connect with EAPOL over the real DP rings, data TX / RX through the
//! netdev, disconnect and link loss — the whole post-FW_READY driver on
//! one fake device.
//!
//! The device ([`Dev`]) composes the existing models, each of which only
//! knows what the host programmed:
//!
//! - `core_tests::Fw` — the HTC / WMI bring-up target behind
//!   `ce_tests::FakeChip` (frames through the real CE rings);
//! - `mac_tests::World` — firmware WMI answers + an access point with a
//!   real WPA2 authenticator, fed the decoded WMI commands
//!   (MGMT_TX_SEND carries its frame inline);
//! - a DP ring model like `dp_tests`': UMAC rings from the programmed
//!   registers (TCL1, WBM2SW0, REO2SW1, REO command / status), LMAC rings
//!   from the HTT SRING_SETUP messages, descriptors and buffers moved by
//!   physical address; HTT PEER_MAP / UNMAP on PEER_CREATE / DELETE.
//!
//! Expected bytes are literals derived by hand from Linux
//! (`net/mac80211/tx.c::ieee80211_build_hdr`, `ath11k/dp_tx.c`,
//! `hal_tx.c`), not re-encoded with the code under test.

extern crate alloc;

use alloc::collections::VecDeque;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::future::Future;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::Interface;
use narf_wifi_fixtures::DhcpServer;
use narf_wireless::{AssociateRequest, ScanRequest, SecurityConfig, WirelessNetIface};

use super::ce::{self, Ce, CeIrq, CeMsi};
use super::ce_tests::{phys_rd32, phys_read, phys_wr32, phys_write, FakeChip};
use super::core::{Ath11kCore, CeHif, CoreHooks, CoreState, FwNotice, QmiFw};
use super::core_tests::{Fw, Script, CTRL_DL, FW_MAC, HTT_EID, WMI_DL, WMI_EID};
use super::dp_ring::{self, buf_addr_get, DpHwParams, DpRingSizes};
use super::dp_tests::{
    good_rxd, qca_rx_desc_bytes, reo_dest, rx_desc_bytes, wbm_htt, wbm_tqm_rate, FIRST, LAST, SMALL,
};
use super::hal::TransportError;
use super::htc::{self, HtcHdr};
use super::htt;
use super::hw::{HwRev, MSI_CONFIG_ONE, MSI_CONFIG_QCA6390, MSI_CONFIG_QCN9074, RING_MASK_QCA6390};
use super::iface::{Ath11kNetdev, Sinks};
use super::mac::{Mac, MacConfig};
use super::mac_tests::{beacon, beacon_sec, FwCfg, World, BSSID, OWN, PMK, SSID};
use super::mhi_host::MhiNotify;
use super::power::ChipIo;
use super::runtime::{self, DpHooks, DpIrq, Port, Rt, Shared};
use super::tx_hdr::{self, SeqState, StaTx};
use super::wlfw::WlfwError;
use super::wmi::{self, WmiCmd};

type R = Result<(), &'static str>;

macro_rules! ensure {
    ($c:expr, $m:expr) => {
        if !$c {
            return Err($m);
        }
    };
}

// Construct the future in a separate, short-lived stack frame as well as
// pinning it on the heap. Passing an already-built future by value leaves
// its full return-place storage in the caller across subsequent nested
// driver polls; the ARM64 boot stack is only64KiB.
macro_rules! run {
    ($future:expr) => {
        crate::ath11k::integration_tests::run_future(|| $future)
    };
}

#[inline(never)]
fn heap_future<'a, F: Future + 'a>(
    build: impl FnOnce() -> F,
) -> core::pin::Pin<alloc::boxed::Box<super::future_heap::HeapFuture<'a, F::Output, F>>> {
    // Retain the explicit poll boundary as well as heap storage. Otherwise
    // LTO inlines the large native async poll into the fixture driver.
    alloc::boxed::Box::pin(super::future_heap::build(build))
}

#[path = "admin_target_tests.rs"]
mod admin_target;
#[path = "power_stats_tests.rs"]
mod power_stats_tests;
#[path = "recovery_channel_tests.rs"]
mod recovery_channel_tests;
#[path = "runtime_wait_tests.rs"]
mod runtime_wait_tests;
#[path = "integration_tx_owner_tests.rs"]
mod tx_owner_tests;

fn check(f: impl FnOnce() -> R) -> TestResult {
    match f() {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}

/// Drive a future whose waits are all immediately ready (the device
/// model runs inside every wait).
#[inline(never)]
fn run_future<F: Future>(build: impl FnOnce() -> F) -> F::Output {
    let mut f = heap_future(build);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..2_000_000 {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("integration test future did not complete");
}

/// Run `f` with the Wi-Fi diag latch cleared; return what it latched
/// (step, detail, stage) and restore the previous diag state.
fn latched<T>(f: impl FnOnce() -> T) -> (T, u32, u32, narf_memory::diag::WifiStage) {
    use narf_memory::diag;
    let s = diag::snapshot();
    diag::__reset_for_test();
    let v = f();
    let got = diag::snapshot();
    diag::__reset_for_test();
    diag::set_phase(s.phase);
    diag::set_heap_kb(s.heap_used_kb, s.heap_total_kb);
    if s.first_pf_seen {
        diag::note_pf(s.first_pf_cr2, s.first_pf_rip);
    }
    if s.panic_latched {
        diag::latch_panic(s.panic_marker);
    }
    diag::set_wifi_stage(s.wifi_stage);
    diag::latch_wifi_error(s.wifi_err, s.wifi_detail);
    (v, got.wifi_err, got.wifi_detail, got.wifi_stage)
}

fn le(ws: &[u32]) -> Vec<u8> {
    ws.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn tlv(tag: u16, value: &[u8]) -> Vec<u8> {
    let mut v = le(&[((tag as u32) << 16) | value.len() as u32]);
    v.extend_from_slice(value);
    v
}

fn wmi_event(id: u32, tlvs: &[Vec<u8>]) -> Vec<u8> {
    let mut v = le(&[id]);
    for t in tlvs {
        v.extend_from_slice(t);
    }
    v
}

fn rd32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

// ── clock, chip, QMI ──────────────────────────────────────────────

static NOW: AtomicU64 = AtomicU64::new(0);

fn clock() -> u64 {
    NOW.load(Ordering::Relaxed)
}

fn noop() {}

static ENTROPY_FAIL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
struct EntropyFailure;
impl EntropyFailure {
    fn enable() -> Self {
        ENTROPY_FAIL.store(true, Ordering::Release);
        Self
    }
}
impl Drop for EntropyFailure {
    fn drop(&mut self) {
        ENTROPY_FAIL.store(false, Ordering::Release);
    }
}
fn test_rng(out: &mut [u8]) -> Result<(), i32> {
    if ENTROPY_FAIL.load(Ordering::Acquire) {
        out.fill(0xa5);
        return Err(super::mac::errno::EIO);
    }
    out.fill(0x22);
    Ok(())
}

/// The fake chip, shareable between the HIF and the device model.
struct Chip(FakeChip);
// SAFETY: kernel tests run one at a time inside a single task; the chip
// model (RefCell / Cell inside FakeChip) is only ever touched from the
// test's own future on that task, never concurrently.
unsafe impl Send for Chip {}
// SAFETY: as above — no two CPUs or tasks access it at once.
unsafe impl Sync for Chip {}

#[derive(Clone)]
struct Io(Arc<Chip>);

impl ChipIo for Io {
    fn read32(&self, offset: u32) -> u32 {
        self.0 .0.read32(offset)
    }
    fn write32(&self, offset: u32, value: u32) {
        self.0 .0.write32(offset, value)
    }
    fn delay_ms(&self, _ms: u32) {}
    fn restore_window(&self) {}
}

/// QMI half of firmware start / stop (counts only), and the transport
/// notices the runtime polls for.
#[derive(Default)]
struct TestQmi {
    starts: u32,
    stops: u32,
    services: u32,
    fail: Option<WlfwError>,
    /// Reported by the next `service` (a crash / restart).
    notice: Option<FwNotice>,
    /// `irq_pending` answers.
    irq: bool,
    /// `recover(power_cycle)` calls.
    recovers: Vec<bool>,
    /// What `recover` returns.
    recover_fail: Option<WlfwError>,
    /// The device model a power cycle resets.
    dev: Option<Arc<Dev>>,
}

impl QmiFw for TestQmi {
    async fn firmware_start(&mut self, _mode: u32, _shadow: &[u32]) -> Result<(), WlfwError> {
        self.starts += 1;
        match self.fail {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    async fn firmware_stop(&mut self) {
        self.stops += 1;
    }
    fn service(&mut self) -> Option<FwNotice> {
        self.services += 1;
        self.irq = false;
        self.notice.take()
    }
    fn irq_pending(&self) -> bool {
        self.irq
    }
    async fn recover(&mut self, power_cycle: bool) -> Result<(), WlfwError> {
        self.recovers.push(power_cycle);
        if let Some(e) = self.recover_fail {
            return Err(e);
        }
        if power_cycle {
            if let Some(d) = &self.dev {
                d.power_cycle();
            }
        }
        Ok(())
    }
}

// ── the device's DP ring view ─────────────────────────────────────

#[derive(Copy, Clone, Debug)]
enum Host {
    Reg(u32),
    Mem(u64),
}

/// One ring as the hardware sees it (`idx` in words: TP of a SRC ring,
/// HP of a DST ring).
#[derive(Copy, Clone, Debug)]
struct DevRing {
    base: u64,
    size: u32,
    esz: u32,
    hw_ptr: u64,
    host: Host,
    idx: u32,
}

impl DevRing {
    fn host(&self, chip: &FakeChip) -> u32 {
        match self.host {
            Host::Reg(o) => chip.reg(o),
            Host::Mem(pa) => phys_rd32(pa),
        }
    }
    fn publish(&self) {
        if self.hw_ptr != 0 {
            phys_wr32(self.hw_ptr, self.idx);
        }
    }
    fn produce(&mut self, chip: &FakeChip, w: &[u32]) -> bool {
        if (self.idx + self.esz) % self.size == self.host(chip) {
            return false;
        }
        for (i, &v) in w.iter().enumerate() {
            phys_wr32(self.base + (self.idx as u64 + i as u64) * 4, v);
        }
        self.idx = (self.idx + self.esz) % self.size;
        self.publish();
        true
    }
    fn consume(&mut self, chip: &FakeChip) -> Option<Vec<u32>> {
        if self.idx == self.host(chip) {
            return None;
        }
        let w = (0..self.esz)
            .map(|i| phys_rd32(self.base + (self.idx as u64 + i as u64) * 4))
            .collect();
        self.idx = (self.idx + self.esz) % self.size;
        self.publish();
        Some(w)
    }
}

fn reg64(chip: &FakeChip, lo: u32) -> u64 {
    chip.reg(lo) as u64 | ((chip.reg(lo + 4) as u64 & 0xff) << 32)
}

/// A UMAC ring from its R0 registers once the host set it up. DST
/// rings publish their HP at R0 + 0x14, SRC rings their TP at R0 + 0x1c;
/// `host_reg` is the host's pointer register (written through its shadow
/// register, which the chip mirrors).
fn umac(chip: &FakeChip, r0: u32, host_reg: u32, dst: bool) -> Option<DevRing> {
    let base = reg64(chip, r0);
    let size = (chip.reg(r0 + 4) >> 8) & 0xf_ffff;
    if base == 0 || size == 0 {
        return None;
    }
    let p = if dst { r0 + 0x14 } else { r0 + 0x1c };
    Some(DevRing {
        base,
        size,
        esz: chip.reg(r0 + 8) & 0xff,
        hw_ptr: chip.reg(p) as u64 | ((chip.reg(p + 4) as u64) << 32),
        host: Host::Reg(host_reg),
        idx: 0,
    })
}

/// An LMAC ring from its HTT SRING_SETUP message.
fn lmac(m: &[u8]) -> DevRing {
    let info0 = rd32(m, 0);
    let info1 = rd32(m, 12);
    let hp = rd32(m, 16) as u64 | ((rd32(m, 20) as u64) << 32);
    let tp = rd32(m, 24) as u64 | ((rd32(m, 28) as u64) << 32);
    let hw_to_sw = (info0 >> 24) == 0;
    DevRing {
        base: rd32(m, 4) as u64 | ((rd32(m, 8) as u64) << 32),
        size: info1 & 0xffff,
        esz: (info1 >> 16) & 0xff,
        hw_ptr: if hw_to_sw { hp } else { tp },
        host: Host::Mem(if hw_to_sw { tp } else { hp }),
        idx: 0,
    }
}

// WCN6855 UMAC ring R0 / pointer registers (HAL_SEQ_WCSS_UMAC_*_REG +
// `wcn6855_regs`; every pointer register is in the QMI shadow list).
const TCL1_R0: u32 = 0x00a4_4690;
const TCL1_HP: u32 = 0x00a4_6000;
const WBM2SW0_R0: u32 = 0x00a3_4920;
const WBM2SW0_TP: u32 = 0x00a3_70c4;
const REO2SW1_R0: u32 = 0x00a3_8244;
const REO2SW1_TP: u32 = 0x00a3_b034;
const REO_CMD_R0: u32 = 0x00a3_8194;
const REO_CMD_HP: u32 = 0x00a3_b020;
const REO_STATUS_R0: u32 = 0x00a3_855c;
const REO_STATUS_TP: u32 = 0x00a3_b07c;

/// The AP's data-path peer id (HTT PEER_MAP).
const AP_PEER_ID: u16 = 3;

// ── the device ────────────────────────────────────────────────────

#[derive(Default)]
struct Rings {
    tcl: Option<DevRing>,
    wbm: Option<DevRing>,
    reo: Option<DevRing>,
    reo_cmd: Option<DevRing>,
    reo_status: Option<DevRing>,
    lmac: Vec<DevRing>,
}

/// One frame the host queued on the TCL ring.
#[derive(Clone, Debug)]
struct TclTx {
    desc: Vec<u32>,
    frame: Vec<u8>,
}

/// A WBM2SW0 release: TQM (reason, peer id; ack rssi 40) or firmware
/// (`HAL_WBM_REL_HTT_TX_COMP_STATUS_*`, ack rssi, peer id if valid).
#[derive(Copy, Clone, Debug)]
enum TxRel {
    Tqm {
        reason: u32,
        peer: u32,
        tries: u32,
    },
    Htt {
        status: u32,
        rssi: u32,
        peer: Option<u32>,
    },
}

impl Default for TxRel {
    fn default() -> Self {
        TxRel::Tqm {
            reason: 0,
            peer: AP_PEER_ID as u32,
            tries: 1,
        }
    }
}

struct DevState {
    fw: Fw,
    world: World,
    credit_size: u32,
    rings: Rings,
    /// HTT messages host → target (HTC payload).
    htt_h2t: Vec<Vec<u8>>,
    /// WMI commands after the core bring-up, in order.
    wmi: Vec<WmiCmd>,
    tcl_tx: Vec<TclTx>,
    /// Ethernet frames the AP side sends to the station.
    rx_queue: VecDeque<Vec<u8>>,
    /// Optional shared fake-AP DHCP server for the composition fixture.
    dhcp: Option<DhcpServer>,
    /// Ethernet data observed at the AP, with its native TX protection bit.
    ap_data: Vec<(Vec<u8>, bool)>,
    /// Frames the AP sends once the station transmits an Authentication
    /// frame (the BSS peer exists; the station is not yet associated).
    rx_on_auth: Vec<Vec<u8>>,
    rx_delivered: u32,
    reo_cmds: u32,
    dp_pending: u32,
    /// Withhold every DP interrupt (the poll fallback must find the work).
    mute_dp_irq: bool,
    /// `rx_attention.info1` of every RX descriptor (checksum-fail bits).
    rx_attn1: u32,
    /// `rx_msdu_start.info3` of every modelled AP MSDU.
    rx_rate_info: u32,
    /// `rx_attention.info2` decrypt status of every modelled AP MSDU
    /// (`enum rx_desc_decrypt_status_code`; 0 = OK, the default).
    rx_decrypt_status: u32,
    /// The AP sends its MSDUs Protected: `hdr_status` holds the received
    /// header with Protected set and a CCMP header (Key ID 0).
    rx_protected: bool,
    /// How the device releases transmitted MSDUs on WBM2SW0.
    tx_rel: TxRel,
    /// WBM `hal_tx_rate_stats.info0` written for each TQM completion.
    tx_rate_stats: u32,
    peers: Vec<(u32, [u8; 6], u16)>,
    /// Power cycles since the rig was built.
    boots: u32,
    /// WOW_ENABLE commands endpoint zero answers with NACK_SUSPEND before
    /// it sends SEND_SUSPEND_COMPLETE.
    wow_nacks: u32,
}

struct Dev {
    revision: HwRev,
    chip: Arc<Chip>,
    st: RefCell<DevState>,
    pause_wait: core::sync::atomic::AtomicBool,
}
// SAFETY: as `Chip` — single-task kernel test, no concurrent access.
unsafe impl Send for Dev {}
// SAFETY: as above.
unsafe impl Sync for Dev {}

impl Dev {
    fn new(chip: Arc<Chip>, script: Script, cfg: FwCfg, revision: HwRev) -> Arc<Dev> {
        let credit_size = script.credit_size as u32;
        Arc::new(Dev {
            pause_wait: core::sync::atomic::AtomicBool::new(false),
            revision,
            chip,
            st: RefCell::new(DevState {
                fw: Fw::new(script),
                world: World {
                    cfg: Some(cfg),
                    next_desc: 1,
                    ..Default::default()
                },
                credit_size,
                rings: Rings::default(),
                htt_h2t: Vec::new(),
                wmi: Vec::new(),
                tcl_tx: Vec::new(),
                rx_queue: VecDeque::new(),
                dhcp: None,
                ap_data: Vec::new(),
                rx_on_auth: Vec::new(),
                rx_delivered: 0,
                reo_cmds: 0,
                dp_pending: 0,
                mute_dp_irq: false,
                rx_attn1: 0,
                rx_rate_info: 2 << 8 | 1 << 24,
                rx_decrypt_status: 0,
                rx_protected: false,
                tx_rel: TxRel::default(),
                tx_rate_stats: 0x1234_5671,
                peers: Vec::new(),
                boots: 0,
                wow_nacks: 0,
            }),
        })
    }

    fn chip(&self) -> &FakeChip {
        &self.chip.0
    }

    /// A host → target frame (after `Fw` saw it): the WMI commands the
    /// mac layer sends, HTT ring setup.
    fn on_frame(&self, st: &mut DevState, f: &[u8]) {
        let Some(h) = HtcHdr::parse(f) else { return };
        let len = h.payload_len as usize;
        let p = &f[8..8 + len.min(f.len() - 8)];
        if h.eid == WMI_EID && p.len() >= 4 {
            let cmd_id = rd32(p, 0) & 0x00ff_ffff;
            if cmd_id == wmi::WMI_INIT_CMDID || cmd_id == wmi::WMI_PDEV_SET_HW_MODE_CMDID {
                return; // Fw answered (and credited) it.
            }
            // The credit back, as a trailer-only frame.
            let credits = (f.len() as u32).div_ceil(st.credit_size) as u8;
            let tr = htc::credit_report_trailer(&[(WMI_EID, credits)]);
            st.fw
                .out
                .push_back((WMI_DL, htc::target_frame(WMI_EID, &[], &tr)));
            let cmd = WmiCmd {
                cmd_id,
                buf: p[4..].to_vec(),
            };
            let b = &cmd.buf;
            match cmd_id {
                wmi::WMI_MGMT_TX_SEND_CMDID => {
                    // The firmware DMAs the whole frame (`paddr`, `frame_len`);
                    // the command carries only the first
                    // WMI_MGMT_SEND_DOWNLD_LEN octets.
                    let desc = rd32(b, 8);
                    let pa = rd32(b, 16) as u64 | (rd32(b, 20) as u64) << 32;
                    let mut frame = vec![0u8; rd32(b, 24) as usize];
                    phys_read(pa, &mut frame);
                    if frame.first() == Some(&(super::mac_frame::stype::AUTH as u8)) {
                        let queued = core::mem::take(&mut st.rx_on_auth);
                        st.rx_queue.extend(queued);
                    }
                    st.world.on_mgmt_desc(&frame, desc);
                }
                wmi::WMI_PEER_CREATE_CMDID => {
                    let vdev = rd32(b, 4);
                    let mac: [u8; 6] = b[8..14].try_into().unwrap();
                    if st.world.cfg().peer_map {
                        let m = le(&[
                            0x03 | (vdev & 0xff) << 8 | (u32::from(AP_PEER_ID) + vdev * 16) << 16,
                            u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]),
                            u16::from_le_bytes([mac[4], mac[5]]) as u32,
                        ]);
                        st.fw
                            .out
                            .push_back((CTRL_DL, htc::target_frame(HTT_EID, &m, &[])));
                        st.peers.push((vdev, mac, AP_PEER_ID + vdev as u16 * 16));
                    }
                }
                wmi::WMI_WOW_ENABLE_CMDID => {
                    // Endpoint zero's answer (`ath11k_htc_suspend_complete`):
                    // HTC_MSG_NACK_SUSPEND or HTC_MSG_SEND_SUSPEND_COMPLETE.
                    let id = if st.wow_nacks > 0 {
                        st.wow_nacks -= 1;
                        htc::msg_id::NACK_SUSPEND
                    } else {
                        htc::msg_id::SEND_SUSPEND_COMPLETE
                    };
                    st.fw.out.push_back((
                        CTRL_DL,
                        htc::target_frame(0, &(id as u32).to_le_bytes(), &[]),
                    ));
                }
                wmi::WMI_PEER_DELETE_CMDID => {
                    let vdev = rd32(b, 4);
                    let mac: [u8; 6] = b[8..14].try_into().unwrap();
                    if let Some(i) = st.peers.iter().position(|p| p.0 == vdev && p.1 == mac) {
                        let (_, _, id) = st.peers.remove(i);
                        let m = le(&[0x04 | (id as u32) << 16, 0, 0]);
                        st.fw
                            .out
                            .push_back((CTRL_DL, htc::target_frame(HTT_EID, &m, &[])));
                    }
                }
                _ => {}
            }
            st.world.on_cmd(&cmd);
            st.wmi.push(cmd);
        } else if h.eid == HTT_EID && !p.is_empty() {
            st.htt_h2t.push(p.to_vec());
            if p[0] == htt::h2t::SRING_SETUP as u8 {
                st.rings.lmac.push(lmac(p));
            }
        }
    }

    /// The UMAC rings appear as the host programs them.
    fn learn_rings(&self, st: &mut DevState) {
        let c = self.chip();
        let r = &mut st.rings;
        // (tcl_r0, tcl_host, wbm_r0, wbm_host, reo_r0, reo_host,
        //  cmd_r0, cmd_host, status_r0, status_host). SRC rings use
        //  their HP register as the host pointer; DST rings use their
        //  dedicated TP register where `HalRegs` has one, else HP + 4
        //  (WBM release, REO status). QCN9074's pairs are derived from
        //  its own regs table (Linux `qcn9074_regs`): the UMAC block
        //  bases plus the chip's `hal_*_ring_base_lsb` fields, giving
        //  TCL 0x00a4_44f0/0x00a4_6000, WBM 0x00a3_4924/0x00a3_70c4,
        //  REO2SW1 0x00a3_829c/0x00a3_b03c, CMD 0x00a3_8194/0x00a3_b020,
        //  STATUS 0x00a3_8504/0x00a3_b074. The other revisions keep
        //  their existing literal constants unchanged.
        let a: (u32, u32, u32, u32, u32, u32, u32, u32, u32, u32) = if self.revision
            == HwRev::Qcn9074Hw10
        {
            let regs = self
                .revision
                .params()
                .and_then(|p| p.regs)
                .expect("QCN9074 regs");
            (
                super::hal::HAL_SEQ_WCSS_UMAC_TCL_REG + regs.hal_tcl1_ring_base_lsb,
                super::hal::HAL_SEQ_WCSS_UMAC_TCL_REG + super::hal::HAL_TCL1_RING_HP,
                super::hal::HAL_SEQ_WCSS_UMAC_WBM_REG + regs.hal_wbm0_release_ring_base_lsb,
                super::hal::HAL_SEQ_WCSS_UMAC_WBM_REG + super::hal::HAL_WBM0_RELEASE_RING_HP + 4,
                super::hal::HAL_SEQ_WCSS_UMAC_REO_REG + regs.hal_reo1_ring_base_lsb,
                super::hal::HAL_SEQ_WCSS_UMAC_REO_REG + regs.hal_reo1_ring_tp,
                super::hal::HAL_SEQ_WCSS_UMAC_REO_REG + regs.hal_reo_cmd_ring_base_lsb,
                super::hal::HAL_SEQ_WCSS_UMAC_REO_REG + regs.hal_reo_cmd_ring_hp,
                super::hal::HAL_SEQ_WCSS_UMAC_REO_REG + regs.hal_reo_status_ring_base_lsb,
                super::hal::HAL_SEQ_WCSS_UMAC_REO_REG + regs.hal_reo_status_hp + 4,
            )
        } else if self.revision == HwRev::Qca6390Hw20 {
            (
                0x00a4_4684,
                TCL1_HP,
                0x00a3_4910,
                WBM2SW0_TP,
                REO2SW1_R0,
                REO2SW1_TP,
                REO_CMD_R0,
                REO_CMD_HP,
                0x00a3_84ac,
                0x00a3_b06c,
            )
        } else {
            (
                TCL1_R0,
                TCL1_HP,
                WBM2SW0_R0,
                WBM2SW0_TP,
                REO2SW1_R0,
                REO2SW1_TP,
                REO_CMD_R0,
                REO_CMD_HP,
                REO_STATUS_R0,
                REO_STATUS_TP,
            )
        };
        if r.tcl.is_none() {
            r.tcl = umac(c, a.0, a.1, false);
        }
        if r.wbm.is_none() {
            r.wbm = umac(c, a.2, a.3, true);
        }
        if r.reo.is_none() {
            r.reo = umac(c, a.4, a.5, true);
        }
        if r.reo_cmd.is_none() {
            r.reo_cmd = umac(c, a.6, a.7, false);
        }
        if r.reo_status.is_none() {
            r.reo_status = umac(c, a.8, a.9, true);
        }
    }

    /// TCL → air: record the frame, hand EAPOL to the authenticator
    /// (802.11 ToDS → 802.3: DA = addr3, SA = addr2, type from SNAP) and
    /// release it acked on WBM2SW0.
    fn tcl(&self, st: &mut DevState) {
        let c = self.chip();
        let (Some(mut tcl), Some(mut wbm)) = (st.rings.tcl, st.rings.wbm) else {
            return;
        };
        while let Some(w) = tcl.consume(c) {
            let (pa, desc_id, _) = buf_addr_get(w[1], w[2]);
            let len = (w[4] & 0xffff) as usize;
            let mut f = vec![0u8; len];
            phys_read(pa, &mut f);
            st.tcl_tx.push(TclTx {
                desc: w.clone(),
                frame: f.clone(),
            });
            let fc = u16::from_le_bytes([f[0], f[1]]);
            let hl = if fc & 0x0080 != 0 { 26 } else { 24 };
            if f.len() >= hl + 8 && f[hl..hl + 6] == dp_ring::RFC1042_HEADER {
                let mut eth = f[16..22].to_vec();
                eth.extend_from_slice(&f[10..16]);
                eth.extend_from_slice(&f[hl + 6..]);
                if eth[12..14] == [0x88, 0x8e] {
                    st.world.on_eth(&eth);
                } else if st.dhcp.is_some() {
                    st.ap_data.push((eth.clone(), fc & 0x4000 != 0));
                    if let Some(reply) = st.dhcp.as_mut().and_then(|ap| ap.receive(&eth)) {
                        st.rx_queue.push_back(reply);
                    }
                }
            }
            let rel = match st.tx_rel {
                TxRel::Tqm {
                    reason,
                    peer,
                    tries,
                } => wbm_tqm_rate(desc_id, reason, 1, tries, 40, peer, 0, st.tx_rate_stats),
                TxRel::Htt { status, rssi, peer } => wbm_htt(desc_id, status, rssi, peer),
            };
            if wbm.produce(c, &rel) {
                st.dp_pending |= 1 << 0;
            }
        }
        st.rings.tcl = Some(tcl);
        st.rings.wbm = Some(wbm);
    }

    /// REO command ring: answer every command that asks for a status
    /// with SUCCESS.
    fn reo(&self, st: &mut DevState) {
        let c = self.chip();
        let (Some(mut cmd), Some(mut status)) = (st.rings.reo_cmd, st.rings.reo_status) else {
            return;
        };
        while let Some(w) = cmd.consume(c) {
            st.reo_cmds += 1;
            if w[1] & super::dp_peer::HAL_REO_CMD_HDR_INFO0_STATUS_REQUIRED == 0 {
                continue;
            }
            let tag = match (w[0] >> 1) & 0x1ff {
                0x1a3 => 0x99,
                0x134 => 0x139,
                _ => 0x137,
            };
            let mut s = vec![0u32; status.esz as usize];
            s[0] = tag << 1;
            s[1] = w[1] & 0xffff;
            if status.produce(c, &s) {
                st.dp_pending |= 1 << 0;
            }
        }
        st.rings.reo_cmd = Some(cmd);
        st.rings.reo_status = Some(status);
    }

    /// The AP's frames to the station: Ethernet → native-wifi MSDU
    /// (FromDS: addr1 = DA, addr2 = BSSID, addr3 = SA, SNAP) in the next
    /// posted RX buffer, reported on REO2SW1.
    fn rx(&self, st: &mut DevState) {
        let c = self.chip();
        while let Some(f) = st.world.eapol_rx.pop_front() {
            st.rx_queue.push_back(f);
        }
        let (Some(mut reo), Some(mut refill)) = (st.rings.reo, st.rings.lmac.first().copied())
        else {
            return;
        };
        while let Some(eth) = st.rx_queue.front().cloned() {
            let Some(w) = refill.consume(c) else { break };
            let (pa, cookie, _) = buf_addr_get(w[0], w[1]);
            let mut msdu = vec![0x08, 0x02, 0, 0];
            msdu.extend_from_slice(&eth[0..6]);
            msdu.extend_from_slice(&BSSID);
            msdu.extend_from_slice(&eth[6..12]);
            msdu.extend_from_slice(&[0x10, 0x00]);
            msdu.extend_from_slice(&dp_ring::RFC1042_HEADER);
            msdu.extend_from_slice(&eth[12..]);
            let mut d = good_rxd(msdu.len(), 1);
            d.attn1 = st.rx_attn1;
            d.rate_info = st.rx_rate_info;
            d.decrypt_status = st.rx_decrypt_status;
            // hdr_status: the received 802.11 header (+ IV when Protected).
            d.hdr_status = msdu[..24].to_vec();
            if st.rx_protected {
                d.hdr_status[1] |= 0x40; // IEEE80211_FCTL_PROTECTED
                d.hdr_status.extend_from_slice(&[1, 0, 0, 0x20, 0, 0, 0, 0]); // CCMP, PN 1
            }
            let mut buf = if self.revision == HwRev::Qca6390Hw20 {
                qca_rx_desc_bytes(&d)
            } else {
                rx_desc_bytes(&d)
            };
            buf.extend_from_slice(&msdu);
            phys_write(pa, &buf);
            if !reo.produce(
                c,
                &reo_dest(
                    pa,
                    cookie,
                    FIRST | LAST | (msdu.len() as u32) << 3,
                    1,
                    0,
                    AP_PEER_ID as u32,
                ),
            ) {
                break;
            }
            st.rx_queue.pop_front();
            st.rx_delivered += 1;
            st.dp_pending |= 1 << 7;
        }
        st.rings.reo = Some(reo);
        st.rings.lmac[0] = refill;
    }

    /// SoC reset + firmware boot (`ath11k_hif_power_down` /
    /// `ath11k_hif_power_up`): the target forgets every ring, peer and
    /// pending message; the firmware's HTC / WMI script starts over. The
    /// access point keeps running.
    fn power_cycle(&self) {
        let mut st = self.st.borrow_mut();
        let script = st.fw.s.clone();
        st.fw = Fw::new(script);
        // The rebooted firmware starts its LMAC ring pointers at 0 (the
        // host does not clear them: Linux's srng setup leaves LMAC
        // rdp / wrp words alone).
        for r in st.rings.lmac.iter() {
            if r.hw_ptr != 0 {
                phys_wr32(r.hw_ptr, 0);
            }
        }
        st.rings = Rings::default();
        st.peers.clear();
        st.dp_pending = 0;
        st.rx_queue.clear();
        st.world.events.clear();
        st.world.eapol_rx.clear();
        st.boots += 1;
        drop(st);
        self.chip().device_reset();
        // The SoC reset clears the UMAC ring registers: the rings are
        // learned again once the host programs them.
        for r0 in [TCL1_R0, WBM2SW0_R0, REO2SW1_R0, REO_CMD_R0, REO_STATUS_R0] {
            self.chip().write32(r0, 0);
            self.chip().write32(r0 + 4, 0);
        }
    }

    /// What the target does between two host waits.
    fn step(&self) {
        let mut st = self.st.borrow_mut();
        let st = &mut *st;
        if !st.fw.started {
            st.fw.on_start();
        }
        for pipe in [0u32, 3, 4] {
            for (meta, data) in self.chip().target_consume(pipe) {
                st.fw.on_tx(pipe as u8, meta as u16, &data);
                self.on_frame(st, &data);
            }
        }
        while let Some(ev) = st.world.events.pop_front() {
            st.fw
                .out
                .push_back((WMI_DL, htc::target_frame(WMI_EID, &ev, &[])));
        }
        self.learn_rings(st);
        self.tcl(st);
        self.reo(st);
        self.rx(st);
        while let Some((pipe, data)) = st.fw.out.pop_front() {
            if !self.chip().target_deliver(pipe, &data, None) {
                st.fw.out.push_front((pipe, data));
                break;
            }
        }
        if st.mute_dp_irq {
            st.dp_pending = 0;
        }
        // FakeChip records every register access; keep the log short.
        self.chip().clear();
    }
}

/// The interrupt + time source over the device.
#[derive(Clone)]
struct DevIrq(Arc<Dev>);

impl CeIrq for DevIrq {
    fn take_pending(&self) -> u32 {
        self.0.chip().take_pending()
    }
    fn wait(&self, ms: u32) -> impl Future<Output = ()> + Send {
        let dev = self.0.clone();
        async move {
            core::future::poll_fn(|cx| {
                if dev.pause_wait.load(Ordering::Acquire) {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
            NOW.fetch_add(ms.max(1) as u64, Ordering::Relaxed);
            dev.step();
        }
    }
}

impl DpIrq for DevIrq {
    fn take_dp_pending(&self) -> u32 {
        core::mem::take(&mut self.0.st.borrow_mut().dp_pending)
    }
    /// NAPI kept the groups scheduled: pending again without the device
    /// raising anything.
    fn reschedule_dp(&self, mask: u32) {
        self.0.st.borrow_mut().dp_pending |= mask;
    }
}

// ── rig ───────────────────────────────────────────────────────────

type TCore = Ath11kCore<CeHif<Io, DevIrq>, TestQmi>;
type TShared = Shared<Io, DevIrq, TestQmi>;
type TNetdev = Ath11kNetdev<Io, DevIrq, TestQmi>;

const EP_BASE: u32 = 0x40;

fn msi(config: &'static super::hw::MsiConfig) -> CeMsi {
    CeMsi {
        addr: 0xfee0_1000,
        ep_base_data: EP_BASE,
        config,
    }
}

/// `dp_tests`' small rings, with REO command / status rings big enough
/// for the 17 PN updates `ath11k_dp_peer_rx_pn_replay_config` queues at
/// once (Linux: 128 / 2048 entries).
const SIZES: DpRingSizes = DpRingSizes {
    reo_cmd: 64,
    reo_status: 64,
    ..SMALL
};

/// The bring-up target: one WMI credit of 2304 bytes covers every
/// command (the WMI endpoint's `max_msg_len` is 2048).
fn script() -> Script {
    Script {
        credit_size: 2304,
        ..Script::default()
    }
}

fn wpa2_cfg() -> FwCfg {
    FwCfg {
        beacons: vec![(6, 50, beacon(&BSSID, SSID, 6, true))],
        eapol: true,
        ..FwCfg::default()
    }
}

/// A core + DP hooks on a fresh chip, before `qmi_firmware_ready`.
fn rig(script: Script, cfg: FwCfg, sizes: DpRingSizes) -> (TCore, DpHooks, Arc<Dev>) {
    rig_for_rev(script, cfg, sizes, HwRev::Wcn6855Hw21)
}
fn rig_for_rev(
    script: Script,
    cfg: FwCfg,
    sizes: DpRingSizes,
    revision: HwRev,
) -> (TCore, DpHooks, Arc<Dev>) {
    let params = revision.params().expect("checked production profile");
    NOW.store(0, Ordering::Relaxed);
    // The rig uses the revision's own MSI layout: QCN9074's 16 vectors
    // (MHI 3 / CE 5 / DP 8), the QCA6390/WCN6855 family's 32. The
    // QCA6390 layout was previously hardcoded here; the other chips'
    // params point at it, so their rig behavior is unchanged.
    let ce = Ce::alloc(&params, msi(params.msi), clock).expect("Ce::alloc");
    let chip = Arc::new(Chip(FakeChip::for_revision(revision, ce.shadow_reg_v2())));
    let dev = Dev::new(chip.clone(), script, cfg, revision);
    let hif = CeHif {
        ce,
        io: Io(chip),
        irq: DevIrq(dev.clone()),
        on_start: noop,
        clock,
    };
    let qmi = TestQmi {
        dev: Some(dev.clone()),
        ..TestQmi::default()
    };
    let core = match Ath11kCore::new(hif, qmi, super::core::CoreConfig::for_hw(&params).unwrap()) {
        Ok(c) => c,
        Err(_) => panic!("Ath11kCore::new"),
    };
    let hooks = DpHooks::new(
        DpHwParams::for_rev(revision),
        revision as u32,
        sizes,
        Some(msi(params.msi)),
    );
    (core, hooks, dev)
}

/// Bring a rig up (core + DP); restores the CE / DP interrupt flags the
/// hooks set.
fn bring_up<D: CoreHooks<CeHif<Io, DevIrq>, TestQmi>>(
    core: &mut TCore,
    hooks: &mut D,
) -> (
    Result<(), TransportError>,
    u32,
    u32,
    narf_memory::diag::WifiStage,
) {
    let r = latched(|| run!(core.qmi_firmware_ready(hooks)));
    ce::set_ce_irqs_enabled(false);
    runtime::set_dp_irqs_enabled(false);
    r
}

static RX_SEEN: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());
static LINK_SEEN: IrqSafeSpinLock<Vec<bool>> = IrqSafeSpinLock::new(Vec::new());
static TEST_DEV: IrqSafeSpinLock<Option<narf_lib::tcb_arena::TcbArc<TNetdev>>> =
    IrqSafeSpinLock::new(None);

fn rx_sink(name: &str, f: &mut [u8]) {
    RX_SEEN.lock().push(f.to_vec());
    if dhcp_composition::active() {
        // The stack can synchronously send a reply. Release RX_SEEN before
        // entering it, just as the hardware sink does.
        narf_net::iface::on_rx_frame_from(name, f);
    }
}

fn link_sink(name: &str, up: bool) {
    LINK_SEEN.lock().push(up);
    if dhcp_composition::active() {
        narf_net::iface::set_link_metadata(name, up, None, None);
    }
}

#[path = "dhcp_composition_tests.rs"]
mod dhcp_composition;

fn admin_sink(name: &str, up: bool) {
    narf_net::iface::set_link_state(name, up);
}

fn test_open_stop(_name: &str, up: bool) {
    let dev = TEST_DEV.lock().clone();
    if let Some(dev) = dev {
        dev.request_admin(up);
    }
}

static DISC_SEEN: IrqSafeSpinLock<Vec<(u16, bool)>> = IrqSafeSpinLock::new(Vec::new());

fn disc_sink(name: &str, d: super::mac::Disconnect, own: &[u8; 6]) {
    DISC_SEEN.lock().push((d.reason, d.from_ap));
    MLME_SEEN.lock().push(d.frame(own));
    // What the hardware netdev does: the nl80211 DEAUTHENTICATE /
    // DISASSOCIATE + DISCONNECT pair.
    narf_wireless::nl80211::notify_mlme_disconnect(name, &d.frame(own), *own);
}

/// Deauthentication / Disassociation frames reported to cfg80211.
static MLME_SEEN: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn mlme_tx_sink(name: &str, f: &[u8]) {
    MLME_SEEN.lock().push(f.to_vec());
    narf_wireless::nl80211::notify_mlme_frame(name, f);
}

/// Control-port frames handed to cfg80211: (src, proto, PDU, unencrypted).
type CtrlRx = ([u8; 6], u16, Vec<u8>, bool);
static CTRL_SEEN: IrqSafeSpinLock<Vec<CtrlRx>> = IrqSafeSpinLock::new(Vec::new());

fn control_port_sink(name: &str, src: [u8; 6], proto: u16, pdu: &[u8], unencrypted: bool) -> bool {
    CTRL_SEEN
        .lock()
        .push((src, proto, pdu.to_vec(), unencrypted));
    narf_wireless::nl80211::rx_control_port(name, src, proto, pdu, unencrypted)
}

fn test_send(bytes: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let dev = TEST_DEV.lock().clone().ok_or(())?;
    dev.queue_tx(bytes, meta)
}

struct Up {
    dev: Arc<Dev>,
    shared: Arc<TShared>,
    netdev: narf_lib::tcb_arena::TcbArc<TNetdev>,
    tx_cons: narf_ipc::Consumer<narf_net::Frame, { narf_net::TX_RING_N }>,
    name: &'static str,
}

impl Drop for Up {
    fn drop(&mut self) {
        narf_net::iface::unregister(self.name);
        *TEST_DEV.lock() = None;
    }
}

/// `start_pci` + `ip link set up` for the test device: [`up_down`],
/// then IFF_UP through the stack (`ndo_open` → mac start + vif on the
/// next runtime pass).
fn up(cfg: FwCfg) -> Result<Up, &'static str> {
    up_caps(cfg, |_| {})
}

/// [`up_caps`] for a named revision: the same bring-up through mac
/// start + vif 0, but on that chip's production profile, CE aperture,
/// MSI layout, and DP parameters instead of the WCN6855 defaults.
#[inline(never)]
fn up_for_rev(
    cfg: FwCfg,
    adjust: impl FnOnce(&mut super::mac::DeviceCaps),
    revision: HwRev,
) -> Result<Up, &'static str> {
    let u = up_down_caps_for_rev(cfg, adjust, revision)?;
    ensure!(narf_net::iface::set_link_state(u.name, true), "IFF_UP");
    let (_, err, _, _) = latched(|| pump(&u, 1));
    ensure!(err == 0, "mac start over the runtime");
    ensure!(
        run!(u.netdev.mac.lock())
            .vif()
            .is_some_and(|v| v.vdev_id == 0),
        "vif 0"
    );
    LINK_SEEN.lock().clear();
    Ok(u)
}

/// [`up`] with the mac layer's device capabilities adjusted first.
#[inline(never)]
fn up_caps(
    cfg: FwCfg,
    adjust: impl FnOnce(&mut super::mac::DeviceCaps),
) -> Result<Up, &'static str> {
    let u = up_down_caps(cfg, adjust)?;
    ensure!(narf_net::iface::set_link_state(u.name, true), "IFF_UP");
    let (_, err, _, _) = latched(|| pump(&u, 1));
    ensure!(err == 0, "mac start over the runtime");
    ensure!(
        run!(u.netdev.mac.lock())
            .vif()
            .is_some_and(|v| v.vdev_id == 0),
        "vif 0"
    );
    LINK_SEEN.lock().clear();
    Ok(u)
}

/// `start_pci` for the test device: core + DP up, the mac layer
/// registered, the netdev registered with the stack under a `wlan%d`
/// name, still down (hardware not started).
fn up_down(cfg: FwCfg) -> Result<Up, &'static str> {
    up_down_caps(cfg, |_| {})
}

/// [`up_down`] with the mac layer's device capabilities adjusted first.
fn up_down_caps(
    cfg: FwCfg,
    adjust: impl FnOnce(&mut super::mac::DeviceCaps),
) -> Result<Up, &'static str> {
    up_down_caps_for_rev(cfg, adjust, HwRev::Wcn6855Hw21)
}
#[inline(never)]
fn up_down_caps_for_rev(
    cfg: FwCfg,
    adjust: impl FnOnce(&mut super::mac::DeviceCaps),
    revision: HwRev,
) -> Result<Up, &'static str> {
    up_down_caps_for_rev_sizes(cfg, adjust, revision, SIZES)
}

/// [`up`] with DP ring sizes `sizes` (e.g. REO / refill rings deep
/// enough for more than one service pass of RX).
fn up_sizes(cfg: FwCfg, sizes: DpRingSizes) -> Result<Up, &'static str> {
    let u = up_down_caps_for_rev_sizes(cfg, |_| {}, HwRev::Wcn6855Hw21, sizes)?;
    ensure!(narf_net::iface::set_link_state(u.name, true), "IFF_UP");
    let (_, err, _, _) = latched(|| pump(&u, 1));
    ensure!(err == 0, "mac start over the runtime");
    LINK_SEEN.lock().clear();
    Ok(u)
}

// Keep by-value core/Rt reconstruction in this transient fixture frame.
// Inlining it into both up_caps and a multi-radio HE test previously left
// roughly27KiB reserved in each caller on the64KiB ARM64 boot stack.
#[inline(never)]
fn up_down_caps_for_rev_sizes(
    cfg: FwCfg,
    adjust: impl FnOnce(&mut super::mac::DeviceCaps),
    revision: HwRev,
    sizes: DpRingSizes,
) -> Result<Up, &'static str> {
    let (mut core, mut hooks, dev) = rig_for_rev(script(), cfg, sizes, revision);
    let (r, err, _, stage) = bring_up(&mut core, &mut hooks);
    ensure!(r.is_ok() && err == 0, "bring-up with the DP");
    ensure!(
        stage == narf_memory::diag::WifiStage::DataPath,
        "stage data-path once the DP is up"
    );
    let dp = hooks.dp.take().ok_or("hooks keep the DP")?;
    let rt = Rt::new(core, dp);
    let mut caps = rt.device_caps().map_err(|_| "device caps")?;
    adjust(&mut caps);
    let reg = rt.core.reg_info.clone();
    let shared = Shared::new(rt, test_rng);
    let mac = Mac::new(
        Port(shared.clone(), 0, 0),
        Port(shared.clone(), 0, 0),
        caps.clone(),
        MacConfig::wcn6855(),
        reg.as_deref(),
    );
    let name = narf_net::iface::reserve_name("wlan%d");
    let (nd, tx_cons) = Ath11kNetdev::new(
        name,
        shared.clone(),
        mac,
        caps.mac_addr,
        Sinks {
            rx: rx_sink,
            link: link_sink,
            admin: admin_sink,
            disconnected: disc_sink,
            mlme_tx: mlme_tx_sink,
            control_port: control_port_sink,
        },
    );
    let netdev = narf_lib::tcb_arena::TcbArc::new(nd);
    *TEST_DEV.lock() = Some(netdev.clone());
    narf_net::iface::register(name, caps.mac_addr, test_send);
    narf_net::iface::set_offloads(name, super::tx_offload::OFFLOADS);
    narf_net::iface::set_open_stop(name, test_open_stop);
    RX_SEEN.lock().clear();
    LINK_SEEN.lock().clear();
    DISC_SEEN.lock().clear();
    Ok(Up {
        dev,
        shared,
        netdev,
        tx_cons,
        name,
    })
}

/// Runtime-loop passes (service + deliver + mac housekeeping + wait).
fn pump(u: &Up, n: u32) {
    for _ in 0..n {
        run!(u.netdev.service_once());
        run!(u.shared.irq.wait(10));
    }
}

fn wpa2_req() -> AssociateRequest {
    AssociateRequest {
        bssid: BSSID,
        ssid: SSID.to_vec(),
        frequency_mhz: 2437,
        channel: 6,
        security: SecurityConfig::Wpa2 { psk: PMK },
        ie: Vec::new(),
    }
}

fn scan6(u: &Up) -> Result<Vec<narf_wireless::BssInfo>, &'static str> {
    run!(u.netdev.scan(ScanRequest {
        ssids: Vec::new(),
        frequencies_mhz: Vec::new(),
        channels: vec![6],
        active: false,
        random_mac: None,
        colocated_6ghz: false,
        duration_tu: None,
        duration_mandatory: false,
        extra_ies: Vec::new(),
    }))
    .map_err(|_| "scan")
}

fn connect(u: &Up) -> R {
    scan6(u)?;
    let (r, err, _, stage) = latched(|| run!(u.netdev.associate_kernel(wpa2_req())));
    ensure!(r.is_ok() && err == 0, "WPA2 associate");
    ensure!(
        stage == narf_memory::diag::WifiStage::Connected,
        "stage connected"
    );
    Ok(())
}

/// The in-kernel WPA2 join against a silent AP, with `frames` sent by the AP
/// once the station transmits its first Authentication frame. They arrive
/// while the BSS peer exists (ath11k creates it from
/// `ieee80211_prep_connection`, sta_state NOTEXIST → NONE) but the station is
/// not ASSOC, where mac80211's `ieee80211_rx_h_check` passes only the AP's
/// control-port frames. The join then ends in AUTH_TIMEOUT.
fn rx_while_authenticating(u: &Up, frames: Vec<Vec<u8>>) -> R {
    scan6(u)?;
    let ap_auth = |status: Option<u16>| {
        let mut st = u.dev.st.borrow_mut();
        let mut c = st.world.cfg();
        c.auth_status = status;
        st.world.cfg = Some(c);
    };
    ap_auth(None);
    u.dev.st.borrow_mut().rx_on_auth = frames;
    let (r, _, _, _) = latched(|| run!(u.netdev.associate_kernel(wpa2_req())));
    ap_auth(Some(0));
    ensure!(r.is_err(), "the join to a silent AP times out");
    ensure!(
        u.dev.st.borrow().rx_on_auth.is_empty() && u.dev.st.borrow().rx_queue.is_empty(),
        "the AP's frames were delivered during authentication"
    );
    Ok(())
}

/// An IPv4 / UDP frame from the station (DSCP `tos`).
fn ipv4_frame(da: &[u8; 6], sa: &[u8; 6], tos: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = da.to_vec();
    f.extend_from_slice(sa);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(&[0x45, tos, 0x00, 0x1c + payload.len() as u8]);
    f.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1]);
    f.extend_from_slice(&[0x13, 0x88, 0x13, 0x89, 0, 8 + payload.len() as u8, 0, 0]);
    f.extend_from_slice(payload);
    f
}

const GW: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

// ── tests ─────────────────────────────────────────────────────────

/// Linux `ath11k_pcic_ext_irq_config` for WCN6855: one vector per group
/// with rings, `(grp % 18) + 14` of the 32-vector table; group 3 has no
/// ring; one shared vector 0 in the single-MSI fallback. The ring side
/// (`dp_ring::srng_msi`) programs the same vector as MSI data.
fn smoke_ath11k_int_dp_msi_vectors() -> TestResult {
    check(|| {
        let m = &RING_MASK_QCA6390;
        let want: [Option<u32>; 11] = [
            Some(14),
            Some(15),
            Some(16),
            None,
            Some(18),
            Some(19),
            Some(20),
            Some(21),
            Some(22),
            Some(23),
            Some(24),
        ];
        for (g, w) in want.iter().enumerate() {
            ensure!(
                runtime::dp_irq_vector(m, &MSI_CONFIG_QCA6390, g) == *w,
                "32-vector DP map"
            );
        }
        ensure!(
            runtime::dp_vector_cookie(m, &MSI_CONFIG_QCA6390, 14) == Some(1)
                && runtime::dp_vector_cookie(m, &MSI_CONFIG_QCA6390, 21) == Some(1 << 7)
                && runtime::dp_vector_cookie(m, &MSI_CONFIG_QCA6390, 17).is_none(),
            "per-vector group cookies"
        );
        ensure!(
            (0..11).all(|g| runtime::dp_irq_vector(m, &MSI_CONFIG_ONE, g)
                == if g == 3 { None } else { Some(0) }),
            "single MSI: every group on vector 0"
        );
        ensure!(
            runtime::dp_vector_cookie(m, &MSI_CONFIG_ONE, 0) == Some(0x7f7),
            "single MSI cookie: groups 0-2, 4-10"
        );
        // REO2SW1 (rx group 7), WBM2SW0 TX completion (group 0), monitor
        // status ring 1 (group 5): MSI data = vector + ep_base.
        let msi = msi(&MSI_CONFIG_QCA6390);
        use super::hal::HalRingType as T;
        for (ty, ring, grp) in [
            (T::ReoDst, 0, 7),
            (T::Wbm2SwRelease, 0, 0),
            (T::RxdmaMonitorStatus, 1, 5),
        ] {
            let data = dp_ring::srng_msi(m, Some(&msi), ty, ring).map(|v| v.1);
            ensure!(
                data == runtime::dp_irq_vector(m, &MSI_CONFIG_QCA6390, grp).map(|v| v + EP_BASE),
                "ring MSI data = its group's vector"
            );
        }
        ensure!(
            runtime::install_dp_irq_handlers(
                m,
                &super::hw::MsiConfig {
                    total_vectors: 1,
                    users: &[],
                },
                0,
                1
            )
            .map_err(|e| e.step)
                == Err(runtime::step::DP_IRQ_CONFIG),
            "no DP user: config fails"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_dp_msi_vectors);

/// FW_READY → DP up → mac start → vif → `wlan%d` registered.
fn smoke_ath11k_int_bring_up_to_netdev() -> TestResult {
    check(|| {
        let u = up(FwCfg::default())?;
        let st = u.dev.st.borrow();
        // HTT: VERSION_REQ, the seven SRING_SETUPs in Linux's order, the
        // PPDU stats config (×2 rxdma), the two monitor-status filters.
        let types: Vec<u8> = st.htt_h2t.iter().map(|m| m[0]).collect();
        ensure!(
            types == [0x0, 0xb, 0xb, 0xb, 0xb, 0xb, 0xb, 0xb, 0x11, 0x11, 0xc, 0xc],
            "HTT: VERSION_REQ, 7 × SRING_SETUP, 2 × PPDU_STATS_CFG, 2 × RX_RING_SELECTION_CFG"
        );
        ensure!(
            st.rings.lmac.len() == 7,
            "LMAC rings learned from SRING_SETUP"
        );
        ensure!(
            st.rings.tcl.is_some() && st.rings.reo.is_some() && st.rings.wbm.is_some(),
            "UMAC rings programmed"
        );
        ensure!(
            st.wmi
                .iter()
                .any(|c| c.cmd_id == wmi::WMI_VDEV_CREATE_CMDID),
            "vdev created over the real WMI endpoint"
        );
        drop(st);
        let snap = narf_net::iface::lookup(u.name).ok_or("registered with the stack")?;
        ensure!(
            snap.mac == FW_MAC && snap.link_up && !snap.carrier,
            "MAC from WMI READY, IFF_UP, carrier off"
        );
        ensure!(u.name.starts_with("wlan"), "wlan%d name");
        let nd = &u.netdev;
        ensure!(
            nd.mac() == FW_MAC && nd.mtu() == 1500 && !nd.link_up(),
            "Interface view"
        );
        let info = nd.get_wireless_info();
        ensure!(info.base_mac == FW_MAC, "wireless info MAC");
        ensure!(
            info.bands
                .iter()
                .any(|b| b.freq_mhz == 2400 && b.channels.contains(&6)),
            "2.4 GHz band from hal_reg_cap + the regulatory rules"
        );
        ensure!(
            info.bands
                .iter()
                .any(|b| b.freq_mhz == 5000 && b.channels.contains(&36)),
            "5 GHz band"
        );
        // The fixture's MAC/PHY caps carry no HT capability bits
        // (`ht_cap_info` 0) but a 5 GHz VHT capability.
        ensure!(
            !info.hw_caps.ht_supported
                && info.hw_caps.ht_supported == nd.radio().ht
                && info.hw_caps.vht_supported == nd.radio().vht
                && info.hw_caps.he_supported
                && nd.radio().he,
            "HT / VHT from the firmware caps; HE on every supported band \
             (ath11k_mac_copy_he_cap sets has_he unconditionally)"
        );
        let g = run!(u.shared.lock());
        ensure!(g.vdev(0).unwrap().link.vif.is_some(), "DP vdev TX attach");
        ensure!(
            g.mon_reap_at.is_some(),
            "monitor reap timer armed by mac start"
        );
        ensure!(g.core.state == CoreState::Ready, "core ready");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_bring_up_to_netdev
);

/// QCN9074's composed PCI startup smoke: the admission gate for the
/// chip (see `pci::UNVERIFIED_RUNTIME`). It runs the same bring-up
/// the WCN6855/QCA6390 smokes run — QMI firmware ready, DP up, mac
/// start, vif 0, `wlan%d` registered — on QCN9074's own production
/// profile: its 16-vector MSI layout, its `qcn9074_regs` UMAC ring
/// addresses, its 1-radio / 8-vdev / 128-peer core, and its
/// multi-pdev DpHwParams (rxdma1, peer-map v2, full monitor mode).
/// Pdev 0 only: the RX service, mac, and WMI layers still cover pdev 0
/// alone (see the remaining-features row), so the smoke pins exactly
/// that — one pdev, mac_id 0, no extra pdevs. Fixture-validated only;
/// nothing here ran on silicon, and the PCI probe path itself (MHI
/// start, static-window selection) is not reachable from this rig —
/// the static windows stay covered by the regs/windows unit test.
fn smoke_ath11k_qcn9074_pci_startup() -> TestResult {
    check(|| {
        // Admission first: probe accepts the chip before any
        // MMIO/MSI/DMA, so the composed bring-up below is the gate
        // the refusal was waiting on.
        ensure!(
            super::pci::validate_runtime_profile(HwRev::Qcn9074Hw10).is_ok(),
            "QCN9074 admitted by probe"
        );
        let u = up_for_rev(wpa2_cfg(), |_| {}, HwRev::Qcn9074Hw10)?;
        let params = HwRev::Qcn9074Hw10
            .params()
            .expect("checked production profile");
        ensure!(
            params.msi == &MSI_CONFIG_QCN9074 && params.msi.total_vectors == 16,
            "QCN9074 MSI: 16 vectors (MHI 3 / CE 5 / DP 8)"
        );
        let st = u.dev.st.borrow();
        // HTT: VERSION_REQ, the six SRING_SETUPs in Linux's order
        // (refill 1, no rx_mac_buf ring, 1 rxdma error dst, rxdma1
        // monitor buf/dst/desc 3, 1 monitor-status reap), the PPDU
        // stats config (×1 rxdma), the one monitor-status filter.
        let types: Vec<u8> = st.htt_h2t.iter().map(|m| m[0]).collect();
        ensure!(
            types == [0x0, 0xb, 0xb, 0xb, 0xb, 0xb, 0xb, 0x11, 0xc],
            "HTT: VERSION_REQ, 6 × SRING_SETUP, PPDU_STATS_CFG, RX_RING_SELECTION_CFG"
        );
        ensure!(
            st.rings.lmac.len() == 6,
            "LMAC rings learned from SRING_SETUP"
        );
        ensure!(
            st.rings.tcl.is_some() && st.rings.reo.is_some() && st.rings.wbm.is_some(),
            "UMAC rings programmed"
        );
        ensure!(
            st.wmi
                .iter()
                .any(|c| c.cmd_id == wmi::WMI_VDEV_CREATE_CMDID),
            "vdev created over the real WMI endpoint"
        );
        drop(st);
        let snap = narf_net::iface::lookup(u.name).ok_or("registered with the stack")?;
        ensure!(
            snap.mac == FW_MAC && snap.link_up && !snap.carrier,
            "MAC from WMI READY, IFF_UP, carrier off"
        );
        ensure!(u.name.starts_with("wlan"), "wlan%d name");
        let nd = &u.netdev;
        ensure!(
            nd.mac() == FW_MAC && nd.mtu() == 1500 && !nd.link_up(),
            "Interface view"
        );
        let info = nd.get_wireless_info();
        ensure!(info.base_mac == FW_MAC, "wireless info MAC");
        ensure!(
            info.bands
                .iter()
                .any(|b| b.freq_mhz == 2400 && b.channels.contains(&6)),
            "2.4 GHz band from hal_reg_cap + the regulatory rules"
        );
        // The shared fixture firmware is WCN6855's DBS shape: phy 0
        // 2.4 GHz, phy 1 5 GHz. QCN9074 is not `single_pdev_only`, so
        // each phy is its own pdev
        // (`ath11k_wmi_tlv_ext_soc_hal_reg_caps_parse`), and radio 0
        // registers only phy 0's band (`ath11k_mac_setup_channels_rates`
        // on `hal_reg_cap[pdev_idx]`).
        ensure!(
            info.bands.iter().all(|b| b.freq_mhz == 2400),
            "pdev 0 is the fixture's 2.4 GHz phy: no 5 GHz band"
        );
        // The fixture's MAC/PHY caps carry no HT capability bits
        // (`ht_cap_info` 0) but a 5 GHz VHT capability.
        ensure!(
            !info.hw_caps.ht_supported
                && info.hw_caps.ht_supported == nd.radio().ht
                && info.hw_caps.vht_supported == nd.radio().vht
                && info.hw_caps.he_supported
                && nd.radio().he,
            "HT / VHT from the firmware caps; HE on every supported band \
             (ath11k_mac_copy_he_cap sets has_he unconditionally)"
        );
        let g = run!(u.shared.lock());
        ensure!(g.vdev(0).unwrap().link.vif.is_some(), "DP vdev TX attach");
        // `ath11k_mac_config_mon_status_default` arms `mon_reap_timer`
        // only without rxdma1 (`!hw_params.rxdma1_enable`); QCN9074's
        // status rings are serviced from the DP interrupt instead.
        ensure!(
            g.mon_reap_at.is_none(),
            "rxdma1 part: no monitor reap timer"
        );
        ensure!(g.core.state == CoreState::Ready, "core ready");
        ensure!(
            g.core.cfg.max_radios == 1
                && g.core.cfg.num_vdevs == 8
                && g.core.cfg.num_peers == 128
                && !g.core.cfg.single_pdev_only,
            "QCN9074 core: 1 radio, 8 vdevs, 128 peers, multi-pdev shape"
        );
        ensure!(
            g.dp.cfg.hal_desc_sz == super::qcn9074::HalRxDescQcn9074::SIZE
                && g.dp.cfg.rxdma1_enable
                && g.dp.cfg.htt_peer_map_v2
                && g.dp.cfg.full_monitor_mode
                && g.dp.cfg.num_rxdma_per_pdev == 1
                && !g.dp.cfg.rx_mac_buf_ring,
            "QCN9074 DP: qcn9074 RX descriptor, rxdma1, peer-map v2, \
             full monitor mode, 1 rxdma, no rx_mac_buf ring"
        );
        ensure!(
            g.dp.pdev.as_ref().is_some_and(|p| p.mac_id == 0) && g.dp.extra_pdevs.is_empty(),
            "pdev 0 only: no extra pdevs"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_qcn9074_pci_startup);

/// A passive scan through WMI events over the CE rings.
fn smoke_ath11k_int_scan() -> TestResult {
    check(|| {
        let u = up(wpa2_cfg())?;
        let (r, _, _, stage) = latched(|| scan6(&u));
        let bss = r?;
        ensure!(stage == narf_memory::diag::WifiStage::Scan, "stage scan");
        ensure!(bss.len() == 1, "one BSS");
        ensure!(
            bss[0].bssid == BSSID && bss[0].ssid == SSID && bss[0].channel == 6,
            "BSS from the beacon"
        );
        ensure!(
            matches!(bss[0].security, narf_wireless::scan::BssSecurity::Wpa2),
            "WPA2"
        );
        ensure!(
            u.netdev.scan_information_elements(BSSID).is_some(),
            "scan IEs kept"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_scan);

/// WPA2-PSK: auth / assoc as WMI management frames, HTT PEER_MAP, REO
/// queues, the 4-way handshake as EAPOL over the TCL / REO rings, PTK +
/// GTK installed, carrier on.
fn smoke_ath11k_int_wpa2_connect() -> TestResult {
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        ensure!(u.netdev.link_up(), "carrier on");
        ensure!(*LINK_SEEN.lock() == [true], "one carrier-on event");
        ensure!(u.netdev.connected_bssid() == Some(BSSID), "connected BSSID");
        let st = u.dev.st.borrow();
        ensure!(
            st.world.ap.m2_mic_ok && st.world.ap.m2_rsn_ok && st.world.ap.m4_ok,
            "M2 / M4 reached the authenticator through the TCL ring, MICs good"
        );
        let eapol: Vec<&TclTx> = st
            .tcl_tx
            .iter()
            .filter(|t| t.frame.len() > 32 && t.frame[30..32] == [0x88, 0x8e])
            .collect();
        ensure!(eapol.len() == 2, "M2 + M4 as native-wifi data");
        // M2: QoS AP → TID 7 (ieee80211_select_queue: control port),
        // QoS control stripped (ath11k_dp_tx_encap_nwifi): FC = data |
        // ToDS (0x0108), not protected (no PTK yet), BSSID / own / AP.
        let m2 = &eapol[0].frame;
        ensure!(
            m2[0..2] == [0x08, 0x01]
                && m2[4..10] == BSSID
                && m2[10..16] == OWN
                && m2[16..22] == BSSID,
            "M2 802.11 header"
        );
        ensure!((eapol[0].desc[5] >> 22) & 0xf == 7, "M2 TCL TID 7");
        // M4 goes out before the PTK is installed (wpa_supplicant order).
        ensure!(eapol[1].frame[1] & 0x40 == 0, "M4 unprotected");
        let keys = st
            .wmi
            .iter()
            .filter(|c| c.cmd_id == wmi::WMI_VDEV_INSTALL_KEY_CMDID)
            .count();
        ensure!(keys == 2, "PTK + GTK installed");
        // Fresh REO queues need no REO command; the pairwise PN config
        // (ath11k_dp_peer_rx_pn_replay_config) updates all 17 TIDs.
        ensure!(st.reo_cmds == 17, "17 REO UPDATE_RX_QUEUE for the PTK");
        drop(st);
        let g = run!(u.shared.lock());
        ensure!(
            g.vdev(0).unwrap().link.authorized
                && g.vdev(0).unwrap().link.ptk
                && g.vdev(0).unwrap().link.wme,
            "port open, PTK, WMM"
        );
        let p =
            g.dp.peers
                .iter()
                .find(|p| p.addr == BSSID)
                .ok_or("AP peer mapped")?;
        ensure!(
            p.peer_id == AP_PEER_ID
                && p.sec_type == dp_ring::enc::CCMP_128
                && p.sec_type_grp == dp_ring::enc::CCMP_128,
            "peer cipher set by key install"
        );
        ensure!(
            g.dp.peer_rx
                .peer(0, &BSSID)
                .is_some_and(|r| r.dp_setup_done),
            "REO TID queues set up"
        );
        ensure!(g.stats.rx_eapol >= 2, "M1 + M3 arrived through REO2SW1");
        ensure!(g.mgmt.pending == 0, "every management frame completed");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_wpa2_connect);

/// SAE offload is advertised: the wiphy carries
/// `NL80211_EXT_FEATURE_SAE_OFFLOAD`, so wpa_supplicant selects SAE
/// instead of masking it out of `wpa_supplicant_set_suites`. Userspace
/// MLME stays off (#3069): SAE goes over CONNECT, never AUTHENTICATE.
fn smoke_ath11k_int_sae_offload_advertised() -> TestResult {
    check(|| {
        let u = up(wpa2_cfg())?;
        ensure!(u.netdev.supports_sae_offload(), "SAE offload advertised");
        ensure!(!u.netdev.supports_userspace_mlme(), "no userspace MLME");
        // nl80211 owns the REGISTER_FRAME registrations of every type, and
        // hostapd runs the AP's Authentication / Association.
        ensure!(
            u.netdev.mgmt_rx_stypes() == super::mac::VifKind::Station.mgmt_rx_stypes(),
            "station registrations go to nl80211"
        );
        ensure!(u.netdev.supports_ap_userspace_mlme(), "hostapd's AP SME");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_sae_offload_advertised
);

/// An Ethernet frame sent through the stack (`send_on` → TX ring → TX
/// pump) reaches the TCL ring as the native-wifi frame mac80211 + ath11k
/// build; an RX'd native-wifi MSDU reaches the RX ring and the stack as
/// Ethernet II.
fn smoke_ath11k_int_data_tx_rx() -> TestResult {
    check(|| {
        let mut u = up(wpa2_cfg())?;
        ensure!(
            narf_net::iface::send_on(u.name, &ipv4_frame(&GW, &OWN, 0, &[1])).is_err(),
            "no TX before carrier"
        );
        connect(&u)?;
        let before = u.dev.st.borrow().tcl_tx.len();
        let payload = [0xde, 0xad, 0xbe, 0xef];
        // DSCP 0 → UP 0 (AC BE); DSCP 46 (EF, TOS 0xb8) → UP 6 (AC VO).
        for tos in [0x00u8, 0xb8] {
            let eth = ipv4_frame(&GW, &OWN, tos, &payload);
            ensure!(
                narf_net::iface::send_on(u.name, &eth).is_ok(),
                "stack send hook queues on the TX ring"
            );
            let f = u
                .tx_cons
                .try_recv()
                .ok()
                .flatten()
                .ok_or("frame on the TX ring")?;
            ensure!(
                f.payload() == &eth[..],
                "TX ring carries the Ethernet frame"
            );
            run!(u.netdev.tx_one(&f)).map_err(|_| "TX pump → dp.tx")?;
        }
        pump(&u, 3);
        let st = u.dev.st.borrow();
        ensure!(
            st.tcl_tx.len() == before + 2,
            "two data frames on the TCL ring"
        );
        // ieee80211_build_hdr (STA, QoS AP) + ath11k_dp_tx_encap_nwifi:
        // FC data | ToDS | Protected (PTK installed), QoS control
        // stripped; addr1 BSSID, addr2 SA (own), addr3 DA; seq 0 (first
        // frame of TID 0); RFC 1042 SNAP + 0x0800; the IP datagram.
        let mut golden = vec![0x08, 0x41, 0x00, 0x00];
        golden.extend_from_slice(&BSSID);
        golden.extend_from_slice(&OWN);
        golden.extend_from_slice(&GW);
        golden.extend_from_slice(&[0x00, 0x00]);
        golden.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
        golden.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x20, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1, 0x13, 0x88,
            0x13, 0x89, 0, 12, 0, 0, 0xde, 0xad, 0xbe, 0xef,
        ]);
        let t0 = &st.tcl_tx[before];
        ensure!(t0.frame == golden, "native-wifi golden (BE)");
        // hal_tcl_data_cmd: TLV, buffer, rbm SW0 | desc id, DESC_TYPE 0 |
        // ENCAP NATIVE_WIFI (1 << 2) | ADDRY_EN (2 << 14) | CMD_NUM
        // (tcl_metadata 1) << 16, length 64 (no checksum offload), TID
        // overwrite | TID 0, AST 0 (HTT peer map v1), 0.
        let id = (t0.desc[2] >> 11) & 0x1f_ffff;
        ensure!(
            id >> 19 == 2 && id & 3 == 0,
            "desc id: pool = AC BE (2), MAC 0"
        );
        ensure!(
            t0.desc[0] == dp_ring::TCL_DATA_TLV_HDR
                && t0.desc[2] & 0x7ff == 0x300
                && t0.desc[3] == 0x0001_8004
                && t0.desc[4] == 64
                && t0.desc[5] == 0x0020_0000
                && t0.desc[6] == 0
                && t0.desc[7] == 0,
            "TCL descriptor golden (BE)"
        );
        let t1 = &st.tcl_tx[before + 1];
        ensure!(
            t1.frame[0..2] == [0x08, 0x41] && t1.frame[22..24] == [0x00, 0x00],
            "EF: QoS stripped, seq 0 of TID 6, protected"
        );
        let id1 = (t1.desc[2] >> 11) & 0x1f_ffff;
        ensure!(
            t1.desc[5] == 0x0020_0000 | 6 << 22 && id1 >> 19 == 0,
            "EF → TID 6, pool AC VO (0)"
        );
        drop(st);

        // RX: the AP forwards a datagram from the gateway.
        let rx = ipv4_frame(&OWN, &GW, 0, &[9, 8, 7, 6]);
        let mut rx_cons = u.netdev.rx_ring().lock().take().ok_or("RX ring consumer")?;
        RX_SEEN.lock().clear();
        u.dev.st.borrow_mut().rx_queue.push_back(rx.clone());
        pump(&u, 3);
        ensure!(
            *RX_SEEN.lock() == [rx.clone()],
            "stack got the Ethernet II frame"
        );
        let f = rx_cons
            .try_recv()
            .ok()
            .flatten()
            .ok_or("frame on the RX ring")?;
        ensure!(
            f.payload() == &rx[..],
            "RX ring carries the Ethernet II frame"
        );
        // A group frame we sent, relayed back by the AP, is dropped.
        let echo = ipv4_frame(&[0xff; 6], &OWN, 0, &[1]);
        u.dev.st.borrow_mut().rx_queue.push_back(echo);
        pump(&u, 3);
        ensure!(RX_SEEN.lock().len() == 1, "own multicast echo dropped");
        let g = run!(u.shared.lock());
        ensure!(
            g.stats.rx_dropped_echo == 1 && g.stats.tx_completed >= 4,
            "echo counted; TX completions reaped"
        );
        ensure!(
            g.stats.dp_irqs[0] > 0 && g.stats.dp_irqs[7] > 0,
            "TX completion (group 0) and RX (group 7) serviced from interrupts"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_data_tx_rx);

/// With every DP interrupt lost, the poll fallback still drives the
/// connect (EAPOL in / out) and data RX.
fn smoke_ath11k_int_dp_poll_fallback() -> TestResult {
    check(|| {
        let u = up(wpa2_cfg())?;
        u.dev.st.borrow_mut().mute_dp_irq = true;
        connect(&u)?;
        u.dev
            .st
            .borrow_mut()
            .rx_queue
            .push_back(ipv4_frame(&OWN, &GW, 0, &[5]));
        RX_SEEN.lock().clear();
        pump(&u, 3);
        ensure!(RX_SEEN.lock().len() == 1, "RX without interrupts");
        let g = run!(u.shared.lock());
        ensure!(
            g.stats.dp_irqs.iter().all(|&n| n == 0),
            "no DP interrupt seen"
        );
        ensure!(g.stats.dp_polled_without_irq > 0, "work found by polling");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_dp_poll_fallback);

/// Linux pcic.c::ath11k_pcic_ext_grp_napi_poll retains full-budget work
/// without a second IRQ. NARF's shared owner applies one aggregate allowance;
/// empty RXDMA error polls also consume work, so actual RX can be below64.
fn smoke_ath11k_int_dp_napi_repoll() -> TestResult {
    use super::runtime::NAPI_BUDGET;
    const RX_GRP: u32 = 1 << 7;
    check(|| {
        let deep = DpRingSizes {
            reo_dst: 1024,
            rxdma_buf: 1024,
            ..SIZES
        };
        let u = up_sizes(wpa2_cfg(), deep)?;
        connect(&u)?;
        pump(&u, 2);
        for n in [NAPI_BUDGET as usize + 40, 40, NAPI_BUDGET as usize] {
            {
                let mut st = u.dev.st.borrow_mut();
                for i in 0..n {
                    st.rx_queue
                        .push_back(ipv4_frame(&OWN, &GW, 0, &(i as u16).to_be_bytes()));
                }
            }
            // One device step produces the entire backlog and one group IRQ.
            // No further step/interrupt occurs during the software re-polls.
            u.dev.step();
            ensure!(
                u.dev.st.borrow().rx_queue.is_empty(),
                "backlog did not fit the real REO ring"
            );
            let before = run!(u.shared.lock()).stats;
            let mut previous = before;
            for pass in 0..5 {
                let mut g = run!(u.shared.lock());
                g.service();
                for vdev in &mut g.vdevs {
                    vdev.link.data_rx.clear();
                }
                let after = g.stats;
                ensure!(
                    after.rx_data - previous.rx_data <= NAPI_BUDGET,
                    "one service pass exceeded shared RX budget"
                );
                if pass == 0 && n > NAPI_BUDGET as usize {
                    ensure!(
                        after.rx_data > before.rx_data && after.rx_data < before.rx_data + n as u32,
                        "large backlog did not stop at a service boundary"
                    );
                    ensure!(
                        u.dev.st.borrow().dp_pending & RX_GRP != 0,
                        "deferred REO group lost software repoll"
                    );
                }
                previous = after;
                if after.rx_data == before.rx_data + n as u32
                    && u.dev.st.borrow().dp_pending & RX_GRP == 0
                {
                    break;
                }
            }
            ensure!(
                previous.rx_data == before.rx_data + n as u32,
                "scheduled re-polls did not drain exact RX backlog"
            );
            ensure!(
                previous.dp_irqs[7] == before.dp_irqs[7] + 1,
                "software re-poll counted another hardware interrupt"
            );
            ensure!(
                previous.rx_queue_full == before.rx_queue_full,
                "bounded service overflowed its staging queue"
            );
            ensure!(
                u.dev.st.borrow().dp_pending & RX_GRP == 0,
                "under-budget REO completion remained scheduled"
            );
        }
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_dp_napi_repoll);

/// [`DpIrq::reschedule_dp`] on the real MSI source: the groups become
/// pending (so the CE wait resolves at once) without counting a delivered
/// interrupt, and nothing happens while ext interrupts are disabled — as
/// no NAPI is scheduled in Linux then.
fn smoke_ath11k_int_dp_napi_reschedule_msi() -> TestResult {
    use super::ce::MsiCeIrq;
    check(|| {
        runtime::set_dp_irqs_enabled(true);
        let _ = MsiCeIrq.take_dp_pending();
        let fires = runtime::DP_MSI_FIRES.load(Ordering::Relaxed);
        MsiCeIrq.reschedule_dp(1 << 7);
        let pending = runtime::dp_irq_pending();
        let taken = MsiCeIrq.take_dp_pending();
        let fires_after = runtime::DP_MSI_FIRES.load(Ordering::Relaxed);
        runtime::set_dp_irqs_enabled(false);
        MsiCeIrq.reschedule_dp(1 << 7);
        let pending_disabled = runtime::dp_irq_pending();
        let _ = MsiCeIrq.take_dp_pending();
        ensure!(pending && taken == 1 << 7, "rescheduled group pending");
        ensure!(fires_after == fires, "not counted as a delivered interrupt");
        ensure!(!pending_disabled, "ignored with ext interrupts disabled");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_dp_napi_reschedule_msi
);

/// Before the port opens only EAPOL passes; after a disconnect the
/// carrier drops, the AP peer is unmapped and data is refused.
fn smoke_ath11k_int_unauthorized_and_disconnect() -> TestResult {
    check(|| {
        let u = up(wpa2_cfg())?;
        // Data from the AP while the station is still authenticating.
        rx_while_authenticating(&u, vec![ipv4_frame(&OWN, &GW, 0, &[1])])?;
        ensure!(
            RX_SEEN.lock().is_empty(),
            "data before authorization dropped"
        );
        ensure!(
            run!(u.shared.lock()).stats.rx_dropped_unauth == 1,
            "counted as unauthorized"
        );
        connect(&u)?;
        let (r, _, _, _) = latched(|| run!(u.netdev.disassociate()));
        ensure!(r.is_ok(), "disassociate");
        ensure!(!u.netdev.link_up(), "carrier off");
        ensure!(*LINK_SEEN.lock() == [true, false], "carrier on, then off");
        ensure!(
            *DISC_SEEN.lock() == [(3, false)],
            "nl80211: local disconnect, reason 3 (DEAUTH_LEAVING)"
        );
        ensure!(u.netdev.connected_bssid().is_none(), "no BSSID");
        let st = u.dev.st.borrow();
        ensure!(
            st.world
                .mgmt
                .last()
                .is_some_and(|f| f[0] == 0xc0 && f[24..26] == [3, 0]),
            "Deauthentication (reason 3) sent"
        );
        ensure!(
            st.wmi
                .iter()
                .any(|c| c.cmd_id == wmi::WMI_PEER_DELETE_CMDID),
            "peer deleted"
        );
        drop(st);
        let g = run!(u.shared.lock());
        ensure!(
            g.dp.peers.is_empty()
                && g.vdev(0).unwrap().link.bss.is_none()
                && !g.vdev(0).unwrap().link.authorized
                && !g.vdev(0).unwrap().link.ptk,
            "HTT unmap cleared the data-path peer state"
        );
        drop(g);
        ensure!(
            narf_net::iface::send_on(u.name, &ipv4_frame(&GW, &OWN, 0, &[1])).is_err(),
            "no TX after disconnect"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_unauthorized_and_disconnect
);

/// `ieee80211_frame_allowed` for EAPOL: to our address or the PAE group
/// address (01-80-C2-00-00-03) it reaches the supplicant queue,
/// whatever the port state; to the broadcast or another group address it
/// is dropped; unicast to another station is not ours at all. The frames
/// come from the AP peer while the station authenticates (a station entry
/// that is not yet ASSOC), as frames without a station entry are dropped.
fn smoke_ath11k_int_eapol_filter() -> TestResult {
    use super::mac_frame as frame;
    check(|| {
        let u = up(wpa2_cfg())?;
        let pdu = [0x02, 0x03, 0x00, 0x00];
        let from_ap = |da: &[u8; 6]| frame::eapol_eth(da, &BSSID, &pdu);
        let other = [0x00, 0x03, 0x7F, 0x99, 0x99, 0x99];
        // From the AP peer while the station authenticates: the supplicant
        // has not started, so the queue shows exactly what was admitted.
        rx_while_authenticating(
            &u,
            vec![
                from_ap(&[0xff; 6]),
                from_ap(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]),
                from_ap(&other),
                from_ap(&super::runtime::PAE_GROUP_ADDR),
                from_ap(&OWN),
            ],
        )?;
        let g = run!(u.shared.lock());
        ensure!(
            g.stats.rx_dropped_eapol_da == 2 && g.stats.rx_dropped_not_ours == 1,
            "group EAPOL dropped, foreign unicast not ours"
        );
        ensure!(
            g.stats.rx_eapol == 2 && g.vdev(0).unwrap().link.eapol_rx.len() == 2,
            "PAE group and unicast EAPOL queued"
        );
        ensure!(
            g.vdev(0).unwrap().link.eapol_rx[0].0[..6] == super::runtime::PAE_GROUP_ADDR,
            "PAE group frame delivered as received"
        );
        ensure!(RX_SEEN.lock().is_empty(), "EAPOL never reaches the stack");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_eapol_filter);

/// `ath11k_dp_rx_deliver_msdu` looks the station up again with
/// `ath11k_dp_rx_h_find_peer` (dp_rx.c:2208-2227, :2457): peer id when
/// non-zero, else the MPDU's addr2. An MSDU from the WBM `DESC_ADDR_ZERO`
/// path (a TID without a REO queue) carries no peer id: it reaches the
/// stack when addr2 is the AP, is dropped without addr2 (mac80211 has no
/// station for it), and is never attributed to a peer that owns id 0.
fn smoke_ath11k_int_rx_err_path_peer_by_addr2() -> TestResult {
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let mut g = run!(u.shared.lock());
        // Another peer on the station's vdev that owns id 0 (HTT PEER_MAP v1).
        let m = [0x0000_0003u32, 0x0000_0002, 0x0000_cc00];
        let mb: Vec<u8> = m.iter().flat_map(|v| v.to_le_bytes()).collect();
        ensure!(
            matches!(
                g.dp.htt_t2h_msg_handler(&mb),
                Ok(htt::HttT2h::PeerMap { peer_id: 0, .. })
            ),
            "peer 0 mapped"
        );
        let null_q = |addr2: Option<[u8; 6]>| dp_ring::RxMsdu {
            frame: ipv4_frame(&OWN, &GW, 0, &[3, 1]),
            peer_id: 0,
            addr2,
            // FromDS | Protected, addr1 = us.
            hdr: dp_ring::RxHdr {
                fc: 0x4208,
                addr1: OWN,
                seq_ctrl: 0,
            },
            is_first_msdu: true,
            is_last_msdu: true,
            decrypted: true,
            from_err_path: true,
            ..Default::default()
        };
        let before = g.stats;
        let queued = g.vdev(0).unwrap().link.data_rx.len();
        g.rx_msdu(null_q(Some(BSSID)));
        ensure!(
            g.stats.rx_data == before.rx_data + 1
                && g.vdev(0).unwrap().link.data_rx.len() == queued + 1,
            "addr2 = AP: delivered to the station's stack"
        );
        g.rx_msdu(null_q(None));
        ensure!(
            g.stats.rx_dropped_not_ours == before.rx_dropped_not_ours + 1
                && g.stats.rx_data == before.rx_data + 1,
            "no peer id, no addr2: no station, dropped (not peer 0's)"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_rx_err_path_peer_by_addr2
);

/// mac80211's protection gates on a WPA2 station once the 4-way and group
/// handshakes installed the PTK and GTK, from RX descriptor to the stack.
/// ath11k marks an MPDU `RX_FLAG_DECRYPTED` only for a keyed peer, no
/// attention error and decrypt status OK (dp_rx.c:2265-2280);
/// `ieee80211_rx_h_decrypt` drops a Protected frame without it (no
/// software decryption here), `ieee80211_drop_unencrypted` drops unprotected
/// data while `rx->key` exists — the AP's PTK for a unicast addr1, the GTK
/// for a group addr1 — and `ieee80211_frame_allowed` lets EAPOL through
/// whatever its protection (net/mac80211/rx.c:2005-2240, 2514-2533,
/// 2695-2715).
fn smoke_ath11k_int_rx_drop_unencrypted() -> TestResult {
    use super::mac_frame as frame;
    // enum rx_desc_decrypt_status_code (rx_desc.h:80-87).
    const OK: u32 = 0;
    const UNPROTECTED_FRAME: u32 = 1;
    const KEY_INVALID: u32 = 3;
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let base = {
            let g = run!(u.shared.lock());
            ensure!(
                g.vdev(0).unwrap().link.ptk && g.dp.group_rx_key_installed(AP_PEER_ID),
                "PTK and GTK installed"
            );
            g.stats
        };
        RX_SEEN.lock().clear();
        let send = |status: u32, protected: bool, f: Vec<u8>| {
            let mut st = u.dev.st.borrow_mut();
            st.rx_decrypt_status = status;
            st.rx_protected = protected;
            st.rx_queue.push_back(f);
            drop(st);
            pump(&u, 3);
        };
        // Protected and decrypted by the hardware: delivered.
        let good = ipv4_frame(&OWN, &GW, 0, &[1]);
        send(OK, true, good.clone());
        ensure!(
            *RX_SEEN.lock() == [good.clone()],
            "decrypted data delivered"
        );
        // Plaintext under the AP's address, unicast (PTK) and broadcast
        // (GTK): dropped, never reach the stack.
        send(UNPROTECTED_FRAME, false, ipv4_frame(&OWN, &GW, 0, &[2]));
        send(
            UNPROTECTED_FRAME,
            false,
            ipv4_frame(&[0xff; 6], &GW, 0, &[3]),
        );
        // Protected, but the hardware did not decrypt it (no attention
        // error bit, so the DP's DECRYPT drop does not apply): dropped.
        send(KEY_INVALID, true, ipv4_frame(&OWN, &GW, 0, &[4]));
        ensure!(
            RX_SEEN.lock().len() == 1,
            "only the decrypted frame delivered"
        );
        {
            let g = run!(u.shared.lock());
            ensure!(
                g.stats.rx_dropped_unencrypted == base.rx_dropped_unencrypted + 2,
                "plaintext unicast and group data dropped"
            );
            ensure!(
                g.stats.rx_dropped_undecrypted == base.rx_dropped_undecrypted + 1,
                "undecrypted Protected frame dropped"
            );
            ensure!(
                g.stats.rx_data == base.rx_data + 1,
                "one data frame accepted"
            );
        }
        // Plaintext EAPOL to us after the handshake: allowed (control
        // port exemption, as for the unprotected initial 4-way handshake).
        send(
            UNPROTECTED_FRAME,
            false,
            frame::eapol_eth(&OWN, &BSSID, &[0x02, 0x03, 0x00, 0x00]),
        );
        let g = run!(u.shared.lock());
        ensure!(
            g.stats.rx_eapol == base.rx_eapol + 1
                && g.stats.rx_dropped_unencrypted == base.rx_dropped_unencrypted + 2,
            "plaintext EAPOL reaches the supplicant"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_rx_drop_unencrypted
);

/// The same gates on a beaconing AP vdev (`rx_ap_msdu`): EAPOL from a
/// client before its port opens and in plaintext after keys; EAPOL only to
/// the AP's address or the PAE group address; unprotected data refused once
/// the client's PTK or the AP's GTK is installed; Protected data the
/// hardware did not decrypt refused (net/mac80211/rx.c:2005-2240,
/// 2514-2533, 2695-2715).
/// The AP vdev of the AP RX tests: vdev 1 beaconing as `TEST_AP` with
/// `TEST_CLIENT` associated (runtime ops as the MAC layer issues them) and
/// HTT-mapped as peer 7 (PEER_MAP v1).
const TEST_AP: [u8; 6] = [0x02, 0, 0, 0, 0x01, 0x01];
const TEST_CLIENT: [u8; 6] = [0x02, 0, 0, 0, 0, 0xdd];
fn ap_vdev_with_client(u: &Up) -> R {
    use super::runtime::SyncOp;
    for op in [
        SyncOp::VdevTxAttach {
            vdev_id: 1,
            addr: TEST_AP,
            ap: true,
        },
        SyncOp::ApStarted {
            vdev_id: 1,
            bssid: TEST_AP,
            privacy: true,
        },
        SyncOp::ApStationAdded {
            vdev_id: 1,
            addr: TEST_CLIENT,
            wme: false,
        },
    ] {
        u.shared.push_op(op);
    }
    let mut g = run!(u.shared.lock());
    ensure!(g.vdev(1).is_some_and(|v| v.ap.is_some()), "AP vdev 1");
    // ath11k_dp_update_vdev_search: an AP vdev searches ADDRX / DEFAULT.
    ensure!(
        g.vdev(1)
            .and_then(|v| v.link.vif)
            .is_some_and(|vif| vif.hal_addr_search_flags == dp_ring::HAL_TX_ADDRX_EN
                && vif.search_type == dp_ring::HAL_TX_ADDR_SEARCH_DEFAULT),
        "AP vif search flags"
    );
    let m = [0x0007_0103u32, 0x0000_0002, 0x0000_dd00];
    let mb: Vec<u8> = m.iter().flat_map(|v| v.to_le_bytes()).collect();
    ensure!(
        matches!(
            g.dp.htt_t2h_msg_handler(&mb),
            Ok(htt::HttT2h::PeerMap { peer_id: 7, .. })
        ),
        "client mapped"
    );
    Ok(())
}

fn smoke_ath11k_int_ap_rx_drop_unencrypted() -> TestResult {
    use super::dp_ring::{RxHdr, RxMsdu};
    use super::mac_frame as frame;
    const AP: [u8; 6] = TEST_AP;
    const CLIENT: [u8; 6] = TEST_CLIENT;
    check(|| {
        let u = up(wpa2_cfg())?;
        ap_vdev_with_client(&u)?;
        let mut g = run!(u.shared.lock());
        // ToDS from the client: addr1 = the AP (BSSID).
        let msdu = |frame: Vec<u8>, protected: bool, decrypted: bool| RxMsdu {
            frame,
            peer_id: 7,
            addr2: Some(CLIENT),
            hdr: RxHdr {
                fc: 0x0108 | if protected { 0x4000 } else { 0 },
                addr1: AP,
                seq_ctrl: 0,
            },
            is_first_msdu: true,
            is_last_msdu: true,
            decrypted,
            ..Default::default()
        };
        let eapol = |da: &[u8; 6]| frame::eapol_eth(da, &CLIENT, &[0x02, 0x03, 0x00, 0x00]);
        let data = |b: u8| ipv4_frame(&GW, &CLIENT, 0, &[b]);
        let base = g.stats;
        // Before authorization: EAPOL to the AP and to the PAE group
        // address pass; to another group address it is dropped; data is
        // refused by port control.
        g.rx_msdu(msdu(eapol(&AP), false, false));
        g.rx_msdu(msdu(eapol(&super::runtime::PAE_GROUP_ADDR), false, false));
        g.rx_msdu(msdu(eapol(&[0xff; 6]), false, false));
        g.rx_msdu(msdu(data(1), false, false));
        ensure!(
            g.stats.rx_eapol == base.rx_eapol + 2
                && g.stats.rx_dropped_eapol_da == base.rx_dropped_eapol_da + 1
                && g.stats.rx_dropped_unauth == base.rx_dropped_unauth + 1,
            "EAPOL to us / PAE group only; data needs the open port"
        );
        // Authorized, no key (an open AP): plaintext data is accepted.
        g.vdevs[1].ap.as_mut().unwrap().peers[0].authorized = true;
        g.rx_msdu(msdu(data(2), false, false));
        ensure!(g.stats.rx_data == base.rx_data + 1, "no key: plaintext");
        // GTK only: unicast plaintext is refused too (rx->key = GTK).
        g.vdevs[1].ap.as_mut().unwrap().gtk_installed = true;
        g.rx_msdu(msdu(data(3), false, false));
        ensure!(
            g.stats.rx_dropped_unencrypted == base.rx_dropped_unencrypted + 1,
            "GTK: plaintext unicast dropped"
        );
        // PTK + GTK: plaintext data dropped, undecrypted Protected data
        // dropped, decrypted data and plaintext EAPOL accepted.
        g.vdevs[1].ap.as_mut().unwrap().peers[0].ptk = true;
        let queued = g.vdev(1).unwrap().link.data_rx.len();
        g.rx_msdu(msdu(data(4), false, false));
        g.rx_msdu(msdu(data(5), true, false));
        g.rx_msdu(msdu(data(6), true, true));
        g.rx_msdu(msdu(eapol(&AP), false, false));
        ensure!(
            g.stats.rx_dropped_unencrypted == base.rx_dropped_unencrypted + 2
                && g.stats.rx_dropped_undecrypted == base.rx_dropped_undecrypted + 1,
            "plaintext and undecrypted data dropped after keys"
        );
        ensure!(
            g.stats.rx_data == base.rx_data + 2
                && g.stats.rx_eapol == base.rx_eapol + 3
                && g.vdev(1).unwrap().link.data_rx.len() == queued + 2,
            "decrypted data and plaintext EAPOL delivered"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_ap_rx_drop_unencrypted
);

/// mac80211's header rules for a station's data MSDU
/// (`ieee80211_accept_frame`, net/mac80211/rx.c:4477-4496;
/// `__ieee80211_data_to_8023`, rx.c:2625-2661;
/// `ieee80211_data_to_8023_exthdr`, net/wireless/util.c:572-631):
/// addr1 must be a group address or ours; ToDS alone is invalid; a
/// four-address frame needs `use_4addr`, which in turn admits a
/// three-address frame not to our address only as EAPOL; a FromDS group
/// frame from our SA is our own echo.
fn smoke_ath11k_int_rx_hdr_sanity() -> TestResult {
    use super::dp_ring::{RxHdr, RxMsdu};
    use super::mac_frame as frame;
    const NODS: u16 = 0x0008;
    const TODS: u16 = 0x0108;
    const FROMDS: u16 = 0x0208;
    const A4: u16 = 0x0308;
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let mut g = run!(u.shared.lock());
        // Decrypted (Protected) MSDUs from the AP.
        let msdu = |frame: Vec<u8>, fc: u16, addr1: [u8; 6]| RxMsdu {
            frame,
            peer_id: AP_PEER_ID,
            addr2: Some(BSSID),
            hdr: RxHdr {
                fc: fc | 0x4000,
                addr1,
                seq_ctrl: 0,
            },
            is_first_msdu: true,
            is_last_msdu: true,
            decrypted: true,
            ..Default::default()
        };
        let data = |da: &[u8; 6], b: u8| ipv4_frame(da, &GW, 0, &[b]);
        let bridged = [0x02, 0x99, 0, 0, 0, 0x01];
        let base = g.stats;
        g.rx_msdu(msdu(data(&OWN, 1), FROMDS, OWN));
        g.rx_msdu(msdu(data(&OWN, 2), NODS, OWN));
        ensure!(
            g.stats.rx_data == base.rx_data + 2,
            "FromDS and no-DS frames to us delivered"
        );
        g.rx_msdu(msdu(data(&OWN, 3), TODS, OWN));
        ensure!(
            g.stats.rx_dropped_invalid_8023 == base.rx_dropped_invalid_8023 + 1,
            "ToDS alone: RX_DROP_U_INVALID_8023"
        );
        g.rx_msdu(msdu(data(&OWN, 4), FROMDS, GW));
        ensure!(
            g.stats.rx_dropped_not_ours == base.rx_dropped_not_ours + 1,
            "unicast addr1 not ours: not accepted"
        );
        g.rx_msdu(msdu(data(&bridged, 5), A4, OWN));
        ensure!(
            g.stats.rx_dropped_4addr == base.rx_dropped_4addr + 1,
            "four-address frame without use_4addr"
        );
        g.rx_msdu(msdu(
            ipv4_frame(&[0xff; 6], &OWN, 0, &[6]),
            FROMDS,
            [0xff; 6],
        ));
        ensure!(
            g.stats.rx_dropped_echo == base.rx_dropped_echo + 1,
            "FromDS group frame from our SA: echo"
        );
        ensure!(
            g.stats.rx_data == base.rx_data + 2,
            "none of those reached the stack"
        );
        // use_4addr (`sdata->u.mgd.use_4addr`).
        g.vdevs[0].link.four_addr = true;
        g.rx_msdu(msdu(data(&bridged, 7), A4, OWN));
        ensure!(
            g.stats.rx_data == base.rx_data + 3,
            "four-address frame for a bridged DA delivered"
        );
        g.rx_msdu(msdu(data(&[0xff; 6], 8), FROMDS, [0xff; 6]));
        ensure!(
            g.stats.rx_dropped_not_port_control == base.rx_dropped_not_port_control + 1,
            "three-address group data: RX_DROP_U_NOT_PORT_CONTROL"
        );
        let pae = super::runtime::PAE_GROUP_ADDR;
        g.rx_msdu(msdu(
            frame::eapol_eth(&pae, &BSSID, &[0x02, 0x03, 0x00, 0x00]),
            FROMDS,
            pae,
        ));
        ensure!(
            g.stats.rx_eapol == base.rx_eapol + 1,
            "three-address EAPOL still the control port"
        );
        g.rx_msdu(msdu(data(&OWN, 9), FROMDS, OWN));
        ensure!(
            g.stats.rx_data == base.rx_data + 4,
            "three-address frame to our address delivered"
        );
        g.vdevs[0].link.four_addr = false;
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_rx_hdr_sanity);

/// The AP side of the same rules (`ieee80211_rx_h_data`, rx.c:3279-3288;
/// `ieee80211_accept_frame` / `ieee80211_data_to_8023_exthdr` for an AP):
/// a four-address frame is `RX_DROP_U_UNEXPECTED_4ADDR`; client data is
/// ToDS to our BSSID.
fn smoke_ath11k_int_ap_rx_hdr_sanity() -> TestResult {
    use super::dp_ring::{RxHdr, RxMsdu};
    check(|| {
        let u = up(wpa2_cfg())?;
        ap_vdev_with_client(&u)?;
        let mut g = run!(u.shared.lock());
        g.vdevs[1].ap.as_mut().unwrap().peers[0].authorized = true;
        let msdu = |fc: u16, addr1: [u8; 6], b: u8| RxMsdu {
            frame: ipv4_frame(&GW, &TEST_CLIENT, 0, &[b]),
            peer_id: 7,
            addr2: Some(TEST_CLIENT),
            hdr: RxHdr {
                fc,
                addr1,
                seq_ctrl: 0,
            },
            is_first_msdu: true,
            is_last_msdu: true,
            ..Default::default()
        };
        let base = g.stats;
        g.rx_msdu(msdu(0x0108, TEST_AP, 1));
        g.rx_msdu(msdu(0x0108, [0xff; 6], 2));
        ensure!(
            g.stats.rx_data == base.rx_data + 2,
            "ToDS to our BSSID / broadcast delivered"
        );
        g.rx_msdu(msdu(0x0308, TEST_AP, 3));
        g.rx_msdu(msdu(0x0208, TEST_AP, 4));
        g.rx_msdu(msdu(0x0008, TEST_AP, 5));
        g.rx_msdu(msdu(0x0108, GW, 6));
        ensure!(
            g.stats.rx_dropped_4addr == base.rx_dropped_4addr + 1
                && g.stats.rx_dropped_invalid_8023 == base.rx_dropped_invalid_8023 + 2
                && g.stats.rx_dropped_not_ours == base.rx_dropped_not_ours + 1
                && g.stats.rx_data == base.rx_data + 2,
            "four-address, FromDS / no-DS and foreign-BSSID frames dropped"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_ap_rx_hdr_sanity);

/// `ieee80211_drop_unencrypted`'s `rx->key` (net/mac80211/rx.c:2068-2075,
/// 2112-2142) and `ieee80211_rx_h_decrypt`'s drop, as a truth table: the
/// PTK protects unicast addr1 only, a GTK every unprotected data frame;
/// decrypted frames always pass; Protected frames pass only decrypted.
fn smoke_ath11k_int_rx_key_gate_table() -> TestResult {
    use super::dp_ring::RxHdr;
    use super::runtime::{rx_undecrypted, rx_unencrypted_with_key};
    let uni = RxHdr {
        fc: 0x0208,
        addr1: OWN,
        seq_ctrl: 0,
    };
    let grp = RxHdr {
        addr1: [0xff; 6],
        ..uni
    };
    let prot = RxHdr { fc: 0x4208, ..uni };
    // (hdr, decrypted, ptk, gtk) → dropped as unencrypted.
    let cases = [
        (uni, false, false, false, false),
        (uni, false, true, false, true),
        (uni, false, false, true, true),
        (grp, false, true, false, false),
        (grp, false, false, true, true),
        (uni, true, true, true, false),
        (grp, true, true, true, false),
        (prot, false, true, true, false),
    ];
    for (h, decrypted, ptk, gtk, want) in cases {
        if rx_unencrypted_with_key(&h, decrypted, ptk, gtk) != want {
            return TestResult::Fail("drop_unencrypted truth table");
        }
    }
    if !rx_undecrypted(&prot, false) || rx_undecrypted(&prot, true) || rx_undecrypted(&uni, false) {
        return TestResult::Fail("rx_h_decrypt: Protected frames need RX_FLAG_DECRYPTED");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_rx_key_gate_table
);

/// The AP's Group Key message 1/2 (hostapd field order: RSN descriptor,
/// Key Info `ki`, replay counter `rc`, Key RSC, the GTK KDE for `idx`
/// AES-wrapped with the PTK's KEK, HMAC-SHA1-128 MIC with its KCK), as
/// an 802.3 frame from `src` to the station. `kd` replaces the KDE when
/// given.
fn group_m1(u: &Up, src: &[u8; 6], rc: u64, idx: u8, gtk: &[u8; 16], kd: Option<&[u8]>) -> Vec<u8> {
    let (kck, kek) = {
        let st = u.dev.st.borrow();
        let p = st.world.ap.ptk.as_ref().expect("AP PTK after the 4-way");
        let kek: [u8; 16] = p.kek.as_slice().try_into().unwrap();
        (p.kck.clone(), kek)
    };
    let mut plain = match kd {
        Some(k) => k.to_vec(),
        None => {
            let mut v = vec![0xdd, 22, 0x00, 0x0f, 0xac, 0x01, idx, 0x00];
            v.extend_from_slice(gtk);
            v
        }
    };
    if plain.len() % 8 != 0 || plain.len() < 16 {
        plain.push(0xdd);
        while plain.len() % 8 != 0 || plain.len() < 16 {
            plain.push(0);
        }
    }
    let wrapped = narf_crypto::aes_kw::aes_wrap(&kek, &plain).unwrap();
    let mut f = vec![0x02, 0x03];
    f.extend_from_slice(&((95 + wrapped.len()) as u16).to_be_bytes());
    f.push(0x02);
    f.extend_from_slice(&0x1382u16.to_be_bytes());
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&rc.to_be_bytes());
    f.extend_from_slice(&[0u8; 32 + 16]);
    f.extend_from_slice(&[0x07, 0, 0, 0, 0, 0, 0, 0]); // Key RSC
    f.extend_from_slice(&[0u8; 8 + 16]);
    f.extend_from_slice(&(wrapped.len() as u16).to_be_bytes());
    f.extend_from_slice(&wrapped);
    let mic = narf_crypto::pbkdf2_sha1::hmac_sha1(&kck, &f);
    f[81..97].copy_from_slice(&mic[..16]);
    super::mac_frame::eapol_eth(&OWN, src, &f)
}

/// EAPOL frames the station sent after `from` (TCL ring, native wifi →
/// the EAPOL PDU after the RFC 1042 SNAP).
fn eapol_tx(u: &Up, from: usize) -> Vec<Vec<u8>> {
    u.dev.st.borrow().tcl_tx[from..]
        .iter()
        .filter(|t| t.frame.len() > 32 && t.frame[30..32] == [0x88, 0x8e])
        .map(|t| t.frame[32..].to_vec())
        .collect()
}

/// Group rekey after the 4-way handshake (wpa_supplicant
/// `wpa_supplicant_process_1_of_2` / `_send_2_of_2` through the shared
/// supplicant): the new GTK is installed at its key index
/// (`ath11k_mac_op_set_key` → `WMI_VDEV_INSTALL_KEY` group), message 2/2
/// goes back through the TCL ring; replays, bad MICs and frames from
/// another source are dropped; a message without a GTK deauthenticates
/// with reason 1.
fn smoke_ath11k_int_group_rekey() -> TestResult {
    use super::mac::step;
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        const NEW_GTK: [u8; 16] = [0x3d; 16];
        let keys = |u: &Up| {
            u.dev
                .st
                .borrow()
                .wmi
                .iter()
                .filter(|c| c.cmd_id == wmi::WMI_VDEV_INSTALL_KEY_CMDID)
                .cloned()
                .collect::<Vec<_>>()
        };
        ensure!(keys(&u).len() == 2, "PTK + GTK from the 4-way");
        let tcl0 = u.dev.st.borrow().tcl_tx.len();
        let m1 = group_m1(&u, &BSSID, 3, 2, &NEW_GTK, None);
        u.dev.st.borrow_mut().rx_queue.push_back(m1.clone());
        let (_, err, _, _) = latched(|| pump(&u, 5));
        ensure!(err == 0, "rekey latches nothing");
        let k = keys(&u);
        let want = wmi::vdev_install_key_cmd(&wmi::VdevInstallKeyArg {
            vdev_id: 0,
            macaddr: BSSID,
            key_idx: 2,
            key_flags: wmi::WMI_KEY_GROUP,
            key_cipher: wmi::cipher::AES_CCM,
            key_data: NEW_GTK.to_vec(),
            ..Default::default()
        });
        ensure!(
            k.len() == 3 && k[2].buf == want.buf,
            "new GTK installed at index 2 for the BSS peer (group)"
        );
        // wpa_supplicant_send_2_of_2: 802.1X v1, Key, 95; RSN; Key Info
        // 0x0302 (ver 2 | MIC | Secure); Key Length 0; replay 3; zeros;
        // MIC; Key Data Length 0.
        let tx = eapol_tx(&u, tcl0);
        ensure!(tx.len() == 1, "one 2/2");
        let mut g = vec![0x01, 0x03, 0x00, 0x5f, 0x02, 0x03, 0x02, 0x00, 0x00];
        g.extend_from_slice(&3u64.to_be_bytes());
        g.extend_from_slice(&[0u8; 32 + 16 + 8 + 8 + 16 + 2]);
        let kck = u.dev.st.borrow().world.ap.ptk.as_ref().unwrap().kck.clone();
        let mic = narf_crypto::pbkdf2_sha1::hmac_sha1(&kck, &g);
        g[81..97].copy_from_slice(&mic[..16]);
        ensure!(tx[0] == g, "2/2 golden, MIC by the AP's KCK");
        ensure!(
            run!(u.netdev.mac.lock()).link().and_then(|l| l.gtk_idx) == Some(2),
            "GTK index 2 in use"
        );

        // Replay of the same message, a bad MIC, a foreign source: dropped.
        let mut bad = group_m1(&u, &BSSID, 4, 1, &[0x55; 16], None);
        bad[14 + 85] ^= 1;
        let foreign = group_m1(&u, &GW, 5, 1, &[0x55; 16], None);
        for f in [m1, bad, foreign] {
            u.dev.st.borrow_mut().rx_queue.push_back(f);
        }
        pump(&u, 5);
        ensure!(keys(&u).len() == 3, "nothing installed");
        ensure!(eapol_tx(&u, tcl0).len() == 1, "nothing answered");
        ensure!(u.netdev.link_up(), "still associated");

        // The same GTK again with a fresh counter: answered, not
        // reinstalled (wpa_supplicant_install_gtk's KRACK check).
        let again = group_m1(&u, &BSSID, 6, 2, &NEW_GTK, None);
        u.dev.st.borrow_mut().rx_queue.push_back(again);
        pump(&u, 5);
        ensure!(keys(&u).len() == 3, "in-use GTK not reinstalled");
        let tx = eapol_tx(&u, tcl0);
        ensure!(tx.len() == 2 && tx[1][16] == 6, "2/2 for replay counter 6");

        // No GTK KDE (only an RSN element): deauthenticate, reason 1.
        let rsn_only = [0x30, 0x02, 0x01, 0x00];
        let nogtk = group_m1(&u, &BSSID, 7, 0, &NEW_GTK, Some(&rsn_only));
        u.dev.st.borrow_mut().rx_queue.push_back(nogtk);
        let (_, err, detail, _) = latched(|| pump(&u, 5));
        ensure!(
            err == step::EAPOL_GTK && detail == 0x104,
            "EAPOL_GTK 0x104 (no GTK KDE) latched"
        );
        ensure!(!u.netdev.link_up(), "carrier off");
        ensure!(
            *DISC_SEEN.lock() == [(1, false)],
            "nl80211: reason 1, locally generated"
        );
        ensure!(
            u.dev
                .st
                .borrow()
                .world
                .mgmt
                .last()
                .is_some_and(|f| f[0] == 0xc0 && f[24..26] == [1, 0]),
            "Deauthentication reason 1 (UNSPECIFIED) sent"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_group_rekey);

/// An ADDBA Request from the AP (`struct ieee80211_mgmt` u.action
/// u.addba_req): category 3, action 0, token, capab = policy << 1 | tid
/// << 2 | buf << 6, timeout, start sequence << 4.
fn addba_req(token: u8, policy: u16, tid: u16, buf: u16, timeout: u16, ssn: u16) -> Vec<u8> {
    let mut f = super::mac_frame::mgmt_hdr(super::mac_frame::stype::ACTION, &OWN, &BSSID, &BSSID);
    f.extend_from_slice(&[3, 0, token]);
    f.extend_from_slice(&(policy << 1 | tid << 2 | buf << 6).to_le_bytes());
    f.extend_from_slice(&timeout.to_le_bytes());
    f.extend_from_slice(&(ssn << 4).to_le_bytes());
    f
}

/// A DELBA from the AP: params = initiator << 11 | tid << 12, reason.
fn delba_from_ap(tid: u16, initiator: u16, reason: u16) -> Vec<u8> {
    let mut f = super::mac_frame::mgmt_hdr(super::mac_frame::stype::ACTION, &OWN, &BSSID, &BSSID);
    f.extend_from_slice(&[3, 2]);
    f.extend_from_slice(&(initiator << 11 | tid << 12).to_le_bytes());
    f.extend_from_slice(&reason.to_le_bytes());
    f
}

/// The ADDBA Response mac80211 sends (`ieee80211_send_addba_resp` via
/// `ieee80211_mgmt_ba`), written out from the field order: action
/// header to the AP, sequence control `seq`, category 3, action 1,
/// token, status, capab = A-MSDU (1) | policy 1 << 1 | tid << 2 | buf <<
/// 6, timeout.
fn addba_resp_golden(
    seq: u16,
    token: u8,
    status: u16,
    tid: u16,
    buf: u16,
    timeout: u16,
) -> Vec<u8> {
    let mut g = vec![0xd0, 0x00, 0x00, 0x00];
    g.extend_from_slice(&BSSID);
    g.extend_from_slice(&OWN);
    g.extend_from_slice(&BSSID);
    g.extend_from_slice(&seq.to_le_bytes());
    g.extend_from_slice(&[0x03, 0x01, token]);
    g.extend_from_slice(&status.to_le_bytes());
    g.extend_from_slice(&(1 | 1 << 1 | tid << 2 | buf << 6).to_le_bytes());
    g.extend_from_slice(&timeout.to_le_bytes());
    g
}

/// RX Block Ack: mac80211's `ieee80211_process_addba_request` /
/// `__ieee80211_start_rx_ba_session` (HT AP, `SUPPORTS_REORDERING_BUFFER`)
/// → `ath11k_dp_rx_ampdu_start` (REO UPDATE of the TID's queue with the
/// window + SSN, `WMI_PEER_REORDER_QUEUE_SETUP`) → ADDBA Response; DELBA
/// from the originator → `ath11k_dp_rx_ampdu_stop` (window 1); the
/// declines mac80211 answers with; the sessions torn down on disconnect
/// without a DELBA.
fn smoke_ath11k_int_rx_ba_session() -> TestResult {
    use super::mac_tests::mgmt_rx_event;
    check(|| {
        // An HT-capable 2.4 GHz radio (the bring-up fixture's SERVICE_READY
        // has HT off; mac80211 declines BA sessions without HT).
        let u = up_caps(wpa2_cfg(), |c| {
            c.pdev.band_2g.ht_cap_info = 0x185f;
        })?;
        connect(&u)?;
        ensure!(
            run!(u.netdev.mac.lock())
                .link()
                .is_some_and(|l| l.sta.ht_cap.ht_supported),
            "HT association"
        );
        let rx = |u: &Up, f: Vec<u8>| {
            u.dev
                .st
                .borrow_mut()
                .world
                .events
                .push_back(mgmt_rx_event(6, 60, 2437, 0, &f));
            pump(u, 3);
        };
        let reorder = |u: &Up, from: usize| -> Vec<WmiCmd> {
            u.dev.st.borrow().wmi[from..]
                .iter()
                .filter(|c| c.cmd_id == wmi::WMI_PEER_REORDER_QUEUE_SETUP_CMDID)
                .cloned()
                .collect()
        };
        let tid_q = |u: &Up, tid: usize| {
            let g = run!(u.shared.lock());
            let t = &g.dp.peer_rx.peer(0, &BSSID).expect("AP rx peer").rx_tid[tid];
            (t.paddr, t.ba_win_sz)
        };
        let mgmt = |u: &Up| u.dev.st.borrow().world.mgmt.clone();
        // auth 0x000, assoc 0x010 before.
        let (w0, r0, m0) = {
            let st = u.dev.st.borrow();
            (st.wmi.len(), st.reo_cmds, st.world.mgmt.len())
        };
        ensure!(m0 == 2, "auth + assoc sent");
        let (pa0, win) = tid_q(&u, 0);
        ensure!(win == 1, "TID 0 at window 1 after peer setup");

        rx(&u, addba_req(5, 1, 0, 64, 0, 0x123));
        ensure!(
            mgmt(&u)[2] == addba_resp_golden(0x0020, 5, 0, 0, 64, 0),
            "ADDBA Response golden (success, window 64)"
        );
        ensure!(
            u.dev.st.borrow().reo_cmds == r0 + 1,
            "one REO UPDATE_RX_QUEUE"
        );
        let want = wmi::peer_rx_reorder_queue_setup_cmd(0, &BSSID, pa0, 0, 1, 64);
        let got = reorder(&u, w0);
        ensure!(
            got.len() == 1 && got[0] == want,
            "REORDER_QUEUE_SETUP tid 0 window 64"
        );
        ensure!(tid_q(&u, 0) == (pa0, 64), "TID 0 queue at window 64");

        // The same token again: tid_rx is NULL (REORDERING_BUFFER), so
        // the "updated AddBA Req" is declined; nothing reprogrammed.
        rx(&u, addba_req(5, 1, 0, 64, 0, 0x200));
        ensure!(
            mgmt(&u)[3] == addba_resp_golden(0x0030, 5, 37, 0, 64, 0),
            "same token: REQUEST_DECLINED"
        );
        ensure!(u.dev.st.borrow().reo_cmds == r0 + 1, "no REO command");

        // Declines: TID 9 (TSPEC), delayed BA, a window over 64 (HT),
        // and buffer 0 → 64 on a fresh TID with a new token.
        rx(&u, addba_req(6, 1, 9, 64, 0, 0));
        rx(&u, addba_req(7, 0, 1, 64, 0, 0));
        rx(&u, addba_req(8, 1, 1, 128, 0, 0));
        let m = mgmt(&u);
        ensure!(
            m[4] == addba_resp_golden(0x0040, 6, 37, 9, 64, 0)
                && m[5] == addba_resp_golden(0x0050, 7, 38, 1, 64, 0)
                && m[6] == addba_resp_golden(0x0060, 8, 38, 1, 128, 0),
            "TID 9 declined; policy 0 / window 128 INVALID_QOS_PARAM"
        );
        ensure!(
            u.dev.st.borrow().reo_cmds == r0 + 1,
            "declines program nothing"
        );
        rx(&u, addba_req(9, 1, 5, 0, 100, 7));
        ensure!(
            mgmt(&u)[7] == addba_resp_golden(0x0070, 9, 0, 5, 64, 100),
            "buffer 0 → 64, the timeout echoed"
        );
        ensure!(tid_q(&u, 5).1 == 64, "TID 5 at window 64");

        // A new token on an active TID: the old session stops (REO update
        // of TID 0's queue — Linux's peer->rx_tid quirk — + WMI window 1)
        // and the new one starts.
        let w1 = u.dev.st.borrow().wmi.len();
        rx(&u, addba_req(10, 1, 5, 32, 0, 9));
        ensure!(
            mgmt(&u)[8] == addba_resp_golden(0x0080, 10, 0, 5, 32, 0),
            "new token accepted"
        );
        let (pa5, win5) = tid_q(&u, 5);
        let got = reorder(&u, w1);
        ensure!(
            got.len() == 2
                && got[0] == wmi::peer_rx_reorder_queue_setup_cmd(0, &BSSID, pa5, 5, 1, 1)
                && got[1] == wmi::peer_rx_reorder_queue_setup_cmd(0, &BSSID, pa5, 5, 1, 32)
                && win5 == 32,
            "RX_STOP (window 1) then RX_START (window 32) for TID 5"
        );
        ensure!(
            tid_q(&u, 0).1 == 1,
            "the stop's REO update hit TID 0 (Linux quirk)"
        );

        // DELBA from the originator for TID 5: stopped, no answer.
        let (w2, m2) = (u.dev.st.borrow().wmi.len(), mgmt(&u).len());
        rx(&u, delba_from_ap(5, 1, 37));
        let got = reorder(&u, w2);
        ensure!(
            got.len() == 1
                && got[0] == wmi::peer_rx_reorder_queue_setup_cmd(0, &BSSID, pa5, 5, 1, 1),
            "DELBA: TID 5 back to window 1"
        );
        ensure!(mgmt(&u).len() == m2, "no frame in answer to a DELBA");
        // A DELBA addressed to our (non-existent) TX session, a DELBA for
        // a TID without a session, a short ADDBA, and one from another
        // source: ignored.
        let w3 = u.dev.st.borrow().wmi.len();
        rx(&u, delba_from_ap(0, 0, 37));
        rx(&u, delba_from_ap(3, 1, 37));
        let mut short = addba_req(11, 1, 2, 64, 0, 0);
        short.truncate(32);
        rx(&u, short);
        let mut foreign = addba_req(12, 1, 2, 64, 0, 0);
        foreign[10..16].copy_from_slice(&GW);
        rx(&u, foreign);
        ensure!(
            reorder(&u, w3).is_empty() && mgmt(&u).len() == m2,
            "nothing programmed or answered"
        );

        // TID 6 session, then disconnect: AGG_STOP_DESTROY_STA stops the
        // sessions still valid (TIDs 0 and 6, window 1) without a DELBA;
        // then the deauth.
        rx(&u, addba_req(13, 1, 6, 64, 0, 0));
        let (pa6, _) = tid_q(&u, 6);
        let (w4, m4) = (u.dev.st.borrow().wmi.len(), mgmt(&u).len());
        let (r, _, _, _) = latched(|| run!(u.netdev.disassociate()));
        ensure!(r.is_ok(), "disassociate");
        let got = reorder(&u, w4);
        ensure!(
            got.len() == 2
                && got[0] == wmi::peer_rx_reorder_queue_setup_cmd(0, &BSSID, pa0, 0, 1, 1)
                && got[1] == wmi::peer_rx_reorder_queue_setup_cmd(0, &BSSID, pa6, 6, 1, 1),
            "teardown: RX_STOP for TIDs 0 and 6"
        );
        let m = mgmt(&u);
        ensure!(
            m.len() == m4 + 1 && m[m4][0] == 0xc0,
            "only the Deauthentication, no DELBA"
        );
        // Without HT (the default fixture): declined, nothing programmed.
        drop(u);
        {
            let v = up(wpa2_cfg())?;
            connect(&v)?;
            let r0 = v.dev.st.borrow().reo_cmds;
            rx(&v, addba_req(1, 1, 0, 64, 0, 0));
            ensure!(
                mgmt(&v)[2] == addba_resp_golden(0x0020, 1, 37, 0, 64, 0)
                    && v.dev.st.borrow().reo_cmds == r0,
                "no HT: REQUEST_DECLINED"
            );
        }

        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_rx_ba_session);

/// `ieee80211_send_delba` (recipient, reason QSTA_TIMEOUT) and the ADDBA
/// / DELBA parsers against literal frames.
fn smoke_ath11k_int_back_frames_golden() -> TestResult {
    use super::mac_frame as frame;
    check(|| {
        // DA = AP, SA = us, BSSID = AP; category 3, action 2, params
        // tid 3 << 12 | recipient (0) << 11 = 0x3000, reason 39.
        let mut g = vec![0xd0, 0x00, 0x00, 0x00];
        g.extend_from_slice(&BSSID);
        g.extend_from_slice(&OWN);
        g.extend_from_slice(&BSSID);
        g.extend_from_slice(&[0x00, 0x00, 0x03, 0x02, 0x00, 0x30, 0x27, 0x00]);
        ensure!(
            frame::build_delba(&OWN, &BSSID, &BSSID, 3, frame::WLAN_BACK_RECIPIENT, 39) == g,
            "DELBA golden"
        );
        let mut i = g.clone();
        i[27] |= 0x08; // initiator bit 11
        ensure!(
            frame::parse_delba(&i) == Some((3, 1)),
            "DELBA parse (initiator)"
        );
        ensure!(frame::parse_delba(&g[..28]).is_none(), "short DELBA");
        let r = addba_req(0x42, 1, 7, 64, 0x1234, 0xabc);
        ensure!(
            r[24..33] == [0x03, 0x00, 0x42, 0x1e, 0x10, 0x34, 0x12, 0xc0, 0xab],
            "ADDBA Request literal"
        );
        ensure!(
            frame::parse_addba_req(&r)
                == Some(frame::AddbaReq {
                    dialog_token: 0x42,
                    timeout: 0x1234,
                    ssn: 0xabc,
                    policy: 1,
                    tid: 7,
                    buf_size: 64,
                }),
            "ADDBA Request parse"
        );
        ensure!(frame::parse_addba_req(&r[..32]).is_none(), "short ADDBA");
        let mut wrong = r.clone();
        wrong[25] = 1;
        ensure!(
            frame::parse_addba_req(&wrong).is_none(),
            "not an ADDBA Request"
        );
        ensure!(
            frame::build_addba_resp(&OWN, &BSSID, &BSSID, 7, 0x42, 0, 1, 64, 0x1234)
                == addba_resp_golden(0, 0x42, 0, 7, 64, 0x1234),
            "ADDBA Response builder golden"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_back_frames_golden
);

/// PEER_STA_KICKOUT for the AP is a CQM packet-loss report only
/// (`ieee80211_report_low_ack`): the runtime loop keeps the link. A beacon
/// miss whose AP probe goes unacknowledged is the link loss that tears the
/// link down and drops the carrier.
fn smoke_ath11k_int_link_loss() -> TestResult {
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let w = [
            u32::from_le_bytes([BSSID[0], BSSID[1], BSSID[2], BSSID[3]]),
            u32::from_le_bytes([BSSID[4], BSSID[5], 0, 0]),
        ];
        u.dev.st.borrow_mut().world.events.push_back(wmi_event(
            wmi::WMI_PEER_STA_KICKOUT_EVENTID,
            &[tlv(wmi::WMI_TAG_PEER_STA_KICKOUT_EVENT, &le(&w))],
        ));
        let (_, err, _, _) = latched(|| pump(&u, 5));
        ensure!(err == 0, "kickout latches no link-loss step");
        ensure!(u.netdev.link_up(), "carrier stays on after a kickout");
        ensure!(*LINK_SEEN.lock() == [true], "no carrier-off event");
        ensure!(DISC_SEEN.lock().is_empty(), "no disconnect reported");
        ensure!(
            u.netdev.stats.link_losses.load(Ordering::Relaxed) == 0,
            "no link loss"
        );
        ensure!(!run!(u.shared.lock()).dp.peers.is_empty(), "AP peer kept");

        // Beacon miss with the AP gone (TQM drops the probes).
        u.dev.st.borrow_mut().tx_rel = TxRel::Tqm {
            reason: super::dp_ring::tqm::CMD_REMOVE_TX,
            peer: AP_PEER_ID as u32,
            tries: 1,
        };
        let mut roam = Vec::new();
        for v in [0u32, super::mac::WMI_ROAM_REASON_BEACON_MISS, 0] {
            roam.extend_from_slice(&v.to_le_bytes());
        }
        u.dev.st.borrow_mut().world.events.push_back(wmi_event(
            wmi::WMI_ROAM_EVENTID,
            &[tlv(wmi::WMI_TAG_ROAM_EVENT, &roam)],
        ));
        let (_, err, _, stage) = latched(|| pump(&u, 400));
        ensure!(
            err == super::mac::step::LINK_BEACON_LOSS,
            "beacon loss latched"
        );
        ensure!(
            stage == narf_memory::diag::WifiStage::Scan,
            "stage back to scan"
        );
        ensure!(!u.netdev.link_up(), "carrier off");
        ensure!(*LINK_SEEN.lock() == [true, false], "carrier on, then off");
        ensure!(
            *DISC_SEEN.lock() == [(4, false)],
            "nl80211: local deauth, reason 4 (DISASSOC_DUE_TO_INACTIVITY)"
        );
        ensure!(
            u.netdev.stats.link_losses.load(Ordering::Relaxed) == 1,
            "one link loss"
        );
        ensure!(run!(u.shared.lock()).dp.peers.is_empty(), "AP peer gone");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_link_loss);

/// The reason cfg80211 reports when the association goes away
/// (`__cfg80211_disconnected` → `nl80211_send_disconnected`): a
/// Deauthentication / Disassociation from the AP gives its reason code
/// and `DISCONNECTED_BY_AP`; a local disconnect gives the reason of the
/// frame mac80211 sent (3); beacon / connection loss reason 4. The
/// nl80211 attributes are pinned as bytes.
fn smoke_ath11k_int_disconnect_reason() -> TestResult {
    use super::mac_frame as frame;
    use super::mac_tests::mgmt_rx_event;
    check(|| {
        // nl80211 attribute bytes (native endian; x86_64 LE): ifindex 5,
        // REASON_CODE (54) = 7, DISCONNECTED_BY_AP (71) flag.
        let a = narf_wireless::nl80211::disconnect_attrs(5, 7, true);
        ensure!(
            a == [
                8, 0, 3, 0, 5, 0, 0, 0, // IFINDEX
                6, 0, 54, 0, 7, 0, 0, 0, // REASON_CODE + pad
                4, 0, 71, 0, // DISCONNECTED_BY_AP
            ],
            "disconnect attrs from the AP"
        );
        ensure!(
            narf_wireless::nl80211::disconnect_attrs(5, 0, false) == [8, 0, 3, 0, 5, 0, 0, 0],
            "reason 0 omitted, no flag for a local disconnect"
        );

        for (stype, reason) in [(frame::stype::DEAUTH, 7u16), (frame::stype::DISASSOC, 8)] {
            let u = up(wpa2_cfg())?;
            connect(&u)?;
            let mut f = frame::mgmt_hdr(stype, &OWN, &BSSID, &BSSID);
            f.extend_from_slice(&reason.to_le_bytes());
            u.dev
                .st
                .borrow_mut()
                .world
                .events
                .push_back(mgmt_rx_event(6, 60, 2437, 0, &f));
            let (_, err, _, _) = latched(|| pump(&u, 5));
            ensure!(err == super::mac::step::LINK_DEAUTH_RX, "deauth RX latched");
            ensure!(!u.netdev.link_up(), "carrier off");
            ensure!(
                *DISC_SEEN.lock() == [(reason, true)],
                "nl80211: the AP's reason, DISCONNECTED_BY_AP"
            );
            ensure!(
                u.dev
                    .st
                    .borrow()
                    .world
                    .mgmt
                    .last()
                    .is_some_and(|f| f[0] != 0xc0),
                "a deauth from the AP is not answered"
            );
        }

        // A deauth for another BSSID or another station is ignored.
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let other = [0x02, 0x99, 0x99, 0x99, 0x99, 0x99];
        let mut f = frame::mgmt_hdr(frame::stype::DEAUTH, &other, &BSSID, &BSSID);
        f.extend_from_slice(&7u16.to_le_bytes());
        u.dev
            .st
            .borrow_mut()
            .world
            .events
            .push_back(mgmt_rx_event(6, 60, 2437, 0, &f));
        pump(&u, 5);
        ensure!(
            u.netdev.link_up() && DISC_SEEN.lock().is_empty(),
            "deauth to another DA ignored"
        );

        // Beacon loss: WMI_ROAM BEACON_MISS and the AP is gone: the directed
        // Null probes ieee80211_mgd_probe_ap sends at once go unacknowledged,
        // so ieee80211_sta_connection_lost(.., 4, tx = false) disconnects
        // without waiting for ath11k's 3 s connection_loss_work.
        u.dev.st.borrow_mut().tx_rel = TxRel::Tqm {
            reason: super::dp_ring::tqm::CMD_REMOVE_TX,
            peer: AP_PEER_ID as u32,
            tries: 1,
        };
        let w = |v: u32| v.to_le_bytes();
        let mut roam = Vec::new();
        for v in [0u32, super::mac::WMI_ROAM_REASON_BEACON_MISS, 0] {
            roam.extend_from_slice(&w(v));
        }
        u.dev.st.borrow_mut().world.events.push_back(wmi_event(
            wmi::WMI_ROAM_EVENTID,
            &[tlv(wmi::WMI_TAG_ROAM_EVENT, &roam)],
        ));
        let (_, err, _, _) = latched(|| pump(&u, 400));
        ensure!(
            err == super::mac::step::LINK_BEACON_LOSS,
            "beacon loss latched"
        );
        ensure!(
            *DISC_SEEN.lock() == [(4, false)],
            "nl80211: reason 4, locally generated"
        );
        ensure!(
            u.dev
                .st
                .borrow()
                .world
                .mgmt
                .last()
                .is_some_and(|f| f[0] != 0xc0),
            "no Deauthentication after a failed AP probe (tx = false)"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_disconnect_reason
);

/// PEER_MAP never arrives: the connect fails with the mac step, the
/// carrier stays off.
fn smoke_ath11k_int_peer_map_timeout() -> TestResult {
    check(|| {
        let u = up(FwCfg {
            peer_map: false,
            ..wpa2_cfg()
        })?;
        scan6(&u)?;
        let (r, err, _, _) = latched(|| run!(u.netdev.associate(wpa2_req())));
        ensure!(r.is_err(), "associate fails");
        ensure!(
            err == super::mac::step::PEER_MAP_TIMEOUT,
            "PEER_MAP timeout latched"
        );
        ensure!(
            !u.netdev.link_up() && LINK_SEEN.lock().is_empty(),
            "carrier never on"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_peer_map_timeout);

/// Bring-up failures in the DP phase: each latches its own step, the
/// firmware is stopped (`wlan_mode OFF`) and the core is left failed.
fn smoke_ath11k_int_dp_bring_up_failures() -> TestResult {
    check(|| {
        // No DP parameters for the chip.
        let (mut core, mut hooks, _dev) = rig(script(), FwCfg::default(), SIZES);
        hooks.cfg = None;
        let (r, err, _, _) = bring_up(&mut core, &mut hooks);
        ensure!(
            r.map_err(|e| e.step) == Err(runtime::step::DP_UNSUPPORTED)
                && err == runtime::step::DP_UNSUPPORTED,
            "DP unsupported → 250"
        );
        ensure!(
            core.qmi.stops == 1 && matches!(core.state, CoreState::Failed(_)),
            "firmware stopped, core failed"
        );

        // DP alloc fails (the idle list would need the scatter path).
        let big = DpRingSizes {
            n_link_desc: Some(dp_ring::DP_LINK_DESC_ALLOC_SIZE_THRESH / 8 + 1),
            ..SMALL
        };
        let (mut core, mut hooks, _dev) = rig(script(), FwCfg::default(), big);
        let (r, err, _, _) = bring_up(&mut core, &mut hooks);
        let s = r.map_err(|e| e.step).err().ok_or("DP alloc must fail")?;
        ensure!(
            (s == dp_ring::step::LINK_DESC_BANKS || s == dp_ring::step::SCATTER_UNSUPPORTED)
                && err == s,
            "DP alloc failure latched with its dp_ring step"
        );
        ensure!(
            core.qmi.stops == 1 && !core.hif_started && hooks.dp.is_none(),
            "before HIF start: firmware stopped, no DP"
        );

        // The target never answers HTT VERSION_REQ.
        let (mut core, mut hooks, _dev) = rig(
            Script {
                htt_version_conf: false,
                ..script()
            },
            FwCfg::default(),
            SMALL,
        );
        let t0 = clock();
        let (r, err, _, _) = bring_up(&mut core, &mut hooks);
        ensure!(
            r.map_err(|e| e.step) == Err(htt::step::VERSION_TIMEOUT)
                && err == htt::step::VERSION_TIMEOUT,
            "HTT version timeout → 225"
        );
        ensure!(
            clock() - t0 >= htt::HTT_TARGET_VERSION_TIMEOUT_MS,
            "after 3 s"
        );
        ensure!(
            core.qmi.stops == 1 && !core.hif_started,
            "HIF stopped, firmware stopped"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_dp_bring_up_failures
);

/// `DpHooks` with the HTT endpoint lost before `pdev_create`: the first
/// SRING_SETUP cannot be sent.
struct LoseHtt(DpHooks);

impl CoreHooks<CeHif<Io, DevIrq>, TestQmi> for LoseHtt {
    fn dp_alloc(&mut self, core: &mut TCore) -> Result<(), TransportError> {
        self.0.dp_alloc(core)
    }
    fn pdev_reo_setup(&mut self, core: &mut TCore) -> Result<(), TransportError> {
        self.0.pdev_reo_setup(core)
    }
    async fn htt_ver_req(&mut self, core: &mut TCore) -> Result<(), TransportError> {
        self.0.htt_ver_req(core).await
    }
    async fn pdev_create(&mut self, core: &mut TCore) -> Result<(), TransportError> {
        core.htt_ep = None;
        self.0.pdev_create(core).await
    }
    fn irq_enable(&mut self, core: &mut TCore) {
        self.0.irq_enable(core)
    }
}

fn smoke_ath11k_int_pdev_create_failure() -> TestResult {
    check(|| {
        let (mut core, hooks, _dev) = rig(script(), FwCfg::default(), SIZES);
        let mut h = LoseHtt(hooks);
        let (r, err, detail, stage) = bring_up(&mut core, &mut h);
        ensure!(
            r.map_err(|e| e.step) == Err(runtime::step::SRING_SETUP_SEND)
                && err == runtime::step::SRING_SETUP_SEND
                && detail == super::core::step::HTT_SEND,
            "SRING_SETUP #0 send failure → 253 (detail 0 << 16 | 139)"
        );
        ensure!(
            stage == narf_memory::diag::WifiStage::Commands,
            "stage stays commands (no data path)"
        );
        ensure!(
            core.qmi.stops == 1 && !core.hif_started && !h.0.irqs_enabled,
            "unwound before irq enable"
        );
        // The mac layer needs the bring-up events.
        let (core, _h, _dev) = rig(script(), FwCfg::default(), SIZES);
        ensure!(
            runtime::device_caps(&core).map_err(|e| (e.step, e.detail))
                == Err((runtime::step::MAC_CAPS, 3)),
            "no EXT / READY → 255 detail 3"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_pdev_create_failure
);

// ── Ethernet → 802.11 (tx_hdr) ────────────────────────────────────

fn sta(wme: bool, authorized: bool, protected: bool) -> StaTx {
    StaTx {
        own: OWN,
        bssid: BSSID,
        wme,
        four_addr: false,
        authorized,
        protected,
    }
}

/// `ieee80211_build_hdr` for a station, `cfg80211_classify8021d`,
/// `ieee80211_select_queue`, port control and the encapsulations.
fn smoke_ath11k_int_tx_hdr_golden() -> TestResult {
    check(|| {
        let mut seq = SeqState::default();
        let eth = ipv4_frame(&GW, &OWN, 0xb8, &[0xaa]);
        let b = tx_hdr::build_sta_data(&eth, &sta(false, true, false), &mut seq)
            .map_err(|_| "build")?;
        // Non-QoS: FC 0x0108, no QoS control, seq from the vif counter,
        // priority forced to 0 / AC BE ("required for correct WPA/11i MIC").
        let mut g = vec![0x08, 0x01, 0, 0];
        g.extend_from_slice(&BSSID);
        g.extend_from_slice(&OWN);
        g.extend_from_slice(&GW);
        g.extend_from_slice(&[0x00, 0x00]);
        g.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00]);
        g.extend_from_slice(&eth[14..]);
        ensure!(
            b.frame == g && b.tid == 0 && b.ac == tx_hdr::ac::BE,
            "non-QoS golden"
        );
        let b2 = tx_hdr::build_sta_data(&eth, &sta(false, true, false), &mut seq)
            .map_err(|_| "build")?;
        ensure!(
            b2.frame[22..24] == [0x10, 0x00],
            "next sequence number (+0x10)"
        );

        // QoS: QoS Data subtype + QoS control (TID, normal ack), per-TID seq.
        let mut seq = SeqState::default();
        let b =
            tx_hdr::build_sta_data(&eth, &sta(true, true, true), &mut seq).map_err(|_| "build")?;
        ensure!(
            b.frame[0..2] == [0x88, 0x41]
                && b.frame[24..26] == [6, 0]
                && b.tid == 6
                && b.ac == tx_hdr::ac::VO,
            "QoS + Protected, EF → TID 6 / VO"
        );
        ensure!(
            seq.tid[6] == 0x10 && seq.global == 0,
            "TID 6 counter advanced"
        );

        // ieee80211_nullfunc_get: connection monitoring uses QoS Null
        // only when the associated AP negotiated WMM. It is protected
        // after the pairwise key is installed, uses TID 7 / AC VO and
        // deliberately has sequence control zero.
        let qn = tx_hdr::build_sta_nullfunc(&sta(true, true, true));
        ensure!(
            qn.frame[0..2] == [0xc8, 0x41]
                && qn.frame[4..10] == BSSID
                && qn.frame[10..16] == OWN
                && qn.frame[16..22] == BSSID
                && qn.frame[22..26] == [0, 0, 7, 0]
                && qn.tid == 7
                && qn.ac == tx_hdr::ac::VO,
            "protected QoS Null probe"
        );
        let n = tx_hdr::build_sta_nullfunc(&sta(false, true, true));
        ensure!(
            n.frame.as_slice()
                == [
                    0x48, 0x41, 0, 0, BSSID[0], BSSID[1], BSSID[2], BSSID[3], BSSID[4], BSSID[5],
                    OWN[0], OWN[1], OWN[2], OWN[3], OWN[4], OWN[5], BSSID[0], BSSID[1], BSSID[2],
                    BSSID[3], BSSID[4], BSSID[5], 0, 0,
                ]
                && n.tid == 0
                && n.ac == tx_hdr::ac::BE,
            "protected non-QoS Null probe"
        );

        // cfg80211_classify8021d (RFC 8325 §2.3 / §4).
        let cases: [(u8, u8); 9] = [
            (0x00, 0), // DF
            (0x20, 1), // CS1 (dscp 8)
            (0x28, 0), // AF11 (dscp 10)
            (0x48, 3), // AF21 (dscp 18)
            (0x60, 4), // CS3 (dscp 24)
            (0x88, 4), // AF41 (dscp 34)
            (0xa0, 5), // CS5 (dscp 40)
            (0xb8, 6), // EF (dscp 46)
            (0xc0, 7), // CS6 (dscp 48)
        ];
        for (tos, up) in cases {
            ensure!(
                tx_hdr::classify8021d(&ipv4_frame(&GW, &OWN, tos, &[0])) == up,
                "DSCP → UP"
            );
        }
        let mut v6 = GW.to_vec();
        v6.extend_from_slice(&OWN);
        v6.extend_from_slice(&[0x86, 0xdd, 0x6b, 0x80, 0, 0]); // TC 0xb8
        ensure!(tx_hdr::classify8021d(&v6) == 6, "IPv6 traffic class");
        let mut arp = GW.to_vec();
        arp.extend_from_slice(&OWN);
        arp.extend_from_slice(&[0x08, 0x06, 0, 1]);
        ensure!(
            tx_hdr::select_queue(&arp, true) == (0, tx_hdr::ac::BE),
            "ARP → BE"
        );
        let mut pae = BSSID.to_vec();
        pae.extend_from_slice(&OWN);
        pae.extend_from_slice(&[0x88, 0x8e, 1, 3]);
        ensure!(
            tx_hdr::select_queue(&pae, true) == (7, tx_hdr::ac::VO),
            "EAPOL → 7"
        );

        // Port control: before authorization only our own EAPOL.
        let mut seq = SeqState::default();
        ensure!(
            tx_hdr::build_sta_data(&eth, &sta(true, false, false), &mut seq) == Err(1),
            "data before authorization: -EPERM"
        );
        ensure!(
            tx_hdr::build_sta_data(&pae, &sta(true, false, false), &mut seq).is_ok(),
            "own EAPOL passes"
        );
        let mut foreign = pae.clone();
        foreign[6..12].copy_from_slice(&GW);
        ensure!(
            tx_hdr::build_sta_data(&foreign, &sta(true, false, false), &mut seq) == Err(1),
            "bridged EAPOL refused"
        );

        // Bridge tunnel for IPX / AARP; 802.3 length frames keep their LLC.
        let mut ipx = GW.to_vec();
        ipx.extend_from_slice(&OWN);
        ipx.extend_from_slice(&[0x81, 0x37, 0xff, 0xff]);
        let b = tx_hdr::build_sta_data(&ipx, &sta(false, true, false), &mut seq)
            .map_err(|_| "build")?;
        ensure!(
            b.frame[24..32] == [0xaa, 0xaa, 0x03, 0, 0, 0xf8, 0x81, 0x37],
            "IPX: bridge-tunnel SNAP"
        );
        let mut llc = GW.to_vec();
        llc.extend_from_slice(&OWN);
        llc.extend_from_slice(&[0x00, 0x03, 0x42, 0x42, 0x03]);
        let b = tx_hdr::build_sta_data(&llc, &sta(false, true, false), &mut seq)
            .map_err(|_| "build")?;
        ensure!(
            b.frame.len() == 24 + 3 && b.frame[24..] == [0x42, 0x42, 0x03],
            "802.3 length frame: no encapsulation"
        );
        ensure!(
            tx_hdr::build_sta_data(&[0; 13], &sta(false, true, false), &mut seq) == Err(22),
            "short frame: -EINVAL"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_tx_hdr_golden);

/// `ieee80211_tx_h_sequence`: management frames, non-QoS data and
/// group-addressed QoS data share `sdata->sequence_number`; unicast QoS
/// data uses `sta->tid_seq[tid]`; control frames and QoS Null keep their
/// sequence control. Over the device: the authentication, association
/// and deauthentication frames the firmware receives carry 0x000, 0x010,
/// 0x020 (EAPOL to the WMM AP is QoS data on TID 7), and the counter
/// survives the disconnect (the vif outlives the AP's `sta_info`).
fn smoke_ath11k_int_mgmt_seq_shared() -> TestResult {
    use super::mac_frame as frame;
    check(|| {
        let mut seq = SeqState::default();
        // Open System Authentication, sequence control 0 from the builder.
        let mut auth = frame::build_auth_open(&OWN, &BSSID);
        tx_hdr::tx_h_sequence(&mut auth, &mut seq);
        let mut g = vec![0xb0, 0x00, 0x00, 0x00];
        g.extend_from_slice(&BSSID);
        g.extend_from_slice(&OWN);
        g.extend_from_slice(&BSSID);
        g.extend_from_slice(&[0x00, 0x00]);
        g.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);
        ensure!(auth == g, "auth golden: seq 0");
        // Non-QoS data continues the same counter: 0x010.
        let eth = ipv4_frame(&GW, &OWN, 0, &[1]);
        let d = tx_hdr::build_sta_data(&eth, &sta(false, true, false), &mut seq)
            .map_err(|_| "build")?;
        ensure!(d.frame[22..24] == [0x10, 0x00], "non-QoS data: 0x010");
        // The next management frame: 0x020.
        let mut deauth = frame::build_deauth(&OWN, &BSSID, 3);
        tx_hdr::tx_h_sequence(&mut deauth, &mut seq);
        ensure!(deauth[22..24] == [0x20, 0x00], "deauth: 0x020");
        // Unicast QoS data: TID 5's own counter; the vif counter stays.
        let mut q = vec![0x88, 0x01, 0, 0];
        q.extend_from_slice(&BSSID);
        q.extend_from_slice(&OWN);
        q.extend_from_slice(&GW);
        q.extend_from_slice(&[0xff, 0xff, 0x05, 0x00]);
        tx_hdr::tx_h_sequence(&mut q, &mut seq);
        ensure!(
            q[22..24] == [0x00, 0x00] && seq.tid[5] == 0x10 && seq.global == 0x30,
            "QoS unicast: tid_seq[5]"
        );
        // Group-addressed QoS data: the vif counter (802.11-2012 9.3.2.10).
        let mut gq = q.clone();
        gq[4..10].copy_from_slice(&[0xff; 6]);
        tx_hdr::tx_h_sequence(&mut gq, &mut seq);
        ensure!(gq[22..24] == [0x30, 0x00], "group QoS: 0x030");
        // QoS Null (FC 0x00c8) and a control frame (PS-Poll, FC 0x00a4)
        // are left alone.
        let mut qn = q.clone();
        qn[0] = 0xc8;
        qn[22..24].copy_from_slice(&[0xab, 0xcd]);
        tx_hdr::tx_h_sequence(&mut qn, &mut seq);
        let mut ctl = vec![0xa4, 0x00, 0x01, 0xc0];
        ctl.extend_from_slice(&BSSID);
        ctl.extend_from_slice(&OWN);
        ctl.extend_from_slice(&[0u8; 10]);
        let ctl0 = ctl.clone();
        tx_hdr::tx_h_sequence(&mut ctl, &mut seq);
        ensure!(
            qn[22..24] == [0xab, 0xcd] && ctl == ctl0 && seq.global == 0x40,
            "QoS Null / control untouched"
        );
        // sta_info freed: tid_seq goes, sdata->sequence_number stays.
        seq.sta_destroyed();
        ensure!(seq.tid == [0; 16] && seq.global == 0x40, "sta destroyed");
        // u16 wrap (frag bits stay 0).
        seq.global = 0xfff0;
        let mut w = frame::build_deauth(&OWN, &BSSID, 3);
        tx_hdr::tx_h_sequence(&mut w, &mut seq);
        ensure!(w[22..24] == [0xf0, 0xff] && seq.global == 0, "wrap");

        // Over the device.
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let (r, _, _, _) = latched(|| run!(u.netdev.disassociate()));
        ensure!(r.is_ok(), "disassociate");
        let st = u.dev.st.borrow();
        let seqs: Vec<(u8, [u8; 2])> = st
            .world
            .mgmt
            .iter()
            .map(|f| (f[0], [f[22], f[23]]))
            .collect();
        ensure!(
            seqs == [
                (0xb0, [0x00, 0x00]),
                (0x00, [0x10, 0x00]),
                (0xc0, [0x20, 0x00])
            ],
            "auth 0x000, assoc 0x010, deauth 0x020"
        );
        drop(st);
        ensure!(
            run!(u.shared.lock()).vdev(0).unwrap().link.seq.global == 0x30,
            "vif counter survives the AP's sta_info"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_mgmt_seq_shared);

// ── command-line autoconnect (bring-up aid) ───────────────────────

/// `ath11k.*` parameters: parse, key derivation, rejects.
fn smoke_ath11k_int_autoconnect_cmdline() -> TestResult {
    use super::autoconnect::{parse, unescape, AutoCfg, CfgError};
    check(|| {
        ensure!(
            parse("quiet root=PARTLABEL=NARF_ROOT") == Ok(None),
            "nothing asked"
        );
        ensure!(parse("ath11k.scan=0") == Ok(None), "scan=0 is off");
        ensure!(
            parse("ath11k.scan=1")
                == Ok(Some(AutoCfg {
                    ssid: None,
                    pmk: None,
                    passphrase: None,
                })),
            "scan only"
        );
        ensure!(
            parse("ath11k.ssid=narf-ap")
                == Ok(Some(AutoCfg {
                    ssid: Some(SSID.to_vec()),
                    pmk: None,
                    passphrase: None,
                })),
            "open network"
        );
        let hex: alloc::string::String = PMK.iter().map(|b| alloc::format!("{:02x}", b)).collect();
        let line = alloc::format!("ath11k.ssid=narf-ap ath11k.psk={}", hex);
        ensure!(
            parse(&line)
                == Ok(Some(AutoCfg {
                    ssid: Some(SSID.to_vec()),
                    pmk: Some(PMK),
                    passphrase: None,
                })),
            "WPA2 with a PMK"
        );
        // IEEE 802.11-2020 Annex J.4.2 test vector: passphrase
        // "password", SSID "IEEE".
        let want: [u8; 32] = [
            0xf4, 0x2c, 0x6f, 0xc5, 0x2d, 0xf0, 0xeb, 0xef, 0x9e, 0xbb, 0x4b, 0x90, 0xb3, 0x8a,
            0x5f, 0x90, 0x2e, 0x83, 0xfe, 0x1b, 0x13, 0x5a, 0x70, 0xe2, 0x3a, 0xed, 0x76, 0x2e,
            0x97, 0x10, 0xa1, 0x2e,
        ];
        ensure!(
            parse("ath11k.passphrase=password ath11k.ssid=IEEE")
                == Ok(Some(AutoCfg {
                    ssid: Some(b"IEEE".to_vec()),
                    pmk: Some(want),
                    passphrase: Some(b"password".to_vec()),
                })),
            "passphrase → PBKDF2-SHA1 PMK + the SAE password"
        );
        ensure!(
            unescape("my%20net") == Some(b"my net".to_vec()) && unescape("bad%2").is_none(),
            "%XX escapes"
        );
        ensure!(
            parse("ath11k.ssid=") == Err(CfgError::BadSsid),
            "empty SSID"
        );
        ensure!(
            parse("ath11k.ssid=0123456789012345678901234567890123") == Err(CfgError::BadSsid),
            "SSID > 32 bytes"
        );
        ensure!(
            parse("ath11k.ssid=x ath11k.psk=abcd") == Err(CfgError::BadPsk),
            "short PSK"
        );
        ensure!(
            parse("ath11k.ssid=x ath11k.passphrase=short") == Err(CfgError::BadPassphrase),
            "passphrase < 8"
        );
        ensure!(
            parse(&alloc::format!("ath11k.psk={}", hex)) == Err(CfgError::KeyWithoutSsid),
            "key without SSID"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_autoconnect_cmdline
);

/// The autoconnect attempt on the fake device: directed scan, strongest
/// matching WPA2 BSS, connect, carrier on.
fn smoke_ath11k_int_autoconnect_attempt() -> TestResult {
    use super::autoconnect::{attempt, pick, AutoCfg};
    use narf_wireless::scan::BssSecurity;
    check(|| {
        let mk = |b: u8, rssi: i8, security| narf_wireless::BssInfo {
            bssid: [2, 0, 0, 0, 0, b],
            ssid: SSID.to_vec(),
            frequency_mhz: 2437,
            channel: 6,
            rssi,
            security,
        };
        let list = [
            mk(1, -70, BssSecurity::Wpa2),
            mk(2, -40, BssSecurity::Wpa2),
            mk(3, -30, BssSecurity::Wpa3),
            mk(4, -20, BssSecurity::Open),
        ];
        ensure!(
            pick(&list, SSID, true).map(|b| b.bssid[5]) == Some(2),
            "strongest WPA2 BSS"
        );
        ensure!(
            pick(&list, SSID, false).map(|b| b.bssid[5]) == Some(4),
            "open BSS"
        );
        ensure!(pick(&list, b"other", true).is_none(), "SSID must match");

        let u = up(wpa2_cfg())?;
        let cfg = AutoCfg {
            ssid: Some(SSID.to_vec()),
            pmk: Some(PMK),
            passphrase: None,
        };
        let (r, err, _, stage) = latched(|| run!(attempt(u.netdev.as_ref(), &cfg)));
        ensure!(r == Ok(Some(BSSID)) && err == 0, "connected");
        ensure!(
            stage == narf_memory::diag::WifiStage::Connected && u.netdev.link_up(),
            "stage connected, carrier on"
        );
        let st = u.dev.st.borrow();
        let scan = st
            .wmi
            .iter()
            .find(|c| c.cmd_id == wmi::WMI_START_SCAN_CMDID)
            .ok_or("START_SCAN")?;
        ensure!(
            scan.buf.windows(SSID.len()).any(|w| w == SSID),
            "directed (active) scan carries the SSID"
        );
        drop(st);
        let wrong = AutoCfg {
            ssid: Some(b"nope".to_vec()),
            pmk: None,
            passphrase: None,
        };
        let (r, _, _, _) = latched(|| run!(attempt(u.netdev.as_ref(), &wrong)));
        ensure!(r.is_err(), "no matching BSS → error, no association");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_autoconnect_attempt
);

// ── checksum offload ──────────────────────────────────────────────

/// An IPv4 / TCP frame (checksum field 0) 10.0.0.2:5000 → 10.0.0.1:5001.
fn tcp4_frame(da: &[u8; 6], sa: &[u8; 6], payload: &[u8]) -> Vec<u8> {
    let mut f = da.to_vec();
    f.extend_from_slice(sa);
    f.extend_from_slice(&[0x08, 0x00]);
    let total = 40 + payload.len() as u8;
    f.extend_from_slice(&[0x45, 0, 0, total, 0, 1, 0x40, 0, 64, 6, 0, 0]);
    f.extend_from_slice(&[10, 0, 0, 2, 10, 0, 0, 1]);
    f.extend_from_slice(&[0x13, 0x88, 0x13, 0x89, 0, 0, 0, 1, 0, 0, 0, 0]);
    f.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    f.extend_from_slice(payload);
    f
}

/// An IPv6 / UDP frame fe80::1:5000 → fe80::2:5001 (checksum field 0).
fn udp6_frame(payload: &[u8]) -> Vec<u8> {
    let mut f = GW.to_vec();
    f.extend_from_slice(&OWN);
    f.extend_from_slice(&[0x86, 0xdd]);
    let ulen = 8 + payload.len() as u16;
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&ulen.to_be_bytes());
    f.extend_from_slice(&[17, 64]);
    let mut a = [0u8; 16];
    a[0] = 0xfe;
    a[1] = 0x80;
    a[15] = 1;
    f.extend_from_slice(&a);
    a[15] = 2;
    f.extend_from_slice(&a);
    f.extend_from_slice(&[0x13, 0x88, 0x13, 0x89]);
    f.extend_from_slice(&ulen.to_be_bytes());
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(payload);
    f
}

/// `CHECKSUM_PARTIAL` seeds and refusals, RX checksum verdicts. Seeds
/// are the folded pseudo-header sums Linux leaves in the field
/// (`tcp_v4_send_check`: `~tcp_v4_check(len, saddr, daddr, 0)`), worked
/// by hand: IPv4 0x0a00 + 0x0002 + 0x0a00 + 0x0001 + 6 + 24 = 0x1421;
/// IPv6 2 × 0xfe80 + 1 + 2 + 17 + 12 = 0x1fd20 → 0xfd21.
fn smoke_ath11k_tx_csum_prepare() -> TestResult {
    use super::tx_offload::{csum_partial_prepare, rx_meta};
    use narf_net::L4CsumKind::{Tcp, Udp};
    check(|| {
        let mut f = tcp4_frame(&GW, &OWN, &[1, 2, 3, 4]);
        ensure!(csum_partial_prepare(&mut f, Tcp) == Ok(()), "IPv4 TCP");
        ensure!(f[14 + 20 + 16..14 + 20 + 18] == [0x14, 0x21], "TCP seed");
        let mut g = f.clone();
        ensure!(
            csum_partial_prepare(&mut g, Tcp) == Ok(()) && g == f,
            "re-preparing a seeded frame is idempotent"
        );
        let mut u = udp6_frame(&[9, 9, 9, 9]);
        ensure!(csum_partial_prepare(&mut u, Udp) == Ok(()), "IPv6 UDP");
        ensure!(u[14 + 40 + 6..14 + 40 + 8] == [0xfd, 0x21], "UDP seed");

        // Refusals: frame untouched, the stack must checksum it.
        let mut mf = tcp4_frame(&GW, &OWN, &[1]);
        mf[14 + 6] = 0x20;
        let mut off = tcp4_frame(&GW, &OWN, &[1]);
        off[14 + 6] = 0;
        off[14 + 7] = 8;
        let mut pad = tcp4_frame(&GW, &OWN, &[1]);
        pad.push(0);
        let mut doff = tcp4_frame(&GW, &OWN, &[1]);
        doff[14 + 20 + 12] = 0x40;
        let mut ext = udp6_frame(&[1]);
        ext[14 + 6] = 0;
        let mut ulen = udp6_frame(&[1]);
        ulen[14 + 40 + 5] += 1;
        let mut vlan = tcp4_frame(&GW, &OWN, &[1]);
        vlan[12] = 0x81;
        vlan[13] = 0x00;
        let mut arp = ipv4_frame(&GW, &OWN, 0, &[1]);
        arp[12] = 0x08;
        arp[13] = 0x06;
        let bad: [(&str, Vec<u8>, narf_net::L4CsumKind); 10] = [
            ("UDP kind on TCP", tcp4_frame(&GW, &OWN, &[1]), Udp),
            ("TCP kind on UDP", udp6_frame(&[1]), Tcp),
            ("IPv4 MF fragment", mf, Tcp),
            ("IPv4 fragment offset", off, Tcp),
            ("IPv4 length != frame (padding)", pad, Tcp),
            ("TCP data offset < 5", doff, Tcp),
            ("IPv6 extension header", ext, Udp),
            ("UDP length != payload length", ulen, Udp),
            ("in-band VLAN tag", vlan, Tcp),
            ("ARP", arp.clone(), Tcp),
        ];
        for (what, frame, kind) in bad.iter() {
            let mut x = frame.clone();
            if csum_partial_prepare(&mut x, *kind) != Err(super::tx_offload::EINVAL) || x != *frame
            {
                return Err(what);
            }
        }

        // RX: ath11k_dp_rx_h_csum_offload, narrowed to the ring contract.
        let m = rx_meta(&f, true);
        ensure!(m.csum_l3 && m.csum_l4, "IPv4 TCP verified");
        let m = rx_meta(&u, true);
        ensure!(
            !m.csum_l3 && m.csum_l4,
            "IPv6: no L3 checksum, UDP verified"
        );
        let m = rx_meta(&f, false);
        ensure!(!m.csum_l3 && !m.csum_l4, "a fail bit: nothing verified");
        let mut icmp = tcp4_frame(&GW, &OWN, &[1]);
        icmp[14 + 9] = 1;
        let m = rx_meta(&icmp, true);
        ensure!(m.csum_l3 && !m.csum_l4, "ICMP: IPv4 header only");
        let mut frag = tcp4_frame(&GW, &OWN, &[1]);
        frag[14 + 6] = 0x20;
        let m = rx_meta(&frag, true);
        ensure!(m.csum_l3 && !m.csum_l4, "fragment: L4 not claimed");
        let m = rx_meta(&arp, true);
        ensure!(!m.csum_l3 && !m.csum_l4, "ARP: nothing");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_tx_csum_prepare);

/// NETIF_F_HW_CSUM end to end: the netdev advertises TX / RX checksum
/// offload; a `TxMeta::csum_l4` frame from the stack reaches TCL with
/// the five `HAL_TCL_DATA_CMD_INFO1_*_CKSUM_EN` bits (16..20, Linux
/// `hal_desc.h`) and its seed; a plain frame without them; TSO / VLAN
/// requests and impossible checksum requests are refused; the RX ring
/// reports the RX attention checksum verdict.
fn smoke_ath11k_int_tx_csum_offload() -> TestResult {
    check(|| {
        let mut u = up(wpa2_cfg())?;
        let want = super::tx_offload::OFFLOADS;
        ensure!(
            u.netdev.offloads() == want
                && narf_net::iface::lookup(u.name).is_some_and(|s| s.offloads == want),
            "TX + RX checksum advertised, no TSO / VLAN"
        );
        connect(&u)?;
        let snap = narf_net::iface::lookup(u.name).ok_or("snapshot")?;
        let csum = narf_net::TxMeta::with_csum(narf_net::L4CsumKind::Tcp);
        let eth = tcp4_frame(&GW, &OWN, &[0xde, 0xad, 0xbe, 0xef]);
        let before = u.dev.st.borrow().tcl_tx.len();
        for meta in [csum, narf_net::TxMeta::plain()] {
            ensure!(snap.xmit_meta(&eth, meta).is_ok(), "send hook queues");
            let f = u
                .tx_cons
                .try_recv()
                .ok()
                .flatten()
                .ok_or("frame on the TX ring")?;
            ensure!(f.tx_meta() == meta, "the offload request rides the frame");
            run!(u.netdev.tx_one(&f)).map_err(|_| "TX pump → dp.tx")?;
        }
        pump(&u, 3);
        let st = u.dev.st.borrow();
        ensure!(st.tcl_tx.len() == before + 2, "two frames on TCL");
        // 24 (QoS stripped) + 8 SNAP + 44 IP = 76 bytes.
        let (t0, t1) = (&st.tcl_tx[before], &st.tcl_tx[before + 1]);
        ensure!(
            t0.desc[3] == 0x0001_8004 && t0.desc[4] == 0x001f_0000 | 76,
            "CHECKSUM_PARTIAL: IP4 | UDP4 | UDP6 | TCP4 | TCP6 CKSUM_EN | len 76"
        );
        ensure!(
            t0.frame[68..70] == [0x14, 0x21],
            "TCP seed in the TCL frame"
        );
        ensure!(
            t1.desc[3] == 0x0001_8004 && t1.desc[4] == 76,
            "plain frame: no checksum bits"
        );
        ensure!(t1.frame[68..70] == [0, 0], "plain frame untouched");
        drop(st);

        let refused = |u: &Up| u.netdev.stats.tx_offload_refused.load(Ordering::Relaxed);
        let vlan = narf_net::TxMeta {
            vlan_tag: Some(5),
            ..narf_net::TxMeta::plain()
        };
        ensure!(
            snap.xmit_meta(&eth, narf_net::TxMeta::with_tso(1400))
                .is_err()
                && snap.xmit_meta(&eth, vlan).is_err()
                && refused(&u) == 2,
            "TSO and VLAN insertion refused at the send hook"
        );
        let udp = narf_net::TxMeta::with_csum(narf_net::L4CsumKind::Udp);
        ensure!(snap.xmit_meta(&eth, udp).is_ok(), "queued");
        let f = u.tx_cons.try_recv().ok().flatten().ok_or("frame")?;
        ensure!(
            run!(u.netdev.tx_one(&f)) == Err(super::tx_offload::EINVAL) && refused(&u) == 3,
            "UDP checksum on a TCP segment refused before TCL"
        );
        pump(&u, 2);
        ensure!(
            u.dev.st.borrow().tcl_tx.len() == before + 2,
            "nothing sent half-checksummed"
        );

        // RX: the attention checksum-fail bits → the ring's RxMeta.
        let mut rx_cons = u.netdev.rx_ring().lock().take().ok_or("RX ring consumer")?;
        let rx = tcp4_frame(&OWN, &GW, &[7]);
        for (attn1, l3, l4) in [
            (0u32, true, true),
            (super::dp::RX_ATTENTION_INFO1_IP_CKSUM_FAIL, false, false),
            (
                super::dp::RX_ATTENTION_INFO1_TCP_UDP_CKSUM_FAIL,
                false,
                false,
            ),
        ] {
            {
                let mut st = u.dev.st.borrow_mut();
                st.rx_attn1 = attn1;
                st.rx_queue.push_back(rx.clone());
            }
            pump(&u, 3);
            let f = rx_cons.try_recv().ok().flatten().ok_or("RX ring frame")?;
            let m = f.rx_meta();
            if f.payload() != &rx[..] || m.csum_l3 != l3 || m.csum_l4 != l4 {
                return Err("RX checksum verdict on the ring");
            }
        }
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_tx_csum_offload);

// ── mac80211 TXQs / fq_codel ─────────────────────────────────────

/// mac80211's TXQ rules on the pure queues: `vif->hw_queue[ac] = ac % 3`
/// (`ath11k_mac_op_add_interface`), VO → BK service order, TID round robin
/// within one AC, per-queue stop reasons, `fq` fattest-flow overlimit drops,
/// ECN-enabled CoDel, and purge.
fn smoke_ath11k_txq_queues() -> TestResult {
    use super::tx_hdr::ac;
    use super::txq::{hw_queue, reason, Queued, TxQueues};
    let q = |b: u8| Queued {
        eth: vec![b; 6],
        csum_partial: false,
        no_encrypt: false,
        ack_id: None,
        host: None,
    };
    check(|| {
        ensure!(
            [
                hw_queue(ac::VO),
                hw_queue(ac::VI),
                hw_queue(ac::BE),
                hw_queue(ac::BK)
            ] == [0, 1, 2, 0],
            "hw_queue = ac % (ATH11K_HW_MAX_QUEUES - 1)"
        );
        ensure!(TxQueues::vif_queues() == 0b111, "vif queues 0..2");
        let mut t = TxQueues::default();
        for (tid, b) in [
            (1, 1), // BK
            (0, 2), // BE
            (4, 3), // VI
            (6, 4), // VO
            (0, 5), // BE
        ] {
            ensure!(t.enqueue(tid, 0, q(b)).is_empty(), "under the fq limits");
        }
        let order: Vec<u8> = core::iter::from_fn(|| t.dequeue(0))
            .map(|(_, f)| f.eth[0])
            .collect();
        ensure!(
            order == [4, 3, 2, 5, 1],
            "backlog drains VO, VI, BE (FIFO), BK"
        );

        // Hardware queue 0 (VO + BK) stopped by two reasons.
        t.enqueue(6, 0, q(1));
        t.enqueue(1, 0, q(2));
        t.enqueue(0, 0, q(3));
        t.stop(1 << 0, reason::DRIVER);
        t.stop(1 << 0, reason::FLUSH);
        ensure!(
            t.stop_reasons(0) == (1 << reason::DRIVER) | (1 << reason::FLUSH),
            "two stop reasons on queue 0"
        );
        ensure!(
            t.dequeue(0).map(|(a, f)| (a, f.eth[0])) == Some((ac::BE, 3)) && t.dequeue(0).is_none(),
            "VO / BK held, BE flows"
        );
        t.wake(1 << 0, reason::FLUSH);
        ensure!(t.dequeue(0).is_none(), "one reason left: still stopped");
        t.wake(1 << 0, reason::DRIVER);
        ensure!(
            t.dequeue(0).map(|(a, _)| a) == Some(ac::VO)
                && t.dequeue(0).map(|(a, _)| a) == Some(ac::BK),
            "woken: VO then BK"
        );

        // ieee80211_next_txq: active TXQs of the same AC round-robin by
        // TID, rather than allowing one voice TID to starve the other.
        let mut t = TxQueues::default();
        t.enqueue(6, 0, q(6));
        t.enqueue(7, 0, q(7));
        t.enqueue(6, 0, q(8));
        let tids: Vec<u8> = core::iter::from_fn(|| t.dequeue(0))
            .map(|(_, f)| f.eth[0])
            .collect();
        ensure!(tids == [6, 7, 8], "same-AC TID round robin");

        // fq_tin_enqueue overlimit (packets, then bytes).
        let mut t = TxQueues::with_limits(3, 1 << 20);
        t.enqueue(0, 0, q(1));
        t.enqueue(0, 0, q(2));
        t.enqueue(6, 0, q(3));
        let d = t.enqueue(4, 0, q(4));
        ensure!(
            d.len() == 1 && t.backlog() == 3 && t.stats().overlimit == 1,
            "over fq->limit: a fattest flow head dropped"
        );
        let mut t = TxQueues::with_limits(100, 180);
        let mut large = q(1);
        large.eth = vec![1; 100];
        t.enqueue(1, 0, large);
        let d = t.enqueue(6, 0, q(2));
        ensure!(
            d.len() == 1 && t.backlog() == 1 && t.len(ac::VO) == 1,
            "over memory_limit: dropped until it fits"
        );
        ensure!(
            t.purge() == 1 && t.is_empty() && t.stats().purged == 1,
            "purge"
        );

        // codel_dequeue: an over-target, ECN-capable IPv4 flow is marked CE
        // after its 100 ms interval instead of being dropped.
        let ect = |tag: u8| {
            let mut eth = vec![0; 14 + 20 + 8 + 1_600];
            eth[0..6].copy_from_slice(&[0, 1, 2, 3, 4, 5]);
            eth[6..12].copy_from_slice(&[6, 7, 8, 9, 10, 11]);
            eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            eth[14] = 0x45;
            eth[15] = 0x01; // ECT(1)
            eth[23] = 17; // UDP
            eth[26..30].copy_from_slice(&[192, 0, 2, 1]);
            eth[30..34].copy_from_slice(&[198, 51, 100, 1]);
            eth[34..38].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
            eth[42] = tag; // payload: same five-tuple / flow
            Queued {
                eth,
                csum_partial: false,
                no_encrypt: false,
                ack_id: None,
                host: None,
            }
        };
        let mut t = TxQueues::default();
        t.enqueue(0, 0, ect(1));
        t.enqueue(0, 0, ect(2));
        let first = t.dequeue(21).ok_or("first CoDel frame")?.1;
        let second = t.dequeue(122).ok_or("second CoDel frame")?.1;
        ensure!(
            first.eth[15] & 3 == 1
                && second.eth[15] & 3 == 3
                && t.stats().codel_ecn_marked == 1
                && t.stats().codel_dropped == 0,
            "CoDel marks ECT traffic rather than dropping it"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_txq_queues);

/// The TXQs on the fake device: frames reach TCL at once while the
/// queues run; with the vif's hardware queues stopped (reason DRIVER, as
/// `ath11k_core_pre_reconfigure_recovery`'s `ieee80211_stop_queues`) they
/// wait, and the wake sends them VO, VI, BE, BK whatever the arrival
/// order (TID 6, 4, 0, 1; descriptor pool = AC); one stopped hardware
/// queue holds only its ACs; a dropping flush purges; frames for no
/// station are refused.
fn smoke_ath11k_int_tx_ac_priority() -> TestResult {
    use super::txq::{reason, TxQueues};
    check(|| {
        let mut u = up(wpa2_cfg())?;
        connect(&u)?;
        let tcl = |u: &Up| {
            pump(u, 1);
            u.dev.st.borrow().tcl_tx.len()
        };
        let send = |u: &mut Up, tos: u8| -> R {
            let eth = ipv4_frame(&GW, &OWN, tos, &[tos]);
            ensure!(narf_net::iface::send_on(u.name, &eth).is_ok(), "send hook");
            let fr = u.tx_cons.try_recv().ok().flatten().ok_or("TX ring")?;
            ensure!(run!(u.netdev.tx_one(&fr)).is_ok(), "queued");
            Ok(())
        };
        // BK (CS1 → UP 1), BE (0), VI (CS4 → UP 4), VO (EF → UP 6).
        let arrivals = [0x20u8, 0x00, 0x80, 0xb8];
        let base = tcl(&u);
        send(&mut u, 0x00)?;
        ensure!(tcl(&u) == base + 1, "running queues: straight to TCL");

        run!(u.shared.lock()).stop_queues(TxQueues::vif_queues(), reason::DRIVER);
        let base = tcl(&u);
        for tos in arrivals {
            send(&mut u, tos)?;
        }
        pump(&u, 2);
        ensure!(tcl(&u) == base, "stopped: nothing reaches TCL");
        ensure!(
            run!(u.shared.lock()).vdev(0).unwrap().txq.backlog() == 4,
            "four frames queued"
        );
        let sent = run!(u.shared.lock()).wake_queues(TxQueues::vif_queues(), reason::DRIVER);
        ensure!(sent == 4, "the wake pushes all four");
        pump(&u, 2);
        let st = u.dev.st.borrow();
        let got: Vec<(u32, u32, u8)> = st.tcl_tx[base..]
            .iter()
            .map(|t| {
                let id = (t.desc[2] >> 11) & 0x1f_ffff;
                ((t.desc[5] >> 22) & 0xf, id >> 19, *t.frame.last().unwrap())
            })
            .collect();
        ensure!(
            got == [(6, 0, 0xb8), (4, 1, 0x80), (0, 2, 0x00), (1, 3, 0x20)],
            "VO, VI, BE, BK: TID 6/4/0/1, pool = AC"
        );
        drop(st);

        // Only hardware queue 2 (BE) stopped: VO passes, BE waits.
        run!(u.shared.lock()).stop_queues(1 << 2, reason::FLUSH);
        let base = tcl(&u);
        send(&mut u, 0x00)?;
        send(&mut u, 0xb8)?;
        ensure!(tcl(&u) == base + 1, "VO sent past the stopped BE queue");
        run!(u.shared.lock()).wake_queues(1 << 2, reason::FLUSH);
        ensure!(tcl(&u) == base + 2, "BE sent on wake");

        // A dropping flush purges what is queued.
        run!(u.shared.lock()).stop_queues(TxQueues::vif_queues(), reason::DRIVER);
        send(&mut u, 0x00)?;
        send(&mut u, 0x80)?;
        run!(u.shared.flush_queues(true));
        let base = tcl(&u);
        run!(u.shared.lock()).wake_queues(TxQueues::vif_queues(), reason::DRIVER);
        let after = tcl(&u);
        let g = run!(u.shared.lock());
        ensure!(
            after == base && g.vdev(0).unwrap().txq.is_empty() && g.stats.tx_queue_dropped == 2,
            "flush(drop): both purged, nothing sent"
        );
        drop(g);
        // Non-dropping flush with nothing pending returns at once.
        run!(u.shared.flush_queues(false));
        ensure!(
            run!(u.shared.lock()).vdev(0).unwrap().txq.stop_reasons(0) == 0,
            "flush leaves the queues running"
        );

        // No station: ieee80211_build_hdr refuses before the TXQ.
        let (r, _, _, _) = latched(|| run!(u.netdev.disassociate()));
        ensure!(r.is_ok(), "disassociate");
        let eth = ipv4_frame(&GW, &OWN, 0, &[1]);
        let r = run!(u.shared.tx_frames(vec![(eth, false)]));
        ensure!(r == [Err(runtime::ENOTCONN)], "no station → ENOTCONN");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_tx_ac_priority);

// ── ndo_open / ndo_stop ───────────────────────────────────────────

/// `ieee80211_do_open` / `ieee80211_do_stop` on IFF_UP: registered down
/// with the hardware not started (no WMI after bring-up, scan refused as
/// nl80211's -ENETDOWN); `set_link_state(up)` starts the pdev
/// (`ath11k_mac_op_start`: PMF_QOS first) and creates the vdev; down
/// while associated sends the Deauthentication (reason 3,
/// `cfg80211_leave`), drops the carrier, deletes the vdev (VDEV_DELETE,
/// answered) and turns the monitor-status filter off (`op_stop`); a
/// second up restarts everything and connects again; repeated or
/// unchanged requests send nothing.
fn smoke_ath11k_int_open_stop() -> TestResult {
    check(|| {
        let u = up_down(wpa2_cfg())?;
        let wmi_len = |u: &Up| u.dev.st.borrow().wmi.len();
        let n0 = wmi_len(&u);
        pump(&u, 2);
        ensure!(
            wmi_len(&u) == n0 && run!(u.netdev.mac.lock()).vif().is_none(),
            "down: hardware not started"
        );
        ensure!(
            run!(u.netdev.scan(ScanRequest {
                ssids: Vec::new(),
                frequencies_mhz: Vec::new(),
                channels: vec![6],
                active: false,
                random_mac: None,
                colocated_6ghz: false,
                duration_tu: None,
                duration_mandatory: false,
                extra_ies: Vec::new(),
            }))
            .err()
                == Some(narf_wireless::WirelessError::HardwareError),
            "scan on a down interface refused"
        );
        ensure!(
            !narf_net::iface::set_link_state("wlan-none", true),
            "unknown"
        );

        ensure!(narf_net::iface::set_link_state(u.name, true), "IFF_UP");
        ensure!(u.netdev.admin_up(), "ndo_open reached the driver");
        let (_, err, _, _) = latched(|| pump(&u, 1));
        ensure!(err == 0, "open latched nothing");
        let opened = |u: &Up, from: usize| -> Vec<u32> {
            u.dev.st.borrow().wmi[from..]
                .iter()
                .map(|c| c.cmd_id)
                .collect()
        };
        let cmds = opened(&u, n0);
        ensure!(
            cmds.first() == Some(&wmi::WMI_PDEV_SET_PARAM_CMDID)
                && cmds.contains(&wmi::WMI_VDEV_CREATE_CMDID),
            "op_start then add_interface"
        );
        ensure!(
            run!(u.shared.lock()).vdev(0).unwrap().link.vif.is_some(),
            "ath11k_dp_vdev_tx_attach"
        );
        let n1 = wmi_len(&u);
        ensure!(narf_net::iface::set_link_state(u.name, true), "again");
        pump(&u, 2);
        ensure!(wmi_len(&u) == n1, "IFF_UP twice: nothing new");

        connect(&u)?;
        ensure!(u.netdev.link_up(), "carrier on");
        let n2 = wmi_len(&u);
        let htt0 = u.dev.st.borrow().htt_h2t.len();
        ensure!(narf_net::iface::set_link_state(u.name, false), "IFF_DOWN");
        ensure!(!u.netdev.admin_up(), "ndo_stop reached the driver");
        let (_, err, _, _) = latched(|| pump(&u, 1));
        ensure!(err == 0, "stop latched nothing");
        let cmds = opened(&u, n2);
        let st = u.dev.st.borrow();
        ensure!(
            st.world
                .mgmt
                .last()
                .is_some_and(|f| f[0] == 0xc0 && f[24..26] == [3, 0]),
            "Deauthentication, reason 3 (DEAUTH_LEAVING)"
        );
        ensure!(
            cmds.contains(&wmi::WMI_PEER_DELETE_CMDID)
                && cmds.last() == Some(&wmi::WMI_VDEV_DELETE_CMDID),
            "peer gone, then the vdev deleted"
        );
        ensure!(
            st.htt_h2t.len() > htt0,
            "op_stop: monitor-status RX filter cleared over HTT"
        );
        drop(st);
        ensure!(
            !u.netdev.link_up() && *LINK_SEEN.lock() == [true, false],
            "carrier off"
        );
        ensure!(
            run!(u.netdev.mac.lock()).vif().is_none() && !run!(u.netdev.mac.lock()).is_started(),
            "vif removed, hardware stopped"
        );
        let g = run!(u.shared.lock());
        ensure!(
            g.vdev(0).unwrap().link.vif.is_none()
                && g.mgmt.pending == 0
                && g.vdev(0).unwrap().txq.is_empty(),
            "DP vif state, mgmt IDR and TXQs cleared"
        );
        drop(g);
        let n3 = wmi_len(&u);
        ensure!(narf_net::iface::set_link_state(u.name, false), "down again");
        pump(&u, 2);
        ensure!(wmi_len(&u) == n3, "IFF_DOWN twice: nothing new");

        // Up again: started from scratch, connects.
        ensure!(narf_net::iface::set_link_state(u.name, true), "IFF_UP");
        let (_, err, _, _) = latched(|| pump(&u, 1));
        ensure!(err == 0, "reopen");
        let cmds = opened(&u, n3);
        ensure!(
            cmds.first() == Some(&wmi::WMI_PDEV_SET_PARAM_CMDID)
                && cmds.contains(&wmi::WMI_VDEV_CREATE_CMDID),
            "restarted"
        );
        connect(&u)?;
        ensure!(u.netdev.link_up(), "connected after reopen");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_open_stop);

/// The open runs from whichever task holds the mac layer first: a
/// control operation right after IFF_UP (autoconnect's scan, before any
/// runtime pass) opens the interface itself, then connects.
fn smoke_ath11k_int_open_from_control_op() -> TestResult {
    use super::autoconnect::{attempt, AutoCfg};
    check(|| {
        let u = up_down(wpa2_cfg())?;
        ensure!(narf_net::iface::set_link_state(u.name, true), "IFF_UP");
        let cfg = AutoCfg {
            ssid: Some(SSID.to_vec()),
            pmk: Some(PMK),
            passphrase: None,
        };
        let (r, err, _, _) = latched(|| run!(attempt(u.netdev.as_ref(), &cfg)));
        ensure!(r == Ok(Some(BSSID)) && err == 0, "opened and connected");
        ensure!(u.netdev.link_up(), "carrier on");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_open_from_control_op
);

// ── TX status ─────────────────────────────────────────────────────

/// `ath11k_dp_tx_htt_tx_complete_buf` / `ath11k_dp_tx_complete_msdu`
/// status rules: ACK + `ack_rssi + ATH11K_DEFAULT_NOISE_FLOOR` (-95)
/// unless the firmware converts to dBm itself; no ACK without a signal;
/// freed (dropped) without a vif or a peer station.
fn smoke_ath11k_tx_status_rules() -> TestResult {
    use super::txq::{tx_status, TxStatus};
    check(|| {
        let acked = |s: Option<i32>| TxStatus {
            acked: true,
            dropped: false,
            ack_signal: s,
        };
        ensure!(
            tx_status(true, 40, false, true, true) == acked(Some(-55)),
            "acked, rssi 40 + noise floor"
        );
        ensure!(
            tx_status(true, 40, true, true, true) == acked(Some(40)),
            "HW_DB2DBM_CONVERSION_SUPPORT: rssi already dBm"
        );
        ensure!(
            tx_status(false, 40, false, true, true)
                == TxStatus {
                    acked: false,
                    dropped: false,
                    ack_signal: None,
                },
            "no ACK: no signal"
        );
        ensure!(
            tx_status(true, 40, false, false, true) == TxStatus::DROPPED
                && tx_status(true, 40, false, true, false) == TxStatus::DROPPED,
            "no vif / no peer station: ieee80211_free_txskb"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_tx_status_rules);

/// TX status end to end: a frame sent asking for its status gets it from
/// the WBM release the device writes — TQM FRAME_ACKED (ACK, -55 dBm),
/// TQM REMOVE_TX (no ACK), firmware HTT_TX_COMP OK / DROP / TTL (the
/// EAPOL / null-data path), an invalid or unknown peer id (dropped), a
/// REINJECT/INSPECT releases (the discarded frame reports terminal dropped
/// ownership); a purged or interface-down frame reports
/// dropped; frames without a request only feed the counters.
fn smoke_ath11k_int_tx_status() -> TestResult {
    use super::dp_ring::{htt_comp, tqm};
    use super::txq::{reason, TxQueues, TxStatus};
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let eth = ipv4_frame(&GW, &OWN, 0, &[1]);
        let ack = |s: i32| TxStatus {
            acked: true,
            dropped: false,
            ack_signal: Some(s),
        };
        let noack = TxStatus {
            acked: false,
            dropped: false,
            ack_signal: None,
        };
        let peer = AP_PEER_ID as u32;
        let before_status = run!(u.shared.lock()).stats;
        let cases: [(&str, TxRel, Result<TxStatus, i32>); 9] = [
            (
                "TQM acked",
                TxRel::Tqm {
                    reason: tqm::FRAME_ACKED,
                    peer,
                    tries: 3,
                },
                Ok(ack(-55)),
            ),
            (
                "TQM removed",
                TxRel::Tqm {
                    reason: tqm::CMD_REMOVE_TX,
                    peer,
                    tries: 2,
                },
                Ok(noack),
            ),
            (
                "HTT OK",
                TxRel::Htt {
                    status: htt_comp::OK,
                    rssi: 30,
                    peer: Some(peer),
                },
                Ok(ack(-65)),
            ),
            (
                "HTT DROP",
                TxRel::Htt {
                    status: htt_comp::DROP,
                    rssi: 30,
                    peer: Some(peer),
                },
                Ok(noack),
            ),
            (
                "HTT TTL",
                TxRel::Htt {
                    status: htt_comp::TTL,
                    rssi: 30,
                    peer: Some(peer),
                },
                Ok(noack),
            ),
            (
                "HTT invalid peer",
                TxRel::Htt {
                    status: htt_comp::OK,
                    rssi: 30,
                    peer: None,
                },
                Ok(TxStatus::DROPPED),
            ),
            (
                "TQM unknown peer",
                TxRel::Tqm {
                    reason: tqm::FRAME_ACKED,
                    peer: 99,
                    tries: 4,
                },
                Ok(TxStatus::DROPPED),
            ),
            (
                "HTT REINJECT",
                TxRel::Htt {
                    status: htt_comp::REINJ,
                    rssi: 0,
                    peer: Some(peer),
                },
                Ok(TxStatus::DROPPED),
            ),
            (
                "HTT INSPECT",
                TxRel::Htt {
                    status: htt_comp::INSPECT,
                    rssi: 0,
                    peer: Some(peer),
                },
                Ok(TxStatus::DROPPED),
            ),
        ];
        for (what, rel, want) in cases {
            u.dev.st.borrow_mut().tx_rel = rel;
            if run!(u.shared.send_eth_tx_status(&eth, 200)) != want {
                return Err(what);
            }
        }
        u.dev.st.borrow_mut().tx_rel = TxRel::default();
        {
            let g = run!(u.shared.lock());
            ensure!(
                g.vdev(0).unwrap().ack_frames.is_empty()
                    && g.vdev(0).unwrap().ack_status.is_empty(),
                "every ack id resolved or freed"
            );
            ensure!(
                g.vdev(0).unwrap().link.last_ack_signal == Some(-65)
                    && g.vdev(0).unwrap().link.last_ack_ms.is_some(),
                "last_ack_signal from the last ACK"
            );
            ensure!(
                g.stats.tx_status_acked == before_status.tx_status_acked + 2
                    && g.stats.tx_status_noack == before_status.tx_status_noack + 3
                    && g.stats.tx_status_dropped == before_status.tx_status_dropped + 4
                    && g.stats.tx_retries == before_status.tx_retries + 3,
                "station completions count ACKs, failures and valid-peer retries"
            );
        }
        let before_plain = run!(u.shared.lock()).stats;
        ensure!(narf_net::iface::send_on(u.name, &eth).is_ok(), "plain send");
        let mut u = u;
        let f = u.tx_cons.try_recv().ok().flatten().ok_or("TX ring")?;
        ensure!(run!(u.netdev.tx_one(&f)).is_ok(), "queued");
        pump(&u, 3);
        let g = run!(u.shared.lock());
        ensure!(
            g.stats.tx_status_acked == before_plain.tx_status_acked + 1
                && g.vdev(0).unwrap().ack_status.is_empty(),
            "a plain frame's status only counts"
        );
        drop(g);

        // Purged before TCL → dropped.
        let id = {
            let mut g = run!(u.shared.lock());
            g.stop_queues(TxQueues::vif_queues(), reason::DRIVER);
            let id = g.tx_enqueue_status(eth.clone()).map_err(|_| "enqueue")?;
            g.purge_txqs();
            g.wake_queues(TxQueues::vif_queues(), reason::DRIVER);
            id
        };
        let purged_status = {
            let mut g = run!(u.shared.lock());
            g.vdev_mut(0).unwrap().take_ack_status(id).map(|s| (id, s))
        };
        ensure!(
            purged_status.is_some_and(|(i, s)| i == id && s == TxStatus::DROPPED),
            "purged: dropped"
        );
        // Interface down with a frame waiting → dropped.
        let id = {
            let mut g = run!(u.shared.lock());
            g.stop_queues(TxQueues::vif_queues(), reason::DRIVER);
            g.tx_enqueue_status(eth.clone()).map_err(|_| "enqueue")?
        };
        ensure!(narf_net::iface::set_link_state(u.name, false), "down");
        pump(&u, 1);
        let mut g = run!(u.shared.lock());
        ensure!(
            g.vdev_mut(0)
                .unwrap()
                .take_ack_status(id)
                .is_some_and(|s| s == TxStatus::DROPPED)
                && g.vdev(0).unwrap().ack_frames.is_empty(),
            "interface down: dropped"
        );
        ensure!(
            g.tx_enqueue_status(eth.clone()) == Err(runtime::ENOTCONN)
                && g.vdev(0).unwrap().ack_frames.is_empty()
                && g.vdev(0).unwrap().ack_status.is_empty(),
            "no station: synchronous refusal leaves no asynchronous status owner"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_tx_status);

/// The runtime's connection-monitor probe uses the same requested-status
/// map as control-port frames. The composed device observes exactly the
/// frame ath11k hands to firmware after native-wifi QoS decapsulation.
fn smoke_ath11k_int_nullfunc_probe() -> TestResult {
    use super::txq::TxStatus;
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let before = run!(u.shared.lock()).stats;
        ensure!(
            run!(u.shared.probe_ap(200))
                == Ok(TxStatus {
                    acked: true,
                    dropped: false,
                    ack_signal: Some(-55),
                }),
            "requested nullfunc status is ACKed"
        );
        let sent = &u.dev.st.borrow().tcl_tx;
        let f = &sent.last().ok_or("no nullfunc sent")?.frame;
        // ath11k_dp_tx_encap_nwifi removes QoS control and clears the
        // QoS subtype, so firmware gets the standard protected Null.
        ensure!(
            f.len() == 24
                && f[0..2] == [0x48, 0x41]
                && f[4..10] == BSSID
                && f[10..16] == OWN
                && f[16..22] == BSSID
                && f[22..24] == [0, 0],
            "native-wifi QoS Null decapsulation"
        );
        let g = run!(u.shared.lock());
        ensure!(
            g.stats.tx_nullfunc == before.tx_nullfunc + 1
                && g.stats.tx_status_acked == before.tx_status_acked + 1
                && g.vdev(0).unwrap().ack_frames.is_empty()
                && g.vdev(0).unwrap().ack_status.is_empty(),
            "probe status consumed without leaking an ACK id"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_nullfunc_probe);

/// WBM TX completion rate records use exactly Linux ath11k's compact PHY
/// encoding. Verify all five reported families, including the HE OFDMA RU
/// case where nl80211 must not misreport an RU as a channel width.
fn smoke_ath11k_int_tx_rate_report() -> TestResult {
    fn raw(bw: u32, pkt: u32, sgi: u32, mcs: u32, ofdma: bool, tones: u32) -> u32 {
        1 | (bw << 1)
            | (pkt << 3)
            | (sgi << 9)
            | (mcs << 11)
            | ((ofdma as u32) << 15)
            | (tones << 16)
    }
    fn rx_raw(bw: u32, pkt: u32, sgi: u32, mcs: u32, nss_bitmap: u32) -> u32 {
        (pkt << 8) | (sgi << 13) | (mcs << 15) | (bw << 19) | (nss_bitmap << 24)
    }
    check(|| {
        use narf_wireless::RateInfo;

        ensure!(
            runtime::tx_rate_info(raw(0, 1, 0, 4, false, 0), 1)
                == Some(RateInfo {
                    bitrate_100kbps: 110,
                    width_mhz: 20,
                    ..Default::default()
                }),
            "11b short-preamble rate code"
        );
        ensure!(
            runtime::tx_rate_info(raw(1, 2, 1, 7, false, 0), 2)
                == Some(RateInfo {
                    bitrate_100kbps: 3000,
                    ht_mcs: Some(15),
                    width_mhz: 40,
                    short_gi: true,
                    ..Default::default()
                }),
            "HT MCS, NSS and short GI"
        );
        ensure!(
            runtime::tx_rate_info(raw(2, 3, 1, 9, false, 0), 2)
                == Some(RateInfo {
                    bitrate_100kbps: 8667,
                    vht_mcs: Some((9, 2)),
                    width_mhz: 80,
                    short_gi: true,
                    ..Default::default()
                }),
            "VHT MCS, NSS and short GI"
        );
        ensure!(
            runtime::tx_rate_info(raw(2, 4, 0, 11, false, 0), 2)
                == Some(RateInfo {
                    bitrate_100kbps: 12_009,
                    he_mcs: Some((11, 2, 0)),
                    width_mhz: 80,
                    ..Default::default()
                }),
            "HE MCS and 0.8 us GI"
        );
        let ofdma = runtime::tx_rate_info(raw(0, 4, 2, 4, true, 106), 1).ok_or("HE OFDMA rate")?;
        ensure!(
            ofdma.he_mcs == Some((4, 1, 1))
                && ofdma.he_ru_alloc == Some(2)
                && ofdma.bitrate_100kbps > 0,
            "HE 106-tone RU and 1.6 us GI"
        );
        ensure!(
            runtime::rx_rate_info(rx_raw(1, 2, 1, 7, 0b11))
                == Some(RateInfo {
                    bitrate_100kbps: 3000,
                    ht_mcs: Some(15),
                    width_mhz: 40,
                    short_gi: true,
                    ..Default::default()
                }),
            "RX descriptor HT MCS and stream bitmap"
        );
        ensure!(
            runtime::rx_rate_info(rx_raw(2, 3, 1, 9, 0b11))
                == Some(RateInfo {
                    bitrate_100kbps: 8667,
                    vht_mcs: Some((9, 2)),
                    width_mhz: 80,
                    short_gi: true,
                    ..Default::default()
                }),
            "RX descriptor VHT MCS and stream bitmap"
        );
        ensure!(
            runtime::rx_rate_info(rx_raw(2, 4, 3, 11, 1))
                == Some(RateInfo {
                    bitrate_100kbps: 5104,
                    he_mcs: Some((11, 1, 2)),
                    width_mhz: 80,
                    ..Default::default()
                }),
            "RX descriptor HE MCS and guard interval"
        );

        // The decoded rate reaches GET_STATION only from the first MSDU WBM
        // release, and uses the real association's negotiated NSS.
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let raw = raw(2, 3, 1, 9, false, 0);
        u.dev.st.borrow_mut().tx_rate_stats = raw;
        let nss = {
            let m = run!(u.netdev.mac.lock());
            m.link().ok_or("associated station")?.sta.rx_nss
        };
        let expected = runtime::tx_rate_info(raw, nss).ok_or("decoded station rate")?;
        let eth = ipv4_frame(&GW, &OWN, 0, &[9]);
        ensure!(
            run!(u.shared.send_eth_tx_status(&eth, 200)).is_ok(),
            "TX completion for station rate"
        );
        ensure!(
            u.netdev
                .station_info()
                .is_some_and(|s| s.tx_bitrate == Some(expected)),
            "GET_STATION snapshots WBM bitrate"
        );
        let rx_raw = rx_raw(2, 4, 3, 11, 1);
        u.dev.st.borrow_mut().rx_rate_info = rx_raw;
        u.dev
            .st
            .borrow_mut()
            .rx_queue
            .push_back(ipv4_frame(&OWN, &GW, 0, &[7]));
        pump(&u, 3);
        ensure!(
            u.netdev
                .station_info()
                .is_some_and(|s| s.rx_bitrate == runtime::rx_rate_info(rx_raw)),
            "GET_STATION snapshots fast-RX bitrate"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_tx_rate_report);

/// After bring-up the transport is serviced from the runtime: on its
/// interrupt at once, else every `QMI_SERVICE_MS`; what it reports (a
/// crash or restart) is recorded for the recovery.
fn smoke_ath11k_int_fw_transport_service() -> TestResult {
    check(|| {
        let u = up(FwCfg::default())?;
        let mut g = run!(u.shared.lock());
        g.service();
        let base = g.core.qmi.services;
        // Within QMI_SERVICE_MS and no interrupt: not serviced.
        NOW.fetch_add(10, Ordering::Relaxed);
        g.service();
        ensure!(g.core.qmi.services == base, "no interrupt: periodic only");
        // An MHI interrupt: serviced on the next pass.
        g.core.qmi.irq = true;
        NOW.fetch_add(10, Ordering::Relaxed);
        g.service();
        ensure!(g.core.qmi.services == base + 1, "serviced on its IRQ");
        // The periodic fallback.
        NOW.fetch_add(runtime::QMI_SERVICE_MS, Ordering::Relaxed);
        g.service();
        ensure!(g.core.qmi.services == base + 2, "QMI_SERVICE_MS poll");
        ensure!(g.fw_notice.is_none(), "nothing reported yet");
        // A crash, then a second notice: the first is kept.
        g.core.qmi.notice = Some(FwNotice::Reset(super::mhi_host::MhiNotify::EeRddm));
        g.core.qmi.irq = true;
        g.service();
        g.core.qmi.notice = Some(FwNotice::ServerExit);
        g.core.qmi.irq = true;
        g.service();
        ensure!(
            g.fw_notice == Some(FwNotice::Reset(super::mhi_host::MhiNotify::EeRddm)),
            "first notice recorded"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_fw_transport_service
);

// ── firmware crash recovery ───────────────────────────────────────

/// Raise a transport notice the next runtime pass picks up.
fn crash(u: &Up, n: FwNotice) {
    let mut g = run!(u.shared.lock());
    g.core.qmi.notice = Some(n);
    g.core.qmi.irq = true;
}

fn htt_types(u: &Up) -> Vec<u8> {
    u.dev.st.borrow().htt_h2t.iter().map(|m| m[0]).collect()
}

fn wmi_install_keys(u: &Up) -> usize {
    u.dev
        .st
        .borrow()
        .wmi
        .iter()
        .filter(|c| c.cmd_id == wmi::WMI_VDEV_INSTALL_KEY_CMDID)
        .count()
}

/// [`up`] on a MAC built without `support_fw_mac_sequence` (the AP-class
/// parts' `ath11k_hw_params`: ipq8074, ipq6018, qcn9074, ipq5018), over
/// the same composed WCN6855 device model.
fn up_without_fw_mac_sequence(cfg: FwCfg) -> Result<Up, &'static str> {
    let u = up_down(cfg)?;
    let (caps, reg) = {
        let rt = run!(u.shared.lock());
        (
            rt.device_caps().map_err(|_| "device caps")?,
            rt.core.reg_info.clone(),
        )
    };
    let mut mac_cfg = MacConfig::wcn6855();
    mac_cfg.support_fw_mac_sequence = false;
    *run!(u.netdev.mac.lock()) = Mac::new(
        Port(u.shared.clone(), 0, 0),
        Port(u.shared.clone(), 0, 0),
        caps,
        mac_cfg,
        reg.as_deref(),
    );
    ensure!(narf_net::iface::set_link_state(u.name, true), "IFF_UP");
    let (_, err, _, _) = latched(|| pump(&u, 1));
    ensure!(err == 0, "mac start over the runtime");
    LINK_SEEN.lock().clear();
    Ok(u)
}

/// The whole crash → recover → reconnected path on the composed fake:
/// MHI RDDM (`ath11k_mhi_op_status_cb` → `reset_work`) while connected
/// with WPA2; `ath11k_core_reset` (CRASH_FLUSH, pre-reconfigure, power
/// cycle of the device model, QMI to FW_INIT_DONE), `restart_work` →
/// `ath11k_core_reconfigure_on_crash` (DP / CE / HAL torn down after the
/// reset, QMI firmware start, CE / HTC / WMI / DP again), the mac layer
/// restarted and the station replayed as `ieee80211_reconfig` does (keys
/// re-enabled). WCN6855 has `support_fw_mac_sequence` (core.c:571): the
/// restarted firmware began its 802.11 sequence numbers and TX PN again,
/// so `ath11k_mac_op_reconfig_complete` (mac.c:9284-9289) →
/// `ieee80211_hw_restart_disconnect` → `ieee80211_sta_restart` drops the
/// association (Deauthentication reason 1, a locally generated
/// DISCONNECT) and the in-kernel SME associates again with a new 4-way
/// handshake; then data through the new rings.
fn smoke_ath11k_int_crash_recover_reconnect() -> TestResult {
    check(|| {
        let mut u = up(wpa2_cfg())?;
        connect(&u)?;
        ensure!(u.netdev.link_up(), "connected before the crash");
        let rings = run!(u.shared.lock()).core.hif.ce.hal.srng_ids();
        let htt_before = htt_types(&u);
        ensure!(wmi_install_keys(&u) == 2, "PTK + GTK from the 4-way");
        u.dev.st.borrow_mut().world.ap.m4_ok = false;
        let (wmi_before, mgmt_before) = {
            let st = u.dev.st.borrow();
            (st.wmi.len(), st.world.mgmt.len())
        };
        LINK_SEEN.lock().clear();
        DISC_SEEN.lock().clear();
        crash(&u, FwNotice::Reset(MhiNotify::EeRddm));
        let (snap, err, _, stage) = latched(|| {
            pump(&u, 1);
            narf_memory::diag::snapshot()
        });
        ensure!(err == 0, "nothing latched");
        ensure!(
            snap.wifi_crashes == 1 && snap.wifi_recovered == 1,
            "panel: fw-crash=1 recovered=1"
        );
        ensure!(
            stage == narf_memory::diag::WifiStage::Connected,
            "stage back to connected"
        );
        // ath11k_core_reset's half: one power cycle, then the restart.
        {
            let g = run!(u.shared.lock());
            ensure!(g.core.qmi.recovers == [true], "recover(power_cycle)");
            ensure!(g.core.qmi.starts == 2, "QMI firmware start again");
            ensure!(g.stats.fw_crash_counter == 1, "fw_crash_counter");
            ensure!(g.stats.recoveries == 1, "recovery counted");
            ensure!(g.reset.fail_cont_count == 0, "reconfig complete");
            ensure!(!g.crash_flush && g.fw_notice.is_none(), "flags cleared");
            ensure!(g.core.is_ready(), "core ready on the new firmware");
            ensure!(
                g.core.hif.ce.hal.srng_ids() == rings,
                "the same rings set up again"
            );
            let vdev = g.vdev(0).unwrap();
            ensure!(
                vdev.link.authorized && vdev.link.ptk,
                "station authorized again"
            );
        }
        ensure!(u.dev.st.borrow().boots == 1, "device power-cycled once");
        // The new firmware saw the bring-up HTT sequence again.
        let htt = htt_types(&u);
        ensure!(
            htt[..htt_before.len()] == htt_before[..]
                && htt[htt_before.len()..].starts_with(&[0x0, 0xb, 0xb, 0xb, 0xb, 0xb, 0xb, 0xb]),
            "VERSION_REQ + 7 SRING_SETUP after the reset"
        );
        {
            let st = u.dev.st.borrow();
            let after = &st.wmi[wmi_before..];
            // ieee80211_reconfig re-enables the PTK and GTK before
            // drv_reconfig_complete; the Deauthentication is the first
            // management frame after the reset.
            let deauth_at = after
                .iter()
                .position(|c| c.cmd_id == wmi::WMI_MGMT_TX_SEND_CMDID)
                .ok_or("no management frame after the reset")?;
            ensure!(
                after[..deauth_at]
                    .iter()
                    .filter(|c| c.cmd_id == wmi::WMI_VDEV_INSTALL_KEY_CMDID)
                    .count()
                    == 2,
                "PTK + GTK re-enabled before the restart disconnect"
            );
            // ieee80211_sta_connection_lost(WLAN_REASON_UNSPECIFIED, tx).
            ensure!(
                st.world.mgmt.get(mgmt_before)
                    == Some(&super::mac_frame::build_deauth(&OWN, &BSSID, 1)),
                "Deauthentication reason 1 to the AP"
            );
            ensure!(st.world.ap.m4_ok, "a new 4-way handshake");
        }
        // cfg80211: carrier off + a locally generated DISCONNECT with
        // reason 1, then carrier on for the new association.
        ensure!(
            *DISC_SEEN.lock() == [(1, false)],
            "locally generated disconnect, reason 1"
        );
        ensure!(
            *LINK_SEEN.lock() == [false, true],
            "carrier off, then on again"
        );
        ensure!(
            u.netdev.link_up() && u.netdev.connected_bssid() == Some(BSSID),
            "associated to the AP again"
        );
        ensure!(
            u.netdev.stats.recovered.load(Ordering::Relaxed) == 1
                && u.netdev.stats.reconnects.load(Ordering::Relaxed) == 1,
            "netdev counters: recovered, reconnected"
        );
        // Data through the rebuilt DP rings.
        let before = u.dev.st.borrow().tcl_tx.len();
        let eth = ipv4_frame(&GW, &OWN, 0, &[7, 7]);
        ensure!(
            narf_net::iface::send_on(u.name, &eth).is_ok(),
            "send after recovery"
        );
        let f = u
            .tx_cons
            .try_recv()
            .ok()
            .flatten()
            .ok_or("frame on the TX ring")?;
        run!(u.netdev.tx_one(&f)).map_err(|_| "TX after recovery")?;
        pump(&u, 2);
        ensure!(
            u.dev.st.borrow().tcl_tx.len() == before + 1,
            "data frame on the new TCL ring"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_crash_recover_reconnect
);

/// The same crash on a MAC without `support_fw_mac_sequence` (Linux
/// `ath11k_mac_op_reconfig_complete` skips `ieee80211_hw_restart_disconnect`
/// there): `ieee80211_reconfig` keeps the association, so the station is
/// replayed in place (the same PTK and GTK re-enabled, no new handshake),
/// the carrier never drops and no DISCONNECT is reported.
fn smoke_ath11k_int_crash_recover_replay_without_fw_mac_sequence() -> TestResult {
    check(|| {
        let u = up_without_fw_mac_sequence(wpa2_cfg())?;
        connect(&u)?;
        ensure!(wmi_install_keys(&u) == 2, "PTK + GTK from the 4-way");
        let m4_before = u.dev.st.borrow().world.ap.m4_ok;
        let mgmt_before = u.dev.st.borrow().world.mgmt.len();
        LINK_SEEN.lock().clear();
        DISC_SEEN.lock().clear();
        crash(&u, FwNotice::Reset(MhiNotify::EeRddm));
        let (_, err, _, stage) = latched(|| pump(&u, 1));
        ensure!(err == 0, "nothing latched");
        ensure!(
            stage == narf_memory::diag::WifiStage::Connected,
            "stage back to connected"
        );
        ensure!(LINK_SEEN.lock().is_empty(), "carrier stays on");
        ensure!(DISC_SEEN.lock().is_empty(), "no disconnect reported");
        ensure!(
            u.netdev.link_up() && u.netdev.connected_bssid() == Some(BSSID),
            "still associated to the AP"
        );
        ensure!(
            u.netdev.stats.recovered.load(Ordering::Relaxed) == 1
                && u.netdev.stats.reconnects.load(Ordering::Relaxed) == 0,
            "netdev counters: recovered, no reconnect"
        );
        // ieee80211_reenable_keys: the same PTK and GTK installed again.
        ensure!(wmi_install_keys(&u) == 4, "PTK + GTK re-enabled");
        ensure!(
            u.dev.st.borrow().world.ap.m4_ok == m4_before
                && u.dev.st.borrow().world.mgmt.len() == mgmt_before,
            "no Deauthentication, no new association"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_crash_recover_replay_without_fw_mac_sequence
);

/// Between the crash report and the recovery (CRASH_FLUSH): WMI sends
/// fail with `-ESHUTDOWN` without waiting, waits end at once, data TX is
/// refused, management frames in flight are freed; then a SERVER_EXIT
/// recovery (the firmware restarted itself: no power cycle).
fn smoke_ath11k_int_crash_flush_and_server_exit() -> TestResult {
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        // The firmware restarts on its own (its state is gone).
        u.dev.power_cycle();
        {
            let mut g = run!(u.shared.lock());
            g.core.qmi.notice = Some(FwNotice::ServerExit);
            g.core.qmi.irq = true;
            let (_, _, _, stage) = latched(|| g.service());
            ensure!(
                stage == narf_memory::diag::WifiStage::Recovery,
                "panel: recovery"
            );
            ensure!(g.crash_flush, "CRASH_FLUSH set");
            ensure!(
                (0..3).all(|q| {
                    g.vdev(0).unwrap().txq.stop_reasons(q) & (1 << super::txq::reason::DRIVER) != 0
                }),
                "ieee80211_stop_queues (DRIVER)"
            );
            ensure!(
                g.fw_notice == Some(FwNotice::ServerExit),
                "notice kept for the runtime loop"
            );
            ensure!(
                g.mgmt.pending == 0 && g.mgmt.bufs.is_empty(),
                "mgmt TX freed"
            );
            ensure!(
                g.vdev(0).unwrap().link.bss.is_none() && !g.vdev(0).unwrap().link.authorized,
                "station data state dropped"
            );
            ensure!(
                g.tx_eth(&ipv4_frame(&GW, &OWN, 0, &[1]), false) == Err(runtime::ESHUTDOWN),
                "ath11k_dp_tx: -ESHUTDOWN"
            );
            // A second notice while one is pending is dropped.
            g.core.qmi.notice = Some(FwNotice::Restart);
            g.core.qmi.irq = true;
            g.service();
            ensure!(g.fw_notice == Some(FwNotice::ServerExit), "first kept");
        }
        let t0 = NOW.load(Ordering::Relaxed);
        let cmd = WmiCmd {
            cmd_id: wmi::WMI_PDEV_SET_PARAM_CMDID,
            buf: vec![0; 16],
        };
        ensure!(
            run!(u.shared.wmi_send(&cmd)) == Err(runtime::ESHUTDOWN),
            "WMI send: -ESHUTDOWN"
        );
        ensure!(
            run!(u.shared.wait_until(5_000, |_| None::<()>)).is_none(),
            "wait released"
        );
        ensure!(
            NOW.load(Ordering::Relaxed) - t0 < 100,
            "no wait outlives the crash"
        );
        let (_, err, _, stage) = latched(|| pump(&u, 1));
        ensure!(err == 0, "recovered without error");
        ensure!(
            stage == narf_memory::diag::WifiStage::Connected,
            "reconnected"
        );
        let g = run!(u.shared.lock());
        ensure!(g.core.qmi.recovers == [false], "no power cycle");
        ensure!(
            (0..3).all(|q| g.vdev(0).unwrap().txq.stop_reasons(q) == 0),
            "queues woken by the reconfig"
        );
        ensure!(u.netdev.connected_bssid() == Some(BSSID), "link back");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_crash_flush_and_server_exit
);

/// Recovery failures latch their step on the panel, park what the
/// firmware was given and leave the device dead (control operations
/// fail, the runtime loop ends); `ath11k_core_reset`'s failure gate
/// declines a reset after too many failed recoveries.
fn smoke_ath11k_int_recovery_failures() -> TestResult {
    check(|| {
        // The QMI handshake after the power cycle fails.
        let u = up(wpa2_cfg())?;
        run!(u.shared.lock()).core.qmi.recover_fail =
            Some(WlfwError::new(super::wlfw::step::SERVER_TIMEOUT, 1, 110));
        crash(&u, FwNotice::Reset(MhiNotify::SysError));
        let (_, err, detail, stage) = latched(|| pump(&u, 1));
        ensure!(err == runtime::step::RECOVERY_FW, "RECOVERY_FW latched");
        ensure!(
            detail == (super::wlfw::step::SERVER_TIMEOUT << 16) | 1,
            "detail = inner step / detail"
        );
        ensure!(
            stage == narf_memory::diag::WifiStage::Recovery,
            "stage stays recovery"
        );
        ensure!(u.shared.is_dead(), "device dead");
        ensure!(u.shared.try_lock().is_none(), "runtime parked");
        ensure!(
            run!(u.netdev.scan(ScanRequest {
                ssids: Vec::new(),
                frequencies_mhz: Vec::new(),
                channels: vec![6],
                active: false,
                random_mac: None,
                colocated_6ghz: false,
                duration_tu: None,
                duration_mandatory: false,
                extra_ies: Vec::new(),
            }))
            .is_err(),
            "control operations fail"
        );
        ensure!(!u.netdev.link_up(), "carrier off");
        drop(u);

        // The restarted firmware never sends HTC READY.
        let u = up(wpa2_cfg())?;
        u.dev.st.borrow_mut().fw.s.send_ready = false;
        crash(&u, FwNotice::Reset(MhiNotify::EeRddm));
        // The core's own step latches first (first failure wins); the
        // recovery's RECOVERY_CORE line follows on the console.
        let (_, err, _, stage) = latched(|| pump(&u, 1));
        ensure!(
            err == super::core::step::HTC_READY_TIMEOUT,
            "the restart's failing step latched"
        );
        ensure!(
            stage != narf_memory::diag::WifiStage::Connected,
            "not connected"
        );
        ensure!(u.shared.is_dead(), "dead after a failed restart");
        drop(u);

        // ath11k_core_reset's gate: FINAL failures in a row → ignored.
        let u = up(wpa2_cfg())?;
        {
            let mut g = run!(u.shared.lock());
            g.reset.fail_cont_count = runtime::ATH11K_RESET_MAX_FAIL_COUNT_FINAL;
        }
        crash(&u, FwNotice::Reset(MhiNotify::EeRddm));
        let (_, err, detail, _) = latched(|| pump(&u, 1));
        ensure!(
            err == runtime::step::RECOVERY_LIMIT && detail == 5,
            "RECOVERY_LIMIT"
        );
        {
            let mut g = run!(u.shared.lock());
            ensure!(
                g.fw_notice.is_none() && !g.crash_flush && g.core.qmi.recovers.is_empty(),
                "no reset"
            );
            // FIRST failures: declined inside the fail timeout, allowed
            // after it.
            g.reset.fail_cont_count = runtime::ATH11K_RESET_MAX_FAIL_COUNT_FIRST;
            g.reset.reset_fail_timeout = NOW.load(Ordering::Relaxed) + 1_000;
        }
        crash(&u, FwNotice::Reset(MhiNotify::EeRddm));
        let (_, err, _, _) = latched(|| pump(&u, 1));
        ensure!(err == runtime::step::RECOVERY_LIMIT, "inside the timeout");
        NOW.fetch_add(2_000, Ordering::Relaxed);
        crash(&u, FwNotice::Reset(MhiNotify::EeRddm));
        let (_, err, _, stage) = latched(|| pump(&u, 1));
        ensure!(err == 0, "after the timeout: recovered");
        ensure!(
            stage == narf_memory::diag::WifiStage::DataPath,
            "not connected before: data-path"
        );
        let g = run!(u.shared.lock());
        ensure!(
            g.reset.fail_cont_count == 0 && g.core.qmi.recovers == [true],
            "reset ran, fail count cleared"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_recovery_failures
);

// ── 802.11w (PMF) ─────────────────────────────────────────────────

/// AP RSNE: group CCMP, CCMP, AKMs PSK + PSK-SHA256, MFPC + 16 PTKSA
/// replay counters (0x008c), PMKID count 0, BIP-CMAC-128.
const AP_RSNE_PMF: [u8; 32] = [
    0x30, 0x1E, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x02, 0x00,
    0x00, 0x0F, 0xAC, 0x02, 0x00, 0x0F, 0xAC, 0x06, 0x8C, 0x00, 0x00, 0x00, 0x00, 0x0F, 0xAC, 0x06,
];
/// Our RSNE for it (`wpa_gen_wpa_ie_rsn`): PSK-SHA256 (preferred over PSK
/// by `wpa_supplicant_set_suites`), MFPC + 16 PTKSA counters, PMKID count
/// 0, BIP-CMAC-128 (`wpas_set_mgmt_group_cipher`).
const STA_RSNE_PMF: [u8; 28] = [
    0x30, 0x1A, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00,
    0x00, 0x0F, 0xAC, 0x06, 0x8C, 0x00, 0x00, 0x00, 0x00, 0x0F, 0xAC, 0x06,
];
const IGTK: [u8; 16] = [0x9E; 16];
const IGTK_IPN: [u8; 6] = [5, 0, 0, 0, 0, 0];

fn pmf_cfg() -> FwCfg {
    FwCfg {
        beacons: vec![(6, 50, beacon_sec(&BSSID, SSID, 6, Some(&AP_RSNE_PMF)))],
        eapol: true,
        ap_sec_ies: Some(AP_RSNE_PMF.to_vec()),
        igtk: Some((4, IGTK_IPN, IGTK)),
        sta_ies: Some(STA_RSNE_PMF.to_vec()),
        ..FwCfg::default()
    }
}

/// A management frame from the AP to `da`.
fn ap_mgmt(stype: u16, da: &[u8; 6], body: &[u8]) -> Vec<u8> {
    let mut f = super::mac_frame::mgmt_hdr(stype, da, &BSSID, &BSSID);
    f.extend_from_slice(body);
    f
}

/// As the firmware delivers a decrypted protected frame
/// (`ath11k_mgmt_rx_event`): Protected bit, CCMP header (PN, key 0),
/// body, the MIC left in place.
fn ap_protected(stype: u16, body: &[u8], pn: u64) -> Vec<u8> {
    super::mac::sec::protect_mgmt(&ap_mgmt(stype, &OWN, body), pn)
}

/// A group-addressed frame with a BIP-CMAC-128 MMIE (IGTK, key 4).
fn ap_bip(stype: u16, body: &[u8], ipn: u64, bad_mic: bool) -> Vec<u8> {
    use narf_crypto::bip_cmac::*;
    let mut f = ap_mgmt(stype, &[0xFF; 6], body);
    let mut b = f[24..].to_vec();
    b.extend_from_slice(&[ELEMENT_ID_MMIE, MMIE_LEN_CMAC_128 as u8]);
    b.extend_from_slice(&build_mmie_body(4, ipn, &[0; BIP_MIC_LEN]));
    let igtk = Igtk::install(IGTK, 4).unwrap();
    let mut mic = compute_mic(&igtk, &build_bip_aad(&f[..24]).unwrap(), &b);
    if bad_mic {
        mic[0] ^= 1;
    }
    let n = b.len();
    b[n - BIP_MIC_LEN..].copy_from_slice(&mic);
    f.truncate(24);
    f.extend_from_slice(&b);
    f
}

fn inject(u: &Up, f: &[u8]) {
    u.dev
        .st
        .borrow_mut()
        .world
        .events
        .push_back(super::mac_tests::mgmt_rx_event(6, 60, 2437, 0, f));
}

fn mgmt_sent(u: &Up) -> Vec<Vec<u8>> {
    u.dev.st.borrow().world.mgmt.clone()
}

/// The frame with its sequence control zeroed (the runtime stamps it).
fn no_seq(f: &[u8]) -> Vec<u8> {
    let mut v = f.to_vec();
    v[22] = 0;
    v[23] = 0;
    v
}

fn pmf_connect(u: &Up) -> R {
    scan6(u)?;
    let (r, err, _, _) = latched(|| run!(u.netdev.associate(wpa2_req())));
    ensure!(r.is_ok() && err == 0, "PMF associate");
    Ok(())
}

/// `wpa_supplicant_set_suites` / `wpa_gen_wpa_ie_rsn` refusals and the
/// AKM / PMF choice, `_ieee80211_is_robust_mgmt_frame`, the CCMP header
/// layout `ccmp_pn2hdr` writes.
fn smoke_ath11k_pmf_rsn_selection() -> TestResult {
    use super::mac::sec::{self, refuse};
    use super::mac_frame::ParsedIes;
    check(|| {
        let parse = |rsne: &[u8]| ParsedIes::parse(rsne);
        let psk = SecurityConfig::Wpa2 { psk: PMK };
        let sae = SecurityConfig::Wpa3 {
            password: b"pw".to_vec(),
        };
        let (p, _) = sec::select_rsn(&parse(&AP_RSNE_PMF), 0x0411, &psk)
            .unwrap()
            .unwrap();
        ensure!(
            p.key_mgmt == narf_wireless::eapol::KeyMgmt::PskSha256 && p.mfp && !p.pmf_required,
            "PSK-SHA256 preferred, MFP negotiated, optional"
        );
        ensure!(sec::sta_rsn_ie(&p, true) == STA_RSNE_PMF, "our RSNE");
        ensure!(sec::sta_rsnxe(&p).is_none(), "no RSNXE for PSK");
        // MFPR set by the AP but MFPC clear: PMF impossible.
        let mut bad = AP_RSNE_PMF;
        bad[24] = 0x4C;
        ensure!(
            sec::select_rsn(&parse(&bad), 0x0411, &psk) == Err(refuse::PMF),
            "MFPR without MFPC"
        );
        // A BIP-GMAC-256 AP that requires PMF: wpas_set_mgmt_group_cipher
        // takes it (ath11k advertises all four BIP suites and does them in
        // software; this case was refused while NARF had CMAC-128 only).
        let mut gmac = AP_RSNE_PMF;
        gmac[24] = 0xCC;
        gmac[31] = 0x0C;
        let (g, _) = sec::select_rsn(&parse(&gmac), 0x0411, &psk)
            .unwrap()
            .unwrap();
        ensure!(
            g.mfp && g.mgmt_group == Some(narf_crypto::bip::Cipher::Gmac256),
            "BIP-GMAC-256 negotiated"
        );
        ensure!(
            sec::sta_rsn_ie(&g, true).ends_with(&[0x00, 0x0F, 0xAC, 0x0C]),
            "our RSNE names BIP-GMAC-256"
        );
        // A group management suite that is no BIP (00-0F-AC:5, WEP-104)
        // with PMF required: no common BIP.
        let mut wep = gmac;
        wep[31] = 0x05;
        ensure!(
            sec::select_rsn(&parse(&wep), 0x0411, &psk) == Err(refuse::PMF),
            "no usable BIP"
        );
        // SAE asked of a PSK-only AP.
        ensure!(
            sec::select_rsn(&parse(&AP_RSNE_PMF), 0x0411, &sae) == Err(refuse::NO_SAE),
            "SAE needs AKM 8"
        );
        // Open to a protected BSS.
        ensure!(
            sec::select_rsn(&parse(&AP_RSNE_PMF), 0x0411, &SecurityConfig::Open)
                == Err(refuse::OPEN_TO_PROTECTED),
            "open refused"
        );
        // Robust frames: deauth / disassoc, BACK, SA Query; not Public.
        let act = |c: u8| ap_mgmt(super::mac_frame::stype::ACTION, &OWN, &[c, 0]);
        ensure!(
            sec::is_robust_mgmt(&ap_mgmt(super::mac_frame::stype::DEAUTH, &OWN, &[3, 0]))
                && sec::is_robust_mgmt(&act(3))
                && sec::is_robust_mgmt(&act(8))
                && !sec::is_robust_mgmt(&act(4))
                && !sec::is_robust_mgmt(&act(127)),
            "robust classification"
        );
        ensure!(
            sec::ccmp_hdr(0x0605_0403_0201, 0) == [0x01, 0x02, 0, 0x20, 0x03, 0x04, 0x05, 0x06]
                && sec::ccmp_pn(&sec::ccmp_hdr(0x0605_0403_0201, 0)) == 0x0605_0403_0201,
            "CCMP header PN layout"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_pmf_rsn_selection);

/// PMF with a PSK-SHA256 AP: the RSNE in the Association Request, the
/// AKM-6 4-way handshake (AES-CMAC MICs), `WMI_PEER_PMF` in
/// WMI_PEER_ASSOC (`ath11k_peer_assoc_h_crypto`: `sta->mfp`), the IGTK
/// kept in software (no third `WMI_VDEV_INSTALL_KEY`); then the SA Query
/// Response golden (protected, host CCMP header, MIC tail), unprotected /
/// replayed robust frames dropped, the SA Query wpa_supplicant runs on an
/// unprotected reason-7 deauthentication (answered → link kept), and
/// group-addressed deauthentications through BIP (no MMIE / bad MIC /
/// replay dropped, valid one honoured).
fn smoke_ath11k_int_pmf_connect_and_mgmt() -> TestResult {
    use super::mac_frame::stype;
    check(|| {
        let u = up(pmf_cfg())?;
        pmf_connect(&u)?;
        {
            let st = u.dev.st.borrow();
            ensure!(
                st.world.ap.km == Some(narf_wireless::eapol::KeyMgmt::PskSha256),
                "AKM 6 chosen"
            );
            ensure!(
                st.world.ap.m2_mic_ok && st.world.ap.m2_rsn_ok && st.world.ap.m4_ok,
                "AKM-6 M2 / M4 MICs and the M2 RSNE"
            );
            let assoc = st.world.mgmt.iter().find(|f| f[0] == 0x00).unwrap();
            ensure!(
                assoc.windows(STA_RSNE_PMF.len()).any(|w| w == STA_RSNE_PMF),
                "Association Request RSNE"
            );
            let keys = st
                .wmi
                .iter()
                .filter(|c| c.cmd_id == wmi::WMI_VDEV_INSTALL_KEY_CMDID)
                .count();
            ensure!(keys == 2, "PTK + GTK only: BIP is software");
            // wmi_peer_assoc_complete_cmd: tlv | peer_macaddr (8) |
            // vdev_id | peer_new_assoc | peer_associd | peer_flags.
            let pa = st
                .wmi
                .iter()
                .find(|c| c.cmd_id == wmi::WMI_PEER_ASSOC_CMDID)
                .unwrap();
            ensure!(rd32(&pa.buf, 24) & 0x0800_0000 != 0, "WMI_PEER_PMF");
        }
        let n0 = mgmt_sent(&u).len();
        // Protected SA Query Request (PN 1) → protected Response.
        inject(&u, &ap_protected(stype::ACTION, &[8, 0, 0x12, 0x34], 1));
        pump(&u, 3);
        let sent = mgmt_sent(&u);
        ensure!(sent.len() == n0 + 1, "one SA Query Response");
        let mut want = vec![0xD0, 0x40, 0x00, 0x00];
        want.extend_from_slice(&BSSID);
        want.extend_from_slice(&OWN);
        want.extend_from_slice(&BSSID);
        want.extend_from_slice(&[0, 0]);
        want.extend_from_slice(&[0x01, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00]);
        want.extend_from_slice(&[0x08, 0x01, 0x12, 0x34]);
        want.extend_from_slice(&[0; 8]);
        ensure!(no_seq(&sent[n0]) == want, "SA Query Response golden");
        // The same PN again (replay) and an unprotected request: dropped.
        inject(&u, &ap_protected(stype::ACTION, &[8, 0, 0x56, 0x78], 1));
        inject(&u, &ap_mgmt(stype::ACTION, &OWN, &[8, 0, 0x9a, 0xbc]));
        pump(&u, 3);
        ensure!(
            mgmt_sent(&u).len() == n0 + 1,
            "replayed / unprotected dropped"
        );
        // Unprotected deauth (reason 7): dropped, SA Query Request out.
        inject(&u, &ap_mgmt(stype::DEAUTH, &OWN, &[7, 0]));
        pump(&u, 2);
        ensure!(u.netdev.link_up(), "unprotected deauth ignored");
        let sent = mgmt_sent(&u);
        ensure!(sent.len() == n0 + 2, "SA Query Request");
        let req = &sent[n0 + 1];
        ensure!(
            req[1] == 0x40
                && req[24..32] == [0x02, 0, 0, 0x20, 0, 0, 0, 0]
                && req[32..36] == [8, 0, 0x22, 0x22],
            "protected SA Query Request, PN 2, trans id"
        );
        inject(&u, &ap_protected(stype::ACTION, &[8, 1, 0x22, 0x22], 2));
        pump(&u, 200);
        ensure!(u.netdev.link_up(), "answered SA Query keeps the link");
        // Group-addressed deauthentications.
        let n1 = mgmt_sent(&u).len();
        inject(&u, &ap_mgmt(stype::DEAUTH, &[0xFF; 6], &[3, 0]));
        inject(&u, &ap_bip(stype::DEAUTH, &[3, 0], 6, true));
        inject(&u, &ap_bip(stype::DEAUTH, &[3, 0], 5, false));
        pump(&u, 3);
        ensure!(u.netdev.link_up(), "no MMIE / bad MIC / IPN replay dropped");
        ensure!(mgmt_sent(&u).len() == n1, "no SA Query for reason 3");
        inject(&u, &ap_bip(stype::DEAUTH, &[3, 0], 6, false));
        pump(&u, 3);
        ensure!(!u.netdev.link_up(), "BIP-verified deauth honoured");
        ensure!(*DISC_SEEN.lock() == [(3, true)], "from the AP, reason 3");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_pmf_connect_and_mgmt
);

/// `ieee80211_mgmt_tx` of a station: a frame to its AP goes out on the
/// operating channel, and one on another channel needs `offchannel_ok`.
fn smoke_ath11k_int_station_sends_management_frames() -> TestResult {
    use super::mac_frame as frame;
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        ensure!(u.netdev.supports_station_mgmt_tx(), "station FRAME");
        // WNM BSS Transition Management Response.
        let mut btm = frame::mgmt_hdr(frame::stype::ACTION, &BSSID, &OWN, &BSSID);
        btm.extend_from_slice(&[10, 8, 1, 0, 0]);
        let request = |frequency_mhz: u32, offchannel_ok: bool| narf_wireless::MgmtTxRequest {
            frequency_mhz,
            frame: btm.clone(),
            offchannel_ok,
            duration: 0,
            no_cck: false,
        };
        ensure!(
            matches!(run!(u.netdev.mgmt_tx(1, request(2437, true))), Ok(true)),
            "acknowledged on the operating channel"
        );
        // The station assigns Sequence Control on transmit. Authentication
        // and association already used 0x0000 and 0x0010 on this vif.
        let mut expected = btm.clone();
        expected[22..24].copy_from_slice(&0x0020u16.to_le_bytes());
        ensure!(
            u.dev.st.borrow().world.mgmt.last() == Some(&expected),
            "userspace action frame with the next station sequence number"
        );
        ensure!(
            matches!(
                run!(u.netdev.mgmt_tx(2, request(2412, false))),
                Err(narf_wireless::WirelessError::Busy)
            ),
            "another channel without permission"
        );
        ensure!(
            u.netdev.mgmt_tx_cancel_wait(1) == Err(super::mac::errno::ENOENT),
            "no wait to cancel"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_station_sends_management_frames
);

/// wpa_supplicant's SA Query timing (`sme_sa_query_timer`): an
/// unprotected reason-6 deauthentication the AP never follows up — five
/// Requests 201 TU apart, then past 1000 TU the station deauthenticates
/// (protected, `WLAN_REASON_PREV_AUTH_NOT_VALID`), step 270 detail 5; a
/// protected deauthentication (CCMP header, decrypted) is honoured and a
/// replayed one is not.
fn smoke_ath11k_int_pmf_sa_query_timeout() -> TestResult {
    use super::mac_frame::stype;
    check(|| {
        let u = up(pmf_cfg())?;
        pmf_connect(&u)?;
        let n0 = mgmt_sent(&u).len();
        inject(&u, &ap_mgmt(stype::DEAUTH, &OWN, &[6, 0]));
        let (_, err, detail, _) = latched(|| pump(&u, 120));
        ensure!(
            err == super::mac::step::SA_QUERY_TIMEOUT && detail == 5,
            "SA Query timeout latched after 5 requests"
        );
        let sent = mgmt_sent(&u);
        let reqs = sent[n0..]
            .iter()
            .filter(|f| f[0] == 0xD0 && f.len() > 33 && f[32..34] == [8, 0])
            .count();
        ensure!(reqs == 5, "5 SA Query Requests");
        let d = sent.last().unwrap();
        ensure!(
            d[0] == 0xC0 && d[1] == 0x40 && d[32..34] == [2, 0] && d.len() == 24 + 8 + 2 + 8,
            "protected deauth, reason 2"
        );
        ensure!(*DISC_SEEN.lock() == [(2, false)], "local deauth, reason 2");
        drop(u);

        // Protected unicast deauthentication.
        let u = up(pmf_cfg())?;
        pmf_connect(&u)?;
        inject(&u, &ap_protected(stype::DEAUTH, &[1, 0], 7));
        pump(&u, 3);
        ensure!(!u.netdev.link_up(), "protected deauth honoured");
        drop(u);
        let u = up(pmf_cfg())?;
        pmf_connect(&u)?;
        inject(&u, &ap_protected(stype::ACTION, &[8, 0, 1, 1], 9));
        inject(&u, &ap_protected(stype::DEAUTH, &[1, 0], 9));
        pump(&u, 3);
        ensure!(u.netdev.link_up(), "replayed PN dropped");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_pmf_sa_query_timeout
);

// ── WPA3-SAE ──────────────────────────────────────────────────────

/// WPA3-only AP RSNE: CCMP, AKM SAE, MFPC | MFPR | 16 PTKSA (0x00cc).
const AP_RSNE_SAE: [u8; 22] = [
    0x30, 0x14, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00,
    0x00, 0x0F, 0xAC, 0x08, 0xCC, 0x00,
];
/// Transition AP RSNE: AKMs PSK + SAE, MFPC | 16 PTKSA (0x008c).
const AP_RSNE_TRANS: [u8; 26] = [
    0x30, 0x18, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x02, 0x00,
    0x00, 0x0F, 0xAC, 0x02, 0x00, 0x0F, 0xAC, 0x08, 0x8C, 0x00,
];
/// RSNXE: field length 0 | SAE H2E (bit 5) — hostapd and our own.
const RSNXE_H2E: [u8; 3] = [0xF4, 0x01, 0x20];
/// Our RSNE with SAE (`wpa_gen_wpa_ie_rsn`, PMF required): MFPC | MFPR |
/// 16 PTKSA, PMKID count 0, BIP-CMAC-128.
const STA_RSNE_SAE: [u8; 28] = [
    0x30, 0x1A, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00,
    0x00, 0x0F, 0xAC, 0x08, 0xCC, 0x00, 0x00, 0x00, 0x00, 0x0F, 0xAC, 0x06,
];
const SAE_PW: &[u8] = b"wpa3-narf-pass";

fn sae_cfg(ap_rsne: &[u8], rsnxe: bool, sae: super::mac_tests::SaeAp) -> FwCfg {
    let mut sec = ap_rsne.to_vec();
    if rsnxe {
        sec.extend_from_slice(&RSNXE_H2E);
    }
    let mut sta = STA_RSNE_SAE.to_vec();
    sta.extend_from_slice(&RSNXE_H2E);
    FwCfg {
        beacons: vec![(6, 50, beacon_sec(&BSSID, SSID, 6, Some(&sec)))],
        eapol: true,
        ap_sec_ies: Some(sec),
        igtk: Some((4, IGTK_IPN, IGTK)),
        sta_ies: Some(sta),
        sae: Some(sae),
        ..FwCfg::default()
    }
}

fn sae_req() -> AssociateRequest {
    AssociateRequest {
        bssid: BSSID,
        ssid: SSID.to_vec(),
        frequency_mhz: 2437,
        channel: 6,
        security: SecurityConfig::Wpa3 {
            password: SAE_PW.to_vec(),
        },
        ie: Vec::new(),
    }
}

/// `ieee80211_send_auth` for SAE with the IEEE 802.11-2020 Annex J.10
/// Commit (hunting and pecking, fixed rand / mask; the vector hostap's
/// `sae_tests` checks): FC b0 00, DA / BSSID = the AP, algorithm 3,
/// transaction 1, status 0, group 19 || scalar || element. And
/// `sme_sae_auth`'s anti-clogging token extraction (legacy inline / H2E
/// container, malformed containers refused).
fn smoke_ath11k_sae_frames_golden() -> TestResult {
    use super::mac::sae::{anti_clogging_token, build_auth_sae};
    check(|| {
        let a1 = [0x4d, 0x3f, 0x2f, 0xff, 0xe3, 0x87];
        let a2 = [0xa5, 0xd8, 0xaa, 0x95, 0x8e, 0x3c];
        let rand = [
            0x99, 0x24, 0x65, 0xfd, 0x3d, 0xaa, 0x3c, 0x60, 0xaa, 0x65, 0x65, 0xb7, 0xf6, 0x2a,
            0x2a, 0x7f, 0x2e, 0x12, 0xdd, 0x12, 0xf1, 0x98, 0xfa, 0xf4, 0xfb, 0xed, 0x89, 0xd7,
            0xff, 0x1a, 0xce, 0x94,
        ];
        let mask = [
            0x95, 0x07, 0xa9, 0x0f, 0x77, 0x7a, 0x04, 0x4d, 0x6a, 0x08, 0x30, 0xb9, 0x1e, 0xa3,
            0xd5, 0xdd, 0x70, 0xbe, 0xce, 0x44, 0xe1, 0xac, 0xff, 0xb8, 0x69, 0x83, 0xb5, 0xe1,
            0xbf, 0x9f, 0xb3, 0x22,
        ];
        let j10_commit: [u8; 98] = [
            0x13, 0x00, 0x2e, 0x2c, 0x0f, 0x0d, 0xb5, 0x24, 0x40, 0xad, 0x14, 0x6d, 0x96, 0x71,
            0x14, 0xce, 0x00, 0x5c, 0xe1, 0xea, 0xb0, 0xaa, 0x2c, 0x2e, 0x5c, 0x28, 0x71, 0xb7,
            0x74, 0xf6, 0xc2, 0x57, 0x5c, 0x65, 0xd5, 0xad, 0x9e, 0x00, 0x82, 0x97, 0x07, 0xaa,
            0x36, 0xba, 0x8b, 0x85, 0x97, 0x38, 0xfc, 0x96, 0x1d, 0x08, 0x24, 0x35, 0x05, 0xf4,
            0x7c, 0x03, 0x53, 0x76, 0xd7, 0xac, 0x4b, 0xc8, 0xd7, 0xb9, 0x50, 0x83, 0xbf, 0x43,
            0x82, 0x7d, 0x0f, 0xc3, 0x1e, 0xd7, 0x78, 0xdd, 0x36, 0x71, 0xfd, 0x21, 0xa4, 0x6d,
            0x10, 0x91, 0xd6, 0x4b, 0x6f, 0x9a, 0x1e, 0x12, 0x72, 0x62, 0x13, 0x25, 0xdb, 0xe1,
        ];
        let mut s = narf_wireless::sae::SaeSession::new_hunt_and_peck(b"mekmitasdigoat", a1, a2)
            .with_test_rand_mask(rand, mask);
        let body = s.build_commit();
        let f = build_auth_sae(&a1, &a2, 1, 0, &body);
        let mut want = vec![0xB0, 0x00, 0x00, 0x00];
        want.extend_from_slice(&a2);
        want.extend_from_slice(&a1);
        want.extend_from_slice(&a2);
        want.extend_from_slice(&[0, 0, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00]);
        want.extend_from_slice(&j10_commit);
        ensure!(f == want, "SAE Commit frame (J.10)");
        ensure!(
            anti_clogging_token(&[19, 0, 1, 2, 3], false) == Some(vec![1, 2, 3])
                && anti_clogging_token(&[19, 0, 0xFF, 4, 93, 1, 2, 3], true) == Some(vec![1, 2, 3])
                && anti_clogging_token(&[19, 0, 0xFF, 9, 93, 1], true).is_none()
                && anti_clogging_token(&[19, 0, 0xDD, 4, 93, 1, 2, 3], true).is_none(),
            "anti-clogging tokens"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_sae_frames_golden);

/// WPA3-only AP with H2E and an anti-clogging token: Commit (status 126)
/// → 76 + token container → the same scalar / element again with the
/// container → AP Commit → Confirm (transaction 2) → association with
/// our RSNE (AKM 8, MFPC | MFPR, BIP) and RSNXE (H2E) after HE / before
/// WMM → the AKM-8 4-way handshake (descriptor version 0, AES-CMAC) with
/// the SAE PMK, IGTK, WMI_PEER_PMF.
fn smoke_ath11k_int_sae_h2e_connect() -> TestResult {
    check(|| {
        let token = vec![0xA5, 0x5A, 0x01];
        let cfg = sae_cfg(
            &AP_RSNE_SAE,
            true,
            super::mac_tests::SaeAp {
                password: SAE_PW.to_vec(),
                h2e: true,
                token: Some(token.clone()),
                ..Default::default()
            },
        );
        let u = up(cfg)?;
        scan6(&u)?;
        let (r, err, _, stage) = latched(|| run!(u.netdev.associate(sae_req())));
        ensure!(r.is_ok() && err == 0, "SAE associate");
        ensure!(
            stage == narf_memory::diag::WifiStage::Connected,
            "connected"
        );
        let st = u.dev.st.borrow();
        let rx = &st.world.ap.sae_rx;
        ensure!(rx.len() == 3, "commit, commit + token, confirm");
        ensure!(
            rx[0].0 == 1 && rx[0].1 == 126 && rx[0].2.len() == 98,
            "H2E commit"
        );
        ensure!(
            rx[1].0 == 1
                && rx[1].1 == 126
                && rx[1].2[..98] == rx[0].2[..]
                && rx[1].2[98..] == [0xFF, 4, 93, 0xA5, 0x5A, 0x01],
            "same commit + token container"
        );
        ensure!(
            rx[2].0 == 2 && rx[2].1 == 0 && rx[2].2[..2] == [1, 0],
            "confirm, send-confirm 1"
        );
        ensure!(st.world.ap.pmk.is_some(), "AP accepted");
        ensure!(
            st.world.ap.km == Some(narf_wireless::eapol::KeyMgmt::Sae)
                && st.world.ap.m2_mic_ok
                && st.world.ap.m2_rsn_ok
                && st.world.ap.m4_ok,
            "AKM-8 4-way with the SAE PMK"
        );
        let assoc = st.world.mgmt.iter().find(|f| f[0] == 0x00).unwrap();
        let mut ies = STA_RSNE_SAE.to_vec();
        ies.extend_from_slice(&RSNXE_H2E);
        let rsn_at = assoc
            .windows(STA_RSNE_SAE.len())
            .position(|w| w == STA_RSNE_SAE);
        let rsnx_at = assoc.windows(3).position(|w| w == RSNXE_H2E);
        let wmm_at = assoc.windows(4).position(|w| w == [0xDD, 0x07, 0x00, 0x50]);
        ensure!(
            matches!((rsn_at, rsnx_at, wmm_at), (Some(a), Some(b), Some(c)) if a < b && b < c),
            "RSNE before HT, RSNXE after the capabilities, before WMM"
        );
        let pa = st
            .wmi
            .iter()
            .find(|c| c.cmd_id == wmi::WMI_PEER_ASSOC_CMDID)
            .unwrap();
        ensure!(rd32(&pa.buf, 24) & 0x0800_0000 != 0, "WMI_PEER_PMF");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_sae_h2e_connect);

/// Transition mode without an RSNXE: a password picks SAE (wpa_supplicant's
/// AKM order) with hunting and pecking (Commit status 0), the legacy
/// inline token; the autoconnect `ath11k.passphrase=` picks SAE for this
/// AP and PSK for a PSK-only one.
fn smoke_ath11k_int_sae_transition_hunt_and_peck() -> TestResult {
    use super::autoconnect::{associate_request, pick_for, AutoCfg};
    check(|| {
        let mut cfg = sae_cfg(
            &AP_RSNE_TRANS,
            false,
            super::mac_tests::SaeAp {
                password: SAE_PW.to_vec(),
                h2e: false,
                token: Some(vec![7, 7]),
                ..Default::default()
            },
        );
        cfg.sta_ies = Some(STA_RSNE_SAE.iter().copied().chain(RSNXE_H2E).collect());
        let u = up(cfg)?;
        let list = scan6(&u)?;
        let ac = AutoCfg {
            ssid: Some(SSID.to_vec()),
            pmk: Some(PMK),
            passphrase: Some(SAE_PW.to_vec()),
        };
        let b = pick_for(&list, SSID, &ac).ok_or("pick")?;
        let req = associate_request(
            &ac,
            &b,
            u.netdev.scan_information_elements(BSSID).as_deref(),
        );
        ensure!(
            matches!(&req.security, SecurityConfig::Wpa3 { password } if password == SAE_PW),
            "passphrase → SAE for a transition AP"
        );
        let (r, err, _, _) = latched(|| run!(u.netdev.associate(req)));
        ensure!(r.is_ok() && err == 0, "transition SAE associate");
        let st = u.dev.st.borrow();
        let rx = &st.world.ap.sae_rx;
        ensure!(
            rx.len() == 3
                && rx[0].1 == 0
                && rx[1].2[..2] == [19, 0]
                && rx[1].2[2..4] == [7, 7]
                && rx[1].2[4..] == rx[0].2[2..],
            "hunting-and-pecking commit, inline token"
        );
        ensure!(st.world.ap.m4_ok, "4-way done");
        drop(st);
        // A PSK-only AP's elements: the passphrase falls back to PSK.
        let psk_only = beacon(&BSSID, SSID, 6, true);
        let req = associate_request(&ac, &b, Some(&psk_only[36..]));
        ensure!(
            matches!(req.security, SecurityConfig::Wpa2 { psk } if psk == PMK),
            "PSK-only AP → PSK"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_sae_transition_hunt_and_peck
);

/// SAE failures (`sme_sae_auth` → `wpas_connection_failed`): a rejecting
/// AP (status 1; 77 = group not supported, no other group to try), a
/// Confirm that does not verify, an AP that never answers (3 tries of
/// the Commit, `IEEE80211_AUTH_MAX_TRIES`), and SAE asked of a PSK-only
/// AP; nothing is associated, no key installed.
fn smoke_ath11k_int_sae_negatives() -> TestResult {
    use super::mac::step;
    check(|| {
        let cases: [(super::mac_tests::SaeAp, u32, u32); 3] = [
            (
                super::mac_tests::SaeAp {
                    reject: Some(1),
                    ..Default::default()
                },
                step::SAE_REJECTED,
                1,
            ),
            (
                super::mac_tests::SaeAp {
                    reject: Some(77),
                    ..Default::default()
                },
                step::SAE_REJECTED,
                77,
            ),
            (
                super::mac_tests::SaeAp {
                    password: SAE_PW.to_vec(),
                    h2e: true,
                    bad_confirm: true,
                    ..Default::default()
                },
                step::SAE_CONFIRM,
                0,
            ),
        ];
        for (sae, s, d) in cases {
            let u = up(sae_cfg(&AP_RSNE_SAE, true, sae))?;
            scan6(&u)?;
            let (r, err, detail, _) = latched(|| run!(u.netdev.associate(sae_req())));
            ensure!(r.is_err() && err == s && detail == d, "SAE failure step");
            ensure!(
                !u.dev.st.borrow().world.mgmt.iter().any(|f| f[0] == 0x00),
                "no association request"
            );
        }
        // Silent AP: wrong password on the AP side means no Confirm.
        let u = up(sae_cfg(
            &AP_RSNE_SAE,
            true,
            super::mac_tests::SaeAp {
                password: b"other-password".to_vec(),
                h2e: true,
                ..Default::default()
            },
        ))?;
        scan6(&u)?;
        let (r, err, detail, _) = latched(|| run!(u.netdev.associate(sae_req())));
        ensure!(
            r.is_err() && err == step::SAE_TIMEOUT && detail == 3,
            "no Confirm: SAE timeout after 3 tries"
        );
        let n = u
            .dev
            .st
            .borrow()
            .world
            .ap
            .sae_rx
            .iter()
            .filter(|f| f.0 == 2)
            .count();
        ensure!(n == 3, "the Confirm sent 3 times");
        drop(u);
        // SAE asked of a PSK-only AP.
        let u = up(wpa2_cfg())?;
        scan6(&u)?;
        let (r, err, detail, _) = latched(|| run!(u.netdev.associate(sae_req())));
        ensure!(
            r.is_err() && err == step::CONNECT_UNSUPPORTED && detail == 3,
            "no AKM 8"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_sae_negatives);

// ── HE (802.11ax) ─────────────────────────────────────────────────

/// WCN6855-like 2.4 GHz HE caps in SERVICE_READY_EXT words
/// (`he_cap_info_2G`, `_ext`, `he_cap_phy_info_2G[3]`, `he_ppet2G`):
/// MAC [01 0f 00 18 00 00], PHY [22 00 40 00 01 07 80 00 c0 00 00],
/// PPE thresholds for 1 NSS, RU 0, PPET16 2 / PPET8 1 (0x0a).
fn he_band_cap(b: &mut super::wmi::BandCap) {
    b.he_cap_info = [0x1800_0F01, 0];
    b.he_cap_phy_info = [0x0040_0022, 0x0080_0701, 0x0000_00C0];
    b.he_ppet = super::wmi::PpeThreshold {
        numss_m1: 0,
        ru_bit_mask: 1,
        ppet16_ppet8_ru3_ru0: [0x0A, 0, 0, 0, 0, 0, 0, 0],
    };
}

/// AP HE Capabilities element: TWT responder; 40 MHz in 2.4 GHz, full
/// UL MU-MIMO, SU / MU beamformer; MCS 0-11 for 2 NSS; no PPE.
const AP_HE_CAP: [u8; 24] = [
    0xFF, 22, 35, 0x04, 0, 0, 0, 0, 0, 0x02, 0x00, 0x40, 0x80, 0x02, 0, 0, 0, 0, 0, 0, 0xFA, 0xFF,
    0xFA, 0xFF,
];
/// AP HE Operation: default PE duration 4, BSS color 5; basic MCS 0-7 for
/// 1 NSS.
const AP_HE_OPER: [u8; 9] = [0xFF, 7, 36, 0x04, 0x00, 0x00, 0x05, 0xFC, 0xFF];
/// Spatial Reuse Parameter Set: SRG information present, SRG OBSS PD min
/// 2 / max 10, two 8-octet bitmaps.
fn ap_he_spr() -> Vec<u8> {
    let mut v = vec![0xFF, 20, 39, 0x08, 2, 10];
    v.extend_from_slice(&[0; 16]);
    v
}

/// `ath11k_mac_copy_he_cap` (STA) + `ath11k_mac_set_hemcsmap` +
/// `ath11k_gen_ppe_thresh` and mac80211's `ieee80211_put_he_cap` /
/// `ieee80211_get_adjusted_he_cap` per connection width, the PPE /
/// MCS-size rules, `ieee80211_verify_*_he_mcs_support`, the MCS
/// intersection and `ath11k_peer_assoc_h_he` / `_h_phymode` — every
/// expected byte worked out from the Linux code by hand.
fn smoke_ath11k_he_caps_and_peer_assoc() -> TestResult {
    use super::mac::he;
    use super::mac_peer::{self as peer, StaBw, Width};
    check(|| {
        let mut pdev = super::wmi::PdevCap {
            tx_chain_mask: 3,
            rx_chain_mask: 3,
            ..Default::default()
        };
        he_band_cap(&mut pdev.band_2g);
        let own = he::own_he_cap(&pdev, &pdev.band_2g, 2, 2);
        // MAC1 & TF_MAC_PAD_DUR, TWT_REQ set / TWT_RES clear; PHY5 sounding
        // dimensions = num_tx - 1; PHY9 |= TX_1024_QAM < 242-tone RU.
        ensure!(
            own.mac == [0x03, 0x0C, 0x00, 0x18, 0x00, 0x00],
            "own MAC caps"
        );
        ensure!(
            own.phy == [0x22, 0x00, 0x40, 0x00, 0x01, 0x01, 0x80, 0x00, 0xC0, 0x04, 0x00],
            "own PHY caps"
        );
        ensure!(own.mcs == [0xFFFA; 6], "2-chain MCS 0-11 maps");
        // val 0x0a → swapped 0x11, emitted MSB first from bit 7.
        ensure!(own.ppe[..2] == [0x08, 0x11], "PPE thresholds");
        let e40 = he::put_he_cap(&own, Width::W40);
        let mut want = vec![0xFF, 24, 35, 0x03, 0x0C, 0x00, 0x18, 0x00, 0x00];
        want.extend_from_slice(&[
            0x22, 0x00, 0x40, 0x00, 0x01, 0x01, 0x80, 0x00, 0x40, 0x04, 0x00,
        ]);
        want.extend_from_slice(&[0xFA, 0xFF, 0xFA, 0xFF, 0x08, 0x11]);
        ensure!(
            e40 == want,
            "HE Capabilities element at 40 MHz (DCM RU ≤ 484)"
        );
        let e20 = he::put_he_cap(&own, Width::W20);
        ensure!(
            e20[3 + 6] == 0x20 && e20[3 + 6 + 8] == 0x00,
            "20 MHz: no 40 MHz bit, RU 242"
        );
        // 1 RU x 1 NSS = 13 bits; 4 RUs x 8 NSS = 199 bits.
        ensure!(
            he::ppe_size(0x08, &own.phy) == 2 && he::ppe_size(0x7F, &own.phy) == 25,
            "PPE size"
        );
        // The AP side.
        let ap = he::parse_he_cap(&AP_HE_CAP[3..]).ok_or("parse AP HE cap")?;
        let op = he::HeOper::parse(&AP_HE_OPER[3..]).ok_or("parse HE oper")?;
        ensure!(
            op.bss_color() == 5 && !op.bss_color_disabled(),
            "BSS color 5"
        );
        ensure!(he::he_mcs_ok(&own, &ap, &op), "basic MCS supported");
        let three_nss = he::HeOper {
            mcs_nss_set: 0xFFC0,
            ..op
        };
        ensure!(
            !he::he_mcs_ok(&own, &ap, &three_nss),
            "3-NSS basic set refused"
        );
        let sta_he = he::sta_he_cap(&own, &ap);
        ensure!(
            sta_he.mcs[0] == 0xFFFA && sta_he.mcs[1] == 0xFFFA,
            "intersection"
        );
        ensure!(
            he::he_cap_rx_bw(&sta_he, super::mac_frame::Band::Ghz2) == 40
                && he::he_rx_nss(&sta_he) == 2,
            "40 MHz, 2 NSS"
        );
        ensure!(he::sta_hemu_mode(&own, &sta_he) == 0x75, "HEMU mode");
        // PPE decode of [0x08, 0x11] (ath11k_peer_assoc_h_he).
        let mut with_ppe = sta_he.clone();
        with_ppe.phy[6] |= 0x80;
        with_ppe.ppe = vec![0x08, 0x11];
        let ht = peer::StaHtCap {
            ht_supported: true,
            cap: 0x016E,
            rx_mask: [0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0],
            ..Default::default()
        };
        let sta = peer::ApSta {
            addr: BSSID,
            ht_cap: ht,
            supp_rates: 0xFFF,
            bandwidth: Some(StaBw::Bw40),
            rx_nss: 2,
            ..Default::default()
        };
        let aphe = peer::ApHe {
            cap: with_ppe,
            oper_params: op.params,
            six_ghz_cap: None,
        };
        let a = peer::peer_assoc_prepare(&peer::PeerAssocInput {
            vdev_id: 0,
            aid: 1,
            assoc_capability: 0x0431,
            listen_interval: 5,
            nss_ratio_info: 2,
            def: peer::ChanDef {
                freq: 2437,
                band: super::mac_frame::Band::Ghz2,
                width: Width::W40,
                center_freq1: 2447,
                center_freq2: 0,
            },
            sta: &sta,
            he: Some(&aphe),
            rsn: false,
            wpa: false,
        });
        ensure!(
            a.peer_phymode == super::wmi::phy_mode::MODE_11AX_HE40_2G,
            "HE40 2G"
        );
        ensure!(
            a.he_flag && a.twt_responder && !a.twt_requester,
            "HE / TWT flags"
        );
        ensure!(a.peer_he_ops == 0x0000_0004, "he_oper.params & 0xffffff");
        ensure!(
            a.peer_he_cap_macinfo == [4, 0]
                && a.peer_he_cap_phyinfo == [0x8040_0002, 0x0080_0002, 0],
            "HE cap words"
        );
        ensure!(
            a.peer_he_mcs == [(0xFFFA, 0xFFFA)] && a.peer_nss == 2,
            "80 MHz MCS set, NSS"
        );
        ensure!(
            a.peer_ppet.numss_m1 == 0
                && a.peer_ppet.ru_bit_mask == 1
                && a.peer_ppet.ppet16_ppet8_ru3_ru0[0] == 34,
            "PPET decode"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_he_caps_and_peer_assoc
);

/// An HE AP (2.4 GHz HT40, Open): the HE Capabilities element after HT
/// (no VHT on 2.4 GHz) and before WMM, `WMI_VDEV_PARAM_SET_HEMU_MODE`
/// right before WMI_PEER_ASSOC (`ath11k_bss_assoc`), the peer's HE fields
/// at the `wmi_peer_assoc_complete_cmd` offsets, OBSS spatial reuse from
/// the AP's SR element, then the STA arm of `BSS_CHANGED_HE_BSS_COLOR`
/// (BSS color change enable, collision detection 10 s / 200 ms scan) —
/// command words from the Linux structs.
fn smoke_ath11k_int_he_connect() -> TestResult {
    check(|| {
        let mut b = beacon_sec(&BSSID, SSID, 6, None);
        b.extend_from_slice(&AP_HE_CAP);
        b.extend_from_slice(&AP_HE_OPER);
        let mut extra = AP_HE_CAP.to_vec();
        extra.extend_from_slice(&AP_HE_OPER);
        extra.extend_from_slice(&ap_he_spr());
        let cfg = FwCfg {
            beacons: vec![(6, 50, b)],
            assoc_extra: extra,
            ..FwCfg::default()
        };
        let u = up_caps(cfg, |c| {
            he_band_cap(&mut c.pdev.band_2g);
            // The fake firmware reports no HT; HE needs HT (WMI_HT_CAP_*:
            // ENABLED | HT20_SGI | DYNAMIC_SMPS | TX_STBC | RX_STBC_1SS |
            // LDPC | HT40_SGI | RX_LDPC).
            c.pdev.band_2g.ht_cap_info = 0x185F;
            c.pdev.tx_chain_mask = 3;
            c.pdev.rx_chain_mask = 3;
            c.pdev.tx_chain_mask_shift = 0;
        })?;
        scan6(&u)?;
        let req = AssociateRequest {
            bssid: BSSID,
            ssid: SSID.to_vec(),
            frequency_mhz: 2437,
            channel: 6,
            security: SecurityConfig::Open,
            ie: Vec::new(),
        };
        let (r, err, _, _) = latched(|| run!(u.netdev.associate(req)));
        ensure!(r.is_ok() && err == 0, "HE associate");
        let st = u.dev.st.borrow();
        let assoc = st.world.mgmt.iter().find(|f| f[0] == 0x00).unwrap();
        let he_at = assoc.windows(3).position(|w| w == [0xFF, 24, 35]);
        let ht_at = assoc.windows(2).position(|w| w == [0x2D, 26]);
        let wmm_at = assoc.windows(4).position(|w| w == [0xDD, 0x07, 0x00, 0x50]);
        ensure!(
            matches!((ht_at, he_at, wmm_at), (Some(a), Some(b), Some(c)) if a < b && b < c),
            "HE cap between HT and WMM"
        );
        let wmi = &st.wmi;
        let pa = wmi
            .iter()
            .position(|c| c.cmd_id == wmi::WMI_PEER_ASSOC_CMDID)
            .ok_or("peer assoc")?;
        let hemu = &wmi[pa - 1];
        ensure!(
            hemu.cmd_id == wmi::WMI_VDEV_SET_PARAM_CMDID
                && rd32(&hemu.buf, 8) == 0x8002
                && rd32(&hemu.buf, 12) == 0x75,
            "HEMU_MODE 0x75 before PEER_ASSOC"
        );
        let b = &wmi[pa].buf;
        ensure!(
            rd32(b, 24) & 0x400 != 0 && rd32(b, 24) & 0x0080_0000 != 0,
            "WMI_PEER_HE | TWT_RESP"
        );
        // ath11k_peer_assoc_h_phymode for the link's width (the fake
        // firmware's regulatory rules decide 20 / 40 MHz).
        let w = run!(u.netdev.mac.lock()).link().map(|l| l.def.width);
        let want = if w == Some(super::mac_peer::Width::W40) {
            super::wmi::phy_mode::MODE_11AX_HE40_2G
        } else {
            super::wmi::phy_mode::MODE_11AX_HE20_2G
        };
        ensure!(rd32(b, 60) == want, "peer_phymode HE20/40_2G");
        ensure!(
            rd32(b, 124) == 4 && rd32(b, 128) == 4,
            "peer_he_cap_info, peer_he_ops"
        );
        ensure!(
            rd32(b, 132) == 0x8040_0002 && rd32(b, 136) == 2,
            "peer_he_cap_phy"
        );
        let spr = wmi
            .iter()
            .find(|c| c.cmd_id == wmi::WMI_PDEV_OBSS_PD_SPATIAL_REUSE_CMDID)
            .ok_or("obss spr")?;
        // wmi_obss_spatial_reuse_params_cmd: tlv | pdev 0 | enable | min | max | vdev.
        ensure!(
            rd32(&spr.buf, 8) == 1 && rd32(&spr.buf, 12) == 2 && rd32(&spr.buf, 16) == 10,
            "OBSS PD from the SR element"
        );
        let bc = wmi
            .iter()
            .position(|c| c.cmd_id == wmi::WMI_BSS_COLOR_CHANGE_ENABLE_CMDID)
            .ok_or("bss color enable")?;
        ensure!(
            rd32(&wmi[bc].buf, 4) == 0 && rd32(&wmi[bc].buf, 8) == 1,
            "vdev 0, enable 1"
        );
        let cc = &wmi[bc + 1];
        ensure!(
            cc.cmd_id == wmi::WMI_OBSS_COLOR_COLLISION_DET_CONFIG_CMDID
                && (4..32)
                    .step_by(4)
                    .map(|o| rd32(&cc.buf, o))
                    .eq([0u32, 0, 1, 0, 10_000, 200, 0]),
            "collision detection config"
        );
        drop(st);
        // A non-HE AP: no HE element, HEMU or BSS color commands.
        let u2 = up_caps(wpa2_cfg(), |c| he_band_cap(&mut c.pdev.band_2g))?;
        connect(&u2)?;
        let st = u2.dev.st.borrow();
        ensure!(
            !st.wmi
                .iter()
                .any(|c| c.cmd_id == wmi::WMI_BSS_COLOR_CHANGE_ENABLE_CMDID),
            "no HE without an HE AP"
        );
        let assoc = st.world.mgmt.iter().find(|f| f[0] == 0x00).unwrap();
        ensure!(
            !assoc.windows(3).any(|w| w[0] == 0xFF && w[2] == 35),
            "no HE cap"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_he_connect);

/// RX Block Ack with an HE AP (`__ieee80211_start_rx_ba_session`,
/// net/mac80211/agg-rx.c:295-352, and `ieee80211_send_addba_resp` /
/// `ieee80211_add_addbaext`, agg-rx.c:175-268): `max_buf_size` is
/// `IEEE80211_MAX_AMPDU_BUF_HE` (256), so a 256-MPDU window is accepted
/// and programmed, 257 is `INVALID_QOS_PARAM`, window 0 means 256; every
/// response to an HE peer carries the ADDBA Extension element (159, 1,
/// No-Fragmentation masked by a non-zero request octet).
fn smoke_ath11k_int_rx_ba_session_he() -> TestResult {
    use super::mac_tests::mgmt_rx_event;
    check(|| {
        let mut b = beacon_sec(&BSSID, SSID, 6, None);
        b.extend_from_slice(&AP_HE_CAP);
        b.extend_from_slice(&AP_HE_OPER);
        let mut extra = AP_HE_CAP.to_vec();
        extra.extend_from_slice(&AP_HE_OPER);
        let cfg = FwCfg {
            beacons: vec![(6, 50, b)],
            assoc_extra: extra,
            ..FwCfg::default()
        };
        let u = up_caps(cfg, |c| {
            he_band_cap(&mut c.pdev.band_2g);
            c.pdev.band_2g.ht_cap_info = 0x185F;
            c.pdev.tx_chain_mask = 3;
            c.pdev.rx_chain_mask = 3;
            c.pdev.tx_chain_mask_shift = 0;
        })?;
        scan6(&u)?;
        let req = AssociateRequest {
            bssid: BSSID,
            ssid: SSID.to_vec(),
            frequency_mhz: 2437,
            channel: 6,
            security: SecurityConfig::Open,
            ie: Vec::new(),
        };
        let (r, err, _, _) = latched(|| run!(u.netdev.associate(req)));
        ensure!(r.is_ok() && err == 0, "HE associate");
        ensure!(
            run!(u.netdev.mac.lock())
                .link()
                .is_some_and(|l| l.he.as_ref().is_some_and(|h| h.cap.has_he)),
            "HE association"
        );
        let rx = |f: Vec<u8>| {
            u.dev
                .st
                .borrow_mut()
                .world
                .events
                .push_back(mgmt_rx_event(6, 60, 2437, 0, &f));
            pump(&u, 3);
        };
        // The last ADDBA Response sent, and the golden for it (its own
        // sequence control) with the HE ADDBA Extension appended.
        let last_resp = || -> Result<Vec<u8>, &'static str> {
            u.dev
                .st
                .borrow()
                .world
                .mgmt
                .iter()
                .rev()
                .find(|f| f.len() > 25 && f[0] == 0xd0 && f[24] == 3 && f[25] == 1)
                .cloned()
                .ok_or("ADDBA Response")
        };
        let golden = |resp: &[u8], token, status, tid, buf, ext: u8| {
            let seq = u16::from_le_bytes([resp[22], resp[23]]);
            let mut g = addba_resp_golden(seq, token, status, tid, buf, 0);
            g.extend_from_slice(&[159, 1, ext]);
            g
        };
        let w0 = u.dev.st.borrow().wmi.len();
        rx(addba_req(1, 1, 0, 256, 0, 0x10));
        let resp = last_resp()?;
        ensure!(
            resp == golden(&resp, 1, 0, 0, 256, 1),
            "window 256 accepted; ADDBA Extension No-Fragmentation"
        );
        let pa0 = {
            let g = run!(u.shared.lock());
            let t = &g.dp.peer_rx.peer(0, &BSSID).ok_or("AP rx peer")?.rx_tid[0];
            ensure!(t.ba_win_sz == 256, "TID 0 REO queue at window 256");
            t.paddr
        };
        let want = wmi::peer_rx_reorder_queue_setup_cmd(0, &BSSID, pa0, 0, 1, 256);
        ensure!(
            u.dev.st.borrow().wmi[w0..]
                .iter()
                .any(|c| c.cmd_id == wmi::WMI_PEER_REORDER_QUEUE_SETUP_CMDID && *c == want),
            "REORDER_QUEUE_SETUP tid 0 window 256"
        );
        rx(addba_req(2, 1, 1, 257, 0, 0));
        let resp = last_resp()?;
        ensure!(
            resp == golden(&resp, 2, 38, 1, 257, 1),
            "window 257: INVALID_QOS_PARAM (window echoed)"
        );
        rx(addba_req(3, 1, 2, 0, 0, 0));
        let resp = last_resp()?;
        ensure!(resp == golden(&resp, 3, 0, 2, 256, 1), "window 0 → 256");
        // A request ADDBA Extension octet without No-Fragmentation masks
        // it out of the response.
        let mut f = addba_req(4, 1, 3, 64, 0, 0);
        f.extend_from_slice(&[159, 1, 0x02]);
        rx(f);
        let resp = last_resp()?;
        ensure!(
            resp == golden(&resp, 4, 0, 3, 64, 0),
            "request extension 0x02 → response extension 0"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_rx_ba_session_he);

/// `__ieee80211_start_rx_ba_session`'s admission (agg-rx.c:295-352) and
/// the ADDBA Extension helpers, against values worked out from the Linux
/// code: HE without HT (a 6 GHz AP) is admitted with the HE limit; neither
/// is declined; HT alone keeps 64.
fn smoke_ath11k_int_rx_ba_admit_table() -> TestResult {
    use super::mac::{addba_req_ext_data, addba_resp_ext, rx_ba_admit};
    const DECLINED: u16 = 37;
    const INVALID_QOS: u16 = 38;
    // (tid, policy, buf, ht, he) → result.
    type Case = ((u16, u16, u16, bool, bool), Result<u16, u16>);
    let cases: [Case; 11] = [
        ((0, 1, 64, true, false), Ok(64)),
        ((0, 1, 65, true, false), Err(INVALID_QOS)),
        ((0, 1, 0, true, false), Ok(64)),
        ((0, 1, 256, true, true), Ok(256)),
        ((0, 1, 256, false, true), Ok(256)),
        ((0, 1, 0, false, true), Ok(256)),
        ((0, 1, 257, false, true), Err(INVALID_QOS)),
        ((0, 0, 64, false, true), Err(INVALID_QOS)),
        ((0, 1, 64, false, false), Err(DECLINED)),
        ((8, 1, 64, true, true), Err(DECLINED)),
        ((7, 1, 32, true, true), Ok(32)),
    ];
    for ((tid, policy, buf, ht, he), want) in cases {
        if rx_ba_admit(tid, policy, buf, ht, he) != want {
            return TestResult::Fail("rx_ba_admit table");
        }
    }
    let base = addba_req(1, 1, 0, 64, 0, 0);
    let with = |ies: &[u8]| {
        let mut f = base.clone();
        f.extend_from_slice(ies);
        f
    };
    if addba_req_ext_data(&base) != 0
        || addba_req_ext_data(&with(&[159, 1, 0x07])) != 0x07
        // Another element first, then the extension.
        || addba_req_ext_data(&with(&[221, 2, 0, 0, 159, 1, 0x03])) != 0x03
        // Empty ADDBA Extension / truncated element: parse_error → 0.
        || addba_req_ext_data(&with(&[159, 0])) != 0
        || addba_req_ext_data(&with(&[159, 1, 0x01, 7])) != 0
    {
        return TestResult::Fail("ieee80211_retrieve_addba_ext_data");
    }
    if addba_resp_ext(0, 256) != [159, 1, 0x01]
        || addba_resp_ext(0x02, 64) != [159, 1, 0x00]
        || addba_resp_ext(0x03, 64) != [159, 1, 0x01]
        // 1k buffer-size bits (EHT windows; never reached on ath11k).
        || addba_resp_ext(0, 1024) != [159, 1, 0x21]
    {
        return TestResult::Fail("ieee80211_add_addbaext");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_rx_ba_admit_table
);

// ── PTK rekey ─────────────────────────────────────────────────────

/// The authenticator's message 1/4 (ver 2: Pairwise | Ack) with `rc` /
/// `anonce`, as hostapd sends it for a PTK rekey.
fn rekey_m1(rc: u64, anonce: [u8; 32]) -> Vec<u8> {
    let mut k = narf_wireless::eapol::KeyFrame::empty(16);
    k.key_information = 0x008A;
    k.key_length = 16;
    k.replay_counter = rc;
    k.key_nonce = anonce;
    let mut b = k.into_eapol();
    b[0] = 2;
    super::mac_frame::eapol_eth(&OWN, &BSSID, &b)
}

fn install_keys(u: &Up) -> Vec<WmiCmd> {
    u.dev
        .st
        .borrow()
        .wmi
        .iter()
        .filter(|c| c.cmd_id == wmi::WMI_VDEV_INSTALL_KEY_CMDID)
        .cloned()
        .collect()
}

/// A PTK rekey the AP starts after association (wpa_supplicant
/// `wpa_supplicant_process_1_of_4` while completed → M2 with Secure;
/// `_3_of_4` → M4; mac80211 `ieee80211_key_replace` →
/// `ieee80211_pairwise_rekey` for PTK0 on ath11k): the running RX BA
/// session stopped with a DELBA (recipient, reason 36) before the old PTK
/// is disabled (WMI_VDEV_INSTALL_KEY, WMI_CIPHER_NONE) and the new one
/// installed (AES-CCM, the authenticator's new TK); the unchanged GTK is
/// not reinstalled; the retransmitted M3 that follows is answered with
/// another M4 and no key command; a rekey M3 with a bad MIC changes
/// nothing.
fn smoke_ath11k_int_ptk_rekey() -> TestResult {
    check(|| {
        let mut cfg = wpa2_cfg();
        cfg.m3_repeat = true;
        // HT, so the AP's ADDBA starts an RX BA session.
        let u = up_caps(cfg, |c| c.pdev.band_2g.ht_cap_info = 0x185F)?;
        connect(&u)?;
        inject(&u, &addba_req(7, 1, 0, 64, 0, 10));
        pump(&u, 3);
        let anonce2 = [0x44u8; 32];
        let keys0 = install_keys(&u).len();
        let (mgmt0, eth0) = {
            let mut st = u.dev.st.borrow_mut();
            st.world.ap.anonce = Some(anonce2);
            st.world.eapol_rx.push_back(rekey_m1(5, anonce2));
            (st.world.mgmt.len(), st.tcl_tx.len())
        };
        pump(&u, 10);
        ensure!(u.netdev.link_up(), "still associated");
        let eap = eapol_tx(&u, eth0);
        ensure!(eap.len() == 3, "M2, M4, M4 for the retransmission");
        // 802.1X v1 | type 3 | len | desc 2 | key info ver 2 | Pairwise |
        // MIC | Secure (a PTK is set) | key length 0 | RC 5.
        ensure!(
            eap[0][5..7] == [0x03, 0x0A] && eap[0][9..17] == 5u64.to_be_bytes(),
            "rekey M2"
        );
        ensure!(
            eap[1][9..17] == 6u64.to_be_bytes() && eap[2][9..17] == 7u64.to_be_bytes(),
            "M4s echo their M3s"
        );
        {
            let st = u.dev.st.borrow();
            ensure!(
                st.world.ap.m2_mic_ok && st.world.ap.m4_ok,
                "MICs with the new PTK"
            );
            let delba = st.world.mgmt[mgmt0..]
                .iter()
                .find(|f| f.len() >= 30 && f[0] == 0xD0 && f[24] == 3 && f[25] == 2)
                .ok_or("DELBA")?;
            // params = initiator 0 << 11 | tid 0 << 12; reason 36.
            ensure!(
                delba[26..30] == [0x00, 0x00, 36, 0],
                "DELBA params / reason"
            );
        }
        let keys = install_keys(&u);
        let new = &keys[keys0..];
        ensure!(
            new.len() == 2,
            "DISABLE old + SET new; GTK unchanged; no reinstall"
        );
        // wmi_vdev_install_key_cmd: tlv | vdev_id | peer_macaddr (8) |
        // key_idx | key_flags | key_cipher | key_len ...
        ensure!(
            rd32(&new[0].buf, 16) == 0 && rd32(&new[0].buf, 20) == 0 && rd32(&new[0].buf, 24) == 0,
            "old PTK: idx 0, WMI_KEY_PAIRWISE (0), WMI_CIPHER_NONE"
        );
        // DISABLE_KEY keeps key->keylen (ath11k_install_key, mac.c:
        // 4364-4384): key_len 16 for the CCMP-128 PTK, then an ARRAY_BYTE
        // of 16 zeroed octets (wmi.c:1834-1870).
        ensure!(
            rd32(&new[0].buf, 84) == 16
                && rd32(&new[0].buf, 104) == 0x0011_0010
                && new[0].buf[108..124].iter().all(|&b| b == 0),
            "old PTK: key_len 16, zeroed key array"
        );
        ensure!(
            rd32(&new[1].buf, 20) == 0 && rd32(&new[1].buf, 24) == 4,
            "new PTK: WMI_KEY_PAIRWISE, WMI_CIPHER_AES_CCM (4)"
        );
        let tk = u.dev.st.borrow().world.ap.ptk.as_ref().unwrap().tk.clone();
        ensure!(new[1].buf.windows(16).any(|w| w == &tk[..]), "the new TK");
        // The DELBA went out before the old key was disabled.
        ensure!(
            {
                let st = u.dev.st.borrow();
                let di = st.wmi.iter().position(|c| *c == new[0]).unwrap();
                st.wmi[..di].iter().any(|c| {
                    c.cmd_id == wmi::WMI_MGMT_TX_SEND_CMDID
                        && c.buf.len() > 66
                        && c.buf[64] == 3
                        && c.buf[65] == 2
                })
            },
            "DELBA before DISABLE_KEY"
        );

        // A rekey whose M3 MIC is bad: dropped, no key change.
        {
            let mut st = u.dev.st.borrow_mut();
            let mut c = st.world.cfg();
            c.bad_m3_mic = true;
            c.m3_repeat = false;
            st.world.cfg = Some(c);
            st.world.ap.anonce = Some([0x55; 32]);
            st.world.eapol_rx.push_back(rekey_m1(9, [0x55; 32]));
        }
        pump(&u, 10);
        ensure!(u.netdev.link_up(), "bad rekey M3 ignored");
        ensure!(install_keys(&u).len() == keys.len(), "no key command");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_int_ptk_rekey);

#[path = "supplicant_tests.rs"]
mod supplicant;

/// Native QCA6390 production profile: real CE/WMI initialization and DP hook
/// setup, three owned slots (core.c `num_vdevs = 2 + 1`), WPA2 over native
/// RX, then packet TX/RX through
/// the family's literal TCL/WBM/REO register geometry.
fn smoke_ath11k_qca6390_production_profile_station_and_capacity() -> TestResult {
    check(|| {
        let mut u = up_down_caps_for_rev(wpa2_cfg(), |_| {}, HwRev::Qca6390Hw20)?;
        {
            let rt = run!(u.shared.lock());
            ensure!(
                rt.core.cfg.num_vdevs == 3 && rt.dp.cfg.hal_desc_sz == 384,
                "production QCA6390 core and native DP profile"
            );
            ensure!(
                rt.vdev(2).is_some() && rt.vdev(3).is_none(),
                "three isolated host vdev states"
            );
        }
        // `ab->free_vdev_map` covers `num_vdevs` ids only; a fourth
        // interface is refused (`ath11k_mac_op_add_interface`: -EBUSY).
        ensure!(
            u.shared.reserve_vdev() == Some(1)
                && u.shared.reserve_vdev() == Some(2)
                && u.shared.reserve_vdev().is_none(),
            "slot2 available without aliasing a fourth slot"
        );
        ensure!(
            u.shared.assign_vdev_iftype(1, 2)
                && !u.shared.assign_vdev_iftype(2, 2)
                && u.shared.assign_vdev_iftype(2, 9),
            "dual-station and three-total interface constraints"
        );
        ensure!(
            !u.shared.assign_vdev_iftype(3, 3),
            "no role for a slot beyond num_vdevs"
        );
        for id in 1..=2 {
            u.shared.release_vdev(id);
        }
        // The generic fixture has no host registry/virtual lifecycle and
        // must not advertise one. Compare the descriptor used by production
        // PCI registration; actual slot reservation/roles are exercised above.
        ensure!(
            !u.netdev.supports_virtual_interfaces() && u.netdev.interface_combinations().is_empty(),
            "single-interface fixture preserves the lifecycle admission gate"
        );
        let combinations = super::iface::supported_interface_combinations();
        let combination = combinations
            .first()
            .ok_or("production interface combination")?;
        ensure!(
            combination.max_interfaces == 3,
            "nl80211 capacity equals firmware request (num_vdevs 2 + 1)"
        );
        ensure!(narf_net::iface::set_link_state(u.name, true), "IFF_UP");
        pump(&u, 1);
        connect(&u)?;
        ensure!(
            u.netdev.link_up() && u.dev.st.borrow().world.ap.m4_ok,
            "native QCA6390 RX carried complete WPA2 handshake"
        );
        let before = u.dev.st.borrow().tcl_tx.len();
        let tx = ipv4_frame(&GW, &OWN, 0, &[1, 2, 3, 4]);
        ensure!(
            narf_net::iface::send_on(u.name, &tx).is_ok(),
            "queue Ethernet on active station"
        );
        let frame = u
            .tx_cons
            .try_recv()
            .ok()
            .flatten()
            .ok_or("queued Ethernet")?;
        run!(u.netdev.tx_one(&frame)).map_err(|_| "native TCL TX")?;
        pump(&u, 3);
        ensure!(
            u.dev.st.borrow().tcl_tx.len() == before + 1,
            "native TCL/WBM TX completion"
        );
        let rx = ipv4_frame(&OWN, &GW, 0, &[9, 8, 7, 6]);
        u.dev.st.borrow_mut().rx_queue.push_back(rx.clone());
        pump(&u, 3);
        ensure!(
            RX_SEEN.lock().contains(&rx),
            "native RX descriptor reaches Ethernet sink"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k/qca6390",
    smoke_ath11k_qca6390_production_profile_station_and_capacity
);

fn smoke_ath11k_native_sa_query_entropy_failure_sends_no_request() -> TestResult {
    use super::mac_frame::stype;
    check(|| {
        let u = up(pmf_cfg())?;
        pmf_connect(&u)?;
        let before = mgmt_sent(&u).len();
        inject(&u, &ap_mgmt(stype::DEAUTH, &OWN, &[6, 0]));
        let _failure = EntropyFailure::enable();
        let (_, step, detail, _) = latched(|| pump(&u, 3));
        ensure!(
            step == super::mac::step::ENTROPY && detail == 3,
            "native SA-query entropy failure latched"
        );
        let sent = mgmt_sent(&u);
        ensure!(
            !sent[before..]
                .iter()
                .any(|f| f.len() > 33 && f[0] == 0xd0 && f[32..34] == [8, 0]),
            "partial failed entropy emitted SA-query transaction ID"
        );
        ensure!(
            !u.netdev.link_up(),
            "failed SA-query RNG kept native carrier up"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_native_sa_query_entropy_failure_sends_no_request
);

/// The module's batch API uses actual runtime TXQs/WBM status and collects
/// only its own requested IDs; another control-port owner keeps its status.
fn smoke_ath11k_int_copy_tx_status_batch_ownership() -> TestResult {
    use super::txq::{reason, TxQueues};
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let eth = ipv4_frame(&GW, &OWN, 0, &[1]);
        run!(u.shared.lock()).stop_queues(TxQueues::vif_queues(), reason::DRIVER);
        let ids = run!(u.shared.enqueue_eth_tx_status_batch_for(
            0,
            alloc::vec![eth.clone(), eth.clone(), eth.clone()]
        ));
        let ids: Vec<u32> = ids
            .into_iter()
            .collect::<Result<_, _>>()
            .map_err(|_| "batch enqueue")?;
        ensure!(ids.len() == 3, "batch omitted a frame status ID");
        let control = run!(u.shared.enqueue_eth_tx_status_for(0, eth, false))
            .map_err(|_| "control enqueue")?;
        run!(u.shared.lock()).wake_queues(TxQueues::vif_queues(), reason::DRIVER);
        pump(&u, 3);
        let requested = [ids[1], ids[0]];
        let late =
            run!(u
                .shared
                .enqueue_eth_tx_status_for(0, ipv4_frame(&GW, &OWN, 0, &[2]), false))
            .map_err(|_| "late control enqueue")?;
        ensure!(
            !ids.contains(&late) && late != control,
            "completed but uncollected status ID was reused by another owner"
        );
        pump(&u, 3);
        let selected = run!(u.shared.take_eth_tx_status_batch_for(0, &requested));
        ensure!(
            selected.len() == 2
                && selected
                    .iter()
                    .all(|(id, _)| *id == ids[0] || *id == ids[1]),
            "batch consumed another owner's status"
        );
        ensure!(
            run!(u.shared.take_eth_tx_status_for(0, control)).is_some(),
            "control status was stolen"
        );
        ensure!(
            run!(u.shared.take_eth_tx_status_for(0, late)).is_some(),
            "late control status was stolen"
        );
        let cancelled = [ids[2]];
        run!(u.shared.cancel_eth_tx_status_for(0, &cancelled));
        ensure!(
            run!(u.shared.take_eth_tx_status_for(0, ids[2])).is_none(),
            "cancel retained completed status"
        );
        let g = run!(u.shared.lock());
        ensure!(
            g.vdev(0).unwrap().ack_frames.is_empty() && g.vdev(0).unwrap().ack_status.is_empty(),
            "batch leaked status ownership"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_copy_tx_status_batch_ownership
);

/// Terminal status remains owned until collection. A timed-out caller may
/// abandon its response while a queued frame still carries that same ID.
fn smoke_ath11k_int_status_id_lifetime() -> TestResult {
    use super::runtime::VdevRuntime;
    use super::txq::TxStatus;
    check(|| {
        let mut v = VdevRuntime::default();
        let first = v.ack_frames.alloc(None, 1, 3).map_err(|_| "first ID")?;
        v.finish_ack_status(first, TxStatus::DROPPED);
        let second = v.ack_frames.alloc(None, 1, 3).map_err(|_| "second ID")?;
        ensure!(first != second, "uncollected terminal ID was recycled");
        ensure!(
            v.take_ack_status(first) == Some(TxStatus::DROPPED),
            "owner could not collect terminal ID"
        );
        v.abandon_ack_status(second);
        let new = v.ack_frames.alloc(None, 1, 3).map_err(|_| "recycled ID")?;
        ensure!(
            new != second,
            "timeout recycled an ID still referenced by a frame"
        );
        v.finish_ack_status(second, TxStatus::DROPPED);
        ensure!(
            v.ack_frames.find(second).is_none() && v.take_ack_status(second).is_none(),
            "abandoned terminal status retained ownership"
        );
        ensure!(
            v.ack_frames.find(new).is_some(),
            "late terminal status stole a new owner"
        );
        v.finish_ack_status(new, TxStatus::DROPPED);
        v.fail_ack_statuses();
        ensure!(
            v.ack_status.len() == 1,
            "purge duplicated a completed status"
        );
        ensure!(
            v.take_ack_status(new).is_some() && v.ack_frames.is_empty(),
            "final owner leaked"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_status_id_lifetime
);

/// Four-address Null is best effort with no status collector. Its requested
/// ID must nevertheless remain reserved until its real WBM terminal event.
fn smoke_ath11k_int_fire_and_forget_status_releases() -> TestResult {
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let before = run!(u.shared.lock()).stats.tx_nullfunc;
        u.shared.push_op(runtime::SyncOp::StaFourAddr {
            vdev_id: 0,
            enabled: true,
        });
        pump(&u, 3);
        let g = run!(u.shared.lock());
        ensure!(
            g.stats.tx_nullfunc == before + 1,
            "four-address Null was not submitted"
        );
        ensure!(
            g.vdev(0).unwrap().ack_frames.is_empty() && g.vdev(0).unwrap().ack_status.is_empty(),
            "fire-and-forget Null retained an uncollectable status ID"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_int_fire_and_forget_status_releases
);
