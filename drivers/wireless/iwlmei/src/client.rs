// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! iwlmei's state machine: Linux `drivers/net/wireless/intel/iwlwifi/mei/main.c`.
//!
//! [`Sap`] holds `struct iwl_mei` (the bound client, `None` without a
//! bind) and `struct iwl_mei_cache` (what iwlwifi told iwlmei, kept across
//! binds). Linux serialises both with `iwl_mei_mutex` and calls the MEI bus
//! and iwlwifi's ops with it held; here the state lock is a spin lock held
//! only for state changes, and everything that can block or re-enter — the
//! `mei_cldev_send` of a `SAP_ME_MSG_CHECK_SHARED_AREA`, iwlwifi's
//! [`MeiOps`], frames CSME transmits — is collected while it is held and
//! run after it is released, in the order Linux performs it.
//!
//! The transport ([`SapTransport`]) is the connected MEI client and its
//! mapped shared area; `crate::bind` provides it on x86_64, the smokes a
//! model.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::{Context, Poll};

use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;

use crate::net::{self, OobFilters, RxHandlerResult};
use crate::sap::{self, msg, CollocInfo, ConnInfo, Nvm};
use crate::shmem::{self, Layout, SharedArea};

/// The negative errnos the API returns.
pub mod errno {
    use narf_lib::errno as e;
    pub const EINVAL: i32 = -(e::EINVAL as i32);
    pub const ENODEV: i32 = -(e::ENODEV as i32);
    pub const EBUSY: i32 = -(e::EBUSY as i32);
    pub const ENOSPC: i32 = -(e::ENOSPC as i32);
    pub const EIO: i32 = -(e::EIO as i32);
    pub const ETIMEDOUT: i32 = -(e::ETIMEDOUT as i32);
}

/// `MEI_OWNERSHIP_RETAKE_TIMEOUT_MS`: CSME keeps the device 60 s after
/// taking it before the host asks again.
pub const MEI_OWNERSHIP_RETAKE_TIMEOUT_MS: u64 = 60_000;
/// `iwl_mei_send_check_shared_area`: at most one CHECK_SHARED_AREA per
/// 100 ms (`csa_throttle_end_wk`).
pub const CSA_THROTTLE_MS: u64 = 100;
/// `iwl_mei_get_ownership` / `iwl_mei_pldr_req`: `HZ / 2`.
pub const OWNERSHIP_WAIT_MS: u64 = 500;
pub const PLDR_WAIT_MS: u64 = 500;
/// `IWL_MEI_PLDR_NUM_RETRIES`.
pub const PLDR_NUM_RETRIES: u32 = 3;
/// `iwl_mei_get_nvm`: `2 * HZ`.
pub const NVM_WAIT_MS: u64 = 2_000;

/// The MEI client and its shared area, as `iwl_mei_probe` left them.
pub trait SapTransport: Send + Sync {
    /// `mei_cldev_send` of one ME message; the bytes sent or `-errno`.
    fn send(&self, msg: &[u8]) -> Result<usize, i32>;
    /// The mapped shared area.
    fn area(&self) -> &dyn SharedArea;
}

/// `struct iwl_mei_ops`: iwlwifi's callbacks. Never called with iwlmei's
/// lock held, and never twice concurrently; they must not call back into
/// iwlmei.
pub trait MeiOps: Send + Sync {
    /// CSME's current connection (`iwl_mvm_me_conn_status`).
    fn me_conn_status(&self, conn: &ConnInfo);
    /// Report (or clear) RF-kill "not owner" (`iwl_mvm_mei_rfkill`).
    fn rfkill(&self, blocked: bool, csme_taking_ownership: bool);
    /// Whether roaming is forbidden (`iwl_mvm_mei_roaming_forbidden`).
    fn roaming_forbidden(&self, forbidden: bool);
    /// SAP came up after iwlwifi registered (`iwl_mvm_mei_sap_connected`).
    fn sap_connected(&self);
    /// The device is going away; usable until this returns
    /// (`iwl_mvm_mei_nic_stolen`).
    fn nic_stolen(&self);
}

/// The netdev CSME transmits through (`dev_queue_xmit`).
pub trait MeiNetdev: Send + Sync {
    /// Queue an Ethernet frame CSME sends to the air.
    fn xmit(&self, frame: &[u8]);
}

/// [`Sap`] readiness bits.
const EV_OWNERSHIP: u32 = 1 << 0;
const EV_NVM: u32 = 1 << 1;
const EV_PLDR: u32 = 1 << 2;
/// Deferred work for the client's task (CHECK_SHARED_AREA owed).
pub(crate) const EV_WORK: u32 = 1 << 3;
const EV_GONE: u32 = 1 << 4;

/// Work collected under the lock, run after it.
enum Deferred {
    ConnStatus(ConnInfo),
    Rfkill(bool, bool),
    RoamingForbidden(bool),
    SapConnected,
    Xmit(Vec<u8>),
}

/// `struct iwl_mei`.
struct Bound {
    transport: Arc<dyn SapTransport>,
    layout: Layout,
    /// Which attach this is (the client task's identity).
    generation: u64,
    /// `IWL_MEI_STATUS_SAP_CONNECTED`.
    connected: bool,
    sap_seq_no: u32,
    seq_no: u32,
    nvm: Option<Box<Nvm>>,
    filters: Option<Box<OobFilters>>,
    got_ownership: bool,
    amt_enabled: bool,
    csa_throttled: bool,
    csme_taking_ownership: bool,
    link_prot_state: bool,
    device_down: bool,
    pldr_active: bool,
    /// `send_csa_msg_wk` scheduled.
    csa_pending: bool,
    /// `csa_throttle_end_wk`'s expiry (ns).
    csa_throttle_end: Option<u64>,
    /// `ownership_dwork`'s expiry (ns).
    ownership_retake: Option<u64>,
}

/// `struct iwl_mei_cache`.
struct Cache {
    ops: Option<Arc<dyn MeiOps>>,
    /// `priv != NULL`: registered, or unregistering.
    registered: bool,
    netdev: Option<Arc<dyn MeiNetdev>>,
    conn_info: Option<(ConnInfo, Option<CollocInfo>)>,
    power_limit: Option<[u16; 10]>,
    rf_kill: u32,
    mcc: u16,
    mac_address: [u8; 6],
    nvm_address: [u8; 6],
    sap_version: u8,
}

struct State {
    cache: Cache,
    bound: Option<Box<Bound>>,
    next_generation: u64,
}

/// iwlmei: one instance per kernel ([`crate::SAP`]); the smokes make their
/// own.
pub struct Sap {
    st: IrqSafeSpinLock<State>,
    events: Readiness,
    /// `iwl_mei_rx_handler` registered on the netdev: connected, AMT
    /// enabled and a netdev set. Read without the lock on every frame.
    rx_handler: AtomicBool,
    /// `iwl_mei_is_connected`.
    connected: AtomicBool,
}

impl core::fmt::Debug for Sap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sap")
            .field("connected", &self.is_connected())
            .field("rx_handler", &self.rx_handler.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

static NEXT_WAITER: AtomicU64 = AtomicU64::new(1);

fn now_ns() -> u64 {
    narf_time::cycles_to_ns(narf_time::now_cycles())
}

fn valid_ether_addr(a: &[u8; 6]) -> bool {
    a[0] & 1 == 0 && a.iter().any(|&b| b != 0)
}

impl Default for Sap {
    fn default() -> Self {
        Self::new()
    }
}

impl Sap {
    pub const fn new() -> Self {
        Self {
            st: IrqSafeSpinLock::new(State {
                cache: Cache {
                    ops: None,
                    registered: false,
                    netdev: None,
                    conn_info: None,
                    power_limit: None,
                    rf_kill: sap::SAP_HW_RFKILL_DEASSERTED | sap::SAP_SW_RFKILL_DEASSERTED,
                    mcc: 0,
                    mac_address: [0; 6],
                    nvm_address: [0; 6],
                    sap_version: sap::SAP_VERSION_4,
                },
                bound: None,
                next_generation: 1,
            }),
            events: Readiness::new(0),
            rx_handler: AtomicBool::new(false),
            connected: AtomicBool::new(false),
        }
    }

    // ── Sending (lock held) ────────────────────────────────────────

    /// `iwl_mei_send_sap_msg_payload`: stamp the sequence number, append
    /// to the host-to-ME notification queue, and owe CSME a
    /// CHECK_SHARED_AREA (sent by [`Sap::flush`]).
    fn send_payload(b: &mut Bound, m: &mut [u8]) -> Result<(), i32> {
        if !b.connected {
            return Err(errno::ENODEV);
        }
        b.sap_seq_no = b.sap_seq_no.wrapping_add(1);
        m[4..8].copy_from_slice(&b.sap_seq_no.to_le_bytes());
        match b.layout.h2m_notif.push(b.transport.area(), &[m]) {
            Ok(()) => {}
            Err(shmem::QueueError::NoRoom) => return Err(errno::ENOSPC),
            Err(_) => return Err(errno::EINVAL),
        }
        b.csa_pending = true;
        Ok(())
    }

    /// `iwl_mei_send_sap_msg`: a header-only message.
    fn send_msg(b: &mut Bound, ty: u16) -> Result<(), i32> {
        let mut m = sap::sap_msg(ty, sap::SAP_HDR_LEN);
        Self::send_payload(b, &mut m)
    }

    fn update_rx_handler(&self, st: &State) {
        let on = st.cache.netdev.is_some()
            && st
                .bound
                .as_ref()
                .is_some_and(|b| b.connected && b.amt_enabled);
        self.rx_handler.store(on, Ordering::Release);
    }

    /// Run what the lock collected: iwlwifi's ops, CSME's frames, then the
    /// CHECK_SHARED_AREA owed (`iwl_mei_send_check_shared_area`).
    fn flush(&self, deferred: Vec<Deferred>) {
        let (ops, netdev) = {
            let st = self.st.lock();
            (st.cache.ops.clone(), st.cache.netdev.clone())
        };
        for d in deferred {
            match d {
                Deferred::ConnStatus(c) => {
                    if let Some(o) = &ops {
                        o.me_conn_status(&c);
                    }
                }
                Deferred::Rfkill(blocked, taking) => {
                    if let Some(o) = &ops {
                        o.rfkill(blocked, taking);
                    }
                }
                Deferred::RoamingForbidden(f) => {
                    if let Some(o) = &ops {
                        o.roaming_forbidden(f);
                    }
                }
                Deferred::SapConnected => {
                    if let Some(o) = &ops {
                        o.sap_connected();
                    }
                }
                Deferred::Xmit(frame) => {
                    if let Some(n) = &netdev {
                        n.xmit(&frame);
                    }
                }
            }
        }
        self.kick_csa();
    }

    /// `iwl_mei_send_check_shared_area`, unless throttled: then
    /// `csa_throttle_end_wk` sends it when the throttle ends.
    fn kick_csa(&self) {
        let (transport, seq) = {
            let mut st = self.st.lock();
            let Some(b) = st.bound.as_mut() else {
                return;
            };
            if !b.csa_pending || b.csa_throttled {
                return;
            }
            b.csa_pending = false;
            b.seq_no = b.seq_no.wrapping_add(1);
            (b.transport.clone(), b.seq_no)
        };
        let m = sap::me_msg_check_shared_area(seq);
        let sent = transport.send(&m) == Ok(m.len());
        let mut st = self.st.lock();
        if let Some(b) = st.bound.as_mut() {
            if sent {
                b.csa_throttled = true;
                b.csa_throttle_end = Some(now_ns() + CSA_THROTTLE_MS * 1_000_000);
            } else {
                // The message stays in the queue; the next send owes it.
                b.csa_pending = true;
            }
        }
    }

    // ── Bind (iwl_mei_probe / iwl_mei_remove) ──────────────────────

    /// The SAP version to map the shared area for first (v4, then v3:
    /// `iwl_mei_alloc_shared_mem`).
    pub fn set_sap_version(&self, version: u8) {
        self.st.lock().cache.sap_version = version;
    }

    /// The second half of `iwl_mei_probe`: the area is mapped for
    /// `version` and the client connected. Initialise the area, send
    /// `SAP_ME_MSG_START` and make this the bound client
    /// (`iwl_mei_global_cldev = cldev`). `SAP_ME_MSG_START_OK` arrives
    /// later through [`Sap::handle_me_msg`]. Returns the bind's
    /// generation.
    pub fn attach(&self, transport: Arc<dyn SapTransport>, version: u8) -> Result<u64, i32> {
        let layout = Layout::new(version);
        if transport.area().len() < sap::shared_mem_size(version) || !layout.init(transport.area())
        {
            return Err(errno::EINVAL);
        }
        let generation = {
            let mut st = self.st.lock();
            if st.bound.is_some() {
                return Err(errno::EBUSY);
            }
            st.cache.sap_version = version;
            let g = st.next_generation;
            st.next_generation += 1;
            g
        };
        let seq = 1;
        let start = sap::me_msg_start(seq, transport.area().dma_addr(), version);
        match transport.send(&start) {
            Ok(n) if n == start.len() => {}
            Ok(_) => return Err(errno::EIO),
            Err(e) => return Err(e),
        }
        let mut st = self.st.lock();
        st.bound = Some(Box::new(Bound {
            transport,
            layout,
            generation,
            connected: false,
            sap_seq_no: 0,
            seq_no: seq,
            nvm: None,
            filters: None,
            got_ownership: false,
            amt_enabled: false,
            csa_throttled: false,
            csme_taking_ownership: false,
            link_prot_state: false,
            device_down: true,
            pldr_active: false,
            csa_pending: false,
            csa_throttle_end: None,
            ownership_retake: None,
        }));
        Ok(generation)
    }

    /// `true` while the bind `generation` is current.
    pub fn is_attached(&self, generation: u64) -> bool {
        self.st
            .lock()
            .bound
            .as_ref()
            .is_some_and(|b| b.generation == generation)
    }

    /// `iwl_mei_remove`'s SAP half, before `mei_cldev_disable`: give the
    /// device back to iwlwifi's down flow (or report it stolen), stop
    /// filtering, tell CSME the host goes down and wait for it to read
    /// the queues, then drop the bind. `client_enabled` is
    /// `mei_cldev_enabled`. Blocks up to 50 ms + 200 ms; call from a
    /// context that may.
    pub fn detach(&self, client_enabled: bool) {
        let ops = self.st.lock().cache.ops.clone();
        if client_enabled {
            if let Some(ops) = &ops {
                // "wait for the mac to stop": IWLMEI_DEVICE_DOWN_WAIT_ITERATION × 1 ms.
                let down = narf_scheduler::responsive_spin_until(
                    || self.st.lock().bound.as_ref().is_none_or(|b| b.device_down),
                    narf_time::Deadline::after_ms(50),
                );
                if !down {
                    ops.nic_stolen();
                }
            }
        }
        self.rx_handler.store(false, Ordering::Release);
        {
            let mut st = self.st.lock();
            if let Some(b) = st.bound.as_mut() {
                b.csa_throttled = false;
                let _ = Self::send_msg(b, msg::HOST_GOES_DOWN);
            }
        }
        self.kick_csa();
        // SEND_SAP_MAX_WAIT_ITERATION × 20 ms for CSME to drain the queues.
        let transport = self
            .st
            .lock()
            .bound
            .as_ref()
            .map(|b| (b.transport.clone(), b.layout));
        if let Some((t, layout)) = transport {
            let _ = narf_scheduler::responsive_spin_until(
                || !layout.host_to_me_pending(t.area()),
                narf_time::Deadline::after_ms(200),
            );
        }
        {
            let mut st = self.st.lock();
            if let Some(b) = st.bound.as_mut() {
                b.connected = false;
            }
            self.connected.store(false, Ordering::Release);
        }
        if let Some(ops) = &ops {
            ops.rfkill(false, false);
        }
        let mut st = self.st.lock();
        st.bound = None;
        self.update_rx_handler(&st);
        drop(st);
        self.events
            .notify(EV_OWNERSHIP | EV_NVM | EV_PLDR | EV_GONE);
        self.events.set(EV_WORK, 0);
    }

    // ── Receive (iwl_mei_rx) ───────────────────────────────────────

    /// [`Sap::handle_me_msg`] for a message that the client of the bind
    /// `generation` sent. `mei_cldev_disable` waits for a running `iwl_mei_rx`;
    /// here a remove on another CPU does not wait for the receive task, so
    /// what that task still holds must not count for the next bind.
    pub fn handle_me_msg_of(&self, generation: u64, m: &[u8]) {
        self.receive(Some(generation), m);
    }

    /// `iwl_mei_rx`: one message from the MEI client.
    pub fn handle_me_msg(&self, m: &[u8]) {
        self.receive(None, m);
    }

    fn receive(&self, generation: Option<u64>, m: &[u8]) {
        let current = |b: &Bound| generation.is_none_or(|g| b.generation == g);
        match sap::me_msg_type(m) {
            Some(sap::SAP_ME_MSG_START_OK) => {
                let mut st = self.st.lock();
                let want = st.cache.sap_version;
                // iwl_mei_handle_rx_start_ok: exact size and version.
                if sap::start_ok_version(m) == Some(want) {
                    if let Some(b) = st.bound.as_mut().filter(|b| current(b)) {
                        b.connected = true;
                        self.connected.store(true, Ordering::Release);
                    }
                }
            }
            // It drains the queues of the bind there is now, which is right
            // whichever bind the notice came from.
            Some(sap::SAP_ME_MSG_CHECK_SHARED_AREA) => self.handle_check_shared_area(),
            _ => {}
        }
    }

    /// `iwl_mei_handle_check_shared_area`: every notification, then every
    /// data frame CSME queued.
    fn handle_check_shared_area(&self) {
        let mut deferred = Vec::new();
        {
            let mut st = self.st.lock();
            let notif = match st.bound.as_ref() {
                Some(b) => b.layout.m2h_notif.drain(b.transport.area()),
                None => return,
            };
            if let Ok(Some(bytes)) = notif {
                for m in shmem::split_messages(&bytes) {
                    self.handle_sap_msg(&mut st, m, &mut deferred);
                }
            }
            let data = match st.bound.as_ref() {
                Some(b) => b.layout.m2h_data.drain(b.transport.area()),
                None => return,
            };
            // iwl_mei_handle_sap_data: nothing is built without a netdev,
            // but the queue is consumed either way.
            if let (Ok(Some(bytes)), true) = (data, st.cache.netdev.is_some()) {
                for frame in shmem::split_data(&bytes) {
                    deferred.push(Deferred::Xmit(frame.to_vec()));
                }
            }
            self.update_rx_handler(&st);
        }
        self.flush(deferred);
    }

    /// `iwl_mei_handle_sap_msg`: the size check of each handler, then the
    /// handler.
    fn handle_sap_msg(&self, st: &mut State, m: &[u8], out: &mut Vec<Deferred>) {
        let Some(hdr) = sap::SapHdr::parse(m) else {
            return;
        };
        let len = m.len();
        let need = match hdr.ty {
            msg::PING
            | msg::PONG
            | msg::CSME_CAN_RELEASE_OWNERSHIP
            | msg::CSME_TAKING_OWNERSHIP => 0,
            msg::CSME_FILTERS => sap::CSME_FILTERS_LEN,
            msg::CSME_CONN_STATUS => sap::CONN_STATUS_LEN,
            msg::AMT_STATE | msg::CSME_REPLY_TO_HOST_OWNERSHIP_REQ | msg::NIC_OWNER => {
                sap::SAP_MSG_DW_LEN
            }
            msg::NVM => sap::NVM_LEN,
            msg::PLDR_ACK => sap::PLDR_ACK_LEN,
            // "Unsupported message": ignored.
            _ => return,
        };
        if len < need {
            return;
        }
        let ops = st.cache.ops.is_some();
        let has_conn_info = st.cache.conn_info;
        let (mcc, power, rf_kill, mac, nvm_mac) = (
            st.cache.mcc,
            st.cache.power_limit,
            st.cache.rf_kill,
            st.cache.mac_address,
            st.cache.nvm_address,
        );
        let now = now_ns();
        let Some(b) = st.bound.as_mut() else {
            return;
        };
        match hdr.ty {
            msg::PING => {
                let _ = Self::send_msg(b, msg::PONG);
            }
            msg::CSME_FILTERS => {
                let o = sap::CSME_FILTERS_OOB_OFFSET;
                let mut f = Box::new(OobFilters([0; sap::OOB_FILTERS_LEN]));
                f.0.copy_from_slice(&m[o..o + sap::OOB_FILTERS_LEN]);
                b.filters = Some(f);
            }
            msg::CSME_CONN_STATUS => {
                let Some(conn) = sap::parse_conn_status(m) else {
                    return;
                };
                if !ops {
                    return;
                }
                out.push(Deferred::ConnStatus(conn));
                b.link_prot_state = sap::le32(m, sap::SAP_HDR_LEN) != 0;
                // Owner: may it roam; else link protection is RF-kill.
                if b.got_ownership {
                    out.push(Deferred::RoamingForbidden(b.link_prot_state));
                } else {
                    out.push(Deferred::Rfkill(b.link_prot_state, false));
                }
            }
            msg::AMT_STATE => {
                let val = sap::le32(m, sap::SAP_HDR_LEN);
                if b.amt_enabled == (val != 0) {
                    return;
                }
                b.amt_enabled = val != 0;
                if b.amt_enabled {
                    // iwl_mei_set_init_conf
                    if ops {
                        let _ = Self::send_msg(b, msg::WIFIDR_UP);
                        out.push(Deferred::SapConnected);
                    }
                    let _ = Self::send_msg(b, msg::WHO_OWNS_NIC);
                    if let Some((conn, colloc)) = has_conn_info {
                        let _ =
                            Self::send_payload(b, &mut sap::host_link_up(&conn, colloc.as_ref()));
                    }
                    let _ = Self::send_payload(b, &mut sap::country_code(mcc));
                    if let Some(p) = power {
                        let _ = Self::send_payload(b, &mut sap::sar_limits(&p));
                    }
                    if valid_ether_addr(&mac) {
                        let _ = Self::send_payload(b, &mut sap::nic_info(&mac, &nvm_mac));
                    }
                    let _ = Self::send_payload(b, &mut sap::sap_msg_dw(msg::RADIO_STATE, rf_kill));
                } else if ops {
                    out.push(Deferred::Rfkill(false, false));
                }
            }
            msg::NVM => {
                b.nvm = sap::parse_nvm(m);
                self.events.notify(EV_NVM);
            }
            msg::CSME_REPLY_TO_HOST_OWNERSHIP_REQ => {
                // "Ownership req denied".
                if sap::le32(m, sap::SAP_HDR_LEN) == 0 {
                    return;
                }
                b.got_ownership = true;
                self.events.notify(EV_OWNERSHIP);
                let _ = Self::send_msg(b, msg::HOST_OWNERSHIP_CONFIRMED);
                if ops {
                    out.push(Deferred::Rfkill(false, false));
                }
            }
            msg::NIC_OWNER => {
                b.got_ownership = sap::le32(m, sap::SAP_HDR_LEN) != sap::SAP_NIC_OWNER_ME;
            }
            msg::CSME_CAN_RELEASE_OWNERSHIP => {
                if ops {
                    let _ = Self::send_msg(b, msg::HOST_ASKS_FOR_NIC_OWNERSHIP);
                }
            }
            msg::CSME_TAKING_OWNERSHIP => {
                b.got_ownership = false;
                if ops && !b.device_down {
                    // CSME_OWNERSHIP_CONFIRMED once iwlwifi is down
                    // (iwl_mei_device_state).
                    b.csme_taking_ownership = true;
                    out.push(Deferred::Rfkill(true, true));
                } else {
                    let _ = Self::send_msg(b, msg::CSME_OWNERSHIP_CONFIRMED);
                    b.ownership_retake = Some(now + MEI_OWNERSHIP_RETAKE_TIMEOUT_MS * 1_000_000);
                }
            }
            msg::PLDR_ACK => {
                b.pldr_active = sap::le32(m, sap::SAP_HDR_LEN + 4) == sap::SAP_PLDR_STATUS_SUCCESS;
                self.events.notify(EV_PLDR);
            }
            _ => {}
        }
    }

    // ── Timers (csa_throttle_end_wk, ownership_dwork) ──────────────

    /// Run the delayed work due at `now` (ns) and any CHECK_SHARED_AREA
    /// owed; the client's task calls this after each wake. Returns the
    /// next expiry, if any.
    pub fn run_deferred(&self, now: u64) -> Option<u64> {
        let mut ask = false;
        {
            let mut st = self.st.lock();
            let b = st.bound.as_mut()?;
            if b.csa_throttle_end.is_some_and(|t| t <= now) {
                // iwl_mei_csa_throttle_end_wk
                b.csa_throttle_end = None;
                b.csa_throttled = false;
                if b.layout.host_to_me_pending(b.transport.area()) {
                    b.csa_pending = true;
                }
            }
            if b.ownership_retake.is_some_and(|t| t <= now) {
                b.ownership_retake = None;
                ask = true;
            }
        }
        self.kick_csa();
        if ask {
            // iwl_mei_ownership_dwork → iwl_mei_get_ownership: only the
            // request; the reply is handled by the receive path.
            let _ = self.request_ownership();
        }
        let st = self.st.lock();
        let b = st.bound.as_ref()?;
        match (b.csa_throttle_end, b.ownership_retake) {
            (Some(a), Some(c)) => Some(a.min(c)),
            (a, c) => a.or(c),
        }
    }

    // ── Waiting ────────────────────────────────────────────────────

    /// Wait (up to `timeout_ms`) until `cond` holds, re-checking it on
    /// each of `bits`. Lost-wake-free: the waiter is armed before the
    /// condition is re-checked.
    async fn wait_for(&self, bits: u32, timeout_ms: u64, cond: impl Fn(&State) -> bool) -> bool {
        let id = NEXT_WAITER.fetch_add(1, Ordering::Relaxed);
        let mut sleep = core::pin::pin!(narf_time::sleep_ms(timeout_ms));
        let done = core::future::poll_fn(|cx: &mut Context<'_>| {
            if cond(&self.st.lock()) {
                return Poll::Ready(true);
            }
            let _ = self.events.arm(id, bits | EV_GONE, cx.waker());
            if cond(&self.st.lock()) {
                return Poll::Ready(true);
            }
            if core::future::Future::poll(sleep.as_mut(), cx).is_ready() {
                return Poll::Ready(cond(&self.st.lock()));
            }
            Poll::Pending
        })
        .await;
        self.events.disarm(id);
        done
    }

    /// The client task's wake source besides the MEI interrupt.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn events(&self) -> &Readiness {
        &self.events
    }

    // ── The iwl_mei_* API ──────────────────────────────────────────

    /// `iwl_mei_is_connected`.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// `iwl_mei_get_nvm`: ask CSME for the NVM and wait up to 2 s.
    pub async fn get_nvm(&self) -> Option<Box<Nvm>> {
        let deferred = {
            let mut st = self.st.lock();
            let b = st.bound.as_mut()?;
            if !b.connected {
                return None;
            }
            Self::send_msg(b, msg::GET_NVM).ok()?;
            Vec::new()
        };
        self.flush(deferred);
        let got = self
            .wait_for(EV_NVM, NVM_WAIT_MS, |st| {
                st.bound.as_ref().is_none_or(|b| b.nvm.is_some())
            })
            .await;
        if !got {
            return None;
        }
        let st = self.st.lock();
        let b = st.bound.as_ref()?;
        if !b.connected {
            return None;
        }
        b.nvm.clone()
    }

    /// Send `HOST_ASKS_FOR_NIC_OWNERSHIP` if the ownership flow applies:
    /// `Ok(true)` when a reply is awaited, `Ok(false)` when there is
    /// nothing to ask (no SAP, AMT off, already owner).
    fn request_ownership(&self) -> Result<bool, i32> {
        {
            let mut st = self.st.lock();
            if !self.is_connected() {
                return Ok(false);
            }
            let Some(b) = st.bound.as_mut() else {
                return Err(errno::ENODEV);
            };
            if !b.amt_enabled || b.got_ownership {
                return Ok(false);
            }
            Self::send_msg(b, msg::HOST_ASKS_FOR_NIC_OWNERSHIP)?;
        }
        self.flush(Vec::new());
        Ok(true)
    }

    /// `iwl_mei_get_ownership`: request the device and wait up to 500 ms.
    /// On timeout the request is repeated 60 s later and `-ETIMEDOUT`
    /// returned. `Ok` without SAP, with AMT off, or already owner.
    pub async fn get_ownership(&self) -> Result<(), i32> {
        if !self.request_ownership()? {
            return Ok(());
        }
        let got = self
            .wait_for(EV_OWNERSHIP, OWNERSHIP_WAIT_MS, |st| {
                st.bound.as_ref().is_none_or(|b| b.got_ownership)
            })
            .await;
        if got {
            return Ok(());
        }
        let mut st = self.st.lock();
        if let Some(b) = st.bound.as_mut() {
            b.ownership_retake = Some(now_ns() + MEI_OWNERSHIP_RETAKE_TIMEOUT_MS * 1_000_000);
        }
        drop(st);
        self.events.set(EV_WORK, 0);
        Err(errno::ETIMEDOUT)
    }

    /// `iwl_mei_pldr_req`: ask CSME to release the bus before a product
    /// reset; three tries of 500 ms. `Ok` without SAP or with AMT off.
    pub async fn pldr_req(&self) -> Result<(), i32> {
        for _ in 0..PLDR_NUM_RETRIES {
            {
                let mut st = self.st.lock();
                if !self.is_connected() {
                    return Ok(());
                }
                let Some(b) = st.bound.as_mut() else {
                    return Err(errno::ENODEV);
                };
                if !b.amt_enabled {
                    return Ok(());
                }
                Self::send_payload(b, &mut sap::pldr())?;
            }
            self.flush(Vec::new());
            if self
                .wait_for(EV_PLDR, PLDR_WAIT_MS, |st| {
                    st.bound.as_ref().is_none_or(|b| b.pldr_active)
                })
                .await
            {
                return Ok(());
            }
        }
        Err(errno::ETIMEDOUT)
    }

    /// Send one message if SAP is connected and AMT enabled (the common
    /// shape of the setters), then update the cache with `cache`.
    fn send_if_amt(&self, m: Option<Vec<u8>>, cache: impl FnOnce(&mut Cache)) {
        {
            let mut st = self.st.lock();
            if let (Some(mut m), Some(b)) = (m, st.bound.as_mut()) {
                if b.connected && b.amt_enabled {
                    let _ = Self::send_payload(b, &mut m);
                }
            }
            cache(&mut st.cache);
        }
        self.flush(Vec::new());
    }

    /// `iwl_mei_alive_notif`: end a product reset CSME acknowledged.
    pub fn alive_notif(&self, success: bool) {
        {
            let mut st = self.st.lock();
            let Some(b) = st.bound.as_mut() else {
                return;
            };
            if !b.connected || !b.pldr_active {
                return;
            }
            b.pldr_active = false;
            let _ = Self::send_payload(b, &mut sap::pldr_end(success));
        }
        self.flush(Vec::new());
    }

    /// `iwl_mei_host_associated`. A SSID longer than 32 bytes is ignored.
    pub fn host_associated(&self, conn: &ConnInfo, colloc: Option<&CollocInfo>) {
        if conn.ssid_len > 32 {
            return;
        }
        let m = sap::host_link_up(conn, colloc);
        // Linux caches conn_info only, not the collocated AP.
        let cached = (*conn, None);
        self.send_if_amt(Some(m), |c| c.conn_info = Some(cached));
    }

    /// `iwl_mei_host_disassociated`.
    pub fn host_disassociated(&self) {
        self.send_if_amt(Some(sap::host_link_down()), |c| c.conn_info = None);
    }

    /// `iwl_mei_set_rfkill_state`.
    pub fn set_rfkill_state(&self, hw_rfkill: bool, sw_rfkill: bool) {
        let v = sap::radio_state(hw_rfkill, sw_rfkill);
        self.send_if_amt(Some(sap::sap_msg_dw(msg::RADIO_STATE, v)), |c| {
            c.rf_kill = v
        });
    }

    /// `iwl_mei_set_nic_info`.
    pub fn set_nic_info(&self, mac: &[u8; 6], nvm_mac: &[u8; 6]) {
        let (mac, nvm_mac) = (*mac, *nvm_mac);
        self.send_if_amt(Some(sap::nic_info(&mac, &nvm_mac)), |c| {
            c.mac_address = mac;
            c.nvm_address = nvm_mac;
        });
    }

    /// `iwl_mei_set_country_code`.
    pub fn set_country_code(&self, mcc: u16) {
        self.send_if_amt(Some(sap::country_code(mcc)), |c| c.mcc = mcc);
    }

    /// `iwl_mei_set_power_limit`: `[chain][5]` dBm/8 limits, chain-major.
    pub fn set_power_limit(&self, table: &[u16; 10]) {
        let t = *table;
        self.send_if_amt(Some(sap::sar_limits(&t)), |c| c.power_limit = Some(t));
    }

    /// `iwl_mei_set_netdev`: the netdev CSME transmits through and whose
    /// receive path [`Sap::rx_filter`] filters; `None` when the
    /// interface goes away.
    pub fn set_netdev(&self, netdev: Option<Arc<dyn MeiNetdev>>) {
        let mut st = self.st.lock();
        st.cache.netdev = netdev;
        self.update_rx_handler(&st);
    }

    /// `iwl_mei_device_state`: iwlwifi's device went up or down; a
    /// pending CSME takeover is confirmed once it is down.
    pub fn device_state(&self, up: bool) {
        {
            let mut st = self.st.lock();
            let Some(b) = st.bound.as_mut() else {
                return;
            };
            if !b.connected {
                return;
            }
            b.device_down = !up;
            if up || !b.csme_taking_ownership {
                return;
            }
            let _ = Self::send_msg(b, msg::CSME_OWNERSHIP_CONFIRMED);
            b.csme_taking_ownership = false;
            b.ownership_retake = Some(now_ns() + MEI_OWNERSHIP_RETAKE_TIMEOUT_MS * 1_000_000);
        }
        self.flush(Vec::new());
        self.events.set(EV_WORK, 0);
    }

    /// `iwl_mei_register`: one driver at a time (`-EBUSY`). With SAP
    /// already up, `WIFIDR_UP` goes out and the link-protection RF-kill
    /// state is reported.
    pub fn register(&self, ops: Arc<dyn MeiOps>) -> Result<(), i32> {
        let mut deferred = Vec::new();
        {
            let mut st = self.st.lock();
            if st.cache.registered || st.cache.ops.is_some() {
                return Err(errno::EBUSY);
            }
            st.cache.registered = true;
            st.cache.ops = Some(ops);
            if let Some(b) = st.bound.as_mut() {
                if b.connected {
                    if b.amt_enabled {
                        let _ = Self::send_msg(b, msg::WIFIDR_UP);
                    }
                    deferred.push(Deferred::Rfkill(b.link_prot_state, false));
                }
            }
        }
        self.flush(deferred);
        Ok(())
    }

    /// `iwl_mei_start_unregister`: stop calling iwlwifi; the device stays
    /// usable. The registration slot stays taken until
    /// [`Sap::unregister_complete`].
    pub fn start_unregister(&self) {
        let mut st = self.st.lock();
        st.cache.conn_info = None;
        st.cache.power_limit = None;
        st.cache.ops = None;
    }

    /// `iwl_mei_unregister_complete`: CSME owns the device from here.
    pub fn unregister_complete(&self) {
        {
            let mut st = self.st.lock();
            st.cache.registered = false;
            if let Some(b) = st.bound.as_mut() {
                if b.amt_enabled {
                    let _ = Self::send_msg(b, msg::WIFIDR_DOWN);
                }
                b.got_ownership = false;
            }
        }
        self.flush(Vec::new());
    }

    /// `iwl_mei_rx_handler` for one received Ethernet frame: CSME's copy
    /// goes on the host-to-ME data queue (`iwl_mei_add_data_to_ring`) and
    /// the CHECK_SHARED_AREA is left to the client task (Linux schedules
    /// `send_csa_msg_wk`: the receive path must not block). `Consumed`
    /// frames are CSME's alone and must be dropped by the caller.
    pub fn rx_filter(&self, frame: &[u8]) -> RxHandlerResult {
        if !self.rx_handler.load(Ordering::Acquire) {
            return RxHandlerResult::Pass;
        }
        let res = {
            let mut st = self.st.lock();
            let Some(b) = st.bound.as_mut() else {
                return RxHandlerResult::Pass;
            };
            if !b.connected {
                return RxHandlerResult::Pass;
            }
            let Some(filters) = b.filters.as_deref() else {
                return RxHandlerResult::Pass;
            };
            let (res, pass) = net::rx_pass_to_csme(frame, filters);
            if !pass {
                return RxHandlerResult::Pass;
            }
            if Self::add_data_to_ring(b, frame, false) {
                b.csa_pending = true;
            }
            res
        };
        self.events.set(EV_WORK, 0);
        res
    }

    /// `iwl_mei_tx_copy_to_csme`: a copy of each DHCP request the host
    /// sends, with the `SAP_MSG_CB_DATA_PACKET` header. Linux sends no
    /// CHECK_SHARED_AREA for it; CSME reads it with the next one.
    pub fn tx_copy_to_csme(&self, frame: &[u8]) {
        if !net::is_dhcp_request(frame) || !self.is_connected() {
            return;
        }
        let mut st = self.st.lock();
        if let Some(b) = st.bound.as_mut() {
            if b.connected {
                let _ = Self::add_data_to_ring(b, frame, true);
            }
        }
    }

    /// `iwl_mei_add_data_to_ring`: one Ethernet frame behind a SAP
    /// header (`SAP_MSG_DATA_PACKET`) or a CB data header for a
    /// transmitted DHCP packet (`SAP_MSG_CB_DATA_PACKET`, filter bit 30).
    fn add_data_to_ring(b: &mut Bound, frame: &[u8], cb_tx: bool) -> bool {
        b.sap_seq_no = b.sap_seq_no.wrapping_add(1);
        let seq = b.sap_seq_no.to_le_bytes();
        let mut hdr = [0u8; sap::CB_DATA_LEN];
        let hdr_len = if cb_tx {
            sap::CB_DATA_LEN
        } else {
            sap::SAP_HDR_LEN
        };
        let total = hdr_len + frame.len();
        if total - sap::SAP_HDR_LEN > usize::from(u16::MAX) {
            return false;
        }
        let ty = if cb_tx {
            msg::CB_DATA_PACKET
        } else {
            msg::DATA_PACKET
        };
        hdr[0..2].copy_from_slice(&ty.to_le_bytes());
        hdr[2..4].copy_from_slice(&((total - sap::SAP_HDR_LEN) as u16).to_le_bytes());
        hdr[4..8].copy_from_slice(&seq);
        if cb_tx {
            hdr[36..40].copy_from_slice(&(1u32 << sap::CB_TX_DHCP_FILT_IDX).to_le_bytes());
            hdr[44..48].copy_from_slice(&(frame.len() as u32).to_le_bytes());
        }
        b.layout
            .h2m_data
            .push(b.transport.area(), &[&hdr[..hdr_len], frame])
            .is_ok()
    }
}
