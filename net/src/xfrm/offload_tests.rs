// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/xfrm/xfrm_device.c, net/xfrm/xfrm_user.c, net/xfrm/xfrm_state.c, net/xfrm/xfrm_policy.c, net/xfrm/xfrm_input.c, net/xfrm/xfrm_output.c, net/ipv4/esp4_offload.c, include/uapi/linux/xfrm.h
// Linux kernel credits: see LICENSES.md.

//! Kernel tests (`net/ipsec/offload`) for IPsec device offload
//! ([`super::device`]) against a model NIC that implements
//! [`XfrmDevOps`] the way an RFC 4106 AES-GCM engine does: it keeps its
//! own SA table (keys copied in at add, dropped and zeroed at free),
//! encrypts crypto-offload frames on transmit, decrypts on receive and
//! reports `CRYPTO_DONE`, and does the whole ESP transform for
//! packet-offload SAs. Two namespaces are joined by a captured wire: A
//! has the model NIC and a plain NIC, B is a software IPsec peer.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;
use zeroize::Zeroizing;

use super::device::*;
use super::policy::XfrmPolicy;
use super::state::XfrmState;
use super::subpolicy_tests::{attrs, captured, tmpl, tmpls};
use super::tests::{add_sa, addr, alg, errno, msg, req, sa, NLM_F_ACK, NLM_F_DUMP};
use super::uapi::*;
use super::Mib;

type R = Result<(), &'static str>;

macro_rules! check {
    ($c:expr, $m:literal) => {
        if !$c {
            return Err($m);
        }
    };
}

const EINVAL: i32 = 22;
const EEXIST: i32 = 17;
const ENOSPC: i32 = 28;
const EOPNOTSUPP: i32 = 95;

const NS_A: u64 = 0x784f_6601;
const NS_B: u64 = 0x784f_6602;

const A_IP: [u8; 4] = [192, 0, 2, 1];
const B_IP: [u8; 4] = [192, 0, 2, 2];
const A_ALT: [u8; 4] = [198, 51, 100, 1];
const A_IN: [u8; 4] = [10, 77, 0, 1];
const B_IN: [u8; 4] = [10, 77, 0, 2];

const COOKIE_HW: u64 = 0x584f_0001;
const COOKIE_B: u64 = 0x584f_0002;
const COOKIE_PLAIN: u64 = 0x584f_0003;
const MAC_HW: [u8; 6] = [2, 0x78, 0x4f, 0, 0, 1];
const MAC_B: [u8; 6] = [2, 0x78, 0x4f, 0, 0, 2];
const MAC_PLAIN: [u8; 6] = [2, 0x78, 0x4f, 0, 0, 3];

const KEY: [u8; 20] = [
    0x6c, 0x3e, 0xa0, 0x47, 0x76, 0x30, 0xce, 0x21, 0xa2, 0xce, 0x33, 0x4a, 0xa7, 0x46, 0xc2, 0xcd,
    0xc7, 0x82, 0xdc, 0x4c,
];

// ── the model NIC ──────────────────────────────────────────────────────

/// What the model was asked to do, in order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Ev {
    Add {
        handle: u32,
        dir: u8,
        ty: u8,
        flags: u8,
    },
    Del(u32),
    Free(u32),
    Esn(u32),
    PolAdd {
        handle: u32,
        dir: u8,
    },
    PolDel(u32),
    PolFree(u32),
}

/// One SA in the model's table.
struct HwSa {
    handle: u32,
    x: Arc<XfrmState>,
    dir: u8,
    ty: u8,
    spi: u32,
    daddr: XAddr,
    saddr: XAddr,
    mode: u8,
    /// AES key ‖ salt.
    key: Zeroizing<Vec<u8>>,
    /// Packet offload: the device's own sequence counter and counters.
    oseq: u32,
    bytes: u64,
    packets: u64,
}

struct Model {
    sas: Vec<HwSa>,
    pols: Vec<(u32, u8)>,
    next: u32,
    log: Vec<Ev>,
    /// `xdo_dev_state_add` fails with this errno.
    fail_add: Option<i32>,
    /// The driver has `xdo_dev_state_advance_esn`.
    esn: bool,
    /// The driver has the policy ops.
    policy_ops: bool,
    /// The `xfrm_offload` of every frame handed to the device.
    tx: Vec<Option<XfrmTxOffload>>,
}

static MODEL: SharedRegistryLock<Model> = SharedRegistryLock::new(Model {
    sas: Vec::new(),
    pols: Vec::new(),
    next: 0,
    log: Vec::new(),
    fail_add: None,
    esn: false,
    policy_ops: false,
    tx: Vec::new(),
});

fn model_reset() {
    let mut m = MODEL.lock();
    m.sas.clear();
    m.pols.clear();
    m.log.clear();
    m.fail_add = None;
    m.esn = false;
    m.policy_ops = false;
    m.tx.clear();
}

/// No SA, key or policy left in the model.
fn model_empty() -> bool {
    let m = MODEL.lock();
    m.sas.is_empty() && m.pols.is_empty()
}

fn model_log() -> Vec<Ev> {
    core::mem::take(&mut MODEL.lock().log)
}

struct ModelOps;

impl XfrmDevOps for ModelOps {
    fn state_add(&self, x: &Arc<XfrmState>, xso: &DevOffload) -> Result<u32, i32> {
        let mut m = MODEL.lock();
        if let Some(e) = m.fail_add {
            return Err(e);
        }
        let key = if xso.flags & XFRM_DEV_OFFLOAD_FLAG_ACQ != 0 {
            // A larval state: a drop rule until the key manager answers.
            Zeroizing::new(Vec::new())
        } else {
            match &x.aead {
                Some(a)
                    if a.name == "rfc4106(gcm(aes))" && a.icv_bits == 128 && a.key.len() == 20 =>
                {
                    Zeroizing::new(a.key.to_vec())
                }
                // Only AES-GCM-128 in hardware.
                _ => return Err(EOPNOTSUPP),
            }
        };
        m.next += 1;
        let handle = m.next;
        m.sas.push(HwSa {
            handle,
            x: x.clone(),
            dir: xso.dir,
            ty: xso.ty,
            spi: x.spi(),
            daddr: x.daddr,
            saddr: x.saddr,
            mode: x.mode,
            key,
            oseq: 0,
            bytes: 0,
            packets: 0,
        });
        m.log.push(Ev::Add {
            handle,
            dir: xso.dir,
            ty: xso.ty,
            flags: xso.flags,
        });
        Ok(handle)
    }
    fn state_delete(&self, _x: &XfrmState, xso: &DevOffload) {
        MODEL.lock().log.push(Ev::Del(xso.handle));
    }
    fn state_free(&self, _x: &XfrmState, xso: &DevOffload) {
        let mut m = MODEL.lock();
        m.log.push(Ev::Free(xso.handle));
        // The key goes with the entry (zeroed on drop).
        m.sas.retain(|s| s.handle != xso.handle);
    }
    fn has_advance_esn(&self) -> bool {
        MODEL.lock().esn
    }
    fn state_advance_esn(&self, _x: &XfrmState, xso: &DevOffload) {
        MODEL.lock().log.push(Ev::Esn(xso.handle));
    }
    fn state_update_stats(&self, x: &XfrmState, xso: &DevOffload) {
        let (bytes, packets) = {
            let m = MODEL.lock();
            match m.sas.iter().find(|s| s.handle == xso.handle) {
                Some(s) if s.ty == XFRM_DEV_OFFLOAD_PACKET => (s.bytes, s.packets),
                _ => return,
            }
        };
        let mut d = x.dynm.lock();
        d.curlft.bytes = bytes;
        d.curlft.packets = packets;
    }
    fn has_policy_ops(&self) -> bool {
        MODEL.lock().policy_ops
    }
    fn policy_add(&self, _p: &XfrmPolicy, xdo: &DevOffload) -> Result<u32, i32> {
        let mut m = MODEL.lock();
        m.next += 1;
        let handle = m.next;
        m.pols.push((handle, xdo.dir));
        m.log.push(Ev::PolAdd {
            handle,
            dir: xdo.dir,
        });
        Ok(handle)
    }
    fn policy_delete(&self, _p: &XfrmPolicy, xdo: &DevOffload) {
        MODEL.lock().log.push(Ev::PolDel(xdo.handle));
    }
    fn policy_free(&self, _p: &XfrmPolicy, xdo: &DevOffload) {
        let mut m = MODEL.lock();
        m.log.push(Ev::PolFree(xdo.handle));
        m.pols.retain(|(h, _)| *h != xdo.handle);
    }
}

fn gcm(key: &[u8]) -> Result<narf_crypto::api::AeadTfm, &'static str> {
    let mut t = narf_crypto::api::alloc_aead_sync("rfc4106(gcm(aes))").map_err(|_| "gcm")?;
    t.setkey(key).map_err(|_| "gcm key")?;
    Ok(t)
}

fn aad(spi: u32, seq_hi: Option<u32>, seq_lo: u32) -> Vec<u8> {
    let mut a = Vec::with_capacity(12);
    a.extend_from_slice(&spi.to_be_bytes());
    if let Some(h) = seq_hi {
        a.extend_from_slice(&h.to_be_bytes());
    }
    a.extend_from_slice(&seq_lo.to_be_bytes());
    a
}

/// The crypto-offload transmit path of the model: encrypt the clear
/// payload and trailer between the IV and the ICV room in place.
fn hw_encrypt(s: &HwSa, f: &mut [u8], xo: &XfrmTxOffload) -> Result<(), ()> {
    // RFC 4106 AES-GCM: an 8-byte IV (the sequence number) and a
    // 16-byte ICV.
    let esp = xo.esp_at(f);
    let icv = 16;
    let seq = xo.seq(f).ok_or(())?;
    if f.len() < esp + 16 + icv {
        return Err(());
    }
    let spi = u32::from_be_bytes([f[esp], f[esp + 1], f[esp + 2], f[esp + 3]]);
    let lo = u32::from_be_bytes([f[esp + 4], f[esp + 5], f[esp + 6], f[esp + 7]]);
    if spi != s.spi || lo != seq as u32 {
        return Err(());
    }
    let hi = s.x.esn().then_some((seq >> 32) as u32);
    let t = gcm(&s.key).map_err(|_| ())?;
    let iv: [u8; 8] = f[esp + 8..esp + 16].try_into().map_err(|_| ())?;
    let n = f.len();
    let ct = t
        .seal_sync(&iv, &aad(spi, hi, lo), &f[esp + 16..n - icv])
        .map_err(|_| ())?;
    if ct.len() != n - esp - 16 {
        return Err(());
    }
    f[esp + 16..].copy_from_slice(&ct);
    Ok(())
}

/// The packet-offload transmit path of the model: ESP-encapsulate the
/// clear IPv4 packet of frame `f` (tunnel or transport mode).
fn hw_encap(s: &mut HwSa, f: &[u8]) -> Result<Vec<u8>, ()> {
    let inner = &f[14..];
    if inner.len() < 20 || inner[0] != 0x45 {
        return Err(());
    }
    s.oseq += 1;
    let seq = s.oseq;
    let tunnel = s.mode == XFRM_MODE_TUNNEL;
    let (mut hdr, payload, nh) = if tunnel {
        let mut h = vec![0u8; 20];
        h[0] = 0x45;
        h[8] = 64;
        h[12..16].copy_from_slice(&s.saddr[..4]);
        h[16..20].copy_from_slice(&s.daddr[..4]);
        (h, inner, IPPROTO_IPIP)
    } else {
        (inner[..20].to_vec(), &inner[20..], inner[9])
    };
    let clen = (payload.len() + 2).div_ceil(4) * 4;
    let plen = clen - payload.len();
    let mut plain = payload.to_vec();
    for i in 0..plen - 2 {
        plain.push((i + 1) as u8);
    }
    plain.push((plen - 2) as u8);
    plain.push(nh);
    let iv = u64::from(seq).to_be_bytes();
    let ct = gcm(&s.key)
        .map_err(|_| ())?
        .seal_sync(&iv, &aad(s.spi, None, seq), &plain)
        .map_err(|_| ())?;
    let mut esp = Vec::with_capacity(16 + ct.len());
    esp.extend_from_slice(&s.spi.to_be_bytes());
    esp.extend_from_slice(&seq.to_be_bytes());
    esp.extend_from_slice(&iv);
    esp.extend_from_slice(&ct);
    let total = hdr.len() + esp.len();
    super::input::fix_v4(&mut hdr, total, IPPROTO_ESP);
    let mut out = f[..14].to_vec();
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&esp);
    s.bytes += inner.len() as u64;
    s.packets += 1;
    Ok(out)
}

static WIRE: SharedRegistryLock<Vec<(u64, Vec<u8>)>> = SharedRegistryLock::new(Vec::new());

/// The model NIC's transmit hook.
fn model_send(cookie: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    let mut f = frame.to_vec();
    {
        let mut m = MODEL.lock();
        m.tx.push(meta.xfrm);
        if let Some(xo) = meta.xfrm {
            let s = m
                .sas
                .iter_mut()
                .find(|s| s.handle == xo.handle && s.dir == XFRM_DEV_OFFLOAD_OUT)
                .ok_or(())?;
            if xo.ty == XFRM_DEV_OFFLOAD_PACKET {
                f = hw_encap(s, &f)?;
            } else {
                hw_encrypt(s, &mut f, &xo)?;
            }
        }
    }
    WIRE.lock().push((cookie, f));
    Ok(())
}

/// A plain NIC's transmit hook.
fn wire_send(cookie: u64, frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    WIRE.lock().push((cookie, frame.to_vec()));
    Ok(())
}

fn is_esp(f: &[u8]) -> bool {
    f.len() >= 34 && f[12..14] == [8, 0] && f[23] == IPPROTO_ESP
}

/// The IPv4 ESP frames on the wire and the NIC each left from (the
/// neighbour discovery that follows link-up is not counted).
fn esp_on_wire() -> Vec<(u64, Vec<u8>)> {
    WIRE.lock()
        .iter()
        .filter(|(_, f)| is_esp(f))
        .cloned()
        .collect()
}

/// Take the wire's frames; return its ESP frames.
fn take_esp() -> Vec<(u64, Vec<u8>)> {
    let w = core::mem::take(&mut *WIRE.lock());
    w.into_iter().filter(|(_, f)| is_esp(f)).collect()
}

/// The offload requests of the frames the model NIC was handed.
fn offloads() -> Vec<XfrmTxOffload> {
    MODEL.lock().tx.iter().flatten().copied().collect()
}

/// What the model's receive engine made of a frame.
enum HwRx {
    /// Not for an offloaded SA: deliver as it is.
    Pass,
    /// Processed: deliver this frame with this verdict.
    Done(Vec<u8>, XfrmRxOffload),
    /// Dropped by the device.
    Drop,
}

/// The model's receive engine for an IPv4 frame.
fn hw_rx(f: &[u8]) -> HwRx {
    if f.len() < 14 + 20 + 16 || f[12..14] != [8, 0] {
        return HwRx::Pass;
    }
    let ihl = usize::from(f[14] & 0x0f) * 4;
    let esp = match f[14 + 9] {
        IPPROTO_ESP => 14 + ihl,
        _ => return HwRx::Pass,
    };
    let spi = u32::from_be_bytes([f[esp], f[esp + 1], f[esp + 2], f[esp + 3]]);
    let seq = u32::from_be_bytes([f[esp + 4], f[esp + 5], f[esp + 6], f[esp + 7]]);
    let mut m = MODEL.lock();
    let Some(s) = m
        .sas
        .iter_mut()
        .find(|s| s.dir == XFRM_DEV_OFFLOAD_IN && s.spi == spi && s.daddr[..4] == f[30..34])
    else {
        return HwRx::Pass;
    };
    let Ok(t) = gcm(&s.key) else {
        return HwRx::Drop;
    };
    let opened = t.open_sync(&f[esp + 8..esp + 16], &aad(spi, None, seq), &f[esp + 16..]);
    let tunnel = s.mode == XFRM_MODE_TUNNEL;
    if s.ty == XFRM_DEV_OFFLOAD_CRYPTO {
        let mut out = f.to_vec();
        let status = match opened {
            Ok(pt) => {
                out[esp + 16..esp + 16 + pt.len()].copy_from_slice(&pt);
                CRYPTO_SUCCESS
            }
            Err(_) if tunnel => CRYPTO_TUNNEL_ESP_AUTH_FAILED,
            Err(_) => CRYPTO_TRANSPORT_ESP_AUTH_FAILED,
        };
        let mark = XfrmRxOffload {
            state: s.x.clone(),
            status,
        };
        return HwRx::Done(out, mark);
    }
    // Packet offload: decapsulate.
    let Ok(pt) = opened else {
        return HwRx::Drop;
    };
    let n = pt.len();
    if n < 2 || usize::from(pt[n - 2]) + 2 > n {
        return HwRx::Drop;
    }
    let (nh, inner) = (pt[n - 1], &pt[..n - 2 - usize::from(pt[n - 2])]);
    let mut out = f[..14].to_vec();
    if tunnel {
        out.extend_from_slice(inner);
    } else {
        let mut h = f[14..14 + ihl].to_vec();
        super::input::fix_v4(&mut h, ihl + inner.len(), nh);
        out.extend_from_slice(&h);
        out.extend_from_slice(inner);
    }
    s.bytes += inner.len() as u64;
    s.packets += 1;
    let mark = XfrmRxOffload {
        state: s.x.clone(),
        status: CRYPTO_SUCCESS,
    };
    HwRx::Done(out, mark)
}

/// A frame arriving at the model NIC `name`.
fn model_rx(name: &str, f: Vec<u8>) {
    match hw_rx(&f) {
        HwRx::Pass => {
            let mut f = f;
            crate::tcp_stack::rx_handler(name, &mut f);
        }
        HwRx::Done(mut out, mark) => {
            netif_receive_xfrm(mark, || crate::tcp_stack::rx_handler(name, &mut out));
        }
        HwRx::Drop => {}
    }
}

// ── the test bed ───────────────────────────────────────────────────────

struct Bed {
    hw: String,
    plain: String,
    b: String,
    hw_ifindex: u32,
}

fn dev_up(name: &str, ns: u64, ip: [u8; 4]) -> R {
    crate::iface::set_mtu(name, 1500);
    crate::iface::set_link_metadata(name, true, None, None);
    crate::iface::dev_change_net_namespace(name, ns).map_err(|_| "move device")?;
    crate::iface::try_set_link_state(name, true).map_err(|_| "device up")?;
    crate::iface::add_addr(name, ip, 24);
    Ok(())
}

/// A (model NIC 192.0.2.1, plain NIC 198.51.100.1) and B (192.0.2.2).
fn bed() -> Result<Bed, &'static str> {
    model_reset();
    WIRE.lock().clear();
    super::CAPTURED.lock().clear();
    super::remove_namespace(NS_A);
    super::remove_namespace(NS_B);
    crate::create_network_namespace(NS_A);
    crate::create_network_namespace(NS_B);
    let hw = crate::iface::register_with_context("xom%d", MAC_HW, COOKIE_HW, model_send);
    let plain = crate::iface::register_with_context("xop%d", MAC_PLAIN, COOKIE_PLAIN, wire_send);
    let b = crate::iface::register_with_context("xob%d", MAC_B, COOKIE_B, wire_send);
    dev_up(&hw, NS_A, A_IP)?;
    dev_up(&plain, NS_A, A_ALT)?;
    dev_up(&b, NS_B, B_IP)?;
    let bed = Bed {
        hw_ifindex: crate::iface::lookup(&hw).map_or(0, |d| d.ifindex),
        hw,
        plain,
        b,
    };
    check!(
        set_xfrmdev_ops(&bed.hw, Arc::new(ModelOps)),
        "set_xfrmdev_ops"
    );
    let esp = NETIF_F_HW_ESP | NETIF_F_HW_ESP_TX_CSUM | NETIF_F_GSO_ESP;
    check!(
        crate::iface::set_hw_features(&bed.hw, esp, esp),
        "set_hw_features"
    );
    crate::arp_cache::insert(&bed.hw, B_IP, MAC_B);
    crate::arp_cache::insert(&bed.plain, B_IP, MAC_B);
    crate::arp_cache::insert(&bed.b, A_IP, MAC_HW);
    // What link-up sent is not part of any test.
    WIRE.lock().clear();
    MODEL.lock().tx.clear();
    Ok(bed)
}

fn teardown(bed: &Bed) {
    super::TEST_KM_ALIVE.store(false, Ordering::Relaxed);
    super::remove_namespace(NS_A);
    super::remove_namespace(NS_B);
    crate::release_network_namespace(NS_A);
    crate::release_network_namespace(NS_B);
    for d in [&bed.hw, &bed.plain, &bed.b] {
        if crate::iface::lookup(d).is_some() {
            crate::iface::unregister(d);
        }
    }
    WIRE.lock().clear();
    super::CAPTURED.lock().clear();
    model_reset();
}

/// Run `f` on a fresh bed; the model must hold no SA, key or policy at
/// the end.
fn with_bed(f: impl FnOnce(&Bed) -> R) -> TestResult {
    let bed = match bed() {
        Ok(b) => b,
        Err(e) => return TestResult::Fail(e),
    };
    let r = f(&bed);
    teardown(&bed);
    let leaked = !model_empty();
    model_reset();
    match r {
        Err(e) => TestResult::Fail(e),
        Ok(()) if leaked => TestResult::Fail("key material left in the model NIC"),
        Ok(()) => TestResult::Pass,
    }
}

/// Deliver the wire until it is quiet: A's frames to B, B's to the model
/// NIC (through its receive engine).
fn pump(bed: &Bed) {
    for _ in 0..16 {
        let frames = core::mem::take(&mut *WIRE.lock());
        if frames.is_empty() {
            return;
        }
        for (cookie, mut f) in frames {
            if cookie == COOKIE_B {
                model_rx(&bed.hw, f);
            } else {
                crate::tcp_stack::rx_handler(&bed.b, &mut f);
            }
        }
    }
}

/// `XFRMA_OFFLOAD_DEV`.
fn xuo(ifindex: u32, flags: u8) -> [u8; USER_OFFLOAD_LEN] {
    UserOffload {
        ifindex: ifindex as i32,
        flags,
    }
    .to_bytes()
}

fn esp_info(spi: u32, mode: u8, src: [u8; 4], dst: [u8; 4]) -> UsersaInfo {
    sa(IPPROTO_ESP, spi, mode, AF_INET, &src, &dst, 32, 0)
}

/// NEWSA for an AES-GCM ESP SA with `extra` attributes.
fn add(ns: u64, info: &UsersaInfo, extra: &[(u16, &[u8])]) -> i32 {
    let aead = alg("rfc4106(gcm(aes))", &KEY, Some(128));
    let mut a: Vec<(u16, &[u8])> = vec![(XFRMA_ALG_AEAD, &aead[..])];
    a.extend_from_slice(extra);
    add_sa(ns, info, &a)
}

fn sa_of(ns: u64, spi: u32, dst: [u8; 4]) -> Option<Arc<XfrmState>> {
    super::net(ns).state_lookup(&super::selector::a4(dst), spi, IPPROTO_ESP, AF_INET, 0)
}

fn usersa_id(spi: u32, dst: [u8; 4]) -> [u8; USERSA_ID_LEN] {
    let mut id = [0u8; USERSA_ID_LEN];
    UsersaId {
        daddr: super::selector::a4(dst),
        spi,
        family: AF_INET,
        proto: IPPROTO_ESP,
    }
    .write(&mut id);
    id
}

/// GETSA: the `XFRMA_OFFLOAD_DEV` the reply carries and its counters.
fn get_sa(ns: u64, spi: u32, dst: [u8; 4]) -> Option<(Option<UserOffload>, LifetimeCur)> {
    let r = req(ns, &msg(XFRM_MSG_GETSA, 0, &usersa_id(spi, dst), &[]));
    let m = r.first().filter(|m| rd_u16(m, 4) == XFRM_MSG_NEWSA)?;
    let info = UsersaInfo::parse(&m[16..]);
    let o = attrs(m, USERSA_INFO_LEN)
        .into_iter()
        .find(|(t, _)| *t == XFRMA_OFFLOAD_DEV)
        .map(|(_, d)| UserOffload::parse(&d));
    Some((o, info.curlft))
}

fn del_sa(ns: u64, spi: u32, dst: [u8; 4]) -> i32 {
    errno(&req(
        ns,
        &msg(XFRM_MSG_DELSA, NLM_F_ACK, &usersa_id(spi, dst), &[]),
    ))
}

fn selector(src: ([u8; 4], u8), dst: ([u8; 4], u8)) -> Selector {
    Selector {
        family: AF_INET,
        saddr: super::selector::a4(src.0),
        prefixlen_s: src.1,
        daddr: super::selector::a4(dst.0),
        prefixlen_d: dst.1,
        ..Default::default()
    }
}

/// NEWPOLICY `dir` for `sel` through one ESP template `src` → `dst`.
#[allow(clippy::too_many_arguments)]
fn add_policy(
    ns: u64,
    dir: u8,
    sel: Selector,
    mode: u8,
    src: [u8; 4],
    dst: [u8; 4],
    reqid: u32,
    extra: &[(u16, &[u8])],
) -> i32 {
    let p = UserpolicyInfo {
        sel,
        lft: LifetimeCfg::default(),
        priority: 10,
        dir,
        action: XFRM_POLICY_ALLOW,
        ..Default::default()
    };
    let mut b = vec![0u8; USERPOLICY_INFO_LEN];
    p.write(&mut b);
    let t = tmpls(&[tmpl(AF_INET, IPPROTO_ESP, mode, &src, &dst, reqid)]);
    let mut a: Vec<(u16, &[u8])> = vec![(XFRMA_TMPL, &t[..])];
    a.extend_from_slice(extra);
    errno(&req(ns, &msg(XFRM_MSG_NEWPOLICY, NLM_F_ACK, &b, &a)))
}

fn bind(ns: u64, port: u16) -> Result<Arc<crate::udp_sock::UdpSocket>, &'static str> {
    crate::udp_sock::udp_bind_in(
        ns,
        crate::udp_sock::SocketAddrV4::new([0; 4], port),
        Default::default(),
    )
    .map_err(|_| "bind")
}

fn send(ns: u64, sport: u16, dst: [u8; 4], dport: u16, m: &[u8]) -> R {
    crate::udp_sock::udp_send_from(
        ns,
        sport,
        crate::udp_sock::SocketAddrV4::new(dst, dport),
        m,
        &crate::udp_sock::UdpOptions::default(),
        None,
    )
    .map(|_| ())
    .map_err(|_| "udp send")
}

fn recv(s: &Arc<crate::udp_sock::UdpSocket>) -> Option<Vec<u8>> {
    let mut buf = [0u8; 2048];
    crate::udp_sock::udp_recv(s, &mut buf)
        .ok()
        .map(|(n, _)| buf[..n].to_vec())
}

/// Transport-mode ESP between A and B: policies both ways in both
/// namespaces, B's SAs in software, A's with `out_xuo` / `in_xuo`.
fn transport_pair(bed: &Bed, out_xuo: Option<u8>, in_xuo: Option<u8>) -> R {
    let ab = selector((A_IP, 32), (B_IP, 32));
    let ba = selector((B_IP, 32), (A_IP, 32));
    let t = XFRM_MODE_TRANSPORT;
    for (ns, out_sel, in_sel, me, peer) in [(NS_A, ab, ba, A_IP, B_IP), (NS_B, ba, ab, B_IP, A_IP)]
    {
        check!(
            add_policy(ns, XFRM_POLICY_OUT, out_sel, t, me, peer, 1, &[]) == 0
                && add_policy(ns, XFRM_POLICY_IN, in_sel, t, peer, me, 1, &[]) == 0,
            "transport policies"
        );
    }
    let o = out_xuo.map(|f| xuo(bed.hw_ifindex, f));
    let i = in_xuo.map(|f| xuo(bed.hw_ifindex, f));
    let oa: Vec<(u16, &[u8])> = o.iter().map(|d| (XFRMA_OFFLOAD_DEV, &d[..])).collect();
    let ia: Vec<(u16, &[u8])> = i.iter().map(|d| (XFRMA_OFFLOAD_DEV, &d[..])).collect();
    check!(
        add(NS_A, &esp_info(0x1001, t, A_IP, B_IP), &oa) == 0
            && add(NS_A, &esp_info(0x2002, t, B_IP, A_IP), &ia) == 0,
        "A's SAs"
    );
    check!(
        add(NS_B, &esp_info(0x1001, t, A_IP, B_IP), &[]) == 0
            && add(NS_B, &esp_info(0x2002, t, B_IP, A_IP), &[]) == 0,
        "B's SAs"
    );
    Ok(())
}

// ── tests ──────────────────────────────────────────────────────────────

/// `XFRMA_OFFLOAD_DEV` on NEWSA: Linux's errnos, the software fallback
/// for crypto offload where Linux takes it, the echo in GETSA and dumps,
/// and the device's add / delete / free on DELSA, a refused NEWSA, an
/// UPDSA and FLUSHSA.
fn sa_errnos(bed: &Bed) -> R {
    let ns = NS_A;
    let hw = bed.hw_ifindex;
    let plain = crate::iface::lookup(&bed.plain).map_or(0, |d| d.ifindex);
    let t = XFRM_MODE_TRANSPORT;
    let x = esp_info(0x10, t, A_IP, B_IP);
    check!(
        add(ns, &x, &[(XFRMA_OFFLOAD_DEV, &xuo(hw, 8))]) == EINVAL,
        "an unknown offload flag is -EINVAL"
    );
    let out = [XFRM_SA_DIR_OUT];
    let inb = [XFRM_SA_DIR_IN];
    let mut x_out = x;
    x_out.replay_window = 0;
    check!(
        add(
            ns,
            &x_out,
            &[
                (XFRMA_OFFLOAD_DEV, &xuo(hw, XFRM_OFFLOAD_INBOUND)),
                (XFRMA_SA_DIR, &out)
            ]
        ) == EINVAL,
        "INBOUND on an output SA is -EINVAL"
    );
    check!(
        add(
            ns,
            &x_out,
            &[(XFRMA_OFFLOAD_DEV, &xuo(hw, 0)), (XFRMA_SA_DIR, &out)]
        ) == 0
            && del_sa(ns, 0x10, B_IP) == 0,
        "an output SA offloaded outbound"
    );
    check!(
        add(
            ns,
            &x,
            &[(XFRMA_OFFLOAD_DEV, &xuo(hw, 0)), (XFRMA_SA_DIR, &inb)]
        ) == EINVAL,
        "an input SA offloaded outbound is -EINVAL"
    );
    check!(
        add(
            ns,
            &x,
            &[
                (XFRMA_OFFLOAD_DEV, &xuo(hw, XFRM_OFFLOAD_INBOUND)),
                (XFRMA_IF_ID, &7u32.to_ne_bytes())
            ]
        ) == EINVAL,
        "if_id on inbound offload is -EINVAL"
    );
    let tun = esp_info(0x11, XFRM_MODE_TUNNEL, A_IP, B_IP);
    check!(
        add(
            ns,
            &tun,
            &[
                (XFRMA_OFFLOAD_DEV, &xuo(hw, 0)),
                (XFRMA_TFCPAD, &64u32.to_ne_bytes())
            ]
        ) == EINVAL,
        "TFC padding is -EINVAL"
    );
    // A device without xfrmdev_ops: crypto offload stays in software,
    // packet offload is refused.
    check!(
        add(ns, &x, &[(XFRMA_OFFLOAD_DEV, &xuo(plain, 0))]) == 0,
        "crypto offload on a plain NIC falls back"
    );
    check!(
        sa_of(ns, 0x10, B_IP).is_some_and(|x| x.offload().is_none())
            && get_sa(ns, 0x10, B_IP).is_some_and(|(o, _)| o.is_none()),
        "the fallback SA is in software"
    );
    check!(del_sa(ns, 0x10, B_IP) == 0, "DELSA");
    check!(
        add(
            ns,
            &x,
            &[(XFRMA_OFFLOAD_DEV, &xuo(plain, XFRM_OFFLOAD_PACKET))]
        ) == EINVAL,
        "packet offload on a plain NIC is -EINVAL"
    );
    // No such interface: the route to the peer picks the device.
    let far = esp_info(0x12, t, A_IP, [203, 0, 113, 9]);
    check!(
        add(
            ns,
            &far,
            &[(XFRMA_OFFLOAD_DEV, &xuo(9999, XFRM_OFFLOAD_PACKET))]
        ) == EINVAL,
        "packet offload with no route is -EINVAL"
    );
    check!(
        add(ns, &far, &[(XFRMA_OFFLOAD_DEV, &xuo(9999, 0))]) == 0
            && sa_of(ns, 0x12, [203, 0, 113, 9]).is_some_and(|x| x.offload().is_none()),
        "crypto offload with no route stays in software"
    );
    check!(
        add(ns, &x, &[(XFRMA_OFFLOAD_DEV, &xuo(0, 0))]) == 0
            && sa_of(ns, 0x10, B_IP)
                .and_then(|x| x.offload())
                .is_some_and(
                    |o| o.to_user().ifindex == hw as i32 && o.ty == XFRM_DEV_OFFLOAD_CRYPTO
                ),
        "ifindex 0 offloads to the route's device"
    );
    check!(del_sa(ns, 0x10, B_IP) == 0, "DELSA");
    // ESN needs xdo_dev_state_advance_esn for crypto offload.
    let esn = sa(
        IPPROTO_ESP,
        0x13,
        t,
        AF_INET,
        &A_IP,
        &B_IP,
        0,
        XFRM_STATE_ESN,
    );
    let mut rs = vec![0u8; REPLAY_STATE_ESN_LEN + 4 * 4];
    rs[0..4].copy_from_slice(&4u32.to_ne_bytes());
    rs[20..24].copy_from_slice(&128u32.to_ne_bytes());
    let esn_attrs = |f: u8| {
        [
            (XFRMA_OFFLOAD_DEV, xuo(hw, f).to_vec()),
            (XFRMA_REPLAY_ESN_VAL, rs.clone()),
        ]
    };
    let ea = esn_attrs(0);
    let ea: Vec<(u16, &[u8])> = ea.iter().map(|(t, d)| (*t, &d[..])).collect();
    check!(
        add(ns, &esn, &ea) == EINVAL,
        "ESN without advance_esn is -EINVAL"
    );
    MODEL.lock().esn = true;
    check!(add(ns, &esn, &ea) == 0, "ESN with advance_esn");
    MODEL.lock().esn = false;
    // AH has no offload type.
    let ah = sa(IPPROTO_AH, 0x14, t, AF_INET, &A_IP, &B_IP, 32, 0);
    let hmac = alg("hmac(sha256)", &[7u8; 32], Some(128));
    check!(
        add_sa(
            ns,
            &ah,
            &[
                (XFRMA_ALG_AUTH_TRUNC, &hmac),
                (XFRMA_OFFLOAD_DEV, &xuo(hw, 0))
            ]
        ) == EINVAL,
        "AH offload is -EINVAL"
    );
    // The driver: -EOPNOTSUPP leaves crypto offload in software and fails
    // packet offload; another error fails both.
    let cbc = esp_info(0x15, t, A_IP, B_IP);
    let enc = alg("cbc(aes)", &[1u8; 16], None);
    let auth = alg("hmac(sha256)", &[2u8; 32], Some(128));
    let cbc_attrs = |f: u8| {
        [
            (XFRMA_ALG_CRYPT, enc.clone()),
            (XFRMA_ALG_AUTH_TRUNC, auth.clone()),
            (XFRMA_OFFLOAD_DEV, xuo(hw, f).to_vec()),
        ]
    };
    let c0 = cbc_attrs(0);
    let c0: Vec<(u16, &[u8])> = c0.iter().map(|(t, d)| (*t, &d[..])).collect();
    check!(
        add_sa(ns, &cbc, &c0) == 0 && sa_of(ns, 0x15, B_IP).is_some_and(|x| x.offload().is_none()),
        "an algorithm the NIC lacks stays in software"
    );
    let c1 = cbc_attrs(XFRM_OFFLOAD_PACKET);
    let c1: Vec<(u16, &[u8])> = c1.iter().map(|(t, d)| (*t, &d[..])).collect();
    let cbc2 = esp_info(0x16, t, A_IP, B_IP);
    check!(
        add_sa(ns, &cbc2, &c1) == EOPNOTSUPP,
        "packet offload of such an SA is -EOPNOTSUPP"
    );
    MODEL.lock().fail_add = Some(ENOSPC);
    check!(
        add(
            ns,
            &esp_info(0x17, t, A_IP, B_IP),
            &[(XFRMA_OFFLOAD_DEV, &xuo(hw, 0))]
        ) == ENOSPC,
        "a full SA table is the driver's -ENOSPC"
    );
    MODEL.lock().fail_add = None;
    model_log();

    // Offloaded: GETSA and dumps echo the binding; DELSA deletes and
    // frees it in the device.
    let rx = esp_info(0x20, t, B_IP, A_IP);
    check!(
        add(
            ns,
            &rx,
            &[(XFRMA_OFFLOAD_DEV, &xuo(hw, XFRM_OFFLOAD_INBOUND))]
        ) == 0,
        "inbound crypto offload"
    );
    let (o, _) = get_sa(ns, 0x20, A_IP).ok_or("GETSA")?;
    check!(
        o == Some(UserOffload {
            ifindex: hw as i32,
            flags: XFRM_OFFLOAD_INBOUND
        }),
        "GETSA echoes XFRMA_OFFLOAD_DEV"
    );
    let dump = req(ns, &msg(XFRM_MSG_GETSA, NLM_F_DUMP, &[], &[]));
    check!(
        dump.iter().any(|m| rd_u16(m, 4) == XFRM_MSG_NEWSA
            && attrs(m, USERSA_INFO_LEN)
                .iter()
                .any(|(t, d)| *t == XFRMA_OFFLOAD_DEV && d[..] == xuo(hw, XFRM_OFFLOAD_INBOUND))),
        "the dump echoes XFRMA_OFFLOAD_DEV"
    );
    let h = match model_log().as_slice() {
        [Ev::Add {
            handle,
            dir: XFRM_DEV_OFFLOAD_IN,
            ty: XFRM_DEV_OFFLOAD_CRYPTO,
            flags: 0,
        }] => *handle,
        _ => return Err("one inbound crypto add"),
    };
    // A duplicate NEWSA: the device sees the copy come and go.
    check!(
        add(
            ns,
            &rx,
            &[(XFRMA_OFFLOAD_DEV, &xuo(hw, XFRM_OFFLOAD_INBOUND))]
        ) == EEXIST,
        "duplicate NEWSA"
    );
    check!(
        matches!(model_log().as_slice(), [Ev::Add { handle: a, .. }, Ev::Del(d), Ev::Free(f)] if a == d && d == f),
        "the refused copy left the device"
    );
    // UPDSA of the valid SA: the update's copy is released.
    let upd = msg(
        XFRM_MSG_UPDSA,
        NLM_F_ACK,
        &rx.to_vec(),
        &[
            (XFRMA_ALG_AEAD, &alg("rfc4106(gcm(aes))", &KEY, Some(128))),
            (XFRMA_OFFLOAD_DEV, &xuo(hw, XFRM_OFFLOAD_INBOUND)),
        ],
    );
    check!(errno(&req(ns, &upd)) == 0, "UPDSA");
    check!(
        matches!(model_log().as_slice(), [Ev::Add { handle: a, .. }, Ev::Del(d), Ev::Free(f)] if a == d && d == f && *a != h),
        "UPDSA released its copy, kept the SA"
    );
    check!(del_sa(ns, 0x20, A_IP) == 0, "DELSA");
    check!(
        model_log() == [Ev::Del(h), Ev::Free(h)],
        "DELSA deleted and freed the device's SA"
    );
    check!(
        !MODEL.lock().sas.iter().any(|s| s.handle == h),
        "the key left the device"
    );
    // FLUSHSA takes the device's SAs with it.
    check!(
        add(
            ns,
            &rx,
            &[(XFRMA_OFFLOAD_DEV, &xuo(hw, XFRM_OFFLOAD_INBOUND))]
        ) == 0,
        "re-add"
    );
    let flush = msg(XFRM_MSG_FLUSHSA, NLM_F_ACK, &[IPPROTO_ESP, 0, 0, 0], &[]);
    check!(errno(&req(ns, &flush)) == 0, "FLUSHSA");
    check!(model_empty(), "FLUSHSA emptied the device");
    // /proc/net/xfrm_stat has Linux's 32 counters.
    let st = super::stat_snapshot(ns);
    check!(
        st.len() == 32 && st[30].0 == "XfrmInIptfsError" && st[31].0 == "XfrmOutNoQueueSpace",
        "xfrm_stat names"
    );
    Ok(())
}

fn smoke_xfrm_offload_sa_errnos() -> TestResult {
    with_bed(sa_errnos)
}
kernel_test_in!("net/ipsec/offload", smoke_xfrm_offload_sa_errnos);

/// `XFRMA_OFFLOAD_DEV` on NEWPOLICY (packet offload only): Linux's
/// errnos, the echo, and the device's policy add / delete / free.
fn policy_errnos(bed: &Bed) -> R {
    let ns = NS_A;
    let hw = bed.hw_ifindex;
    let sel = selector((A_IN, 24), (B_IN, 24));
    let t = XFRM_MODE_TUNNEL;
    let pol = |flags: u8, ifindex: u32| {
        add_policy(
            ns,
            XFRM_POLICY_OUT,
            sel,
            t,
            A_IP,
            B_IP,
            1,
            &[(XFRMA_OFFLOAD_DEV, &xuo(ifindex, flags))],
        )
    };
    check!(pol(0, hw) == EINVAL, "no flags is -EINVAL");
    check!(
        pol(XFRM_OFFLOAD_PACKET | XFRM_OFFLOAD_INBOUND, hw) == EINVAL,
        "a flag besides PACKET is -EINVAL"
    );
    check!(
        pol(XFRM_OFFLOAD_PACKET, 9999) == EINVAL,
        "no such device is -EINVAL"
    );
    check!(
        pol(XFRM_OFFLOAD_PACKET, hw) == EINVAL,
        "a NIC without policy ops is -EINVAL"
    );
    check!(super::net(ns).policies().is_empty(), "nothing inserted");
    MODEL.lock().policy_ops = true;
    check!(pol(XFRM_OFFLOAD_PACKET, hw) == 0, "packet-offload policy");
    let h = match model_log().as_slice() {
        [Ev::PolAdd {
            handle,
            dir: XFRM_DEV_OFFLOAD_OUT,
        }] => *handle,
        _ => return Err("one OUT policy add"),
    };
    let dump = req(ns, &msg(XFRM_MSG_GETPOLICY, NLM_F_DUMP, &[], &[]));
    check!(
        dump.iter().any(|m| rd_u16(m, 4) == XFRM_MSG_NEWPOLICY
            && attrs(m, USERPOLICY_INFO_LEN)
                .iter()
                .any(|(t, d)| *t == XFRMA_OFFLOAD_DEV && d[..] == xuo(hw, XFRM_OFFLOAD_PACKET))),
        "the policy dump echoes XFRMA_OFFLOAD_DEV"
    );
    // NEWPOLICY again is -EEXIST: the copy leaves the device.
    check!(
        pol(XFRM_OFFLOAD_PACKET, hw) == EEXIST,
        "duplicate NEWPOLICY"
    );
    check!(
        matches!(model_log().as_slice(), [Ev::PolAdd { handle: a, .. }, Ev::PolDel(d), Ev::PolFree(f)] if a == d && d == f && *a != h),
        "the refused copy left the device"
    );
    // Packet-offload policies are looked up first.
    check!(
        add_policy(
            ns,
            XFRM_POLICY_OUT,
            selector((A_IN, 16), (B_IN, 16)),
            t,
            A_IP,
            B_IP,
            2,
            &[]
        ) == 0,
        "a software policy"
    );
    let fl = super::selector::flow4(&super::tests::udp4(A_IN, B_IN, b"x")).ok_or("flow")?;
    check!(
        super::net(ns)
            .policy_lookup(XFRM_POLICY_OUT, &fl, AF_INET, 0)
            .is_some_and(|p| p.packet_offload()),
        "the packet-offload policy wins"
    );
    let flush = msg(XFRM_MSG_FLUSHPOLICY, NLM_F_ACK, &[], &[]);
    check!(errno(&req(ns, &flush)) == 0, "FLUSHPOLICY");
    check!(
        model_log() == [Ev::PolDel(h), Ev::PolFree(h)],
        "FLUSHPOLICY deleted and freed the device's policy"
    );
    Ok(())
}

fn smoke_xfrm_offload_policy_errnos() -> TestResult {
    with_bed(policy_errnos)
}
kernel_test_in!("net/ipsec/offload", smoke_xfrm_offload_policy_errnos);

/// The ESP payload of a transport-mode frame: (bytes up to the IV with
/// the IP ID and checksum zeroed, IV, ciphertext ‖ ICV).
fn esp_parts(f: &[u8]) -> Option<(Vec<u8>, [u8; 8], Vec<u8>)> {
    if f.len() < 14 + 20 + 16 + 16 || f[14 + 9] != IPPROTO_ESP {
        return None;
    }
    let esp = 14 + 20;
    let mut head = f[..esp + 8].to_vec();
    head[18..20].fill(0);
    head[24..26].fill(0);
    let iv = f[esp + 8..esp + 16].try_into().ok()?;
    Some((head, iv, f[esp + 16..].to_vec()))
}

/// Crypto offload on transmit: the device gets the ESP packet with its
/// payload in the clear and the SA's handle, sequence number and ESP
/// offset, and puts on the wire what software ESP sends for the same
/// IV: same headers, length, padding and trailer, and the RFC 4106
/// ciphertext and ICV. B, in software, decrypts it.
fn crypto_tx(bed: &Bed) -> R {
    let sb = bind(NS_B, 7302)?;
    transport_pair(bed, None, None)?;
    // Software first: A's SA 0x1001 is not offloaded.
    send(NS_A, 7301, B_IP, 7302, b"crypto offload wire bytes")?;
    let sw = esp_on_wire();
    pump(bed);
    check!(
        recv(&sb).as_deref() == Some(&b"crypto offload wire bytes"[..]),
        "software ESP delivered"
    );
    check!(
        sw.len() == 1 && sw[0].0 == COOKIE_HW,
        "one frame from the NIC"
    );
    check!(offloads().is_empty(), "the software frame had no offload");
    MODEL.lock().tx.clear();
    // The same SA, offloaded.
    check!(del_sa(NS_A, 0x1001, B_IP) == 0, "DELSA");
    check!(
        add(
            NS_A,
            &esp_info(0x1001, XFRM_MODE_TRANSPORT, A_IP, B_IP),
            &[(XFRMA_OFFLOAD_DEV, &xuo(bed.hw_ifindex, 0))]
        ) == 0,
        "offloaded SA"
    );
    check!(del_sa(NS_B, 0x1001, B_IP) == 0, "B DELSA");
    check!(
        add(
            NS_B,
            &esp_info(0x1001, XFRM_MODE_TRANSPORT, A_IP, B_IP),
            &[]
        ) == 0,
        "B re-add"
    );
    send(NS_A, 7301, B_IP, 7302, b"crypto offload wire bytes")?;
    let hw = esp_on_wire();
    let xo = offloads().first().copied().ok_or("no offload meta")?;
    check!(
        xo.ty == XFRM_DEV_OFFLOAD_CRYPTO
            && hw.first().and_then(|(_, f)| xo.seq(f)) == Some(1)
            && xo.esp_offset == 20
            && xo.proto == IPPROTO_UDP
            && crate::iface::uid_of(&bed.hw).is_some_and(|dev| dev.raw() == xo.dev.get()),
        "xfrm_offload of the frame"
    );
    pump(bed);
    check!(
        recv(&sb).as_deref() == Some(&b"crypto offload wire bytes"[..]),
        "B decrypted the offloaded packet"
    );
    check!(hw.len() == 1, "one offloaded frame");
    let (h_sw, iv_sw, c_sw) = esp_parts(&sw[0].1).ok_or("software frame")?;
    let (h_hw, iv_hw, c_hw) = esp_parts(&hw[0].1).ok_or("offloaded frame")?;
    check!(
        sw[0].1.len() == hw[0].1.len() && h_sw == h_hw,
        "headers, SPI, sequence and length match software ESP"
    );
    check!(iv_hw == 1u64.to_be_bytes(), "IV is the sequence number");
    let t = gcm(&KEY)?;
    let a = aad(0x1001, None, 1);
    let p_sw = t
        .open_sync(&iv_sw, &a, &c_sw)
        .map_err(|_| "open software")?;
    let p_hw = t
        .open_sync(&iv_hw, &a, &c_hw)
        .map_err(|_| "open offloaded")?;
    check!(p_sw == p_hw, "same payload, padding and trailer");
    check!(
        t.seal_sync(&iv_hw, &a, &p_sw).map_err(|_| "seal")? == c_hw,
        "the device's ciphertext and ICV are software's for that IV"
    );
    let x = sa_of(NS_A, 0x1001, B_IP).ok_or("SA")?;
    check!(
        x.dynm.lock().curlft.packets == 1,
        "the stack counts crypto-offload packets"
    );
    crate::udp_sock::udp_close(&sb);
    Ok(())
}

fn smoke_xfrm_offload_crypto_tx() -> TestResult {
    with_bed(crypto_tx)
}
kernel_test_in!("net/ipsec/offload", smoke_xfrm_offload_crypto_tx);

/// Crypto offload falls back to software ESP: when the route to the peer
/// leaves through another device (`xfrm_dev_offload_ok`), when the NIC's
/// `esp-hw-offload` is off, and for a frame with an offload request that
/// reaches another device (`validate_xmit_xfrm`). B decrypts each.
fn crypto_fallback(bed: &Bed) -> R {
    let sb = bind(NS_B, 7402)?;
    transport_pair(bed, Some(0), None)?;
    // The route moves to the plain NIC.
    let host = crate::route::Ipv4Net {
        addr: crate::ipv4::Ipv4Addr(B_IP),
        prefix_len: 32,
    };
    crate::route::route_add(crate::route::Route {
        net_ns_id: NS_A,
        dst: host,
        gateway: None,
        iface: bed.plain.clone(),
        src_hint: Some(crate::ipv4::Ipv4Addr(A_IP)),
        metric: 0,
        scope: crate::route::Scope::Link,
        table: crate::route::TABLE_MAIN,
        protocol: crate::route::RTPROT_KERNEL,
    });
    send(NS_A, 7401, B_IP, 7402, b"rerouted")?;
    let w = esp_on_wire();
    check!(
        w.len() == 1 && w[0].0 == COOKIE_PLAIN && esp_parts(&w[0].1).is_some(),
        "ESP left through the plain NIC"
    );
    check!(offloads().is_empty(), "the NIC got no offload request");
    pump(bed);
    check!(
        recv(&sb).as_deref() == Some(&b"rerouted"[..]),
        "B decrypted the software fallback"
    );
    crate::route::route_delete_in(NS_A, host, &bed.plain, crate::route::TABLE_MAIN);
    // esp-hw-offload off: the frame reaches the NIC encrypted.
    let esp = NETIF_F_HW_ESP | NETIF_F_HW_ESP_TX_CSUM | NETIF_F_GSO_ESP;
    check!(
        crate::iface::set_hw_features(&bed.hw, esp, 0),
        "esp-hw-offload off"
    );
    send(NS_A, 7401, B_IP, 7402, b"feature off")?;
    check!(
        offloads().is_empty() && esp_on_wire().iter().any(|(c, _)| *c == COOKIE_HW),
        "validate_xmit_xfrm encrypted it in software"
    );
    pump(bed);
    check!(
        recv(&sb).as_deref() == Some(&b"feature off"[..]),
        "B decrypted it"
    );
    check!(
        sa_of(NS_A, 0x1001, B_IP).is_some_and(|x| x.offload().is_some()),
        "the SA stays bound"
    );
    crate::iface::set_hw_features(&bed.hw, esp, esp);
    MODEL.lock().tx.clear();
    // A frame built for the NIC handed to the plain NIC.
    send(NS_A, 7401, B_IP, 7402, b"wrong device")?;
    let (cookie, mut f) = take_esp().pop().ok_or("no frame")?;
    check!(cookie == COOKIE_HW, "offloaded");
    let xo = offloads().pop().ok_or("no meta")?;
    // Rebuild what the stack handed over: the clear payload.
    let esp_at = 14 + usize::from(xo.esp_offset);
    let t = gcm(&KEY)?;
    let iv: [u8; 8] = f[esp_at + 8..esp_at + 16].try_into().map_err(|_| "iv")?;
    let clear = t
        .open_sync(
            &iv,
            &aad(0x1001, None, u64::from_be_bytes(iv) as u32),
            &f[esp_at + 16..],
        )
        .map_err(|_| "open")?;
    let n = f.len();
    f[esp_at + 16..n - 16].copy_from_slice(&clear);
    f[n - 16..].fill(0);
    f[6..12].copy_from_slice(&MAC_PLAIN);
    let plain = crate::iface::lookup_in(NS_A, &bed.plain).ok_or("plain")?;
    let meta = crate::TxMeta {
        xfrm: Some(xo),
        ..crate::TxMeta::plain()
    };
    check!(plain.xmit_meta(&f, meta).is_ok(), "xmit");
    let (cookie, g) = take_esp().pop().ok_or("nothing sent")?;
    check!(cookie == COOKIE_PLAIN, "through the plain NIC");
    check!(
        g.len() == f.len() && g[esp_at + 16..n - 16] != f[esp_at + 16..n - 16],
        "the payload left encrypted"
    );
    let x = sa_of(NS_B, 0x1001, B_IP).ok_or("B's SA")?;
    let (_, p) = super::esp::input(&x, &g[esp_at..]).map_err(|_| "B could not decrypt")?;
    check!(p.ends_with(b"wrong device"), "B decrypted the fallback");
    crate::udp_sock::udp_close(&sb);
    Ok(())
}

fn smoke_xfrm_offload_crypto_fallback() -> TestResult {
    with_bed(crypto_fallback)
}
kernel_test_in!("net/ipsec/offload", smoke_xfrm_offload_crypto_fallback);

/// Crypto offload on receive: the NIC decrypts and reports `CRYPTO_DONE`;
/// the stack skips the AEAD and keeps the replay window, the counters
/// and Linux's errors (an ICV failure the NIC found, a replay); a verdict
/// for another SA is ignored, so a frame the NIC decrypted is then
/// treated as ciphertext and dropped.
fn crypto_rx(bed: &Bed) -> R {
    let sa_ = bind(NS_A, 7501)?;
    transport_pair(bed, None, Some(XFRM_OFFLOAD_INBOUND))?;
    let n = super::net(NS_A);
    let x = sa_of(NS_A, 0x2002, A_IP).ok_or("A's inbound SA")?;
    check!(
        x.offload().is_some_and(|o| o.dir == XFRM_DEV_OFFLOAD_IN),
        "inbound offload"
    );
    send(NS_B, 7502, A_IP, 7501, b"decrypted by the NIC")?;
    let (_, frame) = take_esp().pop().ok_or("B sent nothing")?;
    model_rx(&bed.hw, frame.clone());
    check!(
        recv(&sa_).as_deref() == Some(&b"decrypted by the NIC"[..]),
        "delivered"
    );
    check!(
        x.dynm.lock().curlft.packets == 1 && n.stat(Mib::InStateProtoError) == 0,
        "counted, no error"
    );
    // The same frame again: the NIC decrypts it, the window refuses it.
    model_rx(&bed.hw, frame.clone());
    check!(recv(&sa_).is_none(), "a replay is not delivered");
    check!(n.stat(Mib::InStateSeqError) == 1, "XfrmInStateSeqError");
    // A corrupted frame: the NIC's ICV check fails.
    send(NS_B, 7502, A_IP, 7501, b"corrupted")?;
    let (_, mut f) = take_esp().pop().ok_or("B sent nothing")?;
    if let Some(l) = f.last_mut() {
        *l ^= 0x5a;
    }
    model_rx(&bed.hw, f);
    check!(recv(&sa_).is_none(), "not delivered");
    check!(
        n.stat(Mib::InStateProtoError) == 1 && x.dynm.lock().stats.integrity_failed == 1,
        "CRYPTO_TRANSPORT_ESP_AUTH_FAILED counted"
    );
    // A verdict naming another SA: the decrypted frame fails software's
    // ICV check.
    send(NS_B, 7502, A_IP, 7501, b"wrong verdict")?;
    let (_, f) = take_esp().pop().ok_or("B sent nothing")?;
    let HwRx::Done(mut clear, _) = hw_rx(&f) else {
        return Err("the NIC did not take it");
    };
    let other = sa_of(NS_A, 0x1001, B_IP).ok_or("other SA")?;
    let wrong = XfrmRxOffload {
        state: other,
        status: CRYPTO_SUCCESS,
    };
    netif_receive_xfrm(wrong, || crate::tcp_stack::rx_handler(&bed.hw, &mut clear));
    check!(recv(&sa_).is_none(), "not delivered");
    check!(n.stat(Mib::InStateProtoError) == 2, "treated as ciphertext");
    // The SA going away first: XfrmInStateInvalid.
    send(NS_B, 7502, A_IP, 7501, b"late")?;
    let (_, f) = take_esp().pop().ok_or("B sent nothing")?;
    let HwRx::Done(mut clear, mark) = hw_rx(&f) else {
        return Err("the NIC did not take it");
    };
    check!(del_sa(NS_A, 0x2002, A_IP) == 0, "DELSA");
    netif_receive_xfrm(mark, || crate::tcp_stack::rx_handler(&bed.hw, &mut clear));
    check!(recv(&sa_).is_none(), "not delivered");
    check!(n.stat(Mib::InStateInvalid) == 1, "XfrmInStateInvalid");
    crate::udp_sock::udp_close(&sa_);
    Ok(())
}

fn smoke_xfrm_offload_crypto_rx() -> TestResult {
    with_bed(crypto_rx)
}
kernel_test_in!("net/ipsec/offload", smoke_xfrm_offload_crypto_rx);

/// Packet offload: tunnel-mode policies and SAs on the NIC. The stack
/// hands it the clear packet, the NIC encapsulates (B decrypts in
/// software); the NIC decapsulates what B sends and the inbound policy
/// check accepts it on the NIC's word; counters come from the NIC; a
/// route through another device drops the packet; a policy with no SA
/// gives the device a larval state with `XFRM_DEV_OFFLOAD_FLAG_ACQ`.
fn packet(bed: &Bed) -> R {
    MODEL.lock().policy_ops = true;
    let hw = bed.hw_ifindex;
    crate::iface::add_addr(&bed.hw, A_IN, 24);
    crate::iface::add_addr(&bed.b, B_IN, 24);
    crate::arp_cache::insert(&bed.hw, B_IN, MAC_B);
    crate::arp_cache::insert(&bed.b, A_IN, MAC_HW);
    let sa_ = bind(NS_A, 7601)?;
    let sb = bind(NS_B, 7602)?;
    let ab = selector((A_IN, 32), (B_IN, 32));
    let ba = selector((B_IN, 32), (A_IN, 32));
    let t = XFRM_MODE_TUNNEL;
    let pk = xuo(hw, XFRM_OFFLOAD_PACKET);
    let pk_in = xuo(hw, XFRM_OFFLOAD_PACKET | XFRM_OFFLOAD_INBOUND);
    let off = [(XFRMA_OFFLOAD_DEV, &pk[..])];
    check!(
        add_policy(NS_A, XFRM_POLICY_OUT, ab, t, A_IP, B_IP, 1, &off) == 0
            && add_policy(NS_A, XFRM_POLICY_IN, ba, t, B_IP, A_IP, 1, &off) == 0,
        "A's packet-offload policies"
    );
    check!(
        add(NS_A, &esp_info(0x3003, t, A_IP, B_IP), &off) == 0
            && add(
                NS_A,
                &esp_info(0x4004, t, B_IP, A_IP),
                &[(XFRMA_OFFLOAD_DEV, &pk_in)]
            ) == 0,
        "A's packet-offload SAs"
    );
    check!(
        add_policy(NS_B, XFRM_POLICY_OUT, ba, t, B_IP, A_IP, 1, &[]) == 0
            && add_policy(NS_B, XFRM_POLICY_IN, ab, t, A_IP, B_IP, 1, &[]) == 0
            && add(NS_B, &esp_info(0x3003, t, A_IP, B_IP), &[]) == 0
            && add(NS_B, &esp_info(0x4004, t, B_IP, A_IP), &[]) == 0,
        "B in software"
    );
    send(NS_A, 7601, B_IN, 7602, b"packet offload out")?;
    let xo = offloads().first().copied().ok_or("no offload meta")?;
    check!(
        xo.ty == XFRM_DEV_OFFLOAD_PACKET,
        "the NIC got the clear packet"
    );
    pump(bed);
    check!(
        recv(&sb).as_deref() == Some(&b"packet offload out"[..]),
        "B decrypted the NIC's ESP"
    );
    send(NS_B, 7602, A_IN, 7601, b"packet offload in")?;
    pump(bed);
    check!(
        recv(&sa_).as_deref() == Some(&b"packet offload in"[..]),
        "the NIC decapsulated, the policy check took its word"
    );
    let (o, lft) = get_sa(NS_A, 0x3003, B_IP).ok_or("GETSA")?;
    check!(
        o == Some(UserOffload::parse(&pk)) && lft.packets == 1 && lft.bytes > 0,
        "GETSA: the binding and the NIC's counters"
    );
    // The peer reachable only through the plain NIC: no clear packet
    // leaves, XfrmOutError.
    let n = super::net(NS_A);
    let before = n.stat(Mib::OutError);
    let host = crate::route::Ipv4Net {
        addr: crate::ipv4::Ipv4Addr(B_IP),
        prefix_len: 32,
    };
    crate::route::route_add(crate::route::Route {
        net_ns_id: NS_A,
        dst: host,
        gateway: None,
        iface: bed.plain.clone(),
        src_hint: Some(crate::ipv4::Ipv4Addr(A_IP)),
        metric: 0,
        scope: crate::route::Scope::Link,
        table: crate::route::TABLE_MAIN,
        protocol: crate::route::RTPROT_KERNEL,
    });
    WIRE.lock().clear();
    let _ = send(NS_A, 7601, B_IN, 7602, b"wrong way");
    check!(
        !WIRE
            .lock()
            .iter()
            .any(|(_, f)| f.windows(9).any(|w| w == b"wrong way")),
        "the packet did not leave in the clear"
    );
    check!(n.stat(Mib::OutError) == before + 1, "XfrmOutError");
    crate::route::route_delete_in(NS_A, host, &bed.plain, crate::route::TABLE_MAIN);
    // ACQUIRE through a packet-offload policy.
    let far = selector((A_IN, 32), ([10, 88, 0, 2], 32));
    check!(
        add_policy(NS_A, XFRM_POLICY_OUT, far, t, A_IP, [192, 0, 2, 9], 9, &off) == 0,
        "policy without an SA"
    );
    model_log();
    super::TEST_KM_ALIVE.store(true, Ordering::Relaxed);
    let fl =
        super::selector::flow4(&super::tests::udp4(A_IN, [10, 88, 0, 2], b"x")).ok_or("flow")?;
    let pol = n
        .policy_lookup(XFRM_POLICY_OUT, &fl, AF_INET, 0)
        .ok_or("lookup")?;
    let found = n.state_find(
        &addr(&[192, 0, 2, 9]),
        &addr(&A_IP),
        &fl,
        &pol.tmpls[0],
        &pol,
        AF_INET,
        0,
    );
    super::TEST_KM_ALIVE.store(false, Ordering::Relaxed);
    check!(
        matches!(found, super::state::Found::Pending),
        "an ACQUIRE went out"
    );
    check!(
        matches!(
            model_log().as_slice(),
            [Ev::Add {
                ty: XFRM_DEV_OFFLOAD_PACKET,
                flags: XFRM_DEV_OFFLOAD_FLAG_ACQ,
                dir: XFRM_DEV_OFFLOAD_OUT,
                ..
            }]
        ),
        "the larval state went to the NIC"
    );
    check!(
        captured(NS_A, XFRMNLGRP_ACQUIRE)
            .iter()
            .any(|m| attrs(m, USER_ACQUIRE_LEN)
                .iter()
                .any(|(t, d)| *t == XFRMA_OFFLOAD_DEV && d[..] == pk)),
        "the ACQUIRE names the device"
    );
    crate::udp_sock::udp_close(&sa_);
    crate::udp_sock::udp_close(&sb);
    Ok(())
}

fn smoke_xfrm_offload_packet() -> TestResult {
    with_bed(packet)
}
kernel_test_in!("net/ipsec/offload", smoke_xfrm_offload_packet);

/// `NETDEV_DOWN` of a NIC with `esp-hw-offload` and `NETDEV_UNREGISTER`
/// delete the SAs and policies bound to it, and only those; a NIC that
/// went down with the feature off keeps them.
fn teardown_events(bed: &Bed) -> R {
    MODEL.lock().policy_ops = true;
    let hw = bed.hw_ifindex;
    let n = super::net(NS_A);
    let t = XFRM_MODE_TUNNEL;
    let pk = xuo(hw, XFRM_OFFLOAD_PACKET);
    let setup = || -> R {
        check!(
            add(
                NS_A,
                &esp_info(0x51, t, A_IP, B_IP),
                &[(XFRMA_OFFLOAD_DEV, &xuo(hw, 0))]
            ) == 0
                && add(
                    NS_A,
                    &esp_info(0x52, t, B_IP, A_IP),
                    &[(XFRMA_OFFLOAD_DEV, &pk)]
                ) == 0
                && add_policy(
                    NS_A,
                    XFRM_POLICY_OUT,
                    selector((A_IN, 24), (B_IN, 24)),
                    t,
                    A_IP,
                    B_IP,
                    1,
                    &[(XFRMA_OFFLOAD_DEV, &pk)]
                ) == 0,
            "offloaded SAs and policy"
        );
        Ok(())
    };
    check!(
        add(NS_A, &esp_info(0x50, t, A_IP, [192, 0, 2, 7]), &[]) == 0,
        "a software SA"
    );
    setup()?;
    check!(
        crate::iface::try_set_link_state(&bed.hw, false).is_ok(),
        "down"
    );
    check!(model_empty(), "NETDEV_DOWN emptied the NIC");
    check!(
        n.states().len() == 1 && n.policies().is_empty(),
        "only the software SA is left"
    );
    crate::iface::try_set_link_state(&bed.hw, true).map_err(|_| "up")?;
    // With esp-hw-offload off, down keeps them.
    setup()?;
    let esp = NETIF_F_HW_ESP | NETIF_F_HW_ESP_TX_CSUM | NETIF_F_GSO_ESP;
    crate::iface::set_hw_features(&bed.hw, esp, 0);
    crate::iface::try_set_link_state(&bed.hw, false).map_err(|_| "down")?;
    check!(
        n.states().len() == 3 && n.policies().len() == 1,
        "down without the feature keeps them"
    );
    let dev = crate::iface::uid_of(&bed.hw).ok_or("no NIC")?;
    crate::iface::unregister(&bed.hw);
    check!(model_empty(), "NETDEV_UNREGISTER emptied the NIC");
    check!(
        n.states().len() == 1 && n.policies().is_empty(),
        "NETDEV_UNREGISTER deleted them"
    );
    check!(xfrmdev_ops(dev).is_none(), "the ops went with the device");
    Ok(())
}

fn smoke_xfrm_offload_teardown() -> TestResult {
    with_bed(teardown_events)
}
kernel_test_in!("net/ipsec/offload", smoke_xfrm_offload_teardown);

/// MIGRATE_STATE inherits the old SA's offload (the device gets the new
/// SA, then loses the old), `XFRM_MIGRATE_STATE_CLEAR_OFFLOAD` drops it,
/// `XFRMA_OFFLOAD_DEV` asks for packet offload; MIGRATE moves an SA onto
/// packet offload. Each notification reports the offload request.
fn migrate(bed: &Bed) -> R {
    let hw = bed.hw_ifindex;
    let n = super::net(NS_A);
    let t = XFRM_MODE_TUNNEL;
    check!(
        add(
            NS_A,
            &esp_info(0x61, t, A_IP, B_IP),
            &[(XFRMA_OFFLOAD_DEV, &xuo(hw, 0))]
        ) == 0,
        "offloaded SA"
    );
    let old = sa_of(NS_A, 0x61, B_IP).ok_or("SA")?;
    let h0 = old.offload().ok_or("bound")?.handle;
    model_log();
    let mig = |dst: [u8; 4], new: [u8; 4], flags: u32, extra: &[(u16, &[u8])]| {
        let um = UserMigrateState {
            id: UsersaId {
                daddr: super::selector::a4(dst),
                spi: 0x61,
                family: AF_INET,
                proto: IPPROTO_ESP,
            },
            new_daddr: super::selector::a4(new),
            new_saddr: super::selector::a4(A_IP),
            new_sel: sa_of(NS_A, 0x61, dst).map_or_else(Selector::default, |x| x.dynm.lock().sel),
            new_reqid: 1,
            new_family: AF_INET,
            flags,
            ..Default::default()
        };
        let mut b = [0u8; USER_MIGRATE_STATE_LEN];
        um.write(&mut b);
        errno(&req(
            NS_A,
            &msg(XFRM_MSG_MIGRATE_STATE, NLM_F_ACK, &b, extra),
        ))
    };
    let c = [192, 0, 2, 3];
    check!(mig(B_IP, c, 0, &[]) == 0, "MIGRATE_STATE");
    let x = sa_of(NS_A, 0x61, c).ok_or("moved SA")?;
    let o = x.offload().ok_or("the offload was inherited")?;
    check!(
        o.to_user().ifindex == hw as i32 && o.ty == XFRM_DEV_OFFLOAD_CRYPTO,
        "same device, crypto"
    );
    check!(
        model_log()
            == [
                Ev::Add {
                    handle: o.handle,
                    dir: XFRM_DEV_OFFLOAD_OUT,
                    ty: XFRM_DEV_OFFLOAD_CRYPTO,
                    flags: 0
                },
                Ev::Del(h0),
                Ev::Free(h0)
            ],
        "the device got the new SA, then lost the old"
    );
    let ev = captured(NS_A, XFRMNLGRP_MIGRATE);
    check!(
        ev.last().is_some_and(|m| attrs(m, USER_MIGRATE_STATE_LEN)
            .iter()
            .any(|(t, d)| *t == XFRMA_OFFLOAD_DEV && d[..] == xuo(hw, 0))),
        "the notification reports the inherited offload"
    );
    let d = [192, 0, 2, 4];
    check!(
        mig(c, d, XFRM_MIGRATE_STATE_CLEAR_OFFLOAD, &[]) == 0,
        "MIGRATE_STATE CLEAR_OFFLOAD"
    );
    check!(
        sa_of(NS_A, 0x61, d).is_some_and(|x| x.offload().is_none()) && model_empty(),
        "back in software"
    );
    let pk = xuo(hw, XFRM_OFFLOAD_PACKET);
    let e = [192, 0, 2, 5];
    check!(
        mig(d, e, 0, &[(XFRMA_OFFLOAD_DEV, &pk)]) == 0,
        "MIGRATE_STATE onto packet offload"
    );
    check!(
        sa_of(NS_A, 0x61, e).is_some_and(|x| x.packet_offload()),
        "packet offload"
    );
    // MIGRATE (policy and SAs) onto packet offload.
    check!(
        add(NS_A, &esp_info(0x62, t, A_IP, B_IP), &[]) == 0
            && add_policy(
                NS_A,
                XFRM_POLICY_OUT,
                selector((A_IN, 24), (B_IN, 24)),
                t,
                A_IP,
                B_IP,
                1,
                &[]
            ) == 0,
        "software SA and policy"
    );
    let entry = UserMigrate {
        old_daddr: super::selector::a4(B_IP),
        old_saddr: super::selector::a4(A_IP),
        new_daddr: super::selector::a4(c),
        new_saddr: super::selector::a4(A_IP),
        proto: IPPROTO_ESP,
        mode: t,
        reqid: 1,
        old_family: AF_INET,
        new_family: AF_INET,
    };
    let mut eb = vec![0u8; USER_MIGRATE_LEN];
    entry.write(&mut eb);
    let mut id = vec![0u8; USERPOLICY_ID_LEN];
    UserpolicyId {
        sel: selector((A_IN, 24), (B_IN, 24)),
        index: 0,
        dir: XFRM_POLICY_OUT,
    }
    .write(&mut id);
    check!(
        errno(&req(
            NS_A,
            &msg(
                XFRM_MSG_MIGRATE,
                NLM_F_ACK,
                &id,
                &[(XFRMA_MIGRATE, &eb), (XFRMA_OFFLOAD_DEV, &pk)]
            )
        )) == 0,
        "MIGRATE with packet offload"
    );
    check!(
        sa_of(NS_A, 0x62, c).is_some_and(|x| x.packet_offload())
            && sa_of(NS_A, 0x62, B_IP).is_none(),
        "the moved SA is packet-offloaded"
    );
    let flush = msg(XFRM_MSG_FLUSHSA, NLM_F_ACK, &[IPPROTO_ESP, 0, 0, 0], &[]);
    check!(errno(&req(NS_A, &flush)) == 0, "FLUSHSA");
    check!(n.states().is_empty() && model_empty(), "all gone");
    Ok(())
}

fn smoke_xfrm_offload_migrate() -> TestResult {
    with_bed(migrate)
}
kernel_test_in!("net/ipsec/offload", smoke_xfrm_offload_migrate);
