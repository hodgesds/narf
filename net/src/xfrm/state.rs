// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2015 secunet Security Networks AG
// Linux sources for portions of this file:
// - net/xfrm/xfrm_state.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_state.c
//   Original authors: Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro, YOSHIFUJI Hideaki (USAGI), Derek Atkins
// - include/net/xfrm.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/net/xfrm.h
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/include/net/xfrm.h
// - net/ipv4/esp4.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/esp4.c
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/net/ipv4/esp4.c
// - net/ipv4/ah4.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/ah4.c
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/net/ipv4/ah4.c
// - net/xfrm/xfrm_device.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_device.c
//   Original authors: Steffen Klassert <steffen.klassert@secunet.com>
// Modified for NARF. Attribution updated 2026-12-17.
// License texts are in the repository LICENSES directory.

//! The Security Association Database (RFC 4301 §4.4.2, Linux
//! `xfrm_state.c`).
//!
//! An SA is an [`XfrmState`] behind an `Arc`: the namespace's [`Sad`]
//! holds one reference, packets in flight hold others. Its identity
//! (`daddr`, protocol, family, mark) and transforms never change; the
//! SPI changes once on a larval state (`XFRM_MSG_ALLOCSPI`); lifetimes,
//! encapsulation, counters and the replay window live under the state's
//! own lock, taken after the SAD lock and never across crypto.
//!
//! Lifetimes: byte and packet limits are checked on every packet
//! (`xfrm_state_check_expire`); time limits by the one-second xfrm tick
//! ([`tick`], Linux's per-state `mtimer`). A soft limit sends
//! `XFRM_MSG_EXPIRE` (hard = 0) once and marks the SA dying; a hard one
//! deletes it and sends the hard expire.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use super::algo::{AhCrypto, AlgSpec, EspCrypto};
use super::hash::{addr_words, hash, Hashed, Table};
use super::replay::Replay;
use super::selector::{addr_any, addr_equal, selector_match, Flow};
use super::uapi::*;
use super::NetXfrm;
use crate::iface::DevUid;

/// `enum xfrm_state_*` (`km.state`).
pub const KM_VOID: u8 = 0;
pub const KM_ACQ: u8 = 1;
pub const KM_VALID: u8 = 2;
pub const KM_ERROR: u8 = 3;
pub const KM_EXPIRED: u8 = 4;
pub const KM_DEAD: u8 = 5;

/// Errno values the SAD returns.
pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EAGAIN: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EEXIST: i32 = 17;
pub const EINVAL: i32 = 22;
pub const ENOSYS: i32 = 38;
pub const EOPNOTSUPP: i32 = 95;
pub const EPROTONOSUPPORT: i32 = 93;
pub const ENOPROTOOPT: i32 = 92;
pub const EMSGSIZE: i32 = 90;
pub const ENOBUFS: i32 = 105;
pub const EOVERFLOW: i32 = 75;

static SERIAL: AtomicU64 = AtomicU64::new(1);
static ACQSEQ: AtomicU32 = AtomicU32::new(0);

/// `xfrm_get_acqseq`: never 0.
pub fn next_acqseq() -> u32 {
    loop {
        let v = ACQSEQ.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        if v != 0 {
            return v;
        }
    }
}

/// The parts of an SA that change after creation.
#[derive(Debug)]
pub struct StateDyn {
    pub sel: Selector,
    pub lft: LifetimeCfg,
    pub curlft: LifetimeCur,
    pub stats: Stats,
    pub replay: Replay,
    pub encap: Option<EncapTmpl>,
    pub coaddr: Option<XAddr>,
    /// `XFRMA_SET_MARK` / `XFRMA_SET_MARK_MASK` (`props.smark`).
    pub smark: Mark,
    /// `x->lastused`.
    pub lastused: u64,
    /// `XFRM_SOFT_EXPIRE` + `saved_tmo`.
    pub soft_pending: Option<u64>,
    /// `replay_maxdiff` / `replay_maxage` (`XFRMA_REPLAY_THRESH`,
    /// `XFRMA_ETIMER_THRESH`, tenths of a second).
    pub replay_maxdiff: u32,
    pub replay_maxage: u32,
    /// Sequence numbers at the last AEVENT.
    pub aevent_seq: u32,
    pub aevent_oseq: u32,
    /// Next NAT keepalive (seconds).
    pub next_keepalive: u64,
    /// Last mapping notification time (`mapping_maxage` throttle).
    pub new_mapping: u64,
}

impl StateDyn {
    /// `xfrm_replay_notify(x, XFRM_REPLAY_UPDATE)`: whether either
    /// sequence number moved `replay_maxdiff` past the last `XFRM_AE_CR`
    /// event, recording the new ones if so. The caller sends the event
    /// after dropping the lock.
    pub(crate) fn replay_update_due(&mut self) -> bool {
        if self.replay_maxdiff == 0 {
            return false;
        }
        let seq = self.replay.seq();
        let oseq = self.replay.oseq64() as u32;
        if seq.wrapping_sub(self.aevent_seq) < self.replay_maxdiff
            && oseq.wrapping_sub(self.aevent_oseq) < self.replay_maxdiff
        {
            return false;
        }
        self.aevent_seq = seq;
        self.aevent_oseq = oseq;
        true
    }
}

/// One SA (`struct xfrm_state`).
pub struct XfrmState {
    pub serial: u64,
    pub net_ns_id: u64,
    /// `props.family`: the outer family.
    pub family: u16,
    pub daddr: XAddr,
    pub proto: u8,
    spi: AtomicU32,
    /// `props.saddr`.
    pub saddr: XAddr,
    pub mode: u8,
    pub reqid: u32,
    pub flags: u8,
    pub extra_flags: u32,
    /// Legacy `props.replay_window` as configured.
    pub replay_window: u8,
    pub mark: Mark,
    /// `km.seq`: the ACQUIRE sequence a larval state answers.
    pub km_seq: u32,
    /// `XFRMA_SA_DIR` (`XFRM_MSG_ALLOCSPI` may set it on a larval SA).
    dir: AtomicU8,
    pub tfcpad: u32,
    pub nat_keepalive_interval: u32,
    pub mapping_maxage: u32,
    /// `XFRMA_SA_PCPU` (`u32::MAX`: none).
    pub pcpu_num: u32,
    pub aead: Option<AlgSpec>,
    pub auth: Option<AlgSpec>,
    pub crypt: Option<AlgSpec>,
    pub comp: Option<AlgSpec>,
    /// `props.aalgo` / `props.ealgo` / `props.calgo` (PF_KEY ids).
    pub aalgo: u8,
    pub ealgo: u8,
    pub calgo: u8,
    pub esp: Option<EspCrypto>,
    pub ah: Option<AhCrypto>,
    /// IPComp: the compressor and the tunnel SA (`x->data`, `x->tunnel`).
    pub ipcomp: Option<super::ipcomp::IpcompData>,
    /// `tunnel_users`: nonzero for a tunnel SA the kernel made for IPComp
    /// (`xfrm_state_kern`).
    pub(crate) tunnel_users: AtomicU32,
    /// An IPv6 tunnel SA's hold on its peer's SPI.
    _x6spi: Option<super::ipcomp::Spi6Ref>,
    km: AtomicU8,
    dying: AtomicBool,
    pub if_id: AtomicU32,
    pub dynm: IrqSafeSpinLock<StateDyn>,
    /// `x->xso`: the device the SA is offloaded to (`XFRMA_OFFLOAD_DEV`),
    /// `None` in software. Set before the SA is published; cleared by
    /// [`super::device::state_release`].
    pub xso: IrqSafeSpinLock<Option<super::device::DevOffload>>,
}

impl core::fmt::Debug for XfrmState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("XfrmState")
            .field("serial", &self.serial)
            .field("proto", &self.proto)
            .field("spi", &self.spi())
            .field("mode", &self.mode)
            .field("km", &self.km_state())
            .finish_non_exhaustive()
    }
}

/// What a new SA is made of (`xfrm_state_construct`'s input).
#[derive(Debug, Default)]
pub struct StateConfig {
    pub info: UsersaInfo,
    pub aead: Option<AlgSpec>,
    pub auth: Option<AlgSpec>,
    pub crypt: Option<AlgSpec>,
    pub comp: Option<AlgSpec>,
    pub encap: Option<EncapTmpl>,
    pub coaddr: Option<XAddr>,
    pub tfcpad: u32,
    pub mark: Mark,
    pub smark: Mark,
    pub if_id: u32,
    pub extra_flags: u32,
    pub replay_esn: Option<ReplayStateEsn>,
    pub replay_val: Option<ReplayState>,
    pub ltime_val: Option<LifetimeCur>,
    pub replay_thresh: Option<u32>,
    pub etimer_thresh: Option<u32>,
    pub dir: u8,
    pub nat_keepalive_interval: u32,
    pub mapping_maxage: u32,
    pub pcpu_num: Option<u32>,
    /// The SPI reference of an IPv6 tunnel SA (`xfrm6_tunnel_alloc_spi`).
    pub x6spi: Option<super::ipcomp::Spi6Ref>,
}

impl XfrmState {
    /// `xfrm_state_construct` + `__xfrm_init_state`: build the SA and its
    /// transforms. Errors are errno values.
    pub fn build(net_ns_id: u64, cfg: StateConfig) -> Result<Arc<Self>, i32> {
        let p = &cfg.info;
        let mut sel = p.sel;
        if sel.family == 0 && p.flags & XFRM_STATE_AF_UNSPEC == 0 {
            sel.family = p.family;
        }
        let (mut esp, mut ah, mut ipcomp) = (None, None, None);
        let (mut aalgo, mut ealgo, mut calgo) = (0u8, 0u8, 0u8);
        match p.id.proto {
            IPPROTO_ESP => {
                // `esp_init_state`: ESP-in-UDP or ESP-in-TCP only.
                if cfg.encap.is_some_and(|e| {
                    !matches!(e.encap_type, UDP_ENCAP_ESPINUDP | TCP_ENCAP_ESPINTCP)
                }) {
                    return Err(EINVAL);
                }
                if let Some(a) = &cfg.aead {
                    esp = Some(EspCrypto::new_aead(a).map_err(alg_errno)?);
                    ealgo =
                        super::algo::by_name(super::algo::AlgKind::Aead, &a.name, Some(a.icv_bits))
                            .map_or(0, |d| d.sadb_id);
                } else {
                    let null = AlgSpec {
                        name: alloc::string::String::from("ecb(cipher_null)"),
                        key: zeroize::Zeroizing::new(Vec::new()),
                        key_bits: 0,
                        icv_bits: 0,
                    };
                    let crypt = cfg.crypt.as_ref().unwrap_or(&null);
                    let esn = p.flags & XFRM_STATE_ESN != 0;
                    esp = Some(
                        EspCrypto::new_split(crypt, cfg.auth.as_ref(), esn).map_err(alg_errno)?,
                    );
                    ealgo = super::algo::by_name(super::algo::AlgKind::Crypt, &crypt.name, None)
                        .map_or(0, |d| d.sadb_id);
                }
                if let Some(a) = &cfg.auth {
                    aalgo = super::algo::by_name(super::algo::AlgKind::Auth, &a.name, None)
                        .map_or(0, |d| d.sadb_id);
                }
            }
            IPPROTO_AH => {
                let a = cfg.auth.as_ref().ok_or(EINVAL)?;
                // `ah_init_state`: "AH is not compatible with encapsulation".
                if cfg.encap.is_some() {
                    return Err(EINVAL);
                }
                ah = Some(AhCrypto::new(a).map_err(alg_errno)?);
                aalgo = super::algo::by_name(super::algo::AlgKind::Auth, &a.name, None)
                    .map_or(0, |d| d.sadb_id);
            }
            IPPROTO_COMP => {
                ipcomp = Some(super::ipcomp::init_state(net_ns_id, &cfg, &sel)?);
                if let Some(c) = &cfg.comp {
                    calgo = super::algo::by_name(super::algo::AlgKind::Comp, &c.name, None)
                        .ok_or(ENOSYS)?
                        .sadb_id;
                }
            }
            // The tunnel SAs IPComp makes (`ipcomp_tunnel_create`).
            IPPROTO_IPIP | IPPROTO_IPV6 => super::ipcomp::tunnel_init_state(&cfg)?,
            IPPROTO_DSTOPTS | IPPROTO_ROUTING => super::mobility::init_state(&cfg)?,
            _ => return Err(EPROTONOSUPPORT),
        }
        // `xfrm_init_replay`.
        if let Some(r) = &cfg.replay_esn {
            if r.replay_window > r.bmp_len * 32 {
                return Err(EINVAL);
            }
            if p.flags & XFRM_STATE_ESN != 0 && r.replay_window == 0 && cfg.dir != XFRM_SA_DIR_OUT {
                return Err(EINVAL);
            }
        }
        let mut replay = Replay::new(
            p.replay_window,
            cfg.replay_esn.clone(),
            p.flags & XFRM_STATE_ESN != 0,
        );
        replay.oseq_may_wrap = cfg.extra_flags & XFRM_SA_XFLAG_OSEQ_MAY_WRAP != 0;
        if let Some(r) = cfg.replay_val {
            replay.set_legacy(r);
        }
        let now = super::now_secs();
        let mut curlft = LifetimeCur {
            add_time: now,
            ..Default::default()
        };
        if let Some(l) = cfg.ltime_val {
            curlft.bytes = l.bytes;
            curlft.packets = l.packets;
            curlft.add_time = l.add_time;
            curlft.use_time = l.use_time;
        }
        let x = Arc::new(XfrmState {
            serial: SERIAL.fetch_add(1, Ordering::Relaxed),
            net_ns_id,
            family: p.family,
            daddr: p.id.daddr,
            proto: p.id.proto,
            spi: AtomicU32::new(p.id.spi),
            saddr: p.saddr,
            mode: p.mode,
            reqid: p.reqid,
            flags: p.flags,
            extra_flags: cfg.extra_flags,
            replay_window: p.replay_window.min(32),
            mark: cfg.mark,
            km_seq: p.seq,
            dir: AtomicU8::new(cfg.dir),
            tfcpad: cfg.tfcpad,
            nat_keepalive_interval: cfg.nat_keepalive_interval,
            mapping_maxage: cfg.mapping_maxage,
            pcpu_num: cfg.pcpu_num.unwrap_or(u32::MAX),
            aead: cfg.aead,
            auth: cfg.auth,
            crypt: cfg.crypt,
            comp: cfg.comp,
            aalgo,
            ealgo,
            calgo,
            esp,
            ah,
            ipcomp,
            tunnel_users: AtomicU32::new(0),
            _x6spi: cfg.x6spi,
            km: AtomicU8::new(KM_VALID),
            dying: AtomicBool::new(false),
            if_id: AtomicU32::new(cfg.if_id),
            dynm: IrqSafeSpinLock::new(StateDyn {
                sel,
                lft: p.lft,
                curlft,
                stats: Stats::default(),
                replay,
                encap: cfg.encap,
                coaddr: cfg.coaddr,
                smark: cfg.smark,
                lastused: 0,
                soft_pending: None,
                replay_maxdiff: cfg.replay_thresh.unwrap_or(2),
                replay_maxage: cfg.etimer_thresh.unwrap_or(10 * 10),
                aevent_seq: 0,
                aevent_oseq: 0,
                next_keepalive: now + u64::from(cfg.nat_keepalive_interval),
                new_mapping: 0,
            }),
            xso: IrqSafeSpinLock::new(None),
        });
        Ok(x)
    }

    /// A larval state (`xfrm_state_alloc` + `xfrm_init_tempstate` or
    /// `__find_acq_core`'s creation), in `XFRM_STATE_ACQ`.
    #[allow(clippy::too_many_arguments)]
    pub fn larval(
        net_ns_id: u64,
        sel: Selector,
        id: XfrmId,
        saddr: XAddr,
        family: u16,
        mode: u8,
        reqid: u32,
        mark: Mark,
        if_id: u32,
        km_seq: u32,
        dir: u8,
        acq_expires: u32,
    ) -> Arc<Self> {
        let now = super::now_secs();
        Arc::new(XfrmState {
            serial: SERIAL.fetch_add(1, Ordering::Relaxed),
            net_ns_id,
            family,
            daddr: id.daddr,
            proto: id.proto,
            spi: AtomicU32::new(id.spi),
            saddr,
            mode,
            reqid,
            flags: 0,
            extra_flags: 0,
            replay_window: 0,
            mark,
            km_seq,
            dir: AtomicU8::new(dir),
            tfcpad: 0,
            nat_keepalive_interval: 0,
            mapping_maxage: 0,
            pcpu_num: u32::MAX,
            aead: None,
            auth: None,
            crypt: None,
            comp: None,
            aalgo: 0,
            ealgo: 0,
            calgo: 0,
            esp: None,
            ah: None,
            ipcomp: None,
            tunnel_users: AtomicU32::new(0),
            _x6spi: None,
            km: AtomicU8::new(KM_ACQ),
            dying: AtomicBool::new(false),
            if_id: AtomicU32::new(if_id),
            dynm: IrqSafeSpinLock::new(StateDyn {
                sel,
                lft: LifetimeCfg {
                    hard_add_expires_seconds: u64::from(acq_expires),
                    ..LifetimeCfg::default()
                },
                curlft: LifetimeCur {
                    add_time: now,
                    ..Default::default()
                },
                stats: Stats::default(),
                replay: Replay::new(0, None, false),
                encap: None,
                coaddr: None,
                smark: Mark::default(),
                lastused: 0,
                soft_pending: None,
                replay_maxdiff: 0,
                replay_maxage: 0,
                aevent_seq: 0,
                aevent_oseq: 0,
                next_keepalive: 0,
                new_mapping: 0,
            }),
            xso: IrqSafeSpinLock::new(None),
        })
    }

    /// The SA's device binding (`x->xso`), if offloaded.
    pub fn offload(&self) -> Option<super::device::DevOffload> {
        *self.xso.lock()
    }

    /// `x->xso.type == XFRM_DEV_OFFLOAD_PACKET`.
    pub fn packet_offload(&self) -> bool {
        self.offload().is_some_and(|o| o.is_packet())
    }

    pub fn dir(&self) -> u8 {
        self.dir.load(Ordering::Relaxed)
    }
    pub fn set_dir(&self, d: u8) {
        self.dir.store(d, Ordering::Relaxed);
    }
    pub fn spi(&self) -> u32 {
        self.spi.load(Ordering::Acquire)
    }
    pub fn km_state(&self) -> u8 {
        self.km.load(Ordering::Acquire)
    }
    pub fn is_valid(&self) -> bool {
        self.km_state() == KM_VALID
    }
    pub fn dying(&self) -> bool {
        self.dying.load(Ordering::Relaxed)
    }
    pub fn if_id(&self) -> u32 {
        self.if_id.load(Ordering::Relaxed)
    }
    /// `x->km.state = orig->km.state` for a migrated copy.
    pub(crate) fn set_km_state(&self, km: u8) {
        self.km.store(km, Ordering::Release);
    }
    /// `x->km.state = XFRM_STATE_DEAD`.
    pub fn kill(&self) {
        self.km.store(KM_DEAD, Ordering::Release);
    }
    /// A key manager could not negotiate the SA this larval state stands
    /// for (`SADB_ACQUIRE` with an errno): `XFRM_STATE_ACQ` becomes
    /// `XFRM_STATE_ERROR` until the state times out.
    pub(crate) fn acquire_failed(&self) {
        let _ = self
            .km
            .compare_exchange(KM_ACQ, KM_ERROR, Ordering::AcqRel, Ordering::Acquire);
    }
    pub fn esn(&self) -> bool {
        self.flags & XFRM_STATE_ESN != 0
    }
    /// `xfrm_state_kern`: a tunnel SA in use by IPComp SAs, which the
    /// user cannot delete, flush or update.
    pub fn kern(&self) -> bool {
        self.tunnel_users.load(Ordering::Acquire) > 0
    }
    /// The SA left the SAD: drop its tunnel SA reference
    /// (`xfrm_state_delete_tunnel`). Never under the SAD lock.
    fn delete_tunnel(&self) {
        if let Some(d) = &self.ipcomp {
            d.delete_tunnel();
        }
    }
    /// The inner (selector) family; the outer one when `AF_UNSPEC`.
    pub fn inner_family(&self) -> u16 {
        match self.dynm.lock().sel.family {
            0 => self.family,
            f => f,
        }
    }

    /// `copy_to_user_state`.
    pub fn usersa_info(&self) -> UsersaInfo {
        let d = self.dynm.lock();
        UsersaInfo {
            sel: d.sel,
            id: XfrmId {
                daddr: self.daddr,
                spi: self.spi(),
                proto: self.proto,
            },
            saddr: self.saddr,
            lft: d.lft,
            curlft: d.curlft,
            stats: d.stats,
            seq: self.km_seq,
            reqid: self.reqid,
            family: self.family,
            mode: self.mode,
            replay_window: self.replay_window,
            flags: self.flags,
        }
    }

    /// `xfrm_state_check_expire` on a packet: start the use clock, refuse
    /// a state past a hard byte / packet limit (it expires on the next
    /// tick), warn once past a soft one.
    pub fn check_expire(&self) -> Result<(), ()> {
        // A packet-offload SA's counters are the device's.
        if self.packet_offload() {
            super::device::state_update_stats(self);
        }
        let soft = {
            let mut d = self.dynm.lock();
            if d.curlft.use_time == 0 {
                d.curlft.use_time = super::now_secs();
            }
            if d.curlft.bytes >= d.lft.hard_byte_limit
                || d.curlft.packets >= d.lft.hard_packet_limit
            {
                drop(d);
                self.km.store(KM_EXPIRED, Ordering::Release);
                arm_tick_now();
                return Err(());
            }
            !self.dying()
                && (d.curlft.bytes >= d.lft.soft_byte_limit
                    || d.curlft.packets >= d.lft.soft_packet_limit)
        };
        if soft && !self.dying.swap(true, Ordering::Relaxed) {
            super::netlink::notify_expire(self.net_ns_id, self, false);
        }
        Ok(())
    }

    /// Count a packet of `bytes` (`curlft.bytes` / `curlft.packets`,
    /// `lastused`).
    pub fn account(&self, bytes: usize) {
        let mut d = self.dynm.lock();
        d.curlft.bytes = d.curlft.bytes.saturating_add(bytes as u64);
        d.curlft.packets = d.curlft.packets.saturating_add(1);
        d.lastused = super::now_secs();
    }
}

fn alg_errno(e: super::algo::AlgError) -> i32 {
    match e {
        super::algo::AlgError::Unknown => ENOSYS,
        super::algo::AlgError::Invalid => EINVAL,
    }
}

/// The chains an SA is in: `state_bydst`, `state_bysrc`, `state_byspi` and
/// `state_byseq`, and two for what Linux has a pointer to.
const BY_DST: usize = 0;
const BY_SRC: usize = 1;
/// SAs with an SPI only.
const BY_SPI: usize = 2;
/// SAs with an ACQUIRE sequence only.
const BY_SEQ: usize = 3;
const BY_SERIAL: usize = 4;
/// SAs bound to a device only.
const BY_DEVICE: usize = 5;
const CHAINS: usize = 6;

/// `xfrm_dst_hash`.
fn dst_hash(daddr: &XAddr, saddr: &XAddr, reqid: u32, family: u16) -> u32 {
    let ([d0, d1], [s0, s1]) = (addr_words(daddr, family), addr_words(saddr, family));
    hash(&[d0, d1, s0, s1, (u64::from(family) << 32) | u64::from(reqid)])
}

/// `xfrm_src_hash`.
fn src_hash(daddr: &XAddr, saddr: &XAddr, family: u16) -> u32 {
    let ([d0, d1], [s0, s1]) = (addr_words(daddr, family), addr_words(saddr, family));
    hash(&[d0, d1, s0, s1, u64::from(family)])
}

/// `xfrm_spi_hash`.
fn spi_hash(daddr: &XAddr, spi: u32, proto: u8, family: u16) -> u32 {
    let [d0, d1] = addr_words(daddr, family);
    let rest = (u64::from(family) << 40) | (u64::from(proto) << 32) | u64::from(spi);
    hash(&[d0, d1, rest])
}

/// `xfrm_seq_hash`.
fn seq_hash(seq: u32) -> u32 {
    hash(&[u64::from(seq)])
}

fn device_hash(dev: DevUid, handle: u32) -> u32 {
    hash(&[(u64::from(dev.raw()) << 32) | u64::from(handle)])
}

impl Hashed<CHAINS> for Arc<XfrmState> {
    fn hash(&self, chain: usize) -> Option<u32> {
        let (d, s, family) = (&self.daddr, &self.saddr, self.family);
        match chain {
            BY_DST => Some(dst_hash(d, s, self.reqid, family)),
            BY_SRC => Some(src_hash(d, s, family)),
            BY_SPI => match self.spi() {
                0 => None,
                spi => Some(spi_hash(d, spi, self.proto, family)),
            },
            BY_SEQ => (self.km_seq != 0).then(|| seq_hash(self.km_seq)),
            BY_SERIAL => Some(hash(&[self.serial])),
            _ => self.offload().map(|o| device_hash(o.dev, o.handle)),
        }
    }

    /// `XFRM_STATE_INSERT`: the newest first, but after those that a device
    /// handles whole.
    fn ahead_of(&self, other: &Self, _: usize) -> bool {
        self.packet_offload() || !other.packet_offload()
    }
}

/// The namespace's SAD (`net->xfrm.state_all` and its hashes).
#[derive(Debug)]
pub struct Sad {
    states: Table<Arc<XfrmState>, CHAINS>,
    /// How many tunnel SAs of IPv4 and of IPv6 there are
    /// ([`NetXfrm::has_tunnel`]).
    tunnels: [usize; 2],
    /// `net.core.xfrm_acq_expires`.
    pub acq_expires: u32,
    /// `net.core.xfrm_aevent_etime` / `xfrm_aevent_rseqth`.
    pub aevent_etime: u32,
    pub aevent_rseqth: u32,
}

impl Default for Sad {
    fn default() -> Self {
        Self {
            states: Table::default(),
            tunnels: [0; 2],
            acq_expires: 30,
            aevent_etime: 10,
            aevent_rseqth: 2,
        }
    }
}

/// Which of [`Sad::tunnels`] counts SAs of `proto`.
fn tunnel_kind(proto: u8) -> Option<usize> {
    match proto {
        IPPROTO_IPIP => Some(0),
        IPPROTO_IPV6 => Some(1),
        _ => None,
    }
}

impl Sad {
    /// `net->xfrm.state_num`.
    pub(super) fn count(&self) -> usize {
        self.states.len()
    }

    /// `net->xfrm.state_hmask + 1`.
    pub(super) fn buckets(&self) -> usize {
        self.states.buckets()
    }

    pub(super) fn add(&mut self, x: Arc<XfrmState>) {
        if let Some(kind) = tunnel_kind(x.proto) {
            self.tunnels[kind] += 1;
        }
        self.states.insert(x);
    }

    /// Where `x` is in `states`.
    fn place(&self, x: &Arc<XfrmState>) -> Option<u32> {
        self.states
            .chain(BY_SERIAL, hash(&[x.serial]))
            .find(|(_, y)| Arc::ptr_eq(y, x))
            .map(|(at, _)| at)
    }

    /// Take `x` out; `false` when it is not in.
    fn take(&mut self, x: &Arc<XfrmState>) -> bool {
        let Some(at) = self.place(x) else {
            return false;
        };
        self.states.remove(at);
        if let Some(kind) = tunnel_kind(x.proto) {
            self.tunnels[kind] -= 1;
        }
        true
    }

    /// Move the SAs for which `gone` holds to `out`, where there is room.
    fn drain(&mut self, gone: impl Fn(&Arc<XfrmState>) -> bool, out: &mut Vec<Arc<XfrmState>>) {
        let tunnels = &mut self.tunnels;
        self.states.drain(gone, |x| {
            if let Some(kind) = tunnel_kind(x.proto) {
                tunnels[kind] -= 1;
            }
            out.push(x);
        });
    }
}

/// `xfrm_id_proto_match(proto, IPSEC_PROTO_ANY)` / with a user protocol.
pub fn proto_match(proto: u8, userproto: u8) -> bool {
    userproto == 0
        || proto == userproto
        || (userproto == IPSEC_PROTO_ANY
            && matches!(proto, IPPROTO_AH | IPPROTO_ESP | IPPROTO_COMP))
}

/// Whether `proto` is keyed by SPI (`xfrm_id_proto_match(proto,
/// IPSEC_PROTO_ANY)`).
pub fn uses_spi(proto: u8) -> bool {
    matches!(proto, IPPROTO_AH | IPPROTO_ESP | IPPROTO_COMP)
}

/// What an output lookup for one template found (`xfrm_state_find`).
#[derive(Debug)]
pub enum Found {
    Valid(Arc<XfrmState>),
    /// An ACQUIRE is in flight, or one was just sent (`-EAGAIN`).
    Pending,
    /// No SA and no key manager to ask (`-ESRCH`), or an error state.
    None(i32),
}

impl NetXfrm {
    /// `xfrm_state_lookup` (`__xfrm_state_lookup`): by
    /// `(daddr, SPI, protocol, family)` and a mark value.
    pub fn state_lookup(
        &self,
        daddr: &XAddr,
        spi: u32,
        proto: u8,
        family: u16,
        mark: u32,
    ) -> Option<Arc<XfrmState>> {
        Self::lookup_locked(&self.sad.lock(), daddr, spi, proto, family, mark)
    }

    fn lookup_locked(
        sad: &Sad,
        daddr: &XAddr,
        spi: u32,
        proto: u8,
        family: u16,
        mark: u32,
    ) -> Option<Arc<XfrmState>> {
        sad.states
            .chain(BY_SPI, spi_hash(daddr, spi, proto, family))
            .map(|(_, x)| x)
            .find(|x| {
                x.spi() == spi
                    && x.proto == proto
                    && x.family == family
                    && addr_equal(&x.daddr, daddr, family)
                    && x.mark.matches(mark)
            })
            .cloned()
    }

    /// The newest SA from `saddr` to `daddr` for which `f` holds
    /// (`__xfrm_state_lookup_byaddr`, `xfrm_migrate_state_find`).
    pub(super) fn state_find_byaddr(
        &self,
        daddr: &XAddr,
        saddr: &XAddr,
        family: u16,
        f: impl Fn(&XfrmState) -> bool,
    ) -> Option<Arc<XfrmState>> {
        Self::find_byaddr_locked(&self.sad.lock(), daddr, saddr, family, f)
    }

    fn find_byaddr_locked(
        sad: &Sad,
        daddr: &XAddr,
        saddr: &XAddr,
        family: u16,
        f: impl Fn(&XfrmState) -> bool,
    ) -> Option<Arc<XfrmState>> {
        sad.states
            .chain(BY_SRC, src_hash(daddr, saddr, family))
            .map(|(_, x)| x)
            .find(|x| {
                x.family == family
                    && addr_equal(&x.daddr, daddr, family)
                    && addr_equal(&x.saddr, saddr, family)
                    && f(x)
            })
            .cloned()
    }

    /// The outbound crypto-offload SA that the device `dev` knows as
    /// `handle`.
    pub(crate) fn state_find_offloaded(&self, dev: DevUid, handle: u32) -> Option<Arc<XfrmState>> {
        let sad = self.sad.lock();
        let found = sad
            .states
            .chain(BY_DEVICE, device_hash(dev, handle))
            .map(|(_, x)| x)
            .find(|x| {
                x.offload().is_some_and(|o| {
                    o.dev == dev
                        && o.handle == handle
                        && o.dir == super::device::XFRM_DEV_OFFLOAD_OUT
                        && o.ty == super::device::XFRM_DEV_OFFLOAD_CRYPTO
                })
            });
        found.cloned()
    }

    /// The SA with `serial`, if still in the SAD.
    pub fn state_by_serial(&self, serial: u64) -> Option<Arc<XfrmState>> {
        self.sad
            .lock()
            .states
            .chain(BY_SERIAL, hash(&[serial]))
            .map(|(_, x)| x)
            .find(|x| x.serial == serial)
            .cloned()
    }

    fn find_acq_byseq_locked(sad: &Sad, mark: u32, seq: u32) -> Option<Arc<XfrmState>> {
        sad.states
            .chain(BY_SEQ, seq_hash(seq))
            .map(|(_, x)| x)
            .find(|x| x.km_seq == seq && x.km_state() == KM_ACQ && x.mark.matches(mark))
            .cloned()
    }

    /// `xfrm_find_acq_byseq`.
    pub fn find_acq_byseq(&self, mark: u32, seq: u32) -> Option<Arc<XfrmState>> {
        Self::find_acq_byseq_locked(&self.sad.lock(), mark, seq)
    }

    #[allow(clippy::too_many_arguments)]
    fn find_acq_core_locked(
        sad: &Sad,
        mark: &Mark,
        family: u16,
        mode: u8,
        reqid: u32,
        if_id: u32,
        proto: u8,
        daddr: &XAddr,
        saddr: &XAddr,
    ) -> Option<Arc<XfrmState>> {
        sad.states
            .chain(BY_DST, dst_hash(daddr, saddr, reqid, family))
            .map(|(_, x)| x)
            .find(|x| {
                x.reqid == reqid
                    && x.mode == mode
                    && x.proto == proto
                    && x.mark.v == mark.v
                    && x.mark.m == mark.m
                    && x.if_id() == if_id
                    && x.km_state() == KM_ACQ
                    && x.spi() == 0
                    && x.family == family
                    && addr_equal(&x.daddr, daddr, family)
                    && addr_equal(&x.saddr, saddr, family)
            })
            .cloned()
    }

    /// `xfrm_find_acq` (`__find_acq_core` with `create`): the larval
    /// state for `(mode, reqid, proto, daddr, saddr)`, made when absent.
    #[allow(clippy::too_many_arguments)]
    pub fn find_acq(
        &self,
        mark: &Mark,
        mode: u8,
        reqid: u32,
        if_id: u32,
        proto: u8,
        daddr: &XAddr,
        saddr: &XAddr,
        create: bool,
        family: u16,
    ) -> Option<Arc<XfrmState>> {
        let mut sad = self.sad.lock();
        if let Some(x) =
            Self::find_acq_core_locked(&sad, mark, family, mode, reqid, if_id, proto, daddr, saddr)
        {
            return Some(x);
        }
        if !create || super::check_room(self.net_ns_id, sad.count()).is_err() {
            return None;
        }
        let host = if family == AF_INET { 32 } else { 128 };
        let sel = Selector {
            daddr: *daddr,
            saddr: *saddr,
            prefixlen_d: host,
            prefixlen_s: host,
            ..Default::default()
        };
        let x = XfrmState::larval(
            self.net_ns_id,
            sel,
            XfrmId {
                daddr: *daddr,
                spi: 0,
                proto,
            },
            *saddr,
            family,
            mode,
            reqid,
            *mark,
            if_id,
            0,
            0,
            sad.acq_expires,
        );
        sad.add(x.clone());
        drop(sad);
        super::active_add(1);
        arm_tick();
        Some(x)
    }

    /// `__xfrm_state_locate` for an SA about to be inserted.
    fn locate_locked(sad: &Sad, x: &XfrmState) -> Option<Arc<XfrmState>> {
        let mark = x.mark.v & x.mark.m;
        if uses_spi(x.proto) {
            Self::lookup_locked(sad, &x.daddr, x.spi(), x.proto, x.family, mark)
        } else {
            Self::find_byaddr_locked(sad, &x.daddr, &x.saddr, x.family, |y| {
                y.proto == x.proto && y.mark.matches(mark)
            })
        }
    }

    fn remove_locked(sad: &mut Sad, x: &Arc<XfrmState>) -> bool {
        let removed = sad.take(x);
        if removed {
            x.kill();
        }
        removed
    }

    /// `xfrm_state_add`: `-EEXIST` for a duplicate; the larval state it
    /// answers (by ACQUIRE sequence, or by addresses and reqid) goes. `-ENOMEM`
    /// when the namespace is full ([`super::MAX_ENTRIES`]).
    pub fn state_add(&self, x: &Arc<XfrmState>) -> Result<(), i32> {
        self.state_add_beside(x, false)
    }

    /// [`NetXfrm::state_add`]. With `moved`, `x` is the copy of a state that the
    /// caller deletes next, and needs no more room than that one.
    pub(crate) fn state_add_beside(&self, x: &Arc<XfrmState>, moved: bool) -> Result<(), i32> {
        let mut sad = self.sad.lock();
        if Self::locate_locked(&sad, x).is_some() {
            return Err(EEXIST);
        }
        let use_spi = uses_spi(x.proto);
        let mark = x.mark.v & x.mark.m;
        let mut acq = None;
        if use_spi && x.km_seq != 0 {
            acq = Self::find_acq_byseq_locked(&sad, mark, x.km_seq)
                .filter(|a| a.proto == x.proto && addr_equal(&a.daddr, &x.daddr, x.family));
        }
        if use_spi && acq.is_none() {
            acq = Self::find_acq_core_locked(
                &sad,
                &x.mark,
                x.family,
                x.mode,
                x.reqid,
                x.if_id(),
                x.proto,
                &x.daddr,
                &x.saddr,
            );
        }
        if acq.is_none() && !moved {
            super::check_room(self.net_ns_id, sad.count())?;
        }
        sad.add(x.clone());
        let removed = acq.filter(|a| Self::remove_locked(&mut sad, a));
        drop(sad);
        super::active_add(1);
        if let Some(a) = removed {
            super::active_sub(1);
            super::device::state_release(&a);
        }
        arm_tick();
        Ok(())
    }

    /// `xfrm_state_update`: replace the larval state with the same SPI,
    /// or update a valid one's encapsulation, care-of address, lifetimes,
    /// output mark and `if_id`. Returns the SA now in the SAD.
    pub fn state_update(&self, x: &Arc<XfrmState>) -> Result<Arc<XfrmState>, i32> {
        let mut sad = self.sad.lock();
        let Some(x1) = Self::locate_locked(&sad, x) else {
            return Err(ESRCH);
        };
        if x1.kern() {
            return Err(EEXIST);
        }
        if x1.km_state() == KM_ACQ {
            if x.dir() != 0 && x1.dir() != x.dir() {
                return Err(ESRCH);
            }
            sad.add(x.clone());
            Self::remove_locked(&mut sad, &x1);
            drop(sad);
            super::device::state_release(&x1);
            arm_tick();
            return Ok(x.clone());
        }
        if x1.dir() != x.dir() {
            return Err(ESRCH);
        }
        drop(sad);
        if x1.km_state() != KM_VALID {
            return Err(EINVAL);
        }
        let (new_encap, new_coaddr, new_lft, new_smark) = {
            let d = x.dynm.lock();
            (d.encap, d.coaddr, d.lft, d.smark)
        };
        {
            let mut d1 = x1.dynm.lock();
            match (new_encap, d1.encap) {
                (Some(n), Some(o)) if n.encap_type == o.encap_type => d1.encap = Some(n),
                (None, None) => {}
                _ => return Err(EINVAL),
            }
            if let (Some(c), Some(_)) = (new_coaddr, d1.coaddr) {
                d1.coaddr = Some(c);
            }
            d1.lft = new_lft;
            d1.soft_pending = None;
            if new_smark.m != 0 || new_smark.v != 0 {
                d1.smark = new_smark;
            }
        }
        x1.dying.store(false, Ordering::Relaxed);
        if x.if_id() != 0 {
            x1.if_id.store(x.if_id(), Ordering::Relaxed);
        }
        if x1.dynm.lock().curlft.use_time != 0 {
            let _ = x1.check_expire();
        }
        // The update's SA is dropped: it leaves its device.
        x.kill();
        super::device::state_release(x);
        arm_tick();
        Ok(x1)
    }

    /// `xfrm_state_insert`: add `x` with no duplicate check, ahead of
    /// an SA with the same triple (a migrated SA, whose original the
    /// caller deletes next).
    pub(crate) fn state_insert(&self, x: &Arc<XfrmState>) {
        self.sad.lock().add(x.clone());
        super::active_add(1);
        arm_tick();
    }

    /// `__xfrm_state_delete`: unlink and mark dead. `false` when it was
    /// already gone.
    pub fn state_delete(&self, x: &Arc<XfrmState>) -> bool {
        let removed = Self::remove_locked(&mut self.sad.lock(), x);
        if removed {
            super::active_sub(1);
            super::device::state_release(x);
            x.delete_tunnel();
        }
        removed
    }

    /// [`NetXfrm::state_delete`] of all of `gone` at once. Returns those that
    /// this call removed.
    fn states_delete(&self, mut gone: Vec<Arc<XfrmState>>) -> Vec<Arc<XfrmState>> {
        if gone.is_empty() {
            return gone;
        }
        {
            let mut sad = self.sad.lock();
            gone.retain(|x| Self::remove_locked(&mut sad, x));
        }
        let removed = gone;
        super::active_sub(removed.len());
        for x in &removed {
            super::device::state_release(x);
            x.delete_tunnel();
        }
        removed
    }

    /// Take the SAs for which `gone` holds out of the SAD. Room for them is
    /// allocated with the lock free.
    pub(super) fn states_drain(
        &self,
        gone: impl Fn(&Arc<XfrmState>) -> bool,
    ) -> Vec<Arc<XfrmState>> {
        let mut taken = Vec::new();
        let room = |sad: &Sad| sad.states.len();
        let mut sad = narf_lib::sync::lock_with_room(|| self.sad.lock(), &mut taken, room);
        sad.drain(gone, &mut taken);
        drop(sad);
        taken
    }

    /// `xfrm_state_flush`: every SA whose protocol matches `proto`, but
    /// not the tunnel SAs IPComp SAs use (they go with the last of those).
    pub fn state_flush(&self, proto: u8) -> usize {
        let gone = self.states_drain(|x| !x.kern() && proto_match(x.proto, proto));
        for x in &gone {
            x.kill();
        }
        super::active_sub(gone.len());
        for x in &gone {
            super::device::state_release(x);
            x.delete_tunnel();
        }
        gone.len()
    }

    /// Whether the namespace has a tunnel SA of protocol `proto`
    /// (`IPPROTO_IPIP` / `IPPROTO_IPV6`), so that its tunnel packets go
    /// to the xfrm input path (the `xfrm4_tunnel` / `xfrm6_tunnel`
    /// handlers Linux registers with the first such SA).
    pub fn has_tunnel(&self, proto: u8) -> bool {
        tunnel_kind(proto).is_some_and(|kind| self.sad.lock().tunnels[kind] != 0)
    }

    /// A snapshot of the SAD, newest first (`net->xfrm.state_all`: dumps, the
    /// tick).
    pub fn states(&self) -> Vec<Arc<XfrmState>> {
        let mut all: Vec<(u64, Arc<XfrmState>)> = narf_lib::sync::snapshot_pre_reserved(
            || self.sad.lock(),
            |sad| sad.states.len(),
            |sad, all| all.extend(sad.states.iter().map(|(at, x)| (at, x.clone()))),
        );
        all.sort_unstable_by_key(|(at, _)| core::cmp::Reverse(*at));
        all.into_iter().map(|(_, x)| x).collect()
    }

    /// The next few SAs that are older than the one with the number `than`, the
    /// newest first, each with its number (`xfrm_state_walk`).
    pub fn states_before(&self, than: u64) -> Vec<(u64, Arc<XfrmState>)> {
        let sad = self.sad.lock();
        let older = sad.states.older(than).take(super::WALKED);
        older.map(|(at, x)| (at, x.clone())).collect()
    }

    /// `xfrm_alloc_spi`: give the larval state `x` an SPI in
    /// `[min, max]` that no other SA of its protocol has
    /// (`xfrm_state_lookup_spi_proto`); `-ENOENT` when there is none. Each free SPI is as likely as another; the SAD is
    /// read once, however full the range is.
    pub fn alloc_spi(&self, x: &Arc<XfrmState>, min: u32, max: u32) -> Result<(), i32> {
        // The SPIs of the range that `x` cannot have, in order. 0 is none.
        let mut used: Vec<u32> = Vec::new();
        let room = |sad: &Sad| sad.states.len() + 1;
        let mut sad = narf_lib::sync::lock_with_room(|| self.sad.lock(), &mut used, room);
        if x.km_state() == KM_DEAD {
            return Err(ENOENT);
        }
        if x.spi() != 0 {
            return Ok(());
        }
        let others = sad.states.iter().map(|(_, y)| y);
        used.extend(
            others
                .filter(|y| (min..=max).contains(&y.spi()) && y.proto == x.proto)
                .map(|y| y.spi()),
        );
        if min == 0 {
            used.push(0);
        }
        used.sort_unstable();
        used.dedup();
        let free = (u64::from(max) + 1).saturating_sub(u64::from(min) + used.len() as u64);
        if free == 0 {
            return Err(ENOENT);
        }
        let mut b = [0u8; 4];
        crate::ip_output::get_random_bytes(&mut b);
        // The free SPI of that rank: one further for each used one before it.
        let mut spi = u64::from(min) + u64::from(u32::from_ne_bytes(b)) % free;
        for u in used {
            if u64::from(u) > spi {
                break;
            }
            spi += 1;
        }
        x.spi.store(spi as u32, Ordering::Release);
        if let Some(at) = sad.place(x) {
            sad.states.rehash(at, BY_SPI);
        }
        Ok(())
    }

    /// `xfrm_state_find` for one template: the best valid SA (not dying
    /// over dying, newest over older), else a larval state and an
    /// ACQUIRE to the key manager.
    #[allow(clippy::too_many_arguments)]
    pub fn state_find(
        &self,
        daddr: &XAddr,
        saddr: &XAddr,
        fl: &Flow,
        tmpl: &super::policy::XfrmTmpl,
        pol: &super::policy::XfrmPolicy,
        family: u16,
        if_id: u32,
    ) -> Found {
        let encap_family = tmpl.encap_family;
        let mut best: Option<Arc<XfrmState>> = None;
        let mut acquire_in_progress = false;
        let mut error = 0;
        // A packet-offload policy takes only packet-offload SAs on its
        // device; a software one never takes those.
        let pol_xdo = pol.offload().filter(|o| o.is_packet());
        let offload_ok = |x: &XfrmState| match (&pol_xdo, x.offload()) {
            (Some(p), Some(o)) => o.is_packet() && o.dev == p.dev,
            (Some(_), None) => false,
            (None, o) => !o.is_some_and(|o| o.is_packet()),
        };
        // SAs from `saddr`, and only then those for any source.
        {
            let sad = self.sad.lock();
            for saddr in [saddr, &XAddr::default()] {
                let chain = dst_hash(daddr, saddr, tmpl.reqid, encap_family);
                for (_, x) in sad.states.chain(BY_DST, chain) {
                    if !offload_ok(x) {
                        continue;
                    }
                    if !(x.family == encap_family
                        && x.reqid == tmpl.reqid
                        && x.mark.matches(fl.mark)
                        && x.if_id() == if_id
                        && x.flags & XFRM_STATE_WILDRECV == 0
                        && addr_equal(&x.daddr, daddr, encap_family)
                        && addr_equal(&x.saddr, saddr, encap_family)
                        && tmpl.mode == x.mode
                        && tmpl.id.proto == x.proto
                        && (tmpl.id.spi == x.spi() || tmpl.id.spi == 0))
                    {
                        continue;
                    }
                    // `xfrm_state_look_at`.
                    match x.km_state() {
                        KM_VALID => {
                            let sel = x.dynm.lock().sel;
                            if sel.family != 0
                                && (sel.family != family || !selector_match(&sel, fl, family))
                            {
                                continue;
                            }
                            let better = match &best {
                                None => true,
                                Some(b) => {
                                    // One at a time: another CPU may compare
                                    // the same two the other way round.
                                    let added = b.dynm.lock().curlft.add_time;
                                    (b.dying() && !x.dying())
                                        || (b.dying() == x.dying()
                                            && added < x.dynm.lock().curlft.add_time)
                                }
                            };
                            if better {
                                best = Some(x.clone());
                            }
                        }
                        KM_ACQ => acquire_in_progress = true,
                        KM_ERROR | KM_EXPIRED => {
                            let sel = x.dynm.lock().sel;
                            if sel.family == 0 || selector_match(&sel, fl, family) {
                                error = ESRCH;
                            }
                        }
                        _ => {}
                    }
                }
                if best.is_some() || acquire_in_progress {
                    break;
                }
            }
        }
        if let Some(x) = best {
            if x.dir() != 0 && x.dir() != XFRM_SA_DIR_OUT {
                self.inc(super::Mib::OutStateDirError);
                return Found::None(EINVAL);
            }
            return Found::Valid(x);
        }
        if acquire_in_progress {
            return Found::Pending;
        }
        if error != 0 {
            return Found::None(error);
        }
        if tmpl.id.spi != 0
            && self
                .state_lookup(daddr, tmpl.id.spi, tmpl.id.proto, encap_family, fl.mark)
                .is_some()
        {
            return Found::None(EEXIST);
        }
        let (held, acq_expires) = {
            let sad = self.sad.lock();
            (sad.count(), sad.acq_expires)
        };
        if let Err(e) = super::check_room(self.net_ns_id, held) {
            return Found::None(e);
        }
        // `xfrm_init_tempstate` + `km_query`.
        let mut id = tmpl.id;
        if addr_any(&id.daddr, encap_family) {
            id.daddr = *daddr;
        }
        let mut props_saddr = tmpl.saddr;
        if addr_any(&props_saddr, encap_family) {
            props_saddr = *saddr;
        }
        let seq = next_acqseq();
        let x = XfrmState::larval(
            self.net_ns_id,
            super::selector::tempsel(fl),
            id,
            props_saddr,
            encap_family,
            tmpl.mode,
            tmpl.reqid,
            pol.mark,
            if_id,
            seq,
            XFRM_SA_DIR_OUT,
            acq_expires,
        );
        if let Some(xdo) = &pol_xdo {
            if let Err(e) = super::device::state_add_acquire(&x, xdo) {
                x.kill();
                return Found::None(e);
            }
        }
        let delivered = super::netlink::send_acquire(self.net_ns_id, &x, tmpl, pol);
        if !super::km_delivered(delivered) {
            self.inc(super::Mib::AcquireError);
            super::device::state_release(&x);
            x.kill();
            return Found::None(ESRCH);
        }
        self.sad.lock().add(x);
        super::active_add(1);
        arm_tick();
        Found::Pending
    }
}

// ── the xfrm tick (`xfrm_timer_handler`, `xfrm_policy_timer`) ─────────

fn tick_fn(_: narf_scheduler::narf_time::timer::TimerRef) {
    tick();
    if super::active() {
        arm_tick();
    }
}

static TICK: narf_scheduler::narf_time::timer::TimerList =
    narf_scheduler::narf_time::timer::TimerList::new(tick_fn, 0);

/// Arm the one-second tick if it is idle.
pub(crate) fn arm_tick() {
    use narf_scheduler::narf_time::timer;
    if TICK.is_pending() {
        return;
    }
    let j = timer::jiffies() + timer::HZ;
    // SAFETY: `TICK` is a static: it never moves and is never freed.
    unsafe {
        let _ = timer::mod_timer_checked(&TICK, j, true);
    }
}

/// Run the tick at the next jiffy (a state hit a hard limit).
fn arm_tick_now() {
    use narf_scheduler::narf_time::timer;
    // SAFETY: as in `arm_tick`.
    unsafe {
        let _ = timer::mod_timer_checked(&TICK, timer::jiffies() + 1, true);
    }
}

/// What the tick decided for one SA.
enum Verdict {
    Keep,
    Soft,
    Hard,
}

/// `xfrm_timer_handler` for one SA at `now`.
fn state_timer(x: &XfrmState, now: u64) -> Verdict {
    let km = x.km_state();
    if km == KM_DEAD {
        return Verdict::Keep;
    }
    if km == KM_EXPIRED {
        return Verdict::Hard;
    }
    let mut d = x.dynm.lock();
    let lft = d.lft;
    if lft.hard_add_expires_seconds != 0 {
        let tmo = (lft.hard_add_expires_seconds + d.curlft.add_time) as i64 - now as i64;
        if tmo <= 0 {
            if let Some(saved) = d.soft_pending.take() {
                // A clock step jumped past the soft limit: take the soft
                // expiry first (Linux's `XFRM_SOFT_EXPIRE` work-around).
                d.curlft.add_time = now - saved - 1;
            } else {
                return Verdict::Hard;
            }
        }
    }
    if lft.hard_use_expires_seconds != 0 {
        let used = if d.curlft.use_time != 0 {
            d.curlft.use_time
        } else {
            now
        };
        if (lft.hard_use_expires_seconds + used) as i64 - now as i64 <= 0 {
            return Verdict::Hard;
        }
    }
    if x.dying() {
        return Verdict::Keep;
    }
    let mut warn = false;
    if lft.soft_add_expires_seconds != 0 {
        let tmo = (lft.soft_add_expires_seconds + d.curlft.add_time) as i64 - now as i64;
        if tmo <= 0 {
            warn = true;
            d.soft_pending = None;
        } else {
            d.soft_pending = Some(tmo as u64);
        }
    }
    if lft.soft_use_expires_seconds != 0 {
        let used = if d.curlft.use_time != 0 {
            d.curlft.use_time
        } else {
            now
        };
        if (lft.soft_use_expires_seconds + used) as i64 - now as i64 <= 0 {
            warn = true;
        }
    }
    if warn {
        Verdict::Soft
    } else {
        Verdict::Keep
    }
}

/// One pass of the xfrm timers over every namespace at the current time.
pub fn tick() {
    tick_at(super::now_secs());
}

/// [`tick`] at `now` (tests drive the clock).
pub fn tick_at(now: u64) {
    for n in super::all_nets() {
        let mut hard = Vec::new();
        for x in n.states() {
            super::device::state_update_stats(&x);
            match state_timer(&x, now) {
                Verdict::Keep => {}
                Verdict::Soft => {
                    if !x.dying.swap(true, Ordering::Relaxed) {
                        super::netlink::notify_expire(n.net_ns_id, &x, false);
                    }
                }
                Verdict::Hard => {
                    if x.km_state() == KM_ACQ && x.spi() == 0 {
                        x.km.store(KM_EXPIRED, Ordering::Release);
                    }
                    hard.push(x);
                    continue;
                }
            }
            if x.is_valid() {
                super::output::nat_keepalive(&n, &x, now);
            }
        }
        for x in n.states_delete(hard) {
            super::netlink::notify_expire(n.net_ns_id, &x, true);
        }
        super::policy::policy_tick(&n, now);
    }
}
