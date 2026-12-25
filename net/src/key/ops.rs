// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - net/key/af_key.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/key/af_key.c
//   Original authors: Maxim Giryaev, David S. Miller, Alexey Kuznetsov, Kunihiro Ishiguro, Kazunori MIYAZAWA / USAGI Project, Derek Atkins
//   (`pfkey_funcs` and its handlers: `pfkey_getspi`, `pfkey_add`,
//   `pfkey_msg2xfrm_state`, `pfkey_delete`, `pfkey_get`, `pfkey_acquire`,
//   `pfkey_register`, `pfkey_flush`, `pfkey_dump`, `pfkey_promisc`,
//   `pfkey_spdadd`, `pfkey_spddelete`, `pfkey_spdget`, `pfkey_spddump`,
//   `pfkey_spdflush`, `pfkey_migrate` with `ipsecrequests_to_migrate`)
// Modified for NARF. Attribution updated 2026-12-16.
// License texts are in the repository LICENSES directory.

//! One handler per PF_KEY message type (`pfkey_funcs`). Each works on a
//! message whose header and extensions [`super::msg`] already checked,
//! and returns the errno `pfkey_error` reports. Changes go through the
//! xfrm core and are announced to both key managers (netlink and
//! PF_KEY) by [`crate::xfrm::netlink`]'s notifiers.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use super::algs::{self, Kind};
use super::msg::{
    self, mode_to_xfrm, present_and_same_family, proto2satype, proto_to_xfrm, sadb_addr,
    satype2proto, set_hdr, Exts, Hdr,
};
use super::policy;
use super::uapi::*;
use super::{
    broadcast, DumpItem, PfkeySock, BROADCAST_ALL, BROADCAST_ONE, BROADCAST_REGISTERED, EBUSY,
    EEXIST, EINVAL, ENOBUFS, ENOENT, ENOSYS, EOPNOTSUPP, ESRCH,
};
use crate::xfrm::algo::AlgSpec;
use crate::xfrm::netlink;
use crate::xfrm::policy::XfrmPolicy;
use crate::xfrm::selector::{addr_equal, prefix_match};
use crate::xfrm::state::{proto_match, StateConfig, XfrmState, KM_DEAD};
use crate::xfrm::uapi::{
    rd_u16, rd_u32, rd_u64, LifetimeCfg, Mark, Selector, UserKmaddress, UserMigrate,
    UserpolicyInfo, UsersaInfo, XfrmId, AF_INET, AF_INET6, IPPROTO_AH, IPPROTO_COMP, IPPROTO_ESP,
    UDP_ENCAP_ESPINUDP, XFRM_MAX_DEPTH, XFRM_MSG_DELPOLICY, XFRM_MSG_DELSA, XFRM_MSG_NEWPOLICY,
    XFRM_MSG_NEWSA, XFRM_MSG_UPDPOLICY, XFRM_MSG_UPDSA, XFRM_POLICY_ALLOW, XFRM_POLICY_BLOCK,
    XFRM_POLICY_MAX, XFRM_POLICY_TYPE_MAIN, XFRM_STATE_DECAP_DSCP, XFRM_STATE_NOECN,
    XFRM_STATE_NOPMTUDISC,
};

type Handler = fn(&Arc<PfkeySock>, &[u8], &Hdr, &Exts<'_>) -> Result<(), i32>;

/// `pfkey_funcs[hdr->sadb_msg_type]`; `None` is `-EOPNOTSUPP` (the types
/// only the kernel sends: EXPIRE, X_PCHANGE, X_SPDACQUIRE, X_SPDEXPIRE,
/// X_NAT_T_NEW_MAPPING).
fn handler(ty: u8) -> Option<Handler> {
    Some(match ty {
        SADB_GETSPI => getspi,
        SADB_UPDATE | SADB_ADD => add,
        SADB_DELETE => delete,
        SADB_GET => get,
        SADB_ACQUIRE => acquire,
        SADB_REGISTER => register,
        SADB_FLUSH => flush,
        SADB_DUMP => dump,
        SADB_X_PROMISC => promisc,
        SADB_X_SPDUPDATE | SADB_X_SPDADD | SADB_X_SPDSETIDX => spdadd,
        SADB_X_SPDDELETE => spddelete,
        SADB_X_SPDGET | SADB_X_SPDDELETE2 => spdget,
        SADB_X_SPDDUMP => spddump,
        SADB_X_SPDFLUSH => spdflush,
        SADB_X_MIGRATE => migrate,
        _ => return None,
    })
}

pub(super) fn dispatch(
    sk: &Arc<PfkeySock>,
    data: &[u8],
    hdr: &Hdr,
    exts: &Exts<'_>,
) -> Result<(), i32> {
    match handler(hdr.ty) {
        Some(f) => f(sk, data, hdr, exts),
        None => Err(EOPNOTSUPP),
    }
}

fn net(sk: &PfkeySock) -> Arc<crate::xfrm::NetXfrm> {
    crate::xfrm::net(sk.net_ns_id)
}

// ── SAs ───────────────────────────────────────────────────────────────

/// `pfkey_getspi`: give the larval state the ACQUIRE sequence names (or
/// one for the addresses, mode and reqid, made if missing) an SPI from
/// `SADB_EXT_SPIRANGE` (default 0x100..0x0fffffff), and send it back.
fn getspi(sk: &Arc<PfkeySock>, _: &[u8], hdr: &Hdr, exts: &Exts<'_>) -> Result<(), i32> {
    let (src, dst) = (
        exts.get(SADB_EXT_ADDRESS_SRC),
        exts.get(SADB_EXT_ADDRESS_DST),
    );
    if !present_and_same_family(src, dst) {
        return Err(EINVAL);
    }
    let proto = satype2proto(hdr.satype);
    if proto == 0 {
        return Err(EINVAL);
    }
    let (mode, reqid) = match exts.get(SADB_X_EXT_SA2) {
        Some(sa2) => (mode_to_xfrm(sa2[4]).ok_or(EINVAL)?, rd_u32(sa2, 12)),
        None => (0, 0),
    };
    let (s, d) = (sadb_addr(src.ok_or(EINVAL)?), sadb_addr(dst.ok_or(EINVAL)?));
    let family = s.family;
    let n = net(sk);
    let mut x = None;
    if hdr.seq != 0 {
        x = n
            .find_acq_byseq(0, hdr.seq)
            .filter(|x| addr_equal(&x.daddr, &d.addr, family));
    }
    let x = match x {
        Some(x) => x,
        None => n
            .find_acq(
                &Mark::default(),
                mode,
                reqid,
                0,
                proto,
                &d.addr,
                &s.addr,
                true,
                family,
            )
            .ok_or(ENOENT)?,
    };
    let (min, max) = match exts.get(SADB_EXT_SPIRANGE) {
        Some(r) => (rd_u32(r, 4), rd_u32(r, 8)),
        None => (0x100, 0x0fff_ffff),
    };
    verify_spi_info(x.proto, min, max)?;
    n.alloc_spi(&x, min, max)?;
    let mut m = msg::state_msg(&x, true, 3)?;
    set_hdr(
        &mut m,
        hdr.version,
        SADB_GETSPI,
        proto2satype(proto),
        hdr.seq,
        hdr.pid,
    );
    let _ = broadcast(sk.net_ns_id, &m, BROADCAST_ONE, Some(sk));
    Ok(())
}

/// `verify_spi_info`.
fn verify_spi_info(proto: u8, min: u32, max: u32) -> Result<(), i32> {
    match proto {
        IPPROTO_AH | IPPROTO_ESP => {}
        // An IPComp CPI is 16 bits.
        IPPROTO_COMP if max < 0x10000 => {}
        _ => return Err(EINVAL),
    }
    if min > max {
        return Err(EINVAL);
    }
    Ok(())
}

/// `sadb_lifetime` into the hard or soft half of `lft`.
fn lifetime_into(ext: &[u8], lft: &mut LifetimeCfg, hard: bool) {
    let packets = msg::key2x(u64::from(rd_u32(ext, 4)));
    let bytes = msg::key2x(rd_u64(ext, 8));
    let (add, use_) = (rd_u64(ext, 16), rd_u64(ext, 24));
    if hard {
        lft.hard_packet_limit = packets;
        lft.hard_byte_limit = bytes;
        lft.hard_add_expires_seconds = add;
        lft.hard_use_expires_seconds = use_;
    } else {
        lft.soft_packet_limit = packets;
        lft.soft_byte_limit = bytes;
        lft.soft_add_expires_seconds = add;
        lft.soft_use_expires_seconds = use_;
    }
}

/// The key bytes of a `sadb_key` (`parse_exthdrs` checked they are in
/// the extension).
fn key_of(ext: Option<&[u8]>) -> (u32, Zeroizing<Vec<u8>>) {
    match ext {
        Some(k) => {
            let bits = rd_u16(k, 4);
            let n = usize::from(bits).div_ceil(8);
            (
                u32::from(bits),
                Zeroizing::new(k[SADB_KEY_LEN..SADB_KEY_LEN + n].to_vec()),
            )
        }
        None => (0, Zeroizing::new(Vec::new())),
    }
}

/// `pfkey_msg2xfrm_state` + `xfrm_init_state`.
fn msg2state(ns: u64, hdr: &Hdr, exts: &Exts<'_>) -> Result<Arc<XfrmState>, i32> {
    let (src, dst) = (
        exts.get(SADB_EXT_ADDRESS_SRC),
        exts.get(SADB_EXT_ADDRESS_DST),
    );
    let sa = exts.get(SADB_EXT_SA).ok_or(EINVAL)?;
    if !present_and_same_family(src, dst) {
        return Err(EINVAL);
    }
    if hdr.satype == SADB_SATYPE_ESP && !exts.has(SADB_EXT_KEY_ENCRYPT) {
        return Err(EINVAL);
    }
    if hdr.satype == SADB_SATYPE_AH && !exts.has(SADB_EXT_KEY_AUTH) {
        return Err(EINVAL);
    }
    if exts.has(SADB_EXT_LIFETIME_HARD) != exts.has(SADB_EXT_LIFETIME_SOFT) {
        return Err(EINVAL);
    }
    let proto = satype2proto(hdr.satype);
    if proto == 0 {
        return Err(EINVAL);
    }
    // KAME setkey submits SAs as LARVAL: `sadb_sa_state` is ignored.
    let (auth, encrypt, flags) = (sa[10], sa[11], rd_u32(sa, 12));
    if auth > SADB_AALG_MAX
        || (hdr.satype == SADB_X_SATYPE_IPCOMP && encrypt > SADB_X_CALG_MAX)
        || encrypt > SADB_EALG_MAX
    {
        return Err(EINVAL);
    }
    let key_auth = exts.get(SADB_EXT_KEY_AUTH);
    if key_auth.is_some_and(|k| auth != SADB_X_AALG_NULL && rd_u16(k, 4) == 0) {
        return Err(EINVAL);
    }
    let key_enc = exts.get(SADB_EXT_KEY_ENCRYPT);
    if key_enc.is_some_and(|k| encrypt != SADB_EALG_NULL && rd_u16(k, 4) == 0) {
        return Err(EINVAL);
    }
    let (s, d) = (sadb_addr(src.ok_or(EINVAL)?), sadb_addr(dst.ok_or(EINVAL)?));
    let mut info = UsersaInfo {
        id: XfrmId {
            daddr: d.addr,
            spi: u32::from_be_bytes([sa[4], sa[5], sa[6], sa[7]]),
            proto,
        },
        saddr: s.addr,
        family: s.family,
        replay_window: sa[8].min(32),
        seq: hdr.seq,
        lft: LifetimeCfg::default(),
        ..Default::default()
    };
    if flags & SADB_SAFLAGS_NOECN != 0 {
        info.flags |= XFRM_STATE_NOECN;
    }
    if flags & SADB_SAFLAGS_DECAP_DSCP != 0 {
        info.flags |= XFRM_STATE_DECAP_DSCP;
    }
    if flags & SADB_SAFLAGS_NOPMTUDISC != 0 {
        info.flags |= XFRM_STATE_NOPMTUDISC;
    }
    if let Some(l) = exts.get(SADB_EXT_LIFETIME_HARD) {
        lifetime_into(l, &mut info.lft, true);
    }
    if let Some(l) = exts.get(SADB_EXT_LIFETIME_SOFT) {
        lifetime_into(l, &mut info.lft, false);
    }
    // SADB_X_EXT_SEC_CTX: verified by `parse_exthdrs`; NARF has no LSM,
    // so it labels nothing (`security_xfrm_state_alloc` is a no-op).
    let mut cfg = StateConfig::default();
    if auth != 0 {
        let a = algs::by_id(Kind::Auth, auth)
            .filter(|a| a.supported)
            .ok_or(ENOSYS)?;
        let (bits, key) = key_of(key_auth);
        cfg.auth = Some(AlgSpec {
            name: String::from(a.name),
            key,
            key_bits: bits,
            icv_bits: a.icv_truncbits,
        });
    }
    if encrypt != 0 {
        if hdr.satype == SADB_X_SATYPE_IPCOMP {
            let c = algs::by_id(Kind::Comp, encrypt)
                .filter(|c| c.supported)
                .ok_or(ENOSYS)?;
            cfg.comp = Some(AlgSpec {
                name: String::from(c.name),
                key: Zeroizing::new(Vec::new()),
                key_bits: 0,
                icv_bits: 0,
            });
        } else {
            let e = algs::by_id(Kind::Crypt, encrypt)
                .filter(|e| e.supported)
                .ok_or(ENOSYS)?;
            let (bits, key) = key_of(key_enc);
            cfg.crypt = Some(AlgSpec {
                name: String::from(e.name),
                key,
                key_bits: bits,
                icv_bits: 0,
            });
        }
    }
    if let Some(sa2) = exts.get(SADB_X_EXT_SA2) {
        info.mode = mode_to_xfrm(sa2[4]).ok_or(EINVAL)?;
        info.reqid = rd_u32(sa2, 12);
    }
    if let Some(p) = exts.get(SADB_EXT_ADDRESS_PROXY) {
        let p = sadb_addr(p);
        info.sel.family = p.family;
        info.sel.saddr = p.addr;
        info.sel.prefixlen_s = p.prefixlen;
    }
    if info.sel.family == 0 {
        info.sel.family = info.family;
    }
    if let Some(t) = exts.get(SADB_X_EXT_NAT_T_TYPE) {
        let mut e = crate::xfrm::uapi::EncapTmpl {
            encap_type: u16::from(t[4]),
            ..Default::default()
        };
        if let Some(p) = exts.get(SADB_X_EXT_NAT_T_SPORT) {
            e.sport = u16::from_be_bytes([p[4], p[5]]);
        }
        if let Some(p) = exts.get(SADB_X_EXT_NAT_T_DPORT) {
            e.dport = u16::from_be_bytes([p[4], p[5]]);
        }
        cfg.encap = Some(e);
    }
    // `xfrm_init_state`'s checks the core leaves to the type: ESP needs a
    // cipher (`esp_init_authenc`; PF_KEY cannot name an AEAD), IPComp a
    // compressor, and only ESP runs over UDP.
    match proto {
        IPPROTO_ESP if cfg.crypt.is_none() => return Err(EINVAL),
        IPPROTO_COMP if cfg.comp.is_none() => return Err(EINVAL),
        IPPROTO_ESP => {
            if cfg
                .encap
                .is_some_and(|e| e.encap_type != UDP_ENCAP_ESPINUDP)
            {
                return Err(EINVAL);
            }
        }
        _ if cfg.encap.is_some() => return Err(EINVAL),
        _ => {}
    }
    cfg.info = info;
    XfrmState::build(ns, cfg)
}

/// `pfkey_msg2xfrm_state` and `pfkey_spdadd` say -ENOBUFS when there is no
/// memory for the state or the policy.
fn no_room(e: i32) -> i32 {
    if e == crate::xfrm::state::ENOMEM {
        ENOBUFS
    } else {
        e
    }
}

/// `pfkey_add`: SADB_ADD (`xfrm_state_add`) and SADB_UPDATE
/// (`xfrm_state_update`, which completes a larval state).
fn add(sk: &Arc<PfkeySock>, _: &[u8], hdr: &Hdr, exts: &Exts<'_>) -> Result<(), i32> {
    let n = net(sk);
    let x = msg2state(sk.net_ns_id, hdr, exts)?;
    let event = if hdr.ty == SADB_ADD {
        n.state_add(&x).map_err(no_room)?;
        XFRM_MSG_NEWSA
    } else {
        n.state_update(&x)?;
        XFRM_MSG_UPDSA
    };
    netlink::notify_sa(sk.net_ns_id, &x, event, hdr.pid, hdr.seq);
    Ok(())
}

/// `pfkey_xfrm_state_lookup`: by the SA's SPI, the destination and the
/// SA type.
fn state_lookup(sk: &PfkeySock, hdr: &Hdr, exts: &Exts<'_>) -> Option<Arc<XfrmState>> {
    let sa = exts.get(SADB_EXT_SA)?;
    let proto = satype2proto(hdr.satype);
    if proto == 0 {
        return None;
    }
    let d = sadb_addr(exts.get(SADB_EXT_ADDRESS_DST)?);
    if d.family != AF_INET && d.family != AF_INET6 {
        return None;
    }
    let spi = u32::from_be_bytes([sa[4], sa[5], sa[6], sa[7]]);
    net(sk).state_lookup(&d.addr, spi, proto, d.family, 0)
}

fn sa_and_addrs(exts: &Exts<'_>) -> Result<(), i32> {
    if !exts.has(SADB_EXT_SA)
        || !present_and_same_family(
            exts.get(SADB_EXT_ADDRESS_SRC),
            exts.get(SADB_EXT_ADDRESS_DST),
        )
    {
        return Err(EINVAL);
    }
    Ok(())
}

/// `pfkey_delete`.
fn delete(sk: &Arc<PfkeySock>, _: &[u8], hdr: &Hdr, exts: &Exts<'_>) -> Result<(), i32> {
    sa_and_addrs(exts)?;
    let x = state_lookup(sk, hdr, exts).ok_or(ESRCH)?;
    if !net(sk).state_delete(&x) {
        return Err(ESRCH);
    }
    netlink::notify_sa(sk.net_ns_id, &x, XFRM_MSG_DELSA, hdr.pid, hdr.seq);
    Ok(())
}

/// `pfkey_get`: the SA, keys included, back to the sender.
fn get(sk: &Arc<PfkeySock>, _: &[u8], hdr: &Hdr, exts: &Exts<'_>) -> Result<(), i32> {
    sa_and_addrs(exts)?;
    let x = state_lookup(sk, hdr, exts).ok_or(ESRCH)?;
    let mut m = msg::state_msg(&x, true, 3)?;
    set_hdr(
        &mut m,
        hdr.version,
        SADB_GET,
        proto2satype(x.proto),
        hdr.seq,
        hdr.pid,
    );
    let _ = broadcast(sk.net_ns_id, &m, BROADCAST_ONE, Some(sk));
    zeroize::Zeroize::zeroize(&mut m);
    Ok(())
}

/// `pfkey_acquire`: a key manager reports (with `sadb_msg_errno`) that it
/// could not negotiate the SA an ACQUIRE asked for; the larval state
/// becomes an error state until it times out.
fn acquire(sk: &Arc<PfkeySock>, _: &[u8], hdr: &Hdr, _: &Exts<'_>) -> Result<(), i32> {
    if usize::from(hdr.len) != SADB_MSG_LEN / 8 {
        return Err(EOPNOTSUPP);
    }
    if hdr.seq == 0 || hdr.errno == 0 {
        return Ok(());
    }
    if let Some(x) = net(sk).find_acq_byseq(0, hdr.seq) {
        x.acquire_failed();
    }
    Ok(())
}

/// `pfkey_register`: note the SA type (`-EEXIST` when already noted) and
/// answer, to every registered socket, with the algorithms supported.
fn register(sk: &Arc<PfkeySock>, _: &[u8], hdr: &Hdr, _: &Exts<'_>) -> Result<(), i32> {
    if hdr.satype > SADB_SATYPE_MAX {
        return Err(EINVAL);
    }
    if hdr.satype != SADB_SATYPE_UNSPEC {
        let bit = 1u32 << hdr.satype;
        let mut g = sk.inner.lock();
        if g.registered & bit != 0 {
            return Err(EEXIST);
        }
        g.registered |= bit;
    }
    algs::probe();
    let m = msg::supported_msg(hdr);
    let _ = broadcast(sk.net_ns_id, &m, BROADCAST_REGISTERED, Some(sk));
    Ok(())
}

/// `unicast_flush_resp`: the request's header back to the sender.
fn flush_resp(sk: &Arc<PfkeySock>, hdr: &Hdr) -> Result<(), i32> {
    let h = Hdr {
        errno: 0,
        len: (SADB_MSG_LEN / 8) as u16,
        ..*hdr
    };
    broadcast(sk.net_ns_id, &h.to_bytes(), BROADCAST_ONE, Some(sk))
}

/// `pfkey_flush`: every SA of the type (`SADB_SATYPE_UNSPEC`: all).
fn flush(sk: &Arc<PfkeySock>, _: &[u8], hdr: &Hdr, _: &Exts<'_>) -> Result<(), i32> {
    let proto = satype2proto(hdr.satype);
    if proto == 0 {
        return Err(EINVAL);
    }
    let flushed = net(sk).state_flush(proto);
    let resp = flush_resp(sk, hdr);
    if flushed == 0 {
        // An empty table goes quietly: no notification.
        return resp;
    }
    resp?;
    netlink::notify_flush_sa(sk.net_ns_id, proto, hdr.seq, hdr.pid);
    Ok(())
}

/// `pfkey_dump`: every SA of the type (an `SADB_X_EXT_FILTER` narrows it
/// by family and address prefixes), newest first, as `SADB_DUMP`
/// messages numbered from 1; the last one carries sequence 0.
fn dump(sk: &Arc<PfkeySock>, _: &[u8], hdr: &Hdr, exts: &Exts<'_>) -> Result<(), i32> {
    if sk.dump_active() {
        return Err(EBUSY);
    }
    let proto = satype2proto(hdr.satype);
    if proto == 0 {
        return Err(EINVAL);
    }
    let filter = match exts.get(SADB_X_EXT_FILTER) {
        Some(f) => {
            let (splen, dplen) = (f[38], f[39]);
            if splen > 128 || dplen > 128 {
                return Err(EINVAL);
            }
            let mut saddr = [0u8; 16];
            let mut daddr = [0u8; 16];
            saddr.copy_from_slice(&f[4..20]);
            daddr.copy_from_slice(&f[20..36]);
            Some((saddr, daddr, rd_u16(f, 36), splen, dplen))
        }
        None => None,
    };
    let items: VecDeque<DumpItem> = net(sk)
        .states()
        .into_iter()
        .rev()
        .filter(|x| x.km_state() != KM_DEAD && proto_match(x.proto, proto))
        .filter(|x| {
            let Some((saddr, daddr, family, splen, dplen)) = &filter else {
                return true;
            };
            if (*family == AF_INET || *family == AF_INET6) && x.family != *family {
                return false;
            }
            // `addr_match` over the whole 128-bit address.
            prefix_match(&x.saddr, saddr, *splen, AF_INET6)
                && prefix_match(&x.daddr, daddr, *dplen, AF_INET6)
        })
        .map(DumpItem::Sa)
        .collect();
    sk.start_dump(items, hdr.version, hdr.pid)
}

/// `pfkey_promisc`: a header-only request switches promiscuous mode
/// (`satype` 0 or 1); the request goes out to every socket.
fn promisc(sk: &Arc<PfkeySock>, data: &[u8], hdr: &Hdr, _: &Exts<'_>) -> Result<(), i32> {
    let mut out = data.to_vec();
    if usize::from(hdr.len) == SADB_MSG_LEN / 8 {
        if hdr.satype > 1 {
            return Err(EINVAL);
        }
        sk.set_promisc(hdr.satype == 1);
        out[2] = 0;
    }
    let _ = broadcast(sk.net_ns_id, &out, BROADCAST_ALL, None);
    zeroize::Zeroize::zeroize(&mut out);
    Ok(())
}

// ── policies ──────────────────────────────────────────────────────────

/// The selector `SADB_X_SPDADD` and `SADB_X_SPDDELETE` build from the
/// source and destination address extensions: prefixes, the upper-layer
/// protocol (the destination's wins) and exact ports.
fn policy_sel(src: &[u8], dst: &[u8]) -> Selector {
    let (s, d) = (sadb_addr(src), sadb_addr(dst));
    Selector {
        family: s.family,
        saddr: s.addr,
        prefixlen_s: s.prefixlen,
        sport: s.port,
        sport_mask: if s.port != 0 { 0xffff } else { 0 },
        daddr: d.addr,
        prefixlen_d: d.prefixlen,
        dport: d.port,
        dport_mask: if d.port != 0 { 0xffff } else { 0 },
        proto: proto_to_xfrm(d.proto),
        ..Default::default()
    }
}

/// `pfkey_spdadd`: SADB_X_SPDADD and SADB_X_SPDSETIDX insert a policy
/// (`-EEXIST` for one with the same selector), SADB_X_SPDUPDATE replaces
/// it.
fn spdadd(sk: &Arc<PfkeySock>, _: &[u8], hdr: &Hdr, exts: &Exts<'_>) -> Result<(), i32> {
    let (src, dst) = (
        exts.get(SADB_EXT_ADDRESS_SRC),
        exts.get(SADB_EXT_ADDRESS_DST),
    );
    let pol_ext = exts.get(SADB_X_EXT_POLICY);
    let (Some(src), Some(dst), Some(pext)) = (src, dst, pol_ext) else {
        return Err(EINVAL);
    };
    if !present_and_same_family(Some(src), Some(dst)) {
        return Err(EINVAL);
    }
    let ptype = rd_u16(pext, 4);
    let pdir = pext[6];
    if ptype > IPSEC_POLICY_IPSEC {
        return Err(EINVAL);
    }
    if pdir == 0 || pdir >= IPSEC_DIR_MAX {
        return Err(EINVAL);
    }
    let dir = pdir - 1;
    let sel = policy_sel(src, dst);
    let mut lft = LifetimeCfg::default();
    if let Some(l) = exts.get(SADB_EXT_LIFETIME_HARD) {
        lifetime_into(l, &mut lft, true);
    }
    if let Some(l) = exts.get(SADB_EXT_LIFETIME_SOFT) {
        lifetime_into(l, &mut lft, false);
    }
    let info = UserpolicyInfo {
        sel,
        lft,
        priority: rd_u32(pext, 12),
        dir,
        action: if ptype == IPSEC_POLICY_DISCARD {
            XFRM_POLICY_BLOCK
        } else {
            XFRM_POLICY_ALLOW
        },
        ..Default::default()
    };
    let tmpls = if ptype == IPSEC_POLICY_IPSEC {
        super::policy::parse_ipsecrequests(sk.net_ns_id, pext, sel.family, pdir)?
    } else {
        Vec::new()
    };
    let mut pol = XfrmPolicy::new(&info, &[], XFRM_POLICY_TYPE_MAIN, Mark::default(), 0);
    Arc::get_mut(&mut pol).ok_or(ENOBUFS)?.tmpls = tmpls;
    let excl = hdr.ty != SADB_X_SPDUPDATE;
    net(sk).policy_insert(dir, &pol, excl).map_err(no_room)?;
    let event = if excl {
        XFRM_MSG_NEWPOLICY
    } else {
        XFRM_MSG_UPDPOLICY
    };
    netlink::notify_policy(sk.net_ns_id, &pol, dir, event, false, hdr.pid, hdr.seq);
    Ok(())
}

/// `pfkey_spddelete`: the main policy of the direction with exactly the
/// selector the addresses give.
fn spddelete(sk: &Arc<PfkeySock>, _: &[u8], hdr: &Hdr, exts: &Exts<'_>) -> Result<(), i32> {
    let (src, dst) = (
        exts.get(SADB_EXT_ADDRESS_SRC),
        exts.get(SADB_EXT_ADDRESS_DST),
    );
    let (Some(src), Some(dst), Some(pext)) = (src, dst, exts.get(SADB_X_EXT_POLICY)) else {
        return Err(EINVAL);
    };
    if !present_and_same_family(Some(src), Some(dst)) {
        return Err(EINVAL);
    }
    let pdir = pext[6];
    if pdir == 0 || pdir >= IPSEC_DIR_MAX {
        return Err(EINVAL);
    }
    let sel = policy_sel(src, dst);
    let pol = net(sk)
        .policy_bysel(
            &Mark::default(),
            0,
            XFRM_POLICY_TYPE_MAIN,
            pdir - 1,
            &sel,
            true,
        )
        .map_err(|_| ENOENT)?;
    netlink::notify_policy(
        sk.net_ns_id,
        &pol,
        pdir - 1,
        XFRM_MSG_DELPOLICY,
        false,
        hdr.pid,
        hdr.seq,
    );
    Ok(())
}

/// `pfkey_spdget`: SADB_X_SPDGET returns, SADB_X_SPDDELETE2 deletes, the
/// main policy with the `sadb_x_policy_id` index.
fn spdget(sk: &Arc<PfkeySock>, _: &[u8], hdr: &Hdr, exts: &Exts<'_>) -> Result<(), i32> {
    let pext = exts.get(SADB_X_EXT_POLICY).ok_or(EINVAL)?;
    let id = rd_u32(pext, 8);
    let dir = (id & 7) as u8;
    if dir >= XFRM_POLICY_MAX {
        return Err(EINVAL);
    }
    let delete = hdr.ty == SADB_X_SPDDELETE2;
    let pol = net(sk)
        .policy_byid(&Mark::default(), 0, XFRM_POLICY_TYPE_MAIN, dir, id, delete)
        .map_err(|_| ENOENT)?;
    if delete {
        netlink::notify_policy(
            sk.net_ns_id,
            &pol,
            dir,
            XFRM_MSG_DELPOLICY,
            true,
            hdr.pid,
            hdr.seq,
        );
        return Ok(());
    }
    let mut m = msg::policy_msg(&pol, dir, msg::refs(&pol))?;
    set_hdr(&mut m, hdr.version, hdr.ty, 0, hdr.seq, hdr.pid);
    let _ = broadcast(sk.net_ns_id, &m, BROADCAST_ONE, Some(sk));
    Ok(())
}

/// `pfkey_spddump`: every main policy, newest first, then the socket
/// policies (directions 4 and 5, `XFRM_POLICY_MAX + dir + 1`).
fn spddump(sk: &Arc<PfkeySock>, _: &[u8], hdr: &Hdr, _: &Exts<'_>) -> Result<(), i32> {
    if sk.dump_active() {
        return Err(EBUSY);
    }
    let n = net(sk);
    let mut all = n.policies();
    all.retain(|(_, p)| p.ptype == XFRM_POLICY_TYPE_MAIN);
    all.sort_by_key(|(_, p)| core::cmp::Reverse(p.insert_pos()));
    let mut items: VecDeque<DumpItem> = all.into_iter().map(|(d, p)| DumpItem::Sp(d, p)).collect();
    for (d, p) in crate::xfrm::sock::socket_policies(sk.net_ns_id) {
        items.push_back(DumpItem::Sp(XFRM_POLICY_MAX + d, p));
    }
    sk.start_dump(items, hdr.version, hdr.pid)
}

/// `pfkey_spdflush`: every main policy.
fn spdflush(sk: &Arc<PfkeySock>, _: &[u8], hdr: &Hdr, _: &Exts<'_>) -> Result<(), i32> {
    let flushed = net(sk).policy_flush(XFRM_POLICY_TYPE_MAIN);
    let resp = flush_resp(sk, hdr);
    if flushed == 0 || resp.is_err() {
        // An empty table stays silent; so does a flush whose answer did
        // not fit (as on Linux, which then reports success).
        return Ok(());
    }
    netlink::notify_flush_policy(sk.net_ns_id, XFRM_POLICY_TYPE_MAIN, hdr.seq, hdr.pid);
    Ok(())
}

// ── MIGRATE ────────────────────────────────────────────────────────────

/// `ipsecrequests_to_migrate`: one pair of requests at the head of `rq`,
/// the old endpoints then the new, with the same protocol, mode and
/// reqid. Returns the move and the bytes the pair took.
fn ipsecrequests_to_migrate(rq: &[u8]) -> Result<(UserMigrate, usize), i32> {
    if rq.len() < SADB_X_IPSECREQUEST_LEN {
        return Err(EINVAL);
    }
    let l1 = usize::from(rd_u16(rq, 0));
    if rq.len() < l1 || l1 < SADB_X_IPSECREQUEST_LEN {
        return Err(EINVAL);
    }
    let (old_saddr, old_daddr, old_family) =
        policy::parse_sockaddr_pair(&rq[SADB_X_IPSECREQUEST_LEN..l1])?;
    let rq2 = &rq[l1..];
    if rq2.len() <= SADB_X_IPSECREQUEST_LEN {
        return Err(EINVAL);
    }
    let l2 = usize::from(rd_u16(rq2, 0));
    if rq2.len() < l2 || l2 < SADB_X_IPSECREQUEST_LEN {
        return Err(EINVAL);
    }
    let (new_saddr, new_daddr, new_family) =
        policy::parse_sockaddr_pair(&rq2[SADB_X_IPSECREQUEST_LEN..l2])?;
    let proto = rd_u16(rq, 2);
    let reqid = rd_u32(rq, 8);
    if proto != rd_u16(rq2, 2) || rq[4] != rq2[4] || reqid != rd_u32(rq2, 8) {
        return Err(EINVAL);
    }
    let mode = mode_to_xfrm(rq[4]).ok_or(EINVAL)?;
    let m = UserMigrate {
        old_daddr,
        old_saddr,
        new_daddr,
        new_saddr,
        // `sadb_x_ipsecrequest_proto` is 16 bits; `xfrm_migrate`'s 8.
        proto: proto as u8,
        mode,
        reqid,
        old_family,
        new_family,
    };
    Ok((m, l1 + l2))
}

/// `pfkey_migrate` (`CONFIG_NET_KEY_MIGRATE`): move the SAs, and the
/// templates of the main-type policy the selector and direction name,
/// from each request pair's old endpoints to its new ones
/// (`xfrm_migrate`). Nothing is sent back on success: `km_migrate`
/// announces the move as SADB_X_MIGRATE to every socket.
fn migrate(sk: &Arc<PfkeySock>, _: &[u8], _: &Hdr, exts: &Exts<'_>) -> Result<(), i32> {
    let (src, dst) = (
        exts.get(SADB_EXT_ADDRESS_SRC),
        exts.get(SADB_EXT_ADDRESS_DST),
    );
    let (Some(src), Some(dst), Some(pext)) = (src, dst, exts.get(SADB_X_EXT_POLICY)) else {
        return Err(EINVAL);
    };
    if !present_and_same_family(Some(src), Some(dst)) {
        return Err(EINVAL);
    }
    if pext[6] >= IPSEC_DIR_MAX {
        return Err(EINVAL);
    }
    let k = match exts.get(SADB_X_EXT_KMADDRESS) {
        Some(kma) => {
            let (local, remote, family) =
                policy::parse_sockaddr_pair(&kma[SADB_X_KMADDRESS_LEN..])?;
            Some(UserKmaddress {
                local,
                remote,
                reserved: rd_u32(kma, 4),
                family,
            })
        }
        None => None,
    };
    // Direction 0 wraps past XFRM_POLICY_MAX, which `xfrm_migrate`
    // refuses after checking the moves, as Linux does.
    let dir = pext[6].wrapping_sub(1);
    let sel = policy_sel(src, dst);
    let mut rq = &pext[SADB_X_POLICY_LEN..];
    let mut m = Vec::new();
    while !rq.is_empty() && m.len() < XFRM_MAX_DEPTH {
        let (mp, used) = ipsecrequests_to_migrate(rq)?;
        m.push(mp);
        rq = &rq[used..];
    }
    if m.is_empty() || !rq.is_empty() {
        return Err(EINVAL);
    }
    crate::xfrm::migrate::migrate(
        &net(sk),
        &sel,
        dir,
        XFRM_POLICY_TYPE_MAIN,
        &m,
        k.as_ref(),
        None,
        0,
        None,
    )
}
