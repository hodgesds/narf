// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2015 secunet Security Networks AG
// Linux sources for portions of this file:
// - net/xfrm/xfrm_policy.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_policy.c
//   Original authors: Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro, YOSHIFUJI Hideaki, Derek Atkins
// - net/xfrm/xfrm_state.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_state.c
//   Original authors: Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro, YOSHIFUJI Hideaki, Derek Atkins
// - net/xfrm/xfrm_user.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_user.c
//   Original authors: David S. Miller; changes by Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro
// Copyright (C) 2002 David S. Miller (davem@redhat.com)
// - net/xfrm/xfrm_device.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_device.c
//   Original authors: Steffen Klassert <steffen.klassert@secunet.com>
// Modified for NARF. Attribution updated 2026-12-17.
// License texts are in the repository LICENSES directory.

//! `CONFIG_XFRM_MIGRATE`: moving SAs, and the policy templates that lead
//! to them, to new endpoints without new keys (RFC 4555 MOBIKE, Mobile
//! IPv6).
//!
//! [`migrate`] is `xfrm_migrate` (`XFRM_MSG_MIGRATE`): find the policy by
//! selector, direction, type and `if_id`; copy each SA the request names
//! onto its new addresses with its keys, replay state and lifetimes; point
//! the policy's tunnel templates at the new addresses; delete the old SAs
//! and tell `XFRMNLGRP_MIGRATE`. [`migrate_state`] is
//! `XFRM_MSG_MIGRATE_STATE`, which moves one SA named by its triple.
//!
//! Linux installs the new SAs before it rewrites the policy and deletes
//! them again when no template matched; NARF checks the templates first,
//! so a refused MIGRATE never shows the new SAs. The replay state is
//! copied just before the old SA goes, which narrows the window in which
//! the old SA can still send.

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::device::UserOffload;
use super::policy::{XfrmPolicy, XfrmTmpl};
use super::selector::{addr_any, addr_equal, Flow};
use super::state::{StateConfig, XfrmState, EEXIST, EINVAL, ENOENT, ESRCH};
use super::uapi::*;
use super::NetXfrm;

/// `ENODATA`: no template or SA could be moved.
pub const ENODATA: i32 = 61;
const EAFNOSUPPORT: i32 = 97;

/// What a moved SA takes from the request (`struct xfrm_migrate`).
pub(crate) struct CloneArgs {
    pub daddr: XAddr,
    pub saddr: XAddr,
    pub family: u16,
    pub reqid: u32,
    pub sel: Selector,
    pub mark: Mark,
    pub smark: Mark,
    pub encap: Option<EncapTmpl>,
    /// Taken only with `encap`, as Linux does.
    pub mapping_maxage: u32,
    pub nat_keepalive_interval: u32,
    /// `m->xuo`: offload the new SA (`XFRMA_OFFLOAD_DEV`, or the old
    /// SA's binding a `XFRM_MSG_MIGRATE_STATE` inherits).
    pub xuo: Option<UserOffload>,
}

/// `xfrm_state_clone_and_setup` + `xfrm_init_state`: `x` on new
/// addresses, with its algorithms and keys, mode, flags, lifetimes,
/// care-of address, `if_id`, direction and thresholds. The new SA is
/// not in the SAD yet; [`sync`] copies the counters.
pub(crate) fn clone_state(
    n: &NetXfrm,
    x: &XfrmState,
    a: &CloneArgs,
) -> Result<Arc<XfrmState>, i32> {
    let (coaddr, replay_maxdiff, replay_maxage) = {
        let d = x.dynm.lock();
        (d.coaddr, d.replay_maxdiff, d.replay_maxage)
    };
    let mut info = x.usersa_info();
    info.sel = a.sel;
    info.id.daddr = a.daddr;
    info.saddr = a.saddr;
    info.family = a.family;
    info.reqid = a.reqid;
    let with_encap = |v: u32| if a.encap.is_some() { v } else { 0 };
    let cfg = StateConfig {
        info,
        aead: x.aead.clone(),
        auth: x.auth.clone(),
        crypt: x.crypt.clone(),
        comp: x.comp.clone(),
        encap: a.encap,
        coaddr,
        tfcpad: x.tfcpad,
        mark: a.mark,
        smark: a.smark,
        if_id: x.if_id(),
        extra_flags: x.extra_flags,
        replay_esn: None,
        replay_val: None,
        ltime_val: None,
        replay_thresh: Some(replay_maxdiff),
        etimer_thresh: Some(replay_maxage),
        dir: x.dir(),
        nat_keepalive_interval: with_encap(a.nat_keepalive_interval),
        mapping_maxage: with_encap(a.mapping_maxage),
        pcpu_num: (x.pcpu_num != u32::MAX).then_some(x.pcpu_num),
        x6spi: None,
    };
    let xc = XfrmState::build(x.net_ns_id, cfg)?;
    xc.set_km_state(x.km_state());
    // "configure the hardware if offload is requested".
    if let Some(xuo) = &a.xuo {
        if let Err(e) = super::device::state_add(n, &xc, xuo) {
            xc.kill();
            return Err(e);
        }
    }
    Ok(xc)
}

/// `xfrm_migrate_sync`: the lifetime counters and the replay state
/// (sequence numbers and window), so the new SA neither reuses a
/// sequence number nor accepts a replay.
pub(crate) fn sync(xc: &XfrmState, x: &XfrmState) {
    let (curlft, replay, lastused) = {
        let d = x.dynm.lock();
        (d.curlft, d.replay.clone(), d.lastused)
    };
    let mut d = xc.dynm.lock();
    d.curlft = curlft;
    d.replay = replay;
    d.lastused = lastused;
}

/// `xfrm_state_migrate_install`: an SA keeping its destination goes in
/// ahead of the original without the duplicate check; one that moves is
/// added as a new SA (`-EEXIST` if the new triple is taken).
fn install(
    n: &NetXfrm,
    x: &XfrmState,
    xc: &Arc<XfrmState>,
    old_family: u16,
    new_family: u16,
    new_daddr: &XAddr,
) -> Result<(), i32> {
    if new_family == old_family && addr_equal(&x.daddr, new_daddr, new_family) {
        n.state_insert(xc);
        Ok(())
    } else {
        n.state_add_beside(xc, true).map_err(|_| {
            xc.kill();
            super::device::state_release(xc);
            EEXIST
        })
    }
}

/// `xfrm_migrate_check`.
fn check(m: &[UserMigrate]) -> Result<(), i32> {
    if m.is_empty() || m.len() > XFRM_MAX_DEPTH {
        return Err(EINVAL);
    }
    for (i, a) in m.iter().enumerate() {
        if addr_any(&a.new_daddr, a.new_family) || addr_any(&a.new_saddr, a.new_family) {
            return Err(EINVAL);
        }
        let dup = m[i + 1..].iter().any(|b| {
            a.old_daddr == b.old_daddr
                && a.old_saddr == b.old_saddr
                && a.proto == b.proto
                && a.mode == b.mode
                && a.reqid == b.reqid
                && a.old_family == b.old_family
        });
        if dup {
            return Err(EINVAL);
        }
    }
    Ok(())
}

/// `xfrm_migrate_policy_find`: the policy for a flow built from the
/// selector (ports and interface only with a protocol).
fn policy_find(
    n: &NetXfrm,
    sel: &Selector,
    dir: u8,
    ptype: u8,
    if_id: u32,
) -> Result<Arc<XfrmPolicy>, i32> {
    if sel.family != AF_INET && sel.family != AF_INET6 {
        return Err(EAFNOSUPPORT);
    }
    let mut fl = Flow {
        family: sel.family,
        daddr: sel.daddr,
        saddr: sel.saddr,
        proto: sel.proto,
        ..Flow::default()
    };
    if sel.proto != 0 {
        fl.oif = sel.ifindex;
        fl.sport = sel.sport;
        fl.dport = sel.dport;
    }
    n.policy_lookup_bytype(ptype, dir, &fl, sel.family, if_id)
        .ok_or(ENOENT)
}

/// `xfrm_migrate_state_find`: the newest SA with the entry's mode,
/// protocol, old addresses and (when given) reqid, and the request's
/// `if_id` when that is set.
fn state_find(n: &NetXfrm, m: &UserMigrate, if_id: u32) -> Option<Arc<XfrmState>> {
    n.states().into_iter().rev().find(|x| {
        x.mode == m.mode
            && x.proto == m.proto
            && (m.reqid == 0 || x.reqid == m.reqid)
            && (if_id == 0 || x.if_id() == if_id)
            && x.family == m.old_family
            && addr_equal(&x.daddr, &m.old_daddr, m.old_family)
            && addr_equal(&x.saddr, &m.old_saddr, m.old_family)
    })
}

/// `migrate_tmpl_match`: tunnel-like templates match on their
/// endpoints, transport templates (which hold no addresses) on mode and
/// protocol alone.
fn tmpl_match(m: &UserMigrate, t: &XfrmTmpl) -> bool {
    if t.mode != m.mode || t.id.proto != m.proto || (m.reqid != 0 && t.reqid != m.reqid) {
        return false;
    }
    match t.mode {
        XFRM_MODE_TUNNEL | XFRM_MODE_BEET | XFRM_MODE_IPTFS => {
            addr_equal(&t.id.daddr, &m.old_daddr, m.old_family)
                && addr_equal(&t.saddr, &m.old_saddr, m.old_family)
        }
        XFRM_MODE_TRANSPORT => true,
        _ => false,
    }
}

/// `xfrm_policy_migrate`'s template rewrite: the new template list, or
/// `None` (`-ENODATA`) when no template matched an entry.
fn migrate_tmpls(pol: &XfrmPolicy, m: &[UserMigrate]) -> Option<Vec<XfrmTmpl>> {
    let mut tmpls = pol.tmpls.clone();
    let mut matched = 0;
    for t in tmpls.iter_mut() {
        for mp in m {
            if !tmpl_match(mp, t) {
                continue;
            }
            matched += 1;
            if !matches!(t.mode, XFRM_MODE_TUNNEL | XFRM_MODE_BEET | XFRM_MODE_IPTFS) {
                continue;
            }
            t.id.daddr = mp.new_daddr;
            t.saddr = mp.new_saddr;
            t.encap_family = mp.new_family;
        }
    }
    (matched > 0).then_some(tmpls)
}

/// `xfrm_migrate`: move the SAs `m` names and the templates of the
/// policy (`sel`, `dir`, `ptype`, `if_id`) that lead to them; `encap`
/// (`XFRMA_ENCAP`) becomes every moved SA's encapsulation, none if
/// absent. Announces the move to `XFRMNLGRP_MIGRATE` with the key
/// managers' addresses `k`.
#[allow(clippy::too_many_arguments)]
pub fn migrate(
    n: &NetXfrm,
    sel: &Selector,
    dir: u8,
    ptype: u8,
    m: &[UserMigrate],
    k: Option<&UserKmaddress>,
    encap: Option<EncapTmpl>,
    if_id: u32,
    xuo: Option<UserOffload>,
) -> Result<(), i32> {
    check(m)?;
    if dir >= XFRM_POLICY_MAX {
        return Err(EINVAL);
    }
    let pol = policy_find(n, sel, dir, ptype, if_id)?;
    // Copy the SAs each entry names (an entry with none is skipped).
    let mut moves: Vec<(Arc<XfrmState>, Arc<XfrmState>, &UserMigrate)> = Vec::new();
    for mp in m {
        let Some(x) = state_find(n, mp, if_id) else {
            continue;
        };
        let (sel, smark) = {
            let d = x.dynm.lock();
            (d.sel, d.smark)
        };
        let args = CloneArgs {
            daddr: mp.new_daddr,
            saddr: mp.new_saddr,
            family: mp.new_family,
            reqid: x.reqid,
            sel,
            mark: x.mark,
            smark,
            encap,
            mapping_maxage: x.mapping_maxage,
            nat_keepalive_interval: x.nat_keepalive_interval,
            xuo,
        };
        let xc = match clone_state(n, &x, &args) {
            Ok(xc) => xc,
            Err(_) => {
                release_unused(&moves);
                return Err(ENODATA);
            }
        };
        moves.push((x, xc, mp));
    }
    let Some(tmpls) = migrate_tmpls(&pol, m) else {
        release_unused(&moves);
        return Err(ENODATA);
    };
    let mut installed: Vec<&Arc<XfrmState>> = Vec::new();
    for (i, (x, xc, mp)) in moves.iter().enumerate() {
        sync(xc, x);
        if install(n, x, xc, mp.old_family, mp.new_family, &mp.new_daddr).is_err() {
            for y in installed {
                n.state_delete(y);
            }
            release_unused(&moves[i + 1..]);
            return Err(ENODATA);
        }
        installed.push(xc);
    }
    if let Err(e) = n.policy_replace(dir, &pol, &pol.with_tmpls(tmpls)) {
        for y in installed {
            n.state_delete(y);
        }
        return Err(e);
    }
    for (x, _, _) in &moves {
        n.state_delete(x);
    }
    super::netlink::send_migrate(n.net_ns_id, sel, dir, ptype, m, k, encap.as_ref());
    Ok(())
}

/// The copies [`migrate`] made but never installed leave their devices.
fn release_unused(moves: &[(Arc<XfrmState>, Arc<XfrmState>, &UserMigrate)]) {
    for (_, xc, _) in moves {
        xc.kill();
        super::device::state_release(xc);
    }
}

/// One `XFRM_MSG_MIGRATE_STATE` request: the header and its optional
/// attributes.
pub(crate) struct StateMove {
    pub um: UserMigrateState,
    /// `XFRMA_ENCAP` as sent: type 0 removes the encapsulation.
    pub encap: Option<EncapTmpl>,
    pub mtimer_thresh: Option<u32>,
    pub nat_keepalive_interval: Option<u32>,
    /// `XFRMA_MARK` as sent.
    pub new_mark: Option<Mark>,
    /// `XFRMA_SET_MARK` / `XFRMA_SET_MARK_MASK`.
    pub smark: Option<Mark>,
    /// `XFRMA_OFFLOAD_DEV` as sent.
    pub xuo: Option<UserOffload>,
}

/// The SA [`migrate_state`] put in, and the encapsulation its
/// notification reports (the attribute as sent, or the inherited one).
pub(crate) struct Moved {
    pub xc: Arc<XfrmState>,
    pub encap: Option<EncapTmpl>,
    /// `m->xuo`: the offload request the notification reports (the
    /// attribute as sent, or the binding inherited from the old SA).
    pub xuo: Option<UserOffload>,
}

/// `xfrm_do_migrate_state` after the header checks: move the SA `um.id`
/// names (looked up with `um.old_mark`) to the new addresses, reqid and
/// selector.
pub(crate) fn migrate_state(n: &NetXfrm, r: &StateMove) -> Result<Moved, i32> {
    let um = &r.um;
    let key = um.old_mark.v & um.old_mark.m;
    let x = n
        .state_lookup(&um.id.daddr, um.id.spi, um.id.proto, um.id.family, key)
        .ok_or(ESRCH)?;
    let (sel0, encap0, smark0) = {
        let d = x.dynm.lock();
        (d.sel, d.encap, d.smark)
    };
    let h2h = um.flags & XFRM_MIGRATE_STATE_UPDATE_H2H_SEL != 0;
    if h2h {
        let host = if x.family == AF_INET6 { 128 } else { 32 };
        if sel0.prefixlen_s != sel0.prefixlen_d
            || sel0.prefixlen_d != host
            || !addr_equal(&sel0.daddr, &x.daddr, x.family)
            || !addr_equal(&sel0.saddr, &x.saddr, x.family)
        {
            return Err(EINVAL);
        }
    }
    let encap = match r.encap {
        Some(e) if e.encap_type == 0 => None,
        Some(e) if e.encap_type != UDP_ENCAP_ESPINUDP => return Err(EINVAL),
        Some(e) => Some(e),
        None => encap0,
    };
    if r.mtimer_thresh.is_some() && (encap.is_none() || x.dir() == XFRM_SA_DIR_OUT) {
        return Err(EINVAL);
    }
    if r.nat_keepalive_interval.unwrap_or(0) != 0 && encap.is_none() {
        return Err(EINVAL);
    }
    // `XFRMA_OFFLOAD_DEV`, else the old SA's binding unless
    // `XFRM_MIGRATE_STATE_CLEAR_OFFLOAD`.
    let xuo = r.xuo.or_else(|| {
        if um.flags & XFRM_MIGRATE_STATE_CLEAR_OFFLOAD != 0 {
            return None;
        }
        x.offload().map(|o| o.to_user())
    });
    if um.new_family != um.id.family || !addr_equal(&um.new_daddr, &um.id.daddr, um.id.family) {
        let new_key = r.new_mark.map_or(key, |m| m.v & m.m);
        if n.state_lookup(
            &um.new_daddr,
            um.id.spi,
            um.id.proto,
            um.new_family,
            new_key,
        )
        .is_some()
        {
            return Err(EEXIST);
        }
    }
    let sel = if h2h {
        let host = if um.new_family == AF_INET6 { 128 } else { 32 };
        Selector {
            family: um.new_family,
            prefixlen_d: host,
            prefixlen_s: host,
            daddr: um.new_daddr,
            saddr: um.new_saddr,
            ..sel0
        }
    } else {
        um.new_sel
    };
    let args = CloneArgs {
        daddr: um.new_daddr,
        saddr: um.new_saddr,
        family: um.new_family,
        reqid: um.new_reqid,
        sel,
        mark: r.new_mark.unwrap_or(um.old_mark),
        smark: r.smark.unwrap_or(smark0),
        encap,
        mapping_maxage: r.mtimer_thresh.unwrap_or(x.mapping_maxage),
        nat_keepalive_interval: r.nat_keepalive_interval.unwrap_or(x.nat_keepalive_interval),
        xuo,
    };
    let xc = clone_state(n, &x, &args).map_err(|_| EINVAL)?;
    if !x.is_valid() {
        xc.kill();
        super::device::state_release(&xc);
        return Err(ESRCH);
    }
    sync(&xc, &x);
    n.state_delete(&x);
    // Both SAs are gone if this fails: putting the old one back could
    // reuse its sequence numbers.
    install(n, &x, &xc, um.id.family, um.new_family, &um.new_daddr)?;
    Ok(Moved {
        xc,
        encap: r.encap.or(encap0),
        xuo,
    })
}
