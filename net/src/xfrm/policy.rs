// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2002 David S. Miller (davem@redhat.com)
// Copyright (c) 2015 secunet Security Networks AG
// Linux sources for portions of this file:
// - net/xfrm/xfrm_policy.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_policy.c
//   Original authors: Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro, YOSHIFUJI Hideaki, Derek Atkins
// - net/xfrm/xfrm_user.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_user.c
//   Original authors: David S. Miller; changes by Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro
// - include/net/xfrm.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/net/xfrm.h
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/include/net/xfrm.h
// - net/xfrm/xfrm_device.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_device.c
//   Original authors: Steffen Klassert <steffen.klassert@secunet.com>
// Modified for NARF. Attribution updated 2026-12-17.
// License texts are in the repository LICENSES directory.

//! The Security Policy Database (RFC 4301 §4.4.1, Linux
//! `xfrm_policy.c`): per-direction lists ordered by priority (lower
//! first; among equals the older policy wins, as
//! `xfrm_policy_insert_list` places a new one after its equals), index
//! allocation (`xfrm_gen_index`: the direction in the low three bits),
//! exact-selector replacement (`UPDPOLICY`), lifetimes, the namespace
//! default actions (`XFRM_MSG_SETDEFAULT`) and the inbound check
//! (`__xfrm_policy_check`) against the SAs a packet was decapsulated
//! with.

use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use super::selector::{addr_any, addr_equal, selector_match, Flow};
use super::state::{proto_match, EEXIST, EINVAL, ENOENT};
use super::uapi::*;
use super::{Mib, NetXfrm};

/// `struct xfrm_tmpl`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct XfrmTmpl {
    pub id: XfrmId,
    pub encap_family: u16,
    pub saddr: XAddr,
    pub reqid: u32,
    pub mode: u8,
    pub share: u8,
    pub optional: u8,
    /// `!~aalgos`: any authentication algorithm.
    pub allalgs: bool,
    pub aalgos: u32,
    pub ealgos: u32,
    pub calgos: u32,
}

impl XfrmTmpl {
    /// `copy_templates`.
    pub fn from_user(u: &UserTmpl) -> Self {
        Self {
            id: u.id,
            encap_family: u.family,
            saddr: u.saddr,
            reqid: u.reqid,
            mode: u.mode,
            share: u.share,
            optional: u.optional,
            allalgs: u.aalgos == !0,
            aalgos: u.aalgos,
            ealgos: u.ealgos,
            calgos: u.calgos,
        }
    }

    /// `copy_to_user_tmpl`.
    pub fn to_user(&self) -> UserTmpl {
        UserTmpl {
            id: self.id,
            family: self.encap_family,
            saddr: self.saddr,
            reqid: self.reqid,
            mode: self.mode,
            share: self.share,
            optional: self.optional,
            aalgos: self.aalgos,
            ealgos: self.ealgos,
            calgos: self.calgos,
        }
    }
}

/// `validate_tmpl`: fills a zero template family with the policy's.
pub fn validate_tmpls(ut: &mut [UserTmpl], family: u16, dir: u8) -> Result<(), i32> {
    if ut.len() > XFRM_MAX_DEPTH {
        return Err(EINVAL);
    }
    let mut prev = family;
    for t in ut.iter_mut() {
        if t.family == 0 {
            t.family = family;
        }
        match t.mode {
            XFRM_MODE_TUNNEL | XFRM_MODE_BEET => {
                if t.optional != 0 && dir == XFRM_POLICY_OUT {
                    return Err(EINVAL);
                }
            }
            XFRM_MODE_IPTFS => {}
            _ => {
                if t.family != prev {
                    return Err(EINVAL);
                }
            }
        }
        if t.mode >= XFRM_MODE_MAX {
            return Err(EINVAL);
        }
        prev = t.family;
        if t.family != AF_INET && t.family != AF_INET6 {
            return Err(EINVAL);
        }
        if !matches!(
            t.id.proto,
            IPPROTO_ESP | IPPROTO_AH | IPPROTO_COMP | IPPROTO_ROUTING | IPPROTO_DSTOPTS
        ) {
            return Err(EINVAL);
        }
    }
    Ok(())
}

/// `verify_newpolicy_info`.
pub fn verify_policy_info(p: &UserpolicyInfo) -> Result<(), i32> {
    if p.share > XFRM_SHARE_UNIQUE {
        return Err(EINVAL);
    }
    if p.action != XFRM_POLICY_ALLOW && p.action != XFRM_POLICY_BLOCK {
        return Err(EINVAL);
    }
    match p.sel.family {
        AF_INET if p.sel.prefixlen_d > 32 || p.sel.prefixlen_s > 32 => return Err(EINVAL),
        AF_INET => {}
        AF_INET6 if p.sel.prefixlen_d > 128 || p.sel.prefixlen_s > 128 => return Err(EINVAL),
        AF_INET6 => {}
        _ => return Err(EINVAL),
    }
    if p.dir >= XFRM_POLICY_MAX {
        return Err(EINVAL);
    }
    if p.index != 0 && (p.index & 7) as u8 != p.dir {
        return Err(EINVAL);
    }
    Ok(())
}

/// The mutable part of a policy.
#[derive(Debug, Default)]
pub struct PolDyn {
    pub curlft: LifetimeCur,
    /// Last soft-expire notification (re-sent every `XFRM_KM_TIMEOUT`).
    pub soft_warned: u64,
}

/// One policy (`struct xfrm_policy`).
#[derive(Debug)]
pub struct XfrmPolicy {
    index: AtomicU32,
    pub dir: u8,
    pub sel: Selector,
    /// `xp->family` (the selector's).
    pub family: u16,
    pub priority: u32,
    pub action: u8,
    pub flags: u8,
    pub share: u8,
    pub ptype: u8,
    pub mark: Mark,
    pub if_id: u32,
    pub lft: LifetimeCfg,
    pub tmpls: Vec<XfrmTmpl>,
    pos: AtomicU64,
    dead: AtomicBool,
    pub dynm: IrqSafeSpinLock<PolDyn>,
    /// `xp->xdo`: packet offload to a device (`XFRMA_OFFLOAD_DEV`), set
    /// before the policy is inserted; cleared by
    /// [`super::device::policy_release`].
    pub xdo: IrqSafeSpinLock<Option<super::device::DevOffload>>,
}

impl XfrmPolicy {
    /// `xfrm_policy_construct` from a verified `xfrm_userpolicy_info` and
    /// validated templates.
    pub fn new(
        p: &UserpolicyInfo,
        tmpls: &[UserTmpl],
        ptype: u8,
        mark: Mark,
        if_id: u32,
    ) -> Arc<Self> {
        Arc::new(Self {
            index: AtomicU32::new(p.index),
            dir: p.dir,
            sel: p.sel,
            family: p.sel.family,
            priority: p.priority,
            action: p.action,
            flags: p.flags,
            share: p.share,
            ptype,
            mark,
            if_id,
            lft: p.lft,
            tmpls: tmpls.iter().map(XfrmTmpl::from_user).collect(),
            pos: AtomicU64::new(0),
            dead: AtomicBool::new(false),
            dynm: IrqSafeSpinLock::new(PolDyn {
                curlft: LifetimeCur {
                    add_time: super::now_secs(),
                    ..Default::default()
                },
                soft_warned: 0,
            }),
            xdo: IrqSafeSpinLock::new(None),
        })
    }

    pub fn index(&self) -> u32 {
        self.index.load(Ordering::Relaxed)
    }
    pub fn set_index(&self, i: u32) {
        self.index.store(i, Ordering::Relaxed);
    }
    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }
    pub fn kill(&self) {
        self.dead.store(true, Ordering::Release);
    }
    fn pos(&self) -> u64 {
        self.pos.load(Ordering::Relaxed)
    }
    /// Insertion order (dumps list the newest first).
    pub fn insert_pos(&self) -> u64 {
        self.pos()
    }

    /// `copy_to_user_policy` for direction `dir`.
    pub fn user_info(&self, dir: u8) -> UserpolicyInfo {
        UserpolicyInfo {
            sel: self.sel,
            lft: self.lft,
            curlft: self.dynm.lock().curlft,
            priority: self.priority,
            index: self.index(),
            dir,
            action: self.action,
            flags: self.flags,
            share: self.share,
        }
    }

    /// `xfrm_policy_match` (selector, family, type, `if_id`, mark).
    pub fn matches(&self, fl: &Flow, family: u16, ptype: u8, if_id: u32) -> bool {
        self.family == family
            && self.if_id == if_id
            && self.mark.matches(fl.mark)
            && self.ptype == ptype
            && selector_match(&self.sel, fl, family)
    }

    /// This policy with `tmpls` in place of its templates, keeping its
    /// index, position and lifetimes: `xfrm_policy_migrate` rewrites the
    /// templates in place, NARF swaps in this copy (see
    /// [`NetXfrm::policy_replace`]).
    pub(crate) fn with_tmpls(&self, tmpls: Vec<XfrmTmpl>) -> Arc<Self> {
        let d = self.dynm.lock();
        Arc::new(Self {
            index: AtomicU32::new(self.index()),
            dir: self.dir,
            sel: self.sel,
            family: self.family,
            priority: self.priority,
            action: self.action,
            flags: self.flags,
            share: self.share,
            ptype: self.ptype,
            mark: self.mark,
            if_id: self.if_id,
            lft: self.lft,
            tmpls,
            pos: AtomicU64::new(self.pos()),
            dead: AtomicBool::new(false),
            dynm: IrqSafeSpinLock::new(PolDyn {
                curlft: d.curlft,
                soft_warned: d.soft_warned,
            }),
            // Moved over by `policy_replace`.
            xdo: IrqSafeSpinLock::new(None),
        })
    }

    /// The policy's device binding (`xp->xdo`), if offloaded.
    pub fn offload(&self) -> Option<super::device::DevOffload> {
        *self.xdo.lock()
    }

    /// `xp->xdo.type == XFRM_DEV_OFFLOAD_PACKET`.
    pub fn packet_offload(&self) -> bool {
        self.offload().is_some_and(|o| o.is_packet())
    }

    /// Record a use (`curlft.use_time`).
    pub fn touch(&self) {
        let now = super::now_secs();
        self.dynm.lock().curlft.use_time = now;
    }
}

/// The namespace SPD.
#[derive(Debug)]
pub struct Spd {
    /// In / out / fwd, each in lookup order.
    pub pols: [Vec<Arc<XfrmPolicy>>; 3],
    idx_generator: u32,
    pos_generator: u64,
    /// `net->xfrm.policy_default[]` for in, fwd, out.
    pub default_in: u8,
    pub default_fwd: u8,
    pub default_out: u8,
    /// `XFRMA_SPD_IPV4_HTHRESH` / `XFRMA_SPD_IPV6_HTHRESH` (lbits, rbits).
    pub hthresh4: (u8, u8),
    pub hthresh6: (u8, u8),
}

impl Default for Spd {
    fn default() -> Self {
        Self {
            pols: [Vec::new(), Vec::new(), Vec::new()],
            idx_generator: 0,
            pos_generator: 0,
            default_in: XFRM_USERPOLICY_ACCEPT,
            default_fwd: XFRM_USERPOLICY_ACCEPT,
            default_out: XFRM_USERPOLICY_ACCEPT,
            hthresh4: (32, 32),
            hthresh6: (128, 128),
        }
    }
}

impl Spd {
    /// `xfrm_gen_index` (`dir` 0..5: socket policies use `3 + dir`).
    pub fn gen_index(&mut self, dir: u8, mut index: u32) -> u32 {
        // Read once, when the first index tried is taken.
        let mut held: Option<BTreeSet<u32>> = None;
        loop {
            let idx = if index == 0 {
                let i = self.idx_generator | u32::from(dir);
                self.idx_generator = self.idx_generator.wrapping_add(8);
                i
            } else {
                let i = index;
                index = 0;
                i
            };
            let idx = if idx == 0 { 8 } else { idx };
            let all = || self.pols.iter().flatten().map(|p| p.index());
            let taken = match &held {
                Some(held) => held.contains(&idx),
                None => all().any(|i| i == idx),
            };
            if !taken && !super::sock::index_in_use(idx) {
                return idx;
            }
            if held.is_none() {
                held = Some(all().collect());
            }
        }
    }

    /// The default action for `dir`.
    pub fn default_for(&self, dir: u8) -> u8 {
        match dir {
            XFRM_POLICY_IN => self.default_in,
            XFRM_POLICY_FWD => self.default_fwd,
            _ => self.default_out,
        }
    }
}

impl NetXfrm {
    /// `xfrm_policy_insert`: `excl` (NEWPOLICY) refuses a policy with the
    /// same type, `if_id`, selector and mark (`-EEXIST`); otherwise
    /// (UPDPOLICY) it replaces it and keeps its index. `-ENOMEM` when the
    /// namespace is full ([`super::MAX_ENTRIES`]). Returns the replaced
    /// policy.
    pub fn policy_insert(
        &self,
        dir: u8,
        pol: &Arc<XfrmPolicy>,
        excl: bool,
    ) -> Result<Option<Arc<XfrmPolicy>>, i32> {
        let mut spd = self.spd.lock();
        let d = usize::from(dir);
        let old = spd.pols[d]
            .iter()
            .find(|p| {
                p.ptype == pol.ptype
                    && p.if_id == pol.if_id
                    && p.sel == pol.sel
                    && p.mark.v == pol.mark.v
                    && p.mark.m == pol.mark.m
            })
            .cloned();
        if old.is_some() && excl {
            return Err(EEXIST);
        }
        let index = match &old {
            Some(o) => o.index(),
            None => {
                super::check_room(self.net_ns_id, spd.pols.iter().map(Vec::len).sum())?;
                let want = pol.index();
                spd.gen_index(dir, want)
            }
        };
        pol.set_index(index);
        spd.pos_generator += 1;
        pol.pos.store(spd.pos_generator, Ordering::Relaxed);
        if let Some(o) = &old {
            spd.pols[d].retain(|p| !Arc::ptr_eq(p, o));
            o.kill();
        }
        // After every policy of a priority not above this one; a
        // packet-offload policy at the head ("to speed-up lookups").
        let at = if pol.packet_offload() {
            0
        } else {
            spd.pols[d]
                .iter()
                .position(|p| p.priority > pol.priority)
                .unwrap_or(spd.pols[d].len())
        };
        spd.pols[d].insert(at, pol.clone());
        drop(spd);
        match &old {
            Some(o) => super::device::policy_release(o),
            None => super::active_add(1),
        }
        if pol.lft.has_time() {
            super::state::arm_tick();
        }
        Ok(old)
    }

    /// `xfrm_policy_lookup_bytype`: the first matching, live policy of
    /// `ptype` and `dir` in priority order.
    pub fn policy_lookup_bytype(
        &self,
        ptype: u8,
        dir: u8,
        fl: &Flow,
        family: u16,
        if_id: u32,
    ) -> Option<Arc<XfrmPolicy>> {
        let spd = self.spd.lock();
        let live = || {
            spd.pols[usize::from(dir)]
                .iter()
                .filter(|p| !p.is_dead() && p.matches(fl, family, ptype, if_id))
        };
        // Packet-offload policies sit at the head of their chain, newest
        // first, and a match among them ends the lookup.
        if let Some(p) = live().find(|p| p.packet_offload()) {
            return Some(p.clone());
        }
        live().min_by_key(|p| (p.priority, p.pos())).cloned()
    }

    /// `xfrm_policy_lookup` (`CONFIG_XFRM_SUB_POLICY`): a sub policy
    /// first, then a main one.
    pub fn policy_lookup(
        &self,
        dir: u8,
        fl: &Flow,
        family: u16,
        if_id: u32,
    ) -> Option<Arc<XfrmPolicy>> {
        self.policy_lookup_bytype(XFRM_POLICY_TYPE_SUB, dir, fl, family, if_id)
            .or_else(|| self.policy_lookup_bytype(XFRM_POLICY_TYPE_MAIN, dir, fl, family, if_id))
    }

    fn policy_unlink(&self, dir: u8, pol: &Arc<XfrmPolicy>) -> bool {
        let mut spd = self.spd.lock();
        let v = &mut spd.pols[usize::from(dir)];
        let before = v.len();
        v.retain(|p| !Arc::ptr_eq(p, pol));
        let removed = v.len() != before;
        drop(spd);
        if removed {
            pol.kill();
            super::device::policy_release(pol);
            super::active_sub(1);
        }
        removed
    }

    /// `xfrm_policy_delete`.
    pub fn policy_delete(&self, dir: u8, pol: &Arc<XfrmPolicy>) -> bool {
        self.policy_unlink(dir, pol)
    }

    /// [`NetXfrm::policy_delete`] of all of `gone` in one pass over the SPD.
    /// Returns those that this call removed, with their direction.
    fn policies_delete(&self, gone: Vec<Arc<XfrmPolicy>>) -> Vec<(u8, Arc<XfrmPolicy>)> {
        if gone.is_empty() {
            return Vec::new();
        }
        let ids: BTreeSet<usize> = gone.iter().map(|p| Arc::as_ptr(p) as usize).collect();
        let mut removed = Vec::with_capacity(gone.len());
        for (dir, v) in (0u8..).zip(self.spd.lock().pols.iter_mut()) {
            v.retain(|p| {
                let keep = !ids.contains(&(Arc::as_ptr(p) as usize));
                if !keep {
                    removed.push((dir, p.clone()));
                }
                keep
            });
        }
        for (_, p) in &removed {
            p.kill();
            super::device::policy_release(p);
        }
        super::active_sub(removed.len());
        removed
    }

    /// `xfrm_policy_byid`.
    pub fn policy_byid(
        &self,
        mark: &Mark,
        if_id: u32,
        ptype: u8,
        dir: u8,
        index: u32,
        delete: bool,
    ) -> Result<Arc<XfrmPolicy>, i32> {
        if (index & 7) as u8 != dir {
            return Err(ENOENT);
        }
        let found = self.spd.lock().pols[usize::from(dir)]
            .iter()
            .find(|p| {
                p.ptype == ptype
                    && p.index() == index
                    && p.if_id == if_id
                    && p.mark.v == mark.v
                    && p.mark.m == mark.m
            })
            .cloned()
            .ok_or(ENOENT)?;
        if delete {
            self.policy_unlink(dir, &found);
        }
        Ok(found)
    }

    /// Put `new` where `old` is in the SPD and retire `old`; `-ENOENT`
    /// when `old` is no longer there.
    pub(crate) fn policy_replace(
        &self,
        dir: u8,
        old: &Arc<XfrmPolicy>,
        new: &Arc<XfrmPolicy>,
    ) -> Result<(), i32> {
        let mut spd = self.spd.lock();
        let slot = spd.pols[usize::from(dir)]
            .iter_mut()
            .find(|p| Arc::ptr_eq(p, old))
            .ok_or(ENOENT)?;
        *slot = new.clone();
        // The device keeps the policy: `xfrm_policy_migrate` rewrites the
        // templates in place.
        *new.xdo.lock() = old.xdo.lock().take();
        drop(spd);
        old.kill();
        Ok(())
    }

    /// `xfrm_policy_bysel_ctx`.
    pub fn policy_bysel(
        &self,
        mark: &Mark,
        if_id: u32,
        ptype: u8,
        dir: u8,
        sel: &Selector,
        delete: bool,
    ) -> Result<Arc<XfrmPolicy>, i32> {
        let found = self.spd.lock().pols[usize::from(dir)]
            .iter()
            .find(|p| {
                p.ptype == ptype
                    && p.if_id == if_id
                    && p.mark.v == mark.v
                    && p.mark.m == mark.m
                    && p.sel == *sel
            })
            .cloned()
            .ok_or(ENOENT)?;
        if delete {
            self.policy_unlink(dir, &found);
        }
        Ok(found)
    }

    /// `xfrm_policy_flush`: every policy of `ptype`.
    pub fn policy_flush(&self, ptype: u8) -> usize {
        let mut gone = Vec::new();
        {
            let mut spd = self.spd.lock();
            for v in spd.pols.iter_mut() {
                let (g, keep): (Vec<_>, Vec<_>) = core::mem::take(v)
                    .into_iter()
                    .partition(|p| p.ptype == ptype);
                *v = keep;
                gone.extend(g);
            }
        }
        for p in &gone {
            p.kill();
            super::device::policy_release(p);
        }
        super::active_sub(gone.len());
        gone.len()
    }

    /// Every policy with its direction, in dump order.
    pub fn policies(&self) -> Vec<(u8, Arc<XfrmPolicy>)> {
        let spd = self.spd.lock();
        let mut out = Vec::new();
        for (d, v) in spd.pols.iter().enumerate() {
            for p in v {
                out.push((d as u8, p.clone()));
            }
        }
        out
    }
}

/// `xfrm_policy_timer` for every policy of `n` at `now`.
pub(crate) fn policy_tick(n: &NetXfrm, now: u64) {
    const XFRM_KM_TIMEOUT: u64 = 30;
    let mut gone = Vec::new();
    for (dir, p) in n.policies() {
        if p.is_dead() || !p.lft.has_time() {
            continue;
        }
        let (add, used) = {
            let d = p.dynm.lock();
            let used = if d.curlft.use_time != 0 {
                d.curlft.use_time
            } else {
                d.curlft.add_time
            };
            (d.curlft.add_time, used)
        };
        let lft = p.lft;
        let hard = (lft.hard_add_expires_seconds != 0 && lft.hard_add_expires_seconds + add <= now)
            || (lft.hard_use_expires_seconds != 0 && lft.hard_use_expires_seconds + used <= now);
        if hard {
            gone.push(p);
            continue;
        }
        let soft = (lft.soft_add_expires_seconds != 0 && lft.soft_add_expires_seconds + add <= now)
            || (lft.soft_use_expires_seconds != 0 && lft.soft_use_expires_seconds + used <= now);
        if soft {
            let due = {
                let mut d = p.dynm.lock();
                if d.soft_warned == 0 || d.soft_warned + XFRM_KM_TIMEOUT <= now {
                    d.soft_warned = now;
                    true
                } else {
                    false
                }
            };
            if due {
                super::netlink::notify_polexpire(n.net_ns_id, &p, dir, false);
            }
        }
    }
    for (dir, p) in n.policies_delete(gone) {
        super::netlink::notify_polexpire(n.net_ns_id, &p, dir, true);
    }
}

/// One entry of a packet's security path (`sp->xvec[]`): what the
/// inbound check needs of an SA the packet was decapsulated with.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SpEntry {
    pub serial: u64,
    pub proto: u8,
    pub spi: u32,
    pub reqid: u32,
    pub mode: u8,
    pub aalgo: u8,
    pub family: u16,
    pub saddr: XAddr,
    pub daddr: XAddr,
    pub if_id: u32,
    pub sel: Selector,
    pub flags: u8,
    /// `xfrm_state_kern`: an IPComp tunnel SA.
    pub kern: bool,
}

impl SpEntry {
    pub fn of(x: &super::state::XfrmState) -> Self {
        Self {
            serial: x.serial,
            proto: x.proto,
            spi: x.spi(),
            reqid: x.reqid,
            mode: x.mode,
            aalgo: x.aalgo,
            family: x.family,
            saddr: x.saddr,
            daddr: x.daddr,
            if_id: x.if_id(),
            sel: x.dynm.lock().sel,
            flags: x.flags,
            kern: x.kern(),
        }
    }
}

/// `xfrm_state_ok`.
fn state_ok(t: &XfrmTmpl, x: &SpEntry, if_id: u32) -> bool {
    if x.kern {
        // The tunnel SA of an IPComp packet sent uncompressed stands in
        // for an optional template.
        let f = t.encap_family;
        return t.optional != 0 && (addr_any(&t.saddr, f) || addr_equal(&t.saddr, &x.saddr, f));
    }
    let algs_ok = t.allalgs
        || t.aalgos & 1u32.checked_shl(u32::from(x.aalgo)).unwrap_or(0) != 0
        || !proto_match(t.id.proto, IPSEC_PROTO_ANY);
    // `xfrm_state_addr_cmp`: a template source address, when set, must
    // be the SA's.
    let addr_differs = !addr_any(&t.saddr, x.family) && !addr_equal(&t.saddr, &x.saddr, x.family);
    x.proto == t.id.proto
        && (x.spi == t.id.spi || t.id.spi == 0)
        && (x.reqid == t.reqid || t.reqid == 0)
        && x.mode == t.mode
        && algs_ok
        && !(x.mode != XFRM_MODE_TRANSPORT && addr_differs)
        && (if_id == 0 || if_id == x.if_id)
}

/// `xfrm_policy_ok`: `>= 0` the next secpath index, `-1` no match,
/// `-2 - i` the secpath entry `i` that failed.
fn policy_ok(t: &XfrmTmpl, sp: &[SpEntry], start: i32, verified: usize, if_id: u32) -> i32 {
    let mut idx = start.max(0) as usize;
    let mut start = start;
    if t.optional != 0 {
        if t.mode == XFRM_MODE_TRANSPORT {
            return start;
        }
    } else {
        start = -1;
    }
    while idx < sp.len() {
        if state_ok(t, &sp[idx], if_id) {
            return idx as i32 + 1;
        }
        if sp[idx].mode != XFRM_MODE_TRANSPORT {
            if idx < verified {
                idx += 1;
                continue;
            }
            if start == -1 {
                start = -2 - idx as i32;
            }
            break;
        }
        idx += 1;
    }
    start
}

fn has_nontransport(sp: &[SpEntry], from: usize) -> bool {
    sp.iter().skip(from).any(|e| e.mode != XFRM_MODE_TRANSPORT)
}

/// `__xfrm_policy_check` for a packet whose decoded flow is `fl`, that
/// arrived through the SAs in `sp` (outermost first), of which the first
/// `verified` were checked before (nested tunnels). `sock_pol` is the
/// receiving socket's policy for `dir`. Returns the new verified count,
/// or `None` to drop.
pub fn policy_check(
    n: &NetXfrm,
    dir: u8,
    fl: &Flow,
    sp: &[SpEntry],
    verified: usize,
    sock_pol: Option<Arc<XfrmPolicy>>,
    if_id: u32,
) -> Option<usize> {
    let family = fl.family;
    // The SAs' selectors must cover the decapsulated packet.
    for e in sp.iter().rev() {
        if !selector_match(&e.sel, fl, family) {
            n.inc(Mib::InStateMismatch);
            return None;
        }
    }
    let pol = sock_pol
        .filter(|p| p.family == family && selector_match(&p.sel, fl, family) && p.if_id == if_id)
        .or_else(|| n.policy_lookup(dir, fl, family, if_id));
    let Some(pol) = pol else {
        if n.spd.lock().default_for(dir) == XFRM_USERPOLICY_BLOCK {
            n.inc(Mib::InNoPols);
            return None;
        }
        if has_nontransport(sp, 0) {
            n.inc(Mib::InNoPols);
            return None;
        }
        return Some(verified);
    };
    pol.touch();
    // `CONFIG_XFRM_SUB_POLICY`: a sub policy is checked together with the
    // main policy for the flow. Linux looks the main one up in the IN
    // direction whatever `dir` is (a FWD check included).
    let main = (pol.ptype != XFRM_POLICY_TYPE_MAIN)
        .then(|| n.policy_lookup_bytype(XFRM_POLICY_TYPE_MAIN, XFRM_POLICY_IN, fl, family, if_id))
        .flatten();
    if let Some(m) = &main {
        m.touch();
    }
    if pol.action != XFRM_POLICY_ALLOW {
        n.inc(Mib::InPolBlock);
        return None;
    }
    let mut tmpls: Vec<&XfrmTmpl> = Vec::with_capacity(XFRM_MAX_DEPTH);
    for p in core::iter::once(&pol).chain(main.as_ref()) {
        if !Arc::ptr_eq(p, &pol) && p.action != XFRM_POLICY_ALLOW {
            n.inc(Mib::InPolBlock);
            return None;
        }
        if tmpls.len() + p.tmpls.len() >= XFRM_MAX_DEPTH {
            n.inc(Mib::InBufferError);
            return None;
        }
        tmpls.extend(p.tmpls.iter());
    }
    if main.is_some() {
        tmpls = sort6(tmpls, family, |t| tmpl_class6(t.mode));
    }
    let mut k = 0i32;
    for t in tmpls.iter().rev() {
        k = policy_ok(t, sp, k, verified, if_id);
        if k < 0 {
            n.inc(Mib::InTmplMismatch);
            return None;
        }
    }
    if has_nontransport(sp, k as usize) {
        n.inc(Mib::InTmplMismatch);
        return None;
    }
    Some(k as usize)
}

/// `__xfrm6_tmpl_sort_cmp`: the processing class of an inbound template.
fn tmpl_class6(mode: u8) -> u8 {
    match mode {
        XFRM_MODE_TRANSPORT => 1,
        XFRM_MODE_ROUTEOPTIMIZATION | XFRM_MODE_IN_TRIGGER => 2,
        XFRM_MODE_TUNNEL | XFRM_MODE_BEET | XFRM_MODE_IPTFS => 3,
        _ => 4,
    }
}

/// `__xfrm6_state_sort_cmp`: the processing class of an outbound SA.
pub(crate) fn state_class6(mode: u8, proto: u8) -> u8 {
    match mode {
        XFRM_MODE_TRANSPORT if proto != IPPROTO_AH => 1,
        XFRM_MODE_TRANSPORT => 3,
        XFRM_MODE_ROUTEOPTIMIZATION | XFRM_MODE_IN_TRIGGER => 2,
        XFRM_MODE_TUNNEL | XFRM_MODE_BEET | XFRM_MODE_IPTFS => 4,
        _ => 5,
    }
}

/// `xfrm_tmpl_sort` / `xfrm_state_sort` over the templates or SAs of a
/// sub policy and its main policy: for IPv6, a stable sort by `class`
/// (`__xfrm6_sort`); other families keep their order.
pub(crate) fn sort6<T>(mut v: Vec<T>, family: u16, class: impl Fn(&T) -> u8) -> Vec<T> {
    if family == AF_INET6 {
        v.sort_by_key(|t| class(t));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xfrm::selector::a4;

    fn esp_tmpl(mode: u8) -> UserTmpl {
        UserTmpl {
            id: XfrmId {
                proto: IPPROTO_ESP,
                ..Default::default()
            },
            family: AF_INET,
            mode,
            aalgos: !0,
            ealgos: !0,
            calgos: !0,
            ..Default::default()
        }
    }

    #[test]
    fn templates_match_secpath() {
        let t = XfrmTmpl::from_user(&esp_tmpl(XFRM_MODE_TUNNEL));
        let e = SpEntry {
            proto: IPPROTO_ESP,
            mode: XFRM_MODE_TUNNEL,
            family: AF_INET,
            ..Default::default()
        };
        assert_eq!(policy_ok(&t, &[e], 0, 0, 0), 1);
        // A transport SA where a tunnel is required does not match.
        let tr = SpEntry {
            mode: XFRM_MODE_TRANSPORT,
            ..e
        };
        assert_eq!(policy_ok(&t, &[tr], 0, 0, 0), -1);
        // An optional transport template is skipped.
        let mut opt = esp_tmpl(XFRM_MODE_TRANSPORT);
        opt.optional = 1;
        assert_eq!(policy_ok(&XfrmTmpl::from_user(&opt), &[], 0, 0, 0), 0);
    }

    #[test]
    fn validate_and_verify() {
        let mut t = [esp_tmpl(XFRM_MODE_TRANSPORT)];
        t[0].family = 0;
        assert_eq!(validate_tmpls(&mut t, AF_INET, XFRM_POLICY_OUT), Ok(()));
        assert_eq!(t[0].family, AF_INET);
        let mut bad = [esp_tmpl(XFRM_MODE_TUNNEL)];
        bad[0].optional = 1;
        assert_eq!(
            validate_tmpls(&mut bad, AF_INET, XFRM_POLICY_OUT),
            Err(EINVAL)
        );
        let mut p = UserpolicyInfo {
            dir: XFRM_POLICY_OUT,
            ..Default::default()
        };
        assert_eq!(verify_policy_info(&p), Err(EINVAL));
        p.sel.family = AF_INET;
        p.sel.daddr = a4([10, 0, 0, 0]);
        p.sel.prefixlen_d = 8;
        assert_eq!(verify_policy_info(&p), Ok(()));
        p.index = 8;
        assert_eq!(verify_policy_info(&p), Err(EINVAL));
    }
}
