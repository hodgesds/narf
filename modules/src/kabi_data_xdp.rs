// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel side of the module native-XDP exports (`narf_netif_set_xdp`,
//! `narf_xdp_*`, `kabi.rs`): a module driver's `ndo_bpf` / `ndo_xdp_xmit` /
//! `xdp_features` as a `narf_net::bypass::classifier::XdpDevice`, and its RX
//! clean running the attached program on the module's own buffer.
//!
//! Built-in Atlantic registers `AqXdpDev` with the classifier and runs the
//! program inside `__aq_ring_xdp_clean` (`aq_xdp_run_prog`) on the RX page
//! in place. A BPF program is a kernel object (`Arc<dyn XdpProgram>`, the
//! interpreter or JIT image), so the module never holds it:
//!
//! - `ndo_bpf(XDP_SETUP_PROG)` reaches the module ([`XDP_OP_SETUP`]) with a
//!   program handle, `has_frags` and the attach flags; the driver's
//!   `aq_xdp_setup` runs unchanged on a module-side program that names the
//!   handle, and keeps it as long as Linux keeps `bpf_prog` references (the
//!   NIC and each ring allocated with it). Releasing the last module
//!   reference releases the handle ([`prog_release`]).
//! - `bpf_prog_run_xdp` is [`xdp_run`]: the kernel builds the `xdp_buff`
//!   over the module's buffer — `data_hard_start` .. `frame_sz`, `data` /
//!   `data_end`, the `skb_shared_info` frags, `rxq->frag_size` and
//!   `queue_index` from a flat in/out record — runs the program there
//!   (packet writes and `bpf_xdp_adjust_head` / `_tail` land in module
//!   memory, as on the RX page built in) and writes the resulting window and
//!   frag sizes back with the verdict. The program sees the interface it was
//!   attached to, never a name the module supplies.
//! - `xdp_do_redirect` / `dev_map_enqueue_multi` resolve targets here
//!   ([`redirect`]), held by the module until `xdp_do_flush`
//!   ([`flush`]) sends the frames (`bq_xmit_all` → the target's
//!   `ndo_xdp_xmit`), and the per-CPU broadcast staging is read with
//!   [`take_broadcast`].
//! - `ndo_xdp_xmit` from another device ([`XDP_OP_XMIT`]) lends the frames'
//!   bytes to the module for the call, as built in (`aq_nic_xmit_xdpf`
//!   copies them).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_net::bypass::classifier::{
    self, XdpAction, XdpBuff, XdpFrag, XdpFrags, XdpFrame, XdpProgInfo, XdpRedirectTarget,
};
use narf_net::bypass::xdp_buff::XDP_MAX_FRAGS;

use crate::kabi_data::{with_dev, with_dev_opt, OwnerEntry, OwnerObj, EBUSY, EINVAL};

/// `narf_netif_set_xdp`'s callback: `op` [`XDP_OP_SETUP`] or
/// [`XDP_OP_XMIT`]; returns 0 / the frames taken, or a negative errno.
pub type ModuleXdpFn = extern "C" fn(dev: u64, op: u32, a: u64, b: u64, c: u64) -> i64;

/// `ndo_bpf(XDP_SETUP_PROG)`: `a` the program handle (0: detach), `b` bit 0
/// `prog->aux->xdp_has_frags`, bits 32..63 the attach flags.
pub const XDP_OP_SETUP: u32 = 1;
/// `ndo_xdp_xmit`: `a` the frame list ([`encode_frames`]), `b` its length in
/// `u64` words, `c` the flags (`XDP_XMIT_FLUSH`).
pub const XDP_OP_XMIT: u32 = 2;

/// [`xdp_run`]'s verdicts (low byte; the redirect target, for [`redirect`], or the
/// cpumap CPU in bits 32..63). The top bit of a target may be set, so only -4095 to
/// -1 is an errno.
pub const ACT_PASS: i64 = 0;
pub const ACT_DROP: i64 = 1;
pub const ACT_ABORTED: i64 = 2;
pub const ACT_TX: i64 = 3;
pub const ACT_REDIRECT: i64 = 4;
pub const ACT_REDIRECT_CPU: i64 = 5;
pub const ACT_BROADCAST: i64 = 6;
/// A cpumap redirect the kernel already completed: a copy of the module's
/// frame went to the CPU's cpumap queue (`cpu_map_enqueue`); bits 32..63
/// carry the positive errno, 0 for success.
pub const ACT_REDIRECT_CPU_DONE: i64 = 8;
/// An XSK map redirect the kernel already completed on the module's buffer
/// (`__xsk_map_redirect` → `xsk_rcv`, copy mode): bits 32..63 carry the
/// positive errno, 0 for success.
pub const ACT_REDIRECT_XSK: i64 = 7;

/// [`xdp_run`]'s record: `data`, `data_end`, `queue_index`, flags (bit 0
/// `xdp_buff_has_frags`, bits 32..63 `rxq->frag_size`), `nr_frags`,
/// `data_meta` (`data + 1` for a buffer prepared without metadata room,
/// `xdp_prepare_buff(.., meta_valid = false)`), then per frag its buffer
/// address, buffer length (as far as it may grow) and size.
pub const RUN_HDR_WORDS: usize = 6;
pub const RUN_FRAG_WORDS: usize = 3;

/// A program attached to a module interface.
pub(crate) struct ProgEntry {
    prog: Arc<dyn classifier::XdpProgram>,
    /// The interface it was attached to (what the program sees).
    iface: narf_lib::tcb_arena::TcbString,
}

/// The module's `ndo_bpf` / `ndo_xdp_xmit`.
struct ModuleXdpDev {
    owner: u64,
    token: u64,
    iface: narf_lib::tcb_arena::TcbString,
    callback: ModuleXdpFn,
    features: u64,
}

impl ModuleXdpDev {
    fn call(&self, op: u32, a: u64, b: u64, c: u64) -> Option<i64> {
        let (cb, token) = (self.callback, self.token);
        let mut out = None;
        let _ = crate::call_in_module_context(self.owner, || {
            out = Some(cb(token, op, a, b, c));
            0
        });
        out
    }
}

/// `xdp_frame`s as one flat list: the frame count, then per frame its data
/// address and length, its frag count and each frag's address and length.
pub fn encode_frames(frames: &[XdpFrame<'_>]) -> Vec<u64> {
    let mut v = Vec::with_capacity(1 + frames.len() * 3);
    v.push(frames.len() as u64);
    for f in frames {
        v.push(f.data.as_ptr() as u64);
        v.push(f.data.len() as u64);
        v.push(f.frags().len() as u64);
        for fr in f.frags() {
            v.push(fr.as_ptr() as u64);
            v.push(fr.len() as u64);
        }
    }
    v
}

/// The frames [`encode_frames`] describes, borrowed for `'a`; `None` for a
/// malformed list.
///
/// # Safety
/// Every address names readable memory of its length for `'a`.
pub unsafe fn decode_frames<'a>(rec: &[u64]) -> Option<Vec<XdpFrame<'a>>> {
    let n = *rec.first()? as usize;
    if n > 1024 {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    let mut i = 1usize;
    for _ in 0..n {
        let (ptr, len, nr) = (*rec.get(i)?, *rec.get(i + 1)? as usize, *rec.get(i + 2)?);
        i += 3;
        if ptr == 0 || len > u16::MAX as usize * 4 || nr as usize > XDP_MAX_FRAGS {
            return None;
        }
        // SAFETY: the caller promises the range.
        let data = unsafe { core::slice::from_raw_parts(ptr as *const u8, len) };
        let mut f = XdpFrame::linear(data);
        for k in 0..nr as usize {
            let (fp, fl) = (*rec.get(i)?, *rec.get(i + 1)? as usize);
            i += 2;
            if fp == 0 && fl != 0 {
                return None;
            }
            // SAFETY: as above.
            f.frags[k] = unsafe { core::slice::from_raw_parts(fp as *const u8, fl) };
        }
        f.nr_frags = nr as usize;
        out.push(f);
    }
    Some(out)
}

impl classifier::XdpDevice for ModuleXdpDev {
    fn xdp_setup(&self, prog: Option<XdpProgInfo>) -> Result<(), i32> {
        let (h, b) = match prog {
            Some(p) => {
                let b = u64::from(p.has_frags) | (u64::from(p.flags) << 32);
                let h = crate::kabi_data::owner_insert(
                    self.owner,
                    OwnerObj::Prog(ProgEntry {
                        prog: p.prog,
                        iface: self.iface.clone(),
                    }),
                );
                (h, b)
            }
            None => (0, 0),
        };
        match self.call(XDP_OP_SETUP, h, b, 0) {
            Some(0) => Ok(()),
            r => {
                // Refused (or not entered): the module keeps no reference.
                if h != 0 {
                    crate::kabi_data::owner_release(self.owner, h);
                }
                Err(match r {
                    Some(e) if e < 0 => (-e) as i32,
                    Some(_) => 22,
                    None => 19,
                })
            }
        }
    }

    fn xdp_xmit(&self, frames: &[XdpFrame<'_>], flags: u32) -> Result<u32, i32> {
        let rec = encode_frames(frames);
        match self.call(
            XDP_OP_XMIT,
            rec.as_ptr() as u64,
            rec.len() as u64,
            u64::from(flags),
        ) {
            Some(n) if n >= 0 => Ok((n as u32).min(frames.len() as u32)),
            Some(e) => Err((-e) as i32),
            None => Err(19),
        }
    }

    fn xdp_features(&self) -> u64 {
        self.features
    }
}

/// `narf_netif_set_xdp`: register (`callback` `Some`) or withdraw the
/// interface's `ndo_bpf` / `ndo_xdp_xmit` with `xdp_features`. A program
/// already attached to the name reaches the module from inside this call.
pub fn set_xdp(
    owner: u64,
    dev: u64,
    ifindex: u32,
    callback: Option<ModuleXdpFn>,
    features: u64,
) -> i32 {
    if features & !classifier::NETDEV_XDP_ACT_MASK != 0 {
        return EINVAL;
    }
    let name = match crate::kabi_data::iface_name(owner, dev, ifindex) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let Some(callback) = callback else {
        let had = with_dev_opt(owner, dev, |d| d.xdp_iface.take()).flatten();
        if let Some(name) = had {
            classifier::unregister_xdp_device(&name);
        }
        return 0;
    };
    let fresh = with_dev(owner, dev, |d| {
        if d.xdp_iface.is_some() {
            return false;
        }
        d.xdp_iface = Some(narf_lib::tcb_arena::TcbString::copy_from_str(&name));
        true
    });
    if !fresh {
        return EBUSY;
    }
    let xdp = Arc::new(ModuleXdpDev {
        owner,
        token: dev,
        iface: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
        callback,
        features,
    });
    match classifier::register_xdp_device(&name, xdp) {
        Ok(()) => 0,
        // The replayed program was refused; the device stays registered
        // (Linux's `dev_xdp_attach` leaves the slot empty).
        Err(e) => -e.abs(),
    }
}

/// The module's last reference to program `h` went.
pub fn prog_release(owner: u64, h: u64) -> i32 {
    if crate::kabi_data::owner_release(owner, h) {
        0
    } else {
        EINVAL
    }
}

/// `xdp->data_end - xdp->data` etc. after a run, and the verdict.
fn encode_action(act: XdpAction) -> i64 {
    match act {
        XdpAction::Pass => ACT_PASS,
        XdpAction::Drop => ACT_DROP,
        XdpAction::Aborted => ACT_ABORTED,
        XdpAction::Tx => ACT_TX,
        XdpAction::Redirect { ifindex } => ACT_REDIRECT | (i64::from(ifindex) << 32),
        XdpAction::RedirectCpu { cpu } => ACT_REDIRECT_CPU | (i64::from(cpu) << 32),
        XdpAction::Broadcast => ACT_BROADCAST,
        // Completed by `xdp_run` before it returns.
        XdpAction::RedirectXsk { .. } => ACT_REDIRECT_XSK,
    }
}

/// `bpf_prog_run_xdp(prog, xdp)` over the module's buffer: `hard` is
/// `[data_hard_start, + frame_sz)`, `rec` the in/out record (see
/// [`RUN_HDR_WORDS`]). Returns the verdict, or `-EINVAL` for a bad handle or
/// record (nothing ran).
///
/// # Safety
/// `hard` and every frag address name writable module memory of their
/// length for the call, none overlapping another.
pub unsafe fn xdp_run(owner: u64, h: u64, hard: &mut [u8], rec: &mut [u64]) -> i64 {
    let objs = crate::kabi_data::OWNER_OBJS.lock();
    let entry = match objs.iter().find(|(k, _)| *k == h).map(|(_, e)| e) {
        Some(OwnerEntry {
            owner: o,
            obj: OwnerObj::Prog(p),
        }) if *o == owner => Some((p.prog.clone(), p.iface.clone())),
        _ => None,
    };
    drop(objs);
    let Some((prog, iface)) = entry else {
        return i64::from(EINVAL);
    };
    if rec.len() < RUN_HDR_WORDS {
        return i64::from(EINVAL);
    }
    let (data, data_end) = (rec[0] as usize, rec[1] as usize);
    let nr = rec[4] as usize;
    let data_meta = rec[5] as usize;
    if data > data_end
        || data_end > hard.len()
        || data_meta > data + 1
        || nr > XDP_MAX_FRAGS
        || rec.len() < RUN_HDR_WORDS + nr * RUN_FRAG_WORDS
    {
        return i64::from(EINVAL);
    }
    let mut frags = XdpFrags {
        frags: Vec::with_capacity(nr),
        has_frags: rec[3] & 1 != 0,
        frag_size: (rec[3] >> 32) as u32,
    };
    for i in 0..nr {
        let w = RUN_HDR_WORDS + i * RUN_FRAG_WORDS;
        let (ptr, cap, size) = (rec[w], rec[w + 1] as usize, rec[w + 2]);
        if (ptr == 0 && cap != 0) || size > cap as u64 || cap > 1 << 20 {
            return i64::from(EINVAL);
        }
        // SAFETY: the caller promises a distinct writable range.
        let buf = unsafe { core::slice::from_raw_parts_mut(ptr as *mut u8, cap) };
        frags.frags.push(XdpFrag {
            buf,
            size: size as u32,
        });
    }
    // A module driver has no `xdp_metadata_ops` (no KABI carries them): the
    // `bpf_xdp_metadata_rx_*` kfuncs answer `-EOPNOTSUPP`, as for Atlantic in
    // Linux.
    let mut xb = XdpBuff {
        hard,
        data,
        data_end,
        data_meta,
        frags,
        queue_index: rec[2] as u32,
        rx_meta: classifier::XdpRxMeta::default(),
    };
    let act = classifier::bpf_prog_run_xdp(&prog, &iface, &mut xb);
    // xdp_do_redirect into an XSK map: the socket copies the frame now, while
    // the module still lends its buffer (`__xsk_rcv`).
    let xsk = match act {
        XdpAction::RedirectXsk { id } => {
            let r = if xb.has_frags() {
                classifier::xsk_rcv(id, &iface, xb.queue_index, &xb.to_vec())
            } else {
                classifier::xsk_rcv(id, &iface, xb.queue_index, xb.linear())
            };
            Some(r.err().map_or(0, |e| i64::from(e.unsigned_abs())))
        }
        _ => None,
    };
    // A cpumap redirect: the module lends its buffer, so the frame the CPU's
    // thread gets is a copy.
    let cpumap = match act {
        XdpAction::RedirectCpu { cpu } => {
            let dev_rx = narf_net::iface::port_of(&iface).unwrap_or(0);
            let r = xb.check_convert_to_frame().and_then(|()| {
                classifier::xdp_frame_copy(&xb.as_frame(), dev_rx)
                    .ok_or(-12)
                    .and_then(|f| classifier::cpu_map_enqueue(cpu, f))
            });
            Some(r.err().map_or(0, |e| i64::from(e.unsigned_abs())))
        }
        _ => None,
    };
    rec[0] = xb.data as u64;
    rec[1] = xb.data_end as u64;
    rec[5] = xb.data_meta as u64;
    rec[3] = (rec[3] & !1) | u64::from(xb.frags.has_frags);
    let left = xb.frags.frags.len();
    rec[4] = left as u64;
    for (i, f) in xb.frags.frags.iter().enumerate() {
        rec[RUN_HDR_WORDS + i * RUN_FRAG_WORDS + 2] = u64::from(f.size);
    }
    match (xsk, cpumap) {
        (Some(errno), _) => ACT_REDIRECT_XSK | (errno << 32),
        (_, Some(errno)) => ACT_REDIRECT_CPU_DONE | (errno << 32),
        _ => encode_action(act),
    }
}

/// `take_xdp_broadcast`: the devmap ports the last program staged on this
/// CPU and its exclude-ingress flag.
pub fn take_broadcast(out: &mut [u32]) -> (usize, bool) {
    classifier::take_xdp_broadcast(out)
}

/// `xdp_do_redirect(ifindex)` for a `len`-byte frame, `ifindex` being a target from
/// [`xdp_run`] or [`take_broadcast`]: the target's handle
/// (the module's, like a `bq` entry's device reference), or
/// `xdp_do_redirect`'s errno (`-EINVAL`, `-EOPNOTSUPP`, `-ENETDOWN`,
/// `-EMSGSIZE`).
pub fn redirect(owner: u64, ifindex: u32, len: usize, has_frags: bool) -> Result<u64, i32> {
    let t = classifier::xdp_do_redirect(ifindex, len, has_frags)?;
    Ok(crate::kabi_data::owner_insert(owner, OwnerObj::Target(t)))
}

/// `xdp_do_flush` for redirect target `h`: its `ndo_xdp_xmit` gets the
/// frames (borrowed for the call), the rest counted as XDP send drops. The
/// target stays held until [`target_release`].
///
/// # Safety
/// The frame list names readable memory as [`decode_frames`] requires.
pub unsafe fn flush(owner: u64, h: u64, rec: &[u64]) -> i32 {
    let objs = crate::kabi_data::OWNER_OBJS.lock();
    let target = match objs.iter().find(|(k, _)| *k == h).map(|(_, e)| e) {
        Some(OwnerEntry {
            owner: o,
            obj: OwnerObj::Target(t),
        }) if *o == owner => Some(XdpRedirectTarget {
            dev: t.dev.clone(),
            ifindex: t.ifindex,
        }),
        _ => None,
    };
    drop(objs);
    let Some(target) = target else {
        return EINVAL;
    };
    // SAFETY: forwarded from the caller.
    let Some(frames) = (unsafe { decode_frames(rec) }) else {
        return EINVAL;
    };
    classifier::xdp_do_flush(&target, &frames);
    0
}

/// The module's redirect target `h` goes.
pub fn target_release(owner: u64, h: u64) -> i32 {
    let objs = crate::kabi_data::OWNER_OBJS.lock();
    let is_target = matches!(
        objs.iter().find(|(k, _)| *k == h).map(|(_, e)| e),
        Some(OwnerEntry { owner: o, obj: OwnerObj::Target(_) }) if *o == owner
    );
    drop(objs);
    if is_target && crate::kabi_data::owner_release(owner, h) {
        0
    } else {
        EINVAL
    }
}

/// The interface a module registered `ndo_bpf` for (smokes).
pub(crate) fn xdp_iface(owner: u64, dev: u64) -> Option<String> {
    with_dev_opt(owner, dev, |d| {
        d.xdp_iface.as_ref().map(|n| String::from(n.as_str()))
    })
    .flatten()
}
