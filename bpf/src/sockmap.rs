// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2017 - 2018 Covalent IO, Inc. http://covalent.io
// Copyright (c) 2011 - 2014 PLUMgrid, http://plumgrid.com
// Linux sources for portions of this file:
// - net/core/sock_map.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/core/sock_map.c
//   Original authors: Covalent IO, Inc.
//   sock_map_alloc / sock_hash_alloc shape checks, sock_map_update_common /
//   sock_hash_update_common slot rules and errnos, the delete and
//   get_next_key rules, sock_map_lookup_sys, sock_map_prog_link_lookup /
//   sock_map_prog_update / sock_map_prog_attach_check, the bpf_link ops
//   (create, update, detach, release, fill_info), and the redirect helpers
//   (bpf_sk_redirect_map/hash, bpf_msg_redirect_map/hash).
// - net/core/filter.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/core/filter.c
//   Original authors: PLUMgrid, Jay Schulist, Alexei Starovoitov, Daniel Borkmann
//   bpf_msg_apply_bytes, bpf_msg_cork_bytes, the bpf_msg_pull_data /
//   bpf_msg_push_data / bpf_msg_pop_data argument checks, sk_skb_pull_data.
// net/core/sock_map.c is GPL-2.0-only, so this file is too. Related Linux
// source (v7.3-rc4): include/uapi/linux/bpf.h (map, program, attach and link
// type values, the helper descriptions), Documentation/bpf/map_sockmap.rst.
// Modified for NARF (Rust rewrite). Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! `BPF_MAP_TYPE_SOCKMAP` / `BPF_MAP_TYPE_SOCKHASH`, the programs attached to
//! them, and the helpers `BPF_PROG_TYPE_SK_MSG` / `BPF_PROG_TYPE_SK_SKB`
//! programs call.
//!
//! A sockmap is an array, a sockhash a hash, of TCP sockets. The value a map
//! holds is the socket's [`Psock`] (`narf_net::skmsg`), which carries the
//! programs and runs them on the socket's traffic; this module is the map, the
//! attach surface and the helpers, and nothing of the data path.
//!
//! ## The helpers
//!
//! NARF's helpers are kfuncs. The redirect, apply and cork helpers record into
//! a per-CPU slot that the run wrapper (`run_msg` / `run_skb_*`) owns for the
//! program's run, which happens with IRQs masked — the discipline the XDP
//! redirect slot in `crate::kfuncs` uses — so they are ordinary shims, lowered
//! natively by the JIT. `bpf_msg_pull_data`, `bpf_msg_push_data` and
//! `bpf_msg_pop_data` move the message window and change its size, which lives
//! in the context words, so they are interpreter intrinsics: a program that
//! calls one runs interpreted, as one calling `bpf_xdp_adjust_head` does.
//!
//! The kfunc ABI is NARF's: a hash key is a byte region and its length
//! (`key, key_len`) rather than a bare pointer, and `bpf_sk_redirect_map`'s
//! map argument is a map handle. The verdicts, flags and errnos are Linux's.
//!
//! Which program type may call which helper is checked at load, as Linux's
//! `func_proto` tables do: [`is_sk_msg_kfunc`] / [`is_sk_skb_kfunc`].

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, Ordering};

use narf_bpf_verifier::kfunc::{ArgDesc, ArgFlags, PtrKind, TypeKey, TypeKind, ValidityDomain};
use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::skmsg::{
    Psock, PsockMap, PsockProg, PsockProgs, Redirect, SkMeta, SkMsg, SkSkb, BPF_F_INGRESS, SK_DROP,
    SK_PASS,
};

use crate::interp::{Outcome, MAX_HOOK_CTX_WORDS};
use crate::map::{BpfMap, BpfMapOps, MapAttr, MapError, MapKind, BPF_EXIST, BPF_NOEXIST};
use crate::prog::BpfProg;
use crate::types::{fnv1a32_nonzero, BpfType};

/// Linux `BPF_PROG_TYPE_SK_SKB`.
pub const BPF_PROG_TYPE_SK_SKB: u32 = 14;
/// Linux `BPF_PROG_TYPE_SK_MSG`.
pub const BPF_PROG_TYPE_SK_MSG: u32 = 16;
/// `BPF_SK_SKB_STREAM_PARSER`.
pub const BPF_SK_SKB_STREAM_PARSER: u32 = 4;
/// `BPF_SK_SKB_STREAM_VERDICT`.
pub const BPF_SK_SKB_STREAM_VERDICT: u32 = 5;
/// `BPF_SK_MSG_VERDICT`.
pub const BPF_SK_MSG_VERDICT: u32 = 7;
/// `BPF_SK_SKB_VERDICT`.
pub const BPF_SK_SKB_VERDICT: u32 = 38;
/// `BPF_LINK_TYPE_SOCKMAP`.
pub const BPF_LINK_TYPE_SOCKMAP: u32 = 14;

const EINVAL: i32 = 22;
const E2BIG: i32 = 7;
const EEXIST: i32 = 17;
const ENOENT: i32 = 2;
const EBUSY: i32 = 16;
const ENOMEM: i32 = 12;
const EPERM: i32 = 1;
const ENOLINK: i32 = 67;
const EOPNOTSUPP: i32 = 95;

/// Words of the `BPF_PROG_TYPE_SK_MSG` context: `struct sk_msg_md` up to and
/// excluding `sk`.
pub const SK_MSG_CTX_WORDS: usize = 9;
/// Words of the `BPF_PROG_TYPE_SK_SKB` context.
pub const SK_SKB_CTX_WORDS: usize = 9;

// ── context ────────────────────────────────────────────────────────

const SK_MSG_DATA_KEY: TypeKey = TypeKey(fnv1a32_nonzero("narf_bpf::sk_msg_data"));
const SK_SKB_DATA_KEY: TypeKey = TypeKey(fnv1a32_nonzero("narf_bpf::sk_skb_data"));

/// One packed word of `struct sk_msg_md`: two `__u32` fields, read only by a
/// whole aligned 4-byte load (`sk_msg_is_valid_access`).
const SK_MSG_WORD: ArgDesc = ArgDesc {
    kind: TypeKind::Scalar {
        bits: 32,
        signed: false,
    },
    domain: ValidityDomain::Static,
    flags: ArgFlags::PACKED_CTX,
};

/// One packed word of NARF's SK_SKB `__sk_buff`: two `__u32` fields, which
/// admit the narrow loads `bpf_skb_is_valid_access` does.
const SK_SKB_WORD: ArgDesc = ArgDesc {
    kind: TypeKind::Scalar {
        bits: 64,
        signed: false,
    },
    domain: ValidityDomain::Static,
    flags: ArgFlags::PACKED_CTX,
};

/// The `BPF_PROG_TYPE_SK_MSG` context: `struct sk_msg_md` byte for byte up to
/// `size`.
///
/// | offset | field |
/// |---|---|
/// | 0 | `data` (packet pointer, 8-byte load) |
/// | 8 | `data_end` |
/// | 16, 20, 24 | `family`, `remote_ip4`, `local_ip4` |
/// | 28..44 | `remote_ip6[4]` |
/// | 44..60 | `local_ip6[4]` |
/// | 60, 64, 68 | `remote_port`, `local_port`, `size` |
///
/// The scalar fields admit exactly a 4-byte load, the pointers exactly an
/// 8-byte one, and nothing may be written, as `sk_msg_is_valid_access()`
/// rules. The message bytes behind `data` are writable within `data_end`.
///
/// // LINUX-GAP: `sk` (offset 72, a `PTR_TO_SOCKET`) is not part of the
/// context — NARF has no socket pointer type a program could pass on to
/// `bpf_sk_storage_get` and friends — so a load of it is out of bounds.
pub const SK_MSG_CTX: [ArgDesc; SK_MSG_CTX_WORDS] = [
    ArgDesc {
        kind: TypeKind::Ptr {
            kind: PtrKind::Mem,
            key: SK_MSG_DATA_KEY,
        },
        domain: ValidityDomain::NonPreemptible,
        flags: ArgFlags::NONE,
    },
    ArgDesc {
        kind: TypeKind::Ptr {
            kind: PtrKind::MemEnd,
            key: SK_MSG_DATA_KEY,
        },
        domain: ValidityDomain::NonPreemptible,
        flags: ArgFlags::READONLY,
    },
    SK_MSG_WORD,
    SK_MSG_WORD,
    SK_MSG_WORD,
    SK_MSG_WORD,
    SK_MSG_WORD,
    SK_MSG_WORD,
    SK_MSG_WORD,
];

/// The `BPF_PROG_TYPE_SK_SKB` context: NARF's `__sk_buff` for the sockmap
/// hooks.
///
/// | offset | field |
/// |---|---|
/// | 0 | `data` (packet pointer) |
/// | 8 | `data_end` |
/// | 16, 20 | `len`, `family` |
/// | 24, 28 | `remote_ip4`, `local_ip4` (network order) |
/// | 32, 36 | `remote_port` (as `struct sk_msg_md`'s), `local_port` |
/// | 40..56 | `remote_ip6[4]` |
/// | 56..72 | `local_ip6[4]` |
///
/// Like the socket filter's (`crate::prog`, spec §3.19) the layout is NARF's,
/// not `struct __sk_buff`'s: Linux's `data` is a `__u32` at offset 76 that
/// its verifier rewrites into a pointer load, and NARF does not rewrite
/// context accesses (spec §1.6). The fields are the ones
/// `sk_skb_is_valid_access()` lets an SK_SKB program read, with the narrow
/// loads `bpf_skb_is_valid_access()` admits. The packet is writable within
/// `data_end`, as Linux allows SK_SKB direct packet writes.
///
/// // LINUX-GAP: the context is read-only, so the two fields Linux lets an
/// SK_SKB program write (`tc_index`, `priority`) are absent, as are `mark`,
/// `hash`, `cb[]` and the rest of `__sk_buff`.
pub const SK_SKB_CTX: [ArgDesc; SK_SKB_CTX_WORDS] = [
    ArgDesc {
        kind: TypeKind::Ptr {
            kind: PtrKind::Mem,
            key: SK_SKB_DATA_KEY,
        },
        domain: ValidityDomain::NonPreemptible,
        flags: ArgFlags::NONE,
    },
    ArgDesc {
        kind: TypeKind::Ptr {
            kind: PtrKind::MemEnd,
            key: SK_SKB_DATA_KEY,
        },
        domain: ValidityDomain::NonPreemptible,
        flags: ArgFlags::READONLY,
    },
    SK_SKB_WORD,
    SK_SKB_WORD,
    SK_SKB_WORD,
    SK_SKB_WORD,
    SK_SKB_WORD,
    SK_SKB_WORD,
    SK_SKB_WORD,
];

const fn pack(lo: u32, hi: u32) -> u64 {
    (lo as u64) | ((hi as u64) << 32)
}

/// The SK_MSG context over `msg`, whose bytes start at `base`.
fn msg_ctx(base: u64, msg: &SkMsg, m: &SkMeta) -> [u64; MAX_HOOK_CTX_WORDS] {
    let mut ctx = [0u64; MAX_HOOK_CTX_WORDS];
    ctx[0] = base + msg.data as u64;
    ctx[1] = base + msg.data_end as u64;
    ctx[2] = pack(m.family, m.remote_ip4);
    ctx[3] = pack(m.local_ip4, m.remote_ip6[0]);
    ctx[4] = pack(m.remote_ip6[1], m.remote_ip6[2]);
    ctx[5] = pack(m.remote_ip6[3], m.local_ip6[0]);
    ctx[6] = pack(m.local_ip6[1], m.local_ip6[2]);
    ctx[7] = pack(m.local_ip6[3], m.remote_port);
    ctx[8] = pack(m.local_port, msg.size as u32);
    ctx
}

/// The SK_SKB context over a `len`-byte packet at `base`.
fn skb_ctx(base: u64, len: usize, m: &SkMeta) -> [u64; MAX_HOOK_CTX_WORDS] {
    let mut ctx = [0u64; MAX_HOOK_CTX_WORDS];
    ctx[0] = base;
    ctx[1] = base + len as u64;
    ctx[2] = pack(len as u32, m.family);
    ctx[3] = pack(m.remote_ip4, m.local_ip4);
    ctx[4] = pack(m.remote_port, m.local_port);
    ctx[5] = pack(m.remote_ip6[0], m.remote_ip6[1]);
    ctx[6] = pack(m.remote_ip6[2], m.remote_ip6[3]);
    ctx[7] = pack(m.local_ip6[0], m.local_ip6[1]);
    ctx[8] = pack(m.local_ip6[2], m.local_ip6[3]);
    ctx
}

/// The word of [`SK_MSG_CTX`] that holds `size` in its upper half.
const SK_MSG_SIZE_WORD: usize = 8;

// ── per-CPU run state ──────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum RunKind {
    Msg,
    Skb,
}

/// What a sockmap program's helpers record during one run.
#[derive(Debug)]
struct SkRun {
    kind: RunKind,
    apply_bytes: u32,
    cork_bytes: u32,
    redir: Option<Redirect>,
    skb_len: u32,
}

/// The run state of the sockmap program running on each CPU, or null.
///
/// Set by [`with_run`] around a program run that holds IRQs masked, so between
/// set and clear the CPU cannot change and nothing else on it can run a
/// program that reaches the slot; the helpers below read it on the same CPU.
static SK_RUN: [AtomicPtr<SkRun>; MAX_CPUS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_CPUS];

/// Run `f` with `st` published as this CPU's sockmap run state, IRQs masked.
fn with_run<R>(st: &mut SkRun, f: impl FnOnce() -> R) -> R {
    narf_lib::sync::without_interrupts(|| {
        let slot = &SK_RUN[current_cpu()];
        let prev = slot.swap(st as *mut SkRun, Ordering::AcqRel);
        let r = f();
        slot.store(prev, Ordering::Release);
        r
    })
}

/// The run state of the program running on this CPU, if it is a sockmap
/// program of `kind`.
fn run_state<R>(kind: RunKind, f: impl FnOnce(&mut SkRun) -> R) -> Option<R> {
    let p = SK_RUN[current_cpu()].load(Ordering::Acquire);
    if p.is_null() {
        return None;
    }
    // SAFETY: `with_run` published `p` on this CPU with IRQs masked, for the
    // run of the one program executing here, and clears it before the
    // `SkRun` it points to goes out of scope. A helper runs inside that
    // program, synchronously, so the pointee is live and nothing else holds a
    // reference to it while `f` runs.
    let st = unsafe { &mut *p };
    (st.kind == kind).then(|| f(st))
}

/// `bpf_prog_run_pin_on_cpu` for an SK_MSG program over `msg` (`sk_psock_msg_verdict`
/// less the verdict mapping, which the psock does). Returns the program's
/// result; a program that cannot run, or traps, is `SK_DROP`.
pub(crate) fn run_msg(prog: &BpfProg, msg: &mut SkMsg, meta: &SkMeta) -> u32 {
    let mut st = SkRun {
        kind: RunKind::Msg,
        apply_bytes: msg.apply_bytes,
        cork_bytes: msg.cork_bytes,
        redir: None,
        skb_len: 0,
    };
    let cap = msg.buf.len();
    let base = msg.buf.as_ptr() as u64;
    let ctx = msg_ctx(base, msg, meta);
    let ran = with_run(&mut st, || {
        prog.run_hook(ctx, SK_MSG_CTX_WORDS, &mut msg.buf[..])
    });
    let Some((outcome, out)) = ran else {
        return SK_DROP;
    };
    // The intrinsics move `data` / `data_end` and the size within the
    // buffer; anything else would be the two halves disagreeing, and the
    // message is left as it was.
    let (d, e) = (out[0].wrapping_sub(base), out[1].wrapping_sub(base));
    let size = (out[SK_MSG_SIZE_WORD] >> 32) as usize;
    if d <= e && (e as usize) <= cap && size <= cap {
        msg.data = d as usize;
        msg.data_end = e as usize;
        msg.size = size;
    }
    msg.apply_bytes = st.apply_bytes;
    msg.cork_bytes = st.cork_bytes;
    msg.redir = st.redir.take();
    match outcome {
        Outcome::Returned(v) => v as u32,
        Outcome::Trapped(_) => {
            msg.redir = None;
            SK_DROP
        }
    }
}

/// Run an SK_SKB verdict over `skb`. As [`run_msg`].
pub(crate) fn run_skb_verdict(prog: &BpfProg, skb: &mut SkSkb, meta: &SkMeta) -> u32 {
    let len = skb.data.len();
    let mut st = SkRun {
        kind: RunKind::Skb,
        apply_bytes: 0,
        cork_bytes: 0,
        redir: None,
        skb_len: len as u32,
    };
    let base = skb.data.as_ptr() as u64;
    let ctx = skb_ctx(base, len, meta);
    let ran = with_run(&mut st, || {
        prog.run_hook(ctx, SK_SKB_CTX_WORDS, &mut skb.data[..])
    });
    let Some((outcome, _)) = ran else {
        return SK_DROP;
    };
    skb.redir = st.redir.take();
    match outcome {
        Outcome::Returned(v) => v as u32,
        Outcome::Trapped(_) => {
            skb.redir = None;
            SK_DROP
        }
    }
}

/// Run an SK_SKB stream parser over the head of the message in progress
/// (`sk_psock_strp_parse`). The program sees a private copy, so a parser
/// cannot change the stream it measures. A program that cannot run, or traps,
/// reports `-EPROTO`, which aborts the parser.
pub(crate) fn run_skb_parser(prog: &BpfProg, head: &[u8], meta: &SkMeta) -> i64 {
    const EPROTO: i64 = 71;
    let mut copy = head.to_vec();
    let mut st = SkRun {
        kind: RunKind::Skb,
        apply_bytes: 0,
        cork_bytes: 0,
        redir: None,
        skb_len: copy.len() as u32,
    };
    let base = copy.as_ptr() as u64;
    let ctx = skb_ctx(base, copy.len(), meta);
    let ran = with_run(&mut st, || {
        prog.run_hook(ctx, SK_SKB_CTX_WORDS, &mut copy[..])
    });
    match ran {
        // The parser's `int` return: a length, 0, or a negative errno.
        Some((Outcome::Returned(v), _)) => i64::from(v as u32 as i32),
        _ => -EPROTO,
    }
}

// ── helpers ────────────────────────────────────────────────────────

/// An SK_MSG / SK_SKB context argument for a helper that may change the
/// packet (`bpf_msg_pull_data`, `bpf_skb_pull_data`, …): writable, so the
/// verifier forgets every proven packet bound at the call, as Linux's
/// `bpf_helper_changes_pkt_data` makes it. Never dereferenced.
#[derive(Copy, Clone, Debug)]
pub struct SkCtx(u64);

// SAFETY: stores the register verbatim and never dereferences it.
unsafe impl BpfType for SkCtx {
    const DESC: ArgDesc = ArgDesc {
        kind: TypeKind::Ptr {
            kind: PtrKind::Ctx,
            key: TypeKey::NONE,
        },
        domain: ValidityDomain::NonPreemptible,
        flags: ArgFlags::NONE,
    };
    const LEGAL_IN_RET: bool = false;
    #[inline]
    unsafe fn from_raw(raw: u64, _next: u64) -> Self {
        Self(raw)
    }
    #[inline]
    fn into_raw(self) -> u64 {
        self.0
    }
}

/// An SK_MSG / SK_SKB context argument for a helper that leaves the packet
/// alone (the redirect, apply and cork helpers): read-only, so proven packet
/// bounds survive the call. Never dereferenced.
#[derive(Copy, Clone, Debug)]
pub struct SkCtxRo(u64);

// SAFETY: as `SkCtx`.
unsafe impl BpfType for SkCtxRo {
    const DESC: ArgDesc = ArgDesc {
        kind: TypeKind::Ptr {
            kind: PtrKind::Ctx,
            key: TypeKey::NONE,
        },
        domain: ValidityDomain::NonPreemptible,
        flags: ArgFlags::READONLY,
    };
    const LEGAL_IN_RET: bool = false;
    #[inline]
    unsafe fn from_raw(raw: u64, _next: u64) -> Self {
        Self(raw)
    }
    #[inline]
    fn into_raw(self) -> u64 {
        self.0
    }
}

/// The map a helper was handed.
///
/// # Safety
///
/// As `crate::map::map_of`: the verifier proved the register a map handle at
/// offset zero, and the program's `Arc` keeps the map alive.
unsafe fn map_ref(handle: &crate::types::Trusted<BpfMap>) -> &BpfMap {
    // SAFETY: forwarded.
    unsafe { &*handle.as_ptr() }
}

/// `__sock_map_lookup_elem` / `__sock_hash_lookup_elem` plus
/// `sock_map_redirect_allowed`, for the redirect helpers. `None` for a miss,
/// a map of another kind, or a socket a redirect may not target.
fn redirect_target(map: &BpfMap, key: &[u8], hash: bool) -> Option<Arc<Psock>> {
    let sm = map.sockmap()?;
    if sm.is_hash() != hash {
        return None;
    }
    sm.lookup_psock(key).filter(|p| p.redirect_allowed())
}

/// Record a redirect for the running program of `kind`. `SK_PASS` once
/// recorded, `SK_DROP` for flags other than `BPF_F_INGRESS` or a miss.
fn record_redirect(kind: RunKind, map: &BpfMap, key: &[u8], hash: bool, flags: u64) -> u64 {
    if flags & !BPF_F_INGRESS != 0 {
        return u64::from(SK_DROP);
    }
    let Some(target) = redirect_target(map, key, hash) else {
        return u64::from(SK_DROP);
    };
    let ingress = flags & BPF_F_INGRESS != 0;
    run_state(kind, |st| {
        st.redir = Some(Redirect { target, ingress });
        u64::from(SK_PASS)
    })
    .unwrap_or(u64::from(SK_DROP))
}

crate::kfunc! {
    /// `bpf_msg_apply_bytes(msg, bytes)`: apply this verdict to the next
    /// `bytes` bytes of the stream rather than to this message only. Returns 0.
    #[context(Atomic)]
    pub fn bpf_msg_apply_bytes(msg: SkCtxRo, bytes: u32) -> i64 {
        let _ = msg;
        run_state(RunKind::Msg, |st| st.apply_bytes = bytes).map_or(-i64::from(EINVAL), |()| 0)
    }

    /// `bpf_msg_cork_bytes(msg, bytes)`: hold the data until `bytes` bytes
    /// have accumulated, then run the verdict once over all of them. Returns 0.
    #[context(Atomic)]
    pub fn bpf_msg_cork_bytes(msg: SkCtxRo, bytes: u32) -> i64 {
        let _ = msg;
        run_state(RunKind::Msg, |st| st.cork_bytes = bytes).map_or(-i64::from(EINVAL), |()| 0)
    }

    /// `bpf_msg_redirect_map(msg, map, key, flags)`: send this message to the
    /// socket a sockmap holds at `key` — to its receive queue with
    /// `BPF_F_INGRESS`, out of it otherwise. `SK_PASS` once recorded,
    /// `SK_DROP` for any other flag, a miss, or a listening socket.
    #[context(Atomic)]
    pub fn bpf_msg_redirect_map(msg: SkCtxRo, map: crate::types::Trusted<BpfMap>, key: u32, flags: u64) -> u64 {
        let _ = msg;
        // SAFETY: see `map_ref`.
        let map = unsafe { map_ref(&map) };
        record_redirect(RunKind::Msg, map, &key.to_le_bytes(), false, flags)
    }

    /// `bpf_msg_redirect_hash(msg, map, key, flags)`: as
    /// [`bpf_msg_redirect_map`] for a sockhash, the key a `key_len`-byte
    /// region.
    #[context(Atomic)]
    pub fn bpf_msg_redirect_hash(msg: SkCtxRo, map: crate::types::Trusted<BpfMap>, key: &[u8], _key_len: u64, flags: u64) -> u64 {
        let _ = msg;
        // SAFETY: see `map_ref`.
        let map = unsafe { map_ref(&map) };
        record_redirect(RunKind::Msg, map, key, true, flags)
    }

    /// `bpf_sk_redirect_map(skb, map, key, flags)`: as
    /// [`bpf_msg_redirect_map`], for a received message.
    #[context(Atomic)]
    pub fn bpf_sk_redirect_map(skb: SkCtxRo, map: crate::types::Trusted<BpfMap>, key: u32, flags: u64) -> u64 {
        let _ = skb;
        // SAFETY: see `map_ref`.
        let map = unsafe { map_ref(&map) };
        record_redirect(RunKind::Skb, map, &key.to_le_bytes(), false, flags)
    }

    /// `bpf_sk_redirect_hash(skb, map, key, flags)`: as
    /// [`bpf_sk_redirect_map`] for a sockhash.
    #[context(Atomic)]
    pub fn bpf_sk_redirect_hash(skb: SkCtxRo, map: crate::types::Trusted<BpfMap>, key: &[u8], _key_len: u64, flags: u64) -> u64 {
        let _ = skb;
        // SAFETY: see `map_ref`.
        let map = unsafe { map_ref(&map) };
        record_redirect(RunKind::Skb, map, key, true, flags)
    }

    /// `bpf_skb_pull_data(skb, len)` for SK_SKB (`sk_skb_pull_data`): make
    /// the first `len` bytes (all of them for 0) directly readable and
    /// writable. NARF's packet is always linear, so this succeeds unless
    /// `len` is past the packet (`-ENOMEM`, `pskb_may_pull` failing); either
    /// way the verifier forgets the proven packet bounds.
    #[context(Atomic)]
    pub fn bpf_skb_pull_data(skb: SkCtx, len: u32) -> i64 {
        let _ = skb;
        run_state(RunKind::Skb, |st| {
            if len > st.skb_len {
                -i64::from(ENOMEM)
            } else {
                0
            }
        })
        .unwrap_or(-i64::from(EINVAL))
    }

    /// `bpf_msg_pull_data(msg, start, end, flags)`: make `[start, end)` of the
    /// message the window `data` / `data_end` cover. `-EINVAL` for flags, an
    /// empty or inverted range, or a range past the message. Interpreter
    /// intrinsic; this body never runs.
    #[context(Atomic)]
    pub fn bpf_msg_pull_data(msg: SkCtx, start: u32, end: u32, flags: u64) -> i64 {
        let _ = (msg, start, end, flags);
        -i64::from(EINVAL)
    }

    /// `bpf_msg_push_data(msg, start, len, flags)`: insert `len` zero bytes
    /// at `start`. 0 for `len == 0`; `-EINVAL` for flags or `start` past the
    /// end; `-ENOMEM` past the message's push room. Interpreter intrinsic;
    /// this body never runs.
    #[context(Atomic)]
    pub fn bpf_msg_push_data(msg: SkCtx, start: u32, len: u32, flags: u64) -> i64 {
        let _ = (msg, start, len, flags);
        -i64::from(EINVAL)
    }

    /// `bpf_msg_pop_data(msg, start, len, flags)`: remove `len` bytes at
    /// `start`. 0 for `len == 0`; `-EINVAL` for flags or a range not inside
    /// the message. Interpreter intrinsic; this body never runs.
    #[context(Atomic)]
    pub fn bpf_msg_pop_data(msg: SkCtx, start: u32, len: u32, flags: u64) -> i64 {
        let _ = (msg, start, len, flags);
        -i64::from(EINVAL)
    }
}

/// The kfunc id of `bpf_msg_pull_data`.
pub const MSG_PULL_DATA_ID: i32 = fnv1a32_nonzero("bpf_msg_pull_data") as i32;
/// The kfunc id of `bpf_msg_push_data`.
pub const MSG_PUSH_DATA_ID: i32 = fnv1a32_nonzero("bpf_msg_push_data") as i32;
/// The kfunc id of `bpf_msg_pop_data`.
pub const MSG_POP_DATA_ID: i32 = fnv1a32_nonzero("bpf_msg_pop_data") as i32;
const MSG_APPLY_BYTES_ID: i32 = fnv1a32_nonzero("bpf_msg_apply_bytes") as i32;
const MSG_CORK_BYTES_ID: i32 = fnv1a32_nonzero("bpf_msg_cork_bytes") as i32;
const MSG_REDIRECT_MAP_ID: i32 = fnv1a32_nonzero("bpf_msg_redirect_map") as i32;
const MSG_REDIRECT_HASH_ID: i32 = fnv1a32_nonzero("bpf_msg_redirect_hash") as i32;
const SK_REDIRECT_MAP_ID: i32 = fnv1a32_nonzero("bpf_sk_redirect_map") as i32;
const SK_REDIRECT_HASH_ID: i32 = fnv1a32_nonzero("bpf_sk_redirect_hash") as i32;
/// The kfunc id of `bpf_skb_pull_data`.
pub const SKB_PULL_DATA_ID: i32 = fnv1a32_nonzero("bpf_skb_pull_data") as i32;

/// Whether `id` is one of the SK_MSG message intrinsics the interpreter
/// services and the JIT refuses.
#[must_use]
pub fn is_msg_intrinsic(id: i32) -> bool {
    id == MSG_PULL_DATA_ID || id == MSG_PUSH_DATA_ID || id == MSG_POP_DATA_ID
}

/// Whether `id` is a helper only `BPF_PROG_TYPE_SK_MSG` may call
/// (`sk_msg_func_proto`).
#[must_use]
pub fn is_sk_msg_kfunc(id: i32) -> bool {
    is_msg_intrinsic(id)
        || id == MSG_APPLY_BYTES_ID
        || id == MSG_CORK_BYTES_ID
        || id == MSG_REDIRECT_MAP_ID
        || id == MSG_REDIRECT_HASH_ID
}

/// Whether `id` is a helper only `BPF_PROG_TYPE_SK_SKB` may call
/// (`sk_skb_func_proto`).
#[must_use]
pub fn is_sk_skb_kfunc(id: i32) -> bool {
    id == SK_REDIRECT_MAP_ID || id == SK_REDIRECT_HASH_ID || id == SKB_PULL_DATA_ID
}

/// Whether calling `id` changes an SK_SKB packet
/// (`bpf_helper_changes_pkt_data`), which a stream parser may not do.
#[must_use]
pub fn changes_pkt_data(id: i32) -> bool {
    id == SKB_PULL_DATA_ID || is_msg_intrinsic(id)
}

/// The SK_MSG message intrinsics, over the interpreter's packet region (the
/// message buffer) and context words: R2..R4 are the helper's arguments.
/// Returns the helper's result. Every bound is checked here against the
/// region, whatever the context words say.
pub(crate) fn msg_intrinsic(
    id: i32,
    region: Option<&mut [u8]>,
    ctx: &mut [u64; MAX_HOOK_CTX_WORDS],
    args: [u64; 3],
) -> u64 {
    let einval = (-i64::from(EINVAL)) as u64;
    let Some(buf) = region else {
        return einval;
    };
    let base = buf.as_ptr() as u64;
    let cap = buf.len();
    let size = (ctx[SK_MSG_SIZE_WORD] >> 32) as usize;
    if size > cap {
        return einval;
    }
    let (a, b, flags) = (args[0] as u32 as usize, args[1] as u32 as usize, args[2]);
    let set_size = |ctx: &mut [u64; MAX_HOOK_CTX_WORDS], size: usize| {
        ctx[SK_MSG_SIZE_WORD] = (ctx[SK_MSG_SIZE_WORD] & 0xffff_ffff) | ((size as u64) << 32);
        // sk_msg_compute_data_pointers: the window is the whole message.
        ctx[0] = base;
        ctx[1] = base + size as u64;
    };
    if id == MSG_PULL_DATA_ID {
        // bpf_msg_pull_data(msg, start, end, flags).
        let (start, end) = (a, b);
        if flags != 0 || end <= start || start >= size || end > size {
            return einval;
        }
        ctx[0] = base + start as u64;
        ctx[1] = base + end as u64;
        return 0;
    }
    if flags != 0 {
        return einval;
    }
    let (start, len) = (a, b);
    if len == 0 {
        return 0;
    }
    if id == MSG_PUSH_DATA_ID {
        if start > size {
            return einval;
        }
        let Some(new) = size.checked_add(len).filter(|n| *n <= cap) else {
            return (-i64::from(ENOMEM)) as u64;
        };
        buf.copy_within(start..size, start + len);
        buf[start..start + len].fill(0);
        set_size(ctx, new);
        0
    } else {
        // bpf_msg_pop_data.
        let last = start as u64 + len as u64;
        if start >= size || last > size as u64 {
            return einval;
        }
        buf.copy_within(start + len..size, start);
        buf[size - len..size].fill(0);
        set_size(ctx, size - len);
        0
    }
}

// ── the map ────────────────────────────────────────────────────────

/// Which of a map's four program slots (`struct sk_psock_progs`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Which {
    /// `BPF_SK_MSG_VERDICT` (Linux's `msg_parser`).
    MsgVerdict = 0,
    /// `BPF_SK_SKB_STREAM_PARSER`.
    StreamParser = 1,
    /// `BPF_SK_SKB_STREAM_VERDICT`.
    StreamVerdict = 2,
    /// `BPF_SK_SKB_VERDICT`.
    SkbVerdict = 3,
}

impl Which {
    /// The slot an `enum bpf_attach_type` value names, or `None` for one
    /// that is not a sockmap attach type.
    #[must_use]
    pub const fn from_attach_type(t: u32) -> Option<Which> {
        match t {
            BPF_SK_MSG_VERDICT => Some(Which::MsgVerdict),
            BPF_SK_SKB_STREAM_PARSER => Some(Which::StreamParser),
            BPF_SK_SKB_STREAM_VERDICT => Some(Which::StreamVerdict),
            BPF_SK_SKB_VERDICT => Some(Which::SkbVerdict),
            _ => None,
        }
    }

    /// The attach type.
    #[must_use]
    pub const fn attach_type(self) -> u32 {
        match self {
            Which::MsgVerdict => BPF_SK_MSG_VERDICT,
            Which::StreamParser => BPF_SK_SKB_STREAM_PARSER,
            Which::StreamVerdict => BPF_SK_SKB_STREAM_VERDICT,
            Which::SkbVerdict => BPF_SK_SKB_VERDICT,
        }
    }

    /// The program type the slot takes (`attach_type_to_prog_type`).
    #[must_use]
    pub const fn prog_type(self) -> u32 {
        match self {
            Which::MsgVerdict => BPF_PROG_TYPE_SK_MSG,
            _ => BPF_PROG_TYPE_SK_SKB,
        }
    }
}

#[derive(Debug, Default)]
struct MapProgs {
    progs: [Option<Arc<BpfProg>>; 4],
    /// The id of the link holding each slot, 0 for none.
    links: [u32; 4],
}

impl MapProgs {
    /// `sock_map_prog_link_lookup`'s refusal: the two receive verdicts
    /// exclude each other.
    fn other_verdict_set(&self, which: Which) -> bool {
        let other = match which {
            Which::StreamVerdict => Which::SkbVerdict,
            Which::SkbVerdict => Which::StreamVerdict,
            _ => return false,
        };
        self.progs[other as usize].is_some()
    }
}

/// Sockhash storage: a fixed-capacity chained table whose buckets,
/// keys and values all live in BPF-keyed storage (see
/// [`crate::storage`]), preallocated at map creation like every
/// other map kind — no allocation on the update path, and no
/// heap-node structure whose nodes would land in whichever domain
/// inserted them. `next_key` keeps the ordered-walk semantics by
/// scanning for the smallest key past the given one.
#[derive(Debug)]
struct SockHash {
    key_size: usize,
    buckets: crate::storage::KeyedVec<u32>,
    keys: crate::storage::KeyedVec<u8>,
    vals: crate::storage::KeyedVec<Option<Arc<Psock>>>,
    link: crate::storage::KeyedVec<u32>,
    live: crate::storage::KeyedVec<bool>,
    free: u32,
    count: usize,
}

const SOCK_NIL: u32 = u32::MAX;

impl SockHash {
    fn new(attr: MapAttr) -> Result<Self, MapError> {
        let n = attr.max_entries as usize;
        let key_size = attr.key_size as usize;
        let bucket_count = (n * 2).next_power_of_two().max(1);
        let buckets = crate::storage::KeyedVec::from_fn(bucket_count, |_| SOCK_NIL)?;
        let keys =
            crate::storage::KeyedVec::zeroed(n.checked_mul(key_size).ok_or(MapError::TooBig)?)?;
        let vals = crate::storage::KeyedVec::<Option<Arc<Psock>>>::zeroed(n)?;
        let link =
            crate::storage::KeyedVec::from_fn(
                n,
                |i| {
                    if i + 1 < n {
                        i as u32 + 1
                    } else {
                        SOCK_NIL
                    }
                },
            )?;
        let live = crate::storage::KeyedVec::<bool>::zeroed(n)?;
        Ok(Self {
            key_size,
            buckets,
            keys,
            vals,
            link,
            live,
            free: if n == 0 { SOCK_NIL } else { 0 },
            count: 0,
        })
    }

    fn key_at(&self, i: usize) -> &[u8] {
        &self.keys[i * self.key_size..][..self.key_size]
    }

    fn bucket_of(&self, key: &[u8]) -> usize {
        // FNV-1a; the table is chained, so hash quality only bounds
        // chain length, and keys are not attacker-chosen beyond what
        // a sockhash update already admits.
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &b in key {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        (h as usize) & (self.buckets.len() - 1)
    }

    /// Index of the live entry holding `key`, if any. Storage scope
    /// must be open.
    fn find(&self, key: &[u8]) -> Option<usize> {
        let mut cur = self.buckets[self.bucket_of(key)];
        while cur != SOCK_NIL {
            let i = cur as usize;
            if self.key_at(i) == key {
                return Some(i);
            }
            cur = self.link[i];
        }
        None
    }

    fn get(&self, key: &[u8]) -> Option<Arc<Psock>> {
        let i = self.find(key)?;
        self.vals[i].clone()
    }

    fn contains(&self, key: &[u8]) -> bool {
        self.find(key).is_some()
    }

    /// Insert or replace; returns the displaced psock. Caller has
    /// checked capacity for a new key. Storage scope must be open.
    fn insert(&mut self, key: &[u8], psock: Arc<Psock>) -> Option<Arc<Psock>> {
        if let Some(i) = self.find(key) {
            return self.vals[i].replace(psock);
        }
        let i = self.free as usize;
        debug_assert!(self.free != SOCK_NIL);
        self.free = self.link[i];
        self.keys[i * self.key_size..][..self.key_size].copy_from_slice(key);
        self.vals[i] = Some(psock);
        self.live[i] = true;
        let b = self.bucket_of(key);
        self.link[i] = self.buckets[b];
        self.buckets[b] = i as u32;
        self.count += 1;
        None
    }

    fn remove(&mut self, key: &[u8]) -> Option<Arc<Psock>> {
        let b = self.bucket_of(key);
        let mut cur = self.buckets[b];
        let mut prev = SOCK_NIL;
        while cur != SOCK_NIL {
            let i = cur as usize;
            if self.key_at(i) == key {
                if prev == SOCK_NIL {
                    self.buckets[b] = self.link[i];
                } else {
                    self.link[prev as usize] = self.link[i];
                }
                let old = self.vals[i].take();
                self.live[i] = false;
                self.link[i] = self.free;
                self.free = cur;
                self.count -= 1;
                return old;
            }
            prev = cur;
            cur = self.link[i];
        }
        None
    }

    /// Smallest live key strictly past `after`, or the smallest
    /// overall when `after` is `None` or not held — the ordered
    /// walk `sock_hash_get_next_key` exposes. Storage scope open.
    fn next_key(&self, after: Option<&[u8]>) -> Option<Vec<u8>> {
        let held = after.is_some_and(|k| self.contains(k));
        let mut best: Option<&[u8]> = None;
        for i in 0..self.live.len() {
            if !self.live[i] {
                continue;
            }
            let k = self.key_at(i);
            if held && k <= after.unwrap() {
                continue;
            }
            if best.is_none_or(|b| k < b) {
                best = Some(k);
            }
        }
        best.map(<[u8]>::to_vec)
    }

    /// Take the entries from place `from` on until `out` is full. `true` when
    /// there are none left. Storage scope must be open.
    fn drain(&mut self, from: &mut usize, out: &mut Vec<(Vec<u8>, Arc<Psock>)>) -> bool {
        while *from < self.live.len() && out.len() < out.capacity() {
            let i = *from;
            if self.live[i] {
                if let Some(p) = self.vals[i].take() {
                    out.push((key_out(self.key_at(i)), p));
                }
                self.live[i] = false;
                self.count -= 1;
            }
            *from += 1;
        }
        *from == self.live.len()
    }
}

/// A copy of `key` for use after the storage scope, which is open here: what
/// the scope allocates for itself is out of reach once it ends.
fn key_out(key: &[u8]) -> Vec<u8> {
    narf_lib::sync::with_shared_alloc(|| key.to_vec())
}

#[derive(Debug)]
enum Slots {
    Array(crate::storage::KeyedVec<Option<Arc<Psock>>>),
    Hash(SockHash),
}

/// A sockmap or sockhash: the storage behind `MapKind::SockMap` /
/// `MapKind::SockHash`.
#[derive(Debug)]
pub struct SockMap {
    attr: MapAttr,
    me: Weak<SockMap>,
    slots: IrqSafeSpinLock<Slots>,
    progs: IrqSafeSpinLock<MapProgs>,
}

impl SockMap {
    /// `sock_map_alloc` / `sock_hash_alloc`'s shape rules.
    ///
    /// # Errors
    ///
    /// [`MapError::Invalid`] for no entries, a sockmap key that is not 4
    /// bytes, an empty sockhash key, or a value that is not a 4- or 8-byte fd;
    /// [`MapError::TooBig`] for a sockhash key past `MAX_BPF_STACK`.
    pub fn check_attr(attr: MapAttr) -> Result<(), MapError> {
        if attr.max_entries == 0 || !matches!(attr.value_size, 4 | 8) {
            return Err(MapError::Invalid);
        }
        match attr.kind {
            MapKind::SockMap if attr.key_size != 4 => Err(MapError::Invalid),
            MapKind::SockHash if attr.key_size == 0 => Err(MapError::Invalid),
            MapKind::SockHash if attr.key_size > crate::map::MAX_KEY_SIZE => Err(MapError::TooBig),
            _ => Ok(()),
        }
    }

    /// Bytes the map's slots cost, for its cgroup charge.
    #[must_use]
    pub fn footprint(attr: MapAttr) -> u64 {
        let ptr = core::mem::size_of::<Option<Arc<Psock>>>() as u64;
        let n = u64::from(attr.max_entries);
        if attr.kind == MapKind::SockMap {
            ptr * n
        } else {
            // Charged as if full: the key, the pointer and a tree node's
            // share of overhead.
            (u64::from(attr.key_size) + ptr + 48) * n
        }
    }

    /// An empty map of `attr`'s shape.
    ///
    /// # Errors
    ///
    /// [`MapError::NoMemory`] if the slots cannot be allocated.
    pub fn new(attr: MapAttr) -> Result<Arc<Self>, MapError> {
        Self::check_attr(attr)?;
        let slots = if attr.kind == MapKind::SockMap {
            Slots::Array(crate::storage::KeyedVec::<Option<Arc<Psock>>>::zeroed(
                attr.max_entries as usize,
            )?)
        } else {
            Slots::Hash(SockHash::new(attr)?)
        };
        Ok(Arc::new_cyclic(|me| Self {
            attr,
            me: me.clone(),
            slots: IrqSafeSpinLock::new(slots),
            progs: IrqSafeSpinLock::new(MapProgs::default()),
        }))
    }

    /// Whether this is a sockhash.
    #[must_use]
    pub fn is_hash(&self) -> bool {
        self.attr.kind == MapKind::SockHash
    }

    fn ident(&self) -> *const () {
        self as *const Self as *const ()
    }

    fn index(&self, key: &[u8]) -> Option<usize> {
        let k: [u8; 4] = key.get(..4)?.try_into().ok()?;
        Some(u32::from_le_bytes(k) as usize)
    }

    /// The psock at `key`, for the redirect helpers. Runs with IRQs masked.
    #[must_use]
    pub fn lookup_psock(&self, key: &[u8]) -> Option<Arc<Psock>> {
        let _storage = crate::storage::enter_storage();
        let g = self.slots.lock();
        match &*g {
            Slots::Array(v) => {
                let i = self.index(key)?;
                v.get(i)?.clone()
            }
            Slots::Hash(h) => h.get(key),
        }
    }

    /// The map's programs, as the psock of a socket added now takes them.
    fn psock_progs(&self) -> PsockProgs {
        let g = self.progs.lock();
        let dynp = |p: &Option<Arc<BpfProg>>| -> Option<Arc<dyn PsockProg>> {
            p.as_ref().map(|p| Arc::clone(p) as Arc<dyn PsockProg>)
        };
        PsockProgs {
            msg_verdict: dynp(&g.progs[Which::MsgVerdict as usize]),
            stream_parser: dynp(&g.progs[Which::StreamParser as usize]),
            stream_verdict: dynp(&g.progs[Which::StreamVerdict as usize]),
            skb_verdict: dynp(&g.progs[Which::SkbVerdict as usize]),
        }
    }

    /// `sock_map_update_common`'s checks before it links the socket:
    /// `EINVAL` for flags past `BPF_EXIST` or a key of the wrong width,
    /// `E2BIG` for a sockmap index past `max_entries`.
    ///
    /// # Errors
    ///
    /// As described.
    pub fn precheck(&self, key: &[u8], flags: u64) -> Result<(), i32> {
        if flags > BPF_EXIST || key.len() != self.attr.key_size as usize {
            return Err(EINVAL);
        }
        if !self.is_hash() && self.index(key).ok_or(EINVAL)? >= self.attr.max_entries as usize {
            return Err(E2BIG);
        }
        Ok(())
    }

    /// Put `psock` at `key` (`sock_map_update_common` /
    /// `sock_hash_update_common`). The socket's suitability and state are
    /// the caller's to check (`sock_map_update_elem_sys`).
    ///
    /// # Errors
    ///
    /// A positive errno: `EINVAL` for flags past `BPF_EXIST`, `E2BIG` for a
    /// sockmap index past `max_entries` or a full sockhash, `EBUSY` when the
    /// socket already runs a program of a kind this map sets, `EEXIST` /
    /// `ENOENT` for `BPF_NOEXIST` / `BPF_EXIST` against the slot.
    pub fn update(&self, key: &[u8], psock: &Arc<Psock>, flags: u64) -> Result<(), i32> {
        self.precheck(key, flags)?;
        let me: Weak<dyn PsockMap> = self.me.clone();
        psock.link(me, key.to_vec(), &self.psock_progs())?;
        let placed = {
            let _storage = crate::storage::enter_storage();
            let mut g = self.slots.lock();
            match &mut *g {
                Slots::Array(v) => {
                    let i = self.index(key).unwrap_or(usize::MAX);
                    match v.get_mut(i) {
                        None => Err(E2BIG),
                        Some(slot) if slot.is_some() && flags == BPF_NOEXIST => Err(EEXIST),
                        Some(slot) if slot.is_none() && flags == BPF_EXIST => Err(ENOENT),
                        Some(slot) => Ok(slot.replace(Arc::clone(psock))),
                    }
                }
                Slots::Hash(h) => {
                    let present = h.contains(key);
                    if present && flags == BPF_NOEXIST {
                        Err(EEXIST)
                    } else if !present && flags == BPF_EXIST {
                        Err(ENOENT)
                    } else if !present && h.count >= self.attr.max_entries as usize {
                        // sock_hash_alloc_elem: the element count is the bound.
                        Err(E2BIG)
                    } else {
                        Ok(h.insert(key, Arc::clone(psock)))
                    }
                }
            }
        };
        match placed {
            Ok(old) => {
                if let Some(old) = old {
                    unref(&old, self.ident(), key);
                }
                // The connection ended while it was being added: its unhash
                // looked for the entry before it was there.
                if !psock.is_live() {
                    self.unlink(key, psock);
                }
                Ok(())
            }
            Err(e) => {
                unref(psock, self.ident(), key);
                Err(e)
            }
        }
    }

    /// Remove the entry at `key` (`sock_map_delete_elem` /
    /// `sock_hash_delete_elem`).
    fn remove(&self, key: &[u8]) -> Result<(), MapError> {
        let old = {
            let _storage = crate::storage::enter_storage();
            let mut g = self.slots.lock();
            match &mut *g {
                Slots::Array(v) => {
                    let i = self.index(key).ok_or(MapError::Invalid)?;
                    v.get_mut(i)
                        .ok_or(MapError::Invalid)?
                        .take()
                        .ok_or(MapError::Invalid)?
                }
                Slots::Hash(h) => h.remove(key).ok_or(MapError::NotFound)?,
            }
        };
        unref(&old, self.ident(), key);
        Ok(())
    }

    /// The program in slot `which`, if any.
    #[must_use]
    pub fn prog(&self, which: Which) -> Option<Arc<BpfProg>> {
        self.progs.lock().progs[which as usize].clone()
    }

    /// `sock_map_prog_update`.
    ///
    /// The four cases: prog attach (`prog`, no `old`, no `link`), prog detach
    /// (`old` only), link attach (`prog` and `link`), link detach (`old` and
    /// `link`).
    fn prog_update(
        &self,
        which: Which,
        prog: Option<&Arc<BpfProg>>,
        old: Option<&Arc<BpfProg>>,
        link: u32,
    ) -> Result<(), i32> {
        let mut g = self.progs.lock();
        if g.other_verdict_set(which) {
            return Err(EBUSY);
        }
        // sock_map_prog_attach_check: a stream parser only measures.
        if which == Which::StreamParser && prog.is_some_and(|p| p.sk_changes_pkt_data()) {
            return Err(EINVAL);
        }
        let i = which as usize;
        if (link == 0 || prog.is_some()) && g.links[i] != 0 {
            return Err(EBUSY);
        }
        if let Some(old) = old {
            // psock_replace_prog.
            if !g.progs[i].as_ref().is_some_and(|p| Arc::ptr_eq(p, old)) {
                return Err(ENOENT);
            }
            g.progs[i] = prog.cloned();
            g.links[i] = 0;
        } else {
            g.progs[i] = prog.cloned();
            if link != 0 {
                g.links[i] = link;
            }
        }
        Ok(())
    }

    /// `BPF_PROG_ATTACH`: put `prog` in slot `which`, replacing what is
    /// there. Sockets already in the map keep the programs they were added
    /// with.
    ///
    /// # Errors
    ///
    /// `EBUSY` when a link holds the slot or the other receive verdict is set,
    /// `EINVAL` for a stream parser that changes the packet.
    pub fn prog_attach(&self, which: Which, prog: &Arc<BpfProg>) -> Result<(), i32> {
        self.prog_update(which, Some(prog), None, 0)
    }

    /// `BPF_PROG_DETACH`: empty slot `which` if it holds `prog`.
    ///
    /// # Errors
    ///
    /// `ENOENT` when it does not, `EBUSY` when a link holds the slot or the
    /// other receive verdict is set.
    pub fn prog_detach(&self, which: Which, prog: &Arc<BpfProg>) -> Result<(), i32> {
        self.prog_update(which, None, Some(prog), 0)
    }

    /// `sock_map_bpf_prog_query`: the id of the program in slot `which`.
    ///
    /// # Errors
    ///
    /// `EBUSY` for a receive verdict slot when the other one is set (Linux
    /// looks the slot up the same way as an attach).
    pub fn prog_query(&self, which: Which) -> Result<Option<u32>, i32> {
        let g = self.progs.lock();
        if g.other_verdict_set(which) {
            return Err(EBUSY);
        }
        Ok(g.progs[which as usize].as_ref().map(|p| p.id))
    }

    /// `sock_map_release_progs`: the map's last user reference is gone, so
    /// no new socket can be added and nothing can attach — drop the programs.
    /// Sockets already in the map keep the programs they were added with.
    pub fn release_progs(&self) {
        let progs = {
            let mut g = self.progs.lock();
            g.links = [0; 4];
            core::mem::take(&mut g.progs)
        };
        // Dropped outside the lock: the last reference to a program may be
        // the last to a map it uses.
        drop(progs);
    }

    /// How many sockets the map holds.
    #[must_use]
    pub fn len(&self) -> usize {
        let _storage = crate::storage::enter_storage();
        match &*self.slots.lock() {
            Slots::Array(v) => v.iter().filter(|s| s.is_some()).count(),
            Slots::Hash(h) => h.count,
        }
    }

    /// Whether the map holds no socket.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `sock_map_unref`: `psock` left the map entry `key` of the map at `ident`.
/// The last entry gone, the psock leaves its socket.
fn unref(psock: &Arc<Psock>, ident: *const (), key: &[u8]) {
    if psock.unlink_from(ident, key) {
        narf_net::skmsg::release(psock);
    }
}

impl PsockMap for SockMap {
    fn unlink(&self, key: &[u8], psock: &Psock) {
        let _storage = crate::storage::enter_storage();
        let mut g = self.slots.lock();
        match &mut *g {
            Slots::Array(v) => {
                if let Some(slot) = self.index(key).and_then(|i| v.get_mut(i)) {
                    if slot
                        .as_ref()
                        .is_some_and(|p| core::ptr::eq(Arc::as_ptr(p), psock))
                    {
                        *slot = None;
                    }
                }
            }
            Slots::Hash(h) => {
                if h.get(key)
                    .is_some_and(|p| core::ptr::eq(Arc::as_ptr(&p), psock))
                {
                    h.remove(key);
                }
            }
        }
    }
}

impl Drop for SockMap {
    /// `sock_map_free` / `sock_hash_free`: every socket leaves the map.
    fn drop(&mut self) {
        /// So many sockets leave with the lock held once.
        const TAKEN: usize = 32;
        let ident = self.ident();
        let mut from = 0;
        loop {
            let mut entries: Vec<(Vec<u8>, Arc<Psock>)> = Vec::with_capacity(TAKEN);
            let last = {
                let _storage = crate::storage::enter_storage();
                let mut slots = self.slots.lock();
                match &mut *slots {
                    Slots::Array(v) => {
                        while from < v.len() && entries.len() < TAKEN {
                            if let Some(p) = v[from].take() {
                                entries.push((key_out(&(from as u32).to_le_bytes()), p));
                            }
                            from += 1;
                        }
                        from == v.len()
                    }
                    Slots::Hash(h) => h.drain(&mut from, &mut entries),
                }
            };
            for (key, psock) in entries {
                unref(&psock, ident, &key);
            }
            if last {
                return;
            }
        }
    }
}

impl BpfMapOps for SockMap {
    fn attr(&self) -> MapAttr {
        self.attr
    }

    fn syscall_value_bytes(&self) -> usize {
        self.attr.value_size as usize
    }

    /// `sock_map_lookup_sys`: the socket's cookie. (A 4-byte value cannot
    /// hold one; the syscall answers that with `ENOSPC` before getting here.)
    fn lookup(&self, key: &[u8], out: &mut [u8]) -> Result<(), MapError> {
        if out.len() != 8 {
            return Err(MapError::Invalid);
        }
        let psock = self.lookup_psock(key).ok_or(MapError::NotFound)?;
        out.copy_from_slice(&psock.cookie().to_ne_bytes());
        Ok(())
    }

    /// A socket is named by an fd, which only the `bpf(2)` handler can
    /// resolve ([`SockMap::update`]); raw bytes cannot name one.
    fn update(&self, _key: &[u8], _value: &[u8], _flags: u64) -> Result<(), MapError> {
        Err(MapError::Unsupported)
    }

    fn delete(&self, key: &[u8]) -> Result<(), MapError> {
        self.remove(key)
    }

    fn lookup_and_delete(&self, _key: &[u8], _out: &mut [u8]) -> Result<(), MapError> {
        Err(MapError::Unsupported)
    }

    /// `sock_map_get_next_key` walks the indices whether or not a slot is
    /// filled; `sock_hash_get_next_key` walks the entries, restarting at the
    /// first for a key it does not hold.
    fn next_key(&self, key: Option<&[u8]>, out: &mut [u8]) -> Result<(), MapError> {
        let _storage = crate::storage::enter_storage();
        match &*self.slots.lock() {
            Slots::Array(_) => {
                let max = self.attr.max_entries;
                let i = key
                    .and_then(|k| self.index(k))
                    .map_or(u32::MAX, |i| i as u32);
                let next = if i == max - 1 {
                    return Err(MapError::NotFound);
                } else if i >= max {
                    0
                } else {
                    i + 1
                };
                out.get_mut(..4)
                    .ok_or(MapError::Invalid)?
                    .copy_from_slice(&next.to_le_bytes());
                Ok(())
            }
            Slots::Hash(h) => {
                let k = h.next_key(key).ok_or(MapError::NotFound)?;
                if out.len() != k.len() {
                    return Err(MapError::Invalid);
                }
                out.copy_from_slice(&k);
                Ok(())
            }
        }
    }

    /// // LINUX-GAP: a program's `bpf_map_lookup_elem` on a sockmap returns a
    /// `PTR_TO_SOCKET_OR_NULL` in Linux. NARF has no socket pointer type, so
    /// the program view of a sockmap has no lookup.
    fn lookup_local(&self, _key: &[u8], _out: &mut [u8]) -> Result<(), MapError> {
        Err(MapError::Unsupported)
    }

    /// // LINUX-GAP: `bpf_sock_map_update` / `bpf_sock_hash_update` come from
    /// `BPF_PROG_TYPE_SOCK_OPS`, which NARF does not have, so a program cannot
    /// add a socket to a map.
    fn update_local(&self, _key: &[u8], _value: &[u8], _flags: u64) -> Result<(), MapError> {
        Err(MapError::Unsupported)
    }
}

// ── programs ───────────────────────────────────────────────────────

impl PsockProg for BpfProg {
    fn prog_id(&self) -> u32 {
        self.id
    }

    fn run_msg(&self, msg: &mut SkMsg, meta: &SkMeta) -> u32 {
        if self.linux_prog_type() != Some(BPF_PROG_TYPE_SK_MSG) {
            return SK_DROP;
        }
        run_msg(self, msg, meta)
    }

    fn run_skb_verdict(&self, skb: &mut SkSkb, meta: &SkMeta) -> u32 {
        if self.linux_prog_type() != Some(BPF_PROG_TYPE_SK_SKB) {
            return SK_DROP;
        }
        run_skb_verdict(self, skb, meta)
    }

    fn run_skb_parser(&self, head: &[u8], meta: &SkMeta) -> i64 {
        if self.linux_prog_type() != Some(BPF_PROG_TYPE_SK_SKB) {
            return -71;
        }
        run_skb_parser(self, head, meta)
    }
}

// ── bpf_link ───────────────────────────────────────────────────────

#[derive(Debug)]
struct LinkState {
    map: Option<Arc<BpfMap>>,
    prog: Arc<BpfProg>,
}

/// A `BPF_LINK_TYPE_SOCKMAP` link (`struct sockmap_link`): one program held in
/// one slot of one map for as long as the link lives.
#[derive(Debug)]
pub struct SockmapLink {
    id: u32,
    which: Which,
    state: IrqSafeSpinLock<LinkState>,
}

impl SockmapLink {
    /// `sock_map_link_create`: attach `prog` to slot `which` of `map`.
    ///
    /// # Errors
    ///
    /// `EINVAL` for a map that is not a sockmap or sockhash, or a program of
    /// the wrong type; otherwise as [`SockMap::prog_attach`].
    pub fn create(map: Arc<BpfMap>, which: Which, prog: Arc<BpfProg>) -> Result<Arc<Self>, i32> {
        let Some(sm) = map.sockmap() else {
            return Err(EINVAL);
        };
        if prog.linux_prog_type() != Some(which.prog_type()) {
            return Err(EINVAL);
        }
        let id = crate::link::next_link_id();
        sm.prog_update(which, Some(&prog), None, id)?;
        // A link holds the map as user space does (`bpf_map_get_with_uref`).
        map.uref_get();
        Ok(Arc::new(Self {
            id,
            which,
            state: IrqSafeSpinLock::new(LinkState {
                map: Some(map),
                prog,
            }),
        }))
    }

    /// The link's id.
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// The attach type.
    #[must_use]
    pub const fn attach_type(&self) -> u32 {
        self.which.attach_type()
    }

    /// The program the link holds.
    #[must_use]
    pub fn prog(&self) -> Arc<BpfProg> {
        Arc::clone(&self.state.lock().prog)
    }

    /// `sock_map_link_get_map_id`: the map's id, 0 once detached.
    #[must_use]
    pub fn map_id(&self) -> u32 {
        self.state.lock().map.as_ref().map_or(0, |m| m.id)
    }

    /// `sock_map_link_update_prog`: swap the program, `old` naming the one
    /// the caller believes is attached.
    ///
    /// # Errors
    ///
    /// `EPERM` when `old` is not the link's program, `EINVAL` for a program
    /// of another type, `ENOLINK` once detached, `EBUSY` if the slot is no
    /// longer this link's, otherwise as [`SockMap::prog_attach`].
    pub fn update(&self, prog: Arc<BpfProg>, old: Option<&Arc<BpfProg>>) -> Result<(), i32> {
        let mut st = self.state.lock();
        if old.is_some_and(|o| !Arc::ptr_eq(o, &st.prog)) {
            return Err(EPERM);
        }
        if prog.linux_prog_type() != st.prog.linux_prog_type() {
            return Err(EINVAL);
        }
        if self.which == Which::StreamParser && prog.sk_changes_pkt_data() {
            return Err(EINVAL);
        }
        let Some(map) = st.map.clone() else {
            return Err(ENOLINK);
        };
        let Some(sm) = map.sockmap() else {
            return Err(EOPNOTSUPP);
        };
        {
            let mut g = sm.progs.lock();
            let i = self.which as usize;
            if g.other_verdict_set(self.which) {
                return Err(EBUSY);
            }
            if g.links[i] != self.id {
                return Err(EBUSY);
            }
            if let Some(old) = old {
                if !g.progs[i].as_ref().is_some_and(|p| Arc::ptr_eq(p, old)) {
                    return Err(ENOENT);
                }
            }
            g.progs[i] = Some(Arc::clone(&prog));
        }
        st.prog = prog;
        Ok(())
    }

    /// `sock_map_link_detach` / `sock_map_link_release`: empty the slot and
    /// forget the map. A second detach is a no-op.
    pub fn detach(&self) {
        let map = {
            let mut st = self.state.lock();
            let map = st.map.take();
            if let Some(sm) = map.as_ref().and_then(|m| m.sockmap()) {
                let _ = sm.prog_update(self.which, None, Some(&st.prog), self.id);
            }
            map
        };
        if let Some(map) = map {
            map.uref_put();
        }
    }
}

impl Drop for SockmapLink {
    fn drop(&mut self) {
        self.detach();
    }
}

/// A sockmap link behind an fd.
#[derive(Debug)]
pub struct SockmapLinkFile {
    link: Arc<SockmapLink>,
}

impl SockmapLinkFile {
    /// Wrap a link for an fd table.
    #[must_use]
    pub fn new(link: Arc<SockmapLink>) -> Self {
        Self { link }
    }

    /// The link.
    #[must_use]
    pub fn link(&self) -> Arc<SockmapLink> {
        Arc::clone(&self.link)
    }
}

impl narf_filesystem::FileOps for SockmapLinkFile {
    fn ino(&self) -> u64 {
        narf_filesystem::inode_id::anon_inode().ino
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::inode_id::anon_inode().attrs()
    }

    fn anon_name(&self) -> Option<&'static str> {
        Some("bpf_link")
    }

    fn read<'a>(
        &'a self,
        _offset: u64,
        _buf: &'a mut [u8],
    ) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Err(narf_filesystem::FsError::Unsupported) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Err(narf_filesystem::FsError::Unsupported) })
    }

    fn stat(&self) -> narf_filesystem::Stat {
        narf_filesystem::Stat {
            size: 0,
            blocks: 0,
            mode: narf_filesystem::Mode::FILE_RO,
            mtime_cycles: 0,
        }
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}
