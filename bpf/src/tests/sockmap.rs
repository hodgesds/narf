// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/core/sock_map.c, net/core/filter.c,
// include/uapi/linux/bpf.h, Documentation/bpf/map_sockmap.rst.
// Linux kernel credits: see LICENSES.md.

//! Sockmap kernel tests (group `bpf/sockmap`): the SK_MSG and SK_SKB
//! context rules (`sk_msg_is_valid_access`, `sk_skb_is_valid_access`), which
//! helper each program type may call, the helpers' effect on a message, the
//! map's shape rules, and its program slots and links
//! (`sock_map_prog_update`, `sock_map_link_update_prog`).

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use narf_bpf_isa::{Insn, Size};
use narf_bpf_verifier::kfunc::Context;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_net::skmsg::{Psock, PsockProg, PsockSocket, SkMeta, SkMsg, SkSkb, SK_DROP, SK_PASS};

use super::{
    asm, call, ld_map_fd, ldx_size, load_cap, mk, mov_imm, mov_reg, st_w, MapKind, EXIT,
    SMOKE_MAP_FD,
};
use crate::map::BpfMap;
use crate::prog::{BpfProg, LoadError, LoadMetadata, LoadRequest};
use crate::sockmap::{SockmapLink, Which, BPF_PROG_TYPE_SK_MSG, BPF_PROG_TYPE_SK_SKB};

const EINVAL: i32 = 22;
const EBUSY: i32 = 16;
const ENOENT: i32 = 2;
const EPERM: i32 = 1;
const ENOLINK: i32 = 67;
const EEXIST: i32 = 17;
const E2BIG: i32 = 7;

fn load_sk(
    prog_type: u32,
    insns: Vec<Insn>,
    map: Option<&Arc<BpfMap>>,
) -> Result<Arc<BpfProg>, LoadError> {
    BpfProg::load_with_metadata(
        load_cap(),
        LoadRequest {
            name: alloc::string::String::from("sk"),
            insns,
            context: Context::Atomic,
            maps: map.map_or_else(Vec::new, |m| alloc::vec![(SMOKE_MAP_FD, Arc::clone(m))]),
            map_indices: Vec::new(),
            load_references: Vec::new(),
        },
        LoadMetadata {
            linux_prog_type: Some(prog_type),
            ..LoadMetadata::default()
        },
    )
}

fn msg_prog(insns: Vec<Insn>) -> Result<Arc<BpfProg>, LoadError> {
    load_sk(BPF_PROG_TYPE_SK_MSG, insns, None)
}

fn skb_prog(insns: Vec<Insn>) -> Result<Arc<BpfProg>, LoadError> {
    load_sk(BPF_PROG_TYPE_SK_SKB, insns, None)
}

/// `r0 = *(size *)(r1 + off); exit`.
fn ctx_load(size: Size, off: i16) -> Vec<Insn> {
    asm(&[ldx_size(size, 0, 1, off), EXIT])
}

/// `r2 = *(size *)(r1 + off); return 1`: the access alone. `data` and
/// `data_end` are pointers, and a program may not return one
/// (`returning_a_pointer_from_the_program_is_rejected` in the verifier).
fn ctx_access(size: Size, off: i16) -> Vec<Insn> {
    asm(&[ldx_size(size, 2, 1, off), mov_imm(0, 1), EXIT])
}

/// A socket that takes everything; the map tests only need a psock.
struct Sink;

impl PsockSocket for Sink {
    fn psock_ingress(&self, data: &[u8]) -> Option<usize> {
        Some(data.len())
    }

    fn psock_egress(&self, data: &[u8], _depth: u32) -> Result<usize, i32> {
        Ok(data.len())
    }

    fn psock_meta(&self) -> SkMeta {
        SkMeta::default()
    }

    fn psock_set_rx(&self, _psock: &Arc<Psock>, _on: bool) -> bool {
        false
    }

    fn psock_detach(&self, _psock: &Psock) {}
}

fn sink_psock(sock: &narf_lib::tcb_arena::TcbArc<Sink>, cookie: u64) -> Arc<Psock> {
    let w: narf_lib::tcb_arena::TcbWeak<Sink> = narf_lib::tcb_arena::TcbArc::downgrade(sock);
    let w: narf_lib::tcb_arena::TcbWeak<dyn PsockSocket> = w;
    Psock::new(w, cookie, false)
}

fn msg_of(bytes: &[u8]) -> SkMsg {
    let mut m = SkMsg::new();
    let _ = m.append(bytes);
    m
}

const META: SkMeta = SkMeta {
    family: 2,
    remote_ip4: 0x0100_007f,
    local_ip4: 0x0200_007f,
    remote_ip6: [0; 4],
    local_ip6: [0; 4],
    remote_port: 0x5000_0000,
    local_port: 8080,
};

/// The verifier admits exactly Linux's context accesses: `sk_msg_md` scalars
/// by an aligned 4-byte load, its pointers by an 8-byte one, no `sk`, no
/// store; NARF's SK_SKB `__sk_buff` within its nine words, narrow loads
/// admitted, no store.
fn smoke_sockmap_context_access_rules() -> TestResult {
    for (size, off) in [
        (Size::Dw, 0),
        (Size::Dw, 8),
        (Size::W, 16),
        (Size::W, 20),
        (Size::W, 28),
        (Size::W, 60),
        (Size::W, 64),
        (Size::W, 68),
    ] {
        if msg_prog(ctx_access(size, off)).is_err() {
            return TestResult::Fail("an SK_MSG context load Linux admits was rejected");
        }
    }
    for (size, off) in [
        (Size::B, 16),
        (Size::H, 20),
        (Size::Dw, 16),
        (Size::W, 18),
        (Size::W, 4),
        (Size::W, 72),
        (Size::Dw, 72),
    ] {
        if msg_prog(ctx_access(size, off)).is_ok() {
            return TestResult::Fail("an SK_MSG context load Linux refuses was admitted");
        }
    }
    if msg_prog(asm(&[st_w(1, 16, 0), mov_imm(0, 1), EXIT])).is_ok() {
        return TestResult::Fail("a store to the SK_MSG context was admitted");
    }
    for (size, off) in [
        (Size::Dw, 0),
        (Size::Dw, 8),
        (Size::W, 16),
        (Size::B, 20),
        (Size::W, 32),
        (Size::H, 36),
        (Size::W, 68),
    ] {
        if skb_prog(ctx_access(size, off)).is_err() {
            return TestResult::Fail("an SK_SKB context load was rejected");
        }
    }
    for (size, off) in [(Size::W, 72), (Size::W, 18), (Size::Dw, 4)] {
        if skb_prog(ctx_access(size, off)).is_ok() {
            return TestResult::Fail("an out-of-range or misaligned SK_SKB load was admitted");
        }
    }
    if skb_prog(asm(&[st_w(1, 16, 0), mov_imm(0, 1), EXIT])).is_ok() {
        return TestResult::Fail("a store to the SK_SKB context was admitted");
    }
    TestResult::Pass
}
kernel_test_in!("bpf/sockmap", smoke_sockmap_context_access_rules);

/// Each sockmap helper is callable only from its program type
/// (`sk_msg_func_proto`, `sk_skb_func_proto`); other programs may not call
/// any of them; a stream parser that may change its packet cannot attach.
fn smoke_sockmap_helpers_per_program_type() -> TestResult {
    let apply = || {
        asm(&[
            mov_imm(2, 4),
            call("bpf_msg_apply_bytes"),
            mov_imm(0, 1),
            EXIT,
        ])
    };
    let pull = || {
        asm(&[
            mov_imm(2, 4),
            call("bpf_skb_pull_data"),
            mov_imm(0, 1),
            EXIT,
        ])
    };
    if msg_prog(apply()).is_err() || skb_prog(pull()).is_err() {
        return TestResult::Fail("a program was refused its own helper");
    }
    if !matches!(skb_prog(apply()), Err(LoadError::SockmapHelper)) {
        return TestResult::Fail("SK_SKB was allowed bpf_msg_apply_bytes");
    }
    if !matches!(msg_prog(pull()), Err(LoadError::SockmapHelper)) {
        return TestResult::Fail("SK_MSG was allowed bpf_skb_pull_data");
    }
    let generic = BpfProg::load(
        load_cap(),
        LoadRequest {
            name: alloc::string::String::from("generic"),
            insns: apply(),
            context: Context::Atomic,
            maps: Vec::new(),
            map_indices: Vec::new(),
            load_references: Vec::new(),
        },
    );
    if generic.is_ok() {
        return TestResult::Fail("a program of no sockmap type may call bpf_msg_apply_bytes");
    }

    // The parser slot refuses a program that may change its packet.
    let Ok(map) = mk(MapKind::SockMap, 4, 4, 4) else {
        return TestResult::Fail("sockmap create failed");
    };
    let Some(sm) = map.sockmap() else {
        return TestResult::Fail("a SockMap map has no sockmap");
    };
    let Ok(pulling) = skb_prog(pull()) else {
        return TestResult::Fail("load");
    };
    let Ok(measuring) = skb_prog(ctx_load(Size::W, 16)) else {
        return TestResult::Fail("load");
    };
    if sm.prog_attach(Which::StreamParser, &pulling) != Err(EINVAL)
        || sm.prog_attach(Which::StreamParser, &measuring).is_err()
    {
        return TestResult::Fail("the stream parser slot's packet-change check is wrong");
    }
    TestResult::Pass
}
kernel_test_in!("bpf/sockmap", smoke_sockmap_helpers_per_program_type);

/// SK_MSG programs over a message: context fields, `apply_bytes` /
/// `cork_bytes`, the pull / push / pop intrinsics, and redirects that may
/// only name a socket the map holds.
fn smoke_sockmap_msg_program_runs() -> TestResult {
    // Context reads.
    let Ok(size) = msg_prog(ctx_load(Size::W, 68)) else {
        return TestResult::Fail("load size");
    };
    let Ok(port) = msg_prog(ctx_load(Size::W, 64)) else {
        return TestResult::Fail("load local_port");
    };
    let Ok(family) = msg_prog(ctx_load(Size::W, 16)) else {
        return TestResult::Fail("load family");
    };
    let mut m = msg_of(b"hello");
    if size.run_msg(&mut m, &META) != 5
        || port.run_msg(&mut m, &META) != 8080
        || family.run_msg(&mut m, &META) != 2
    {
        return TestResult::Fail("an SK_MSG program read a wrong context field");
    }

    // apply_bytes and cork_bytes are recorded on the message.
    let Ok(apply) = msg_prog(asm(&[
        mov_imm(2, 7),
        call("bpf_msg_apply_bytes"),
        mov_imm(0, 1),
        EXIT,
    ])) else {
        return TestResult::Fail("load apply");
    };
    let Ok(cork) = msg_prog(asm(&[
        mov_imm(2, 9),
        call("bpf_msg_cork_bytes"),
        mov_imm(0, 1),
        EXIT,
    ])) else {
        return TestResult::Fail("load cork");
    };
    let mut m = msg_of(b"hello");
    if apply.run_msg(&mut m, &META) != SK_PASS || m.apply_bytes != 7 {
        return TestResult::Fail("bpf_msg_apply_bytes was not recorded");
    }
    if cork.run_msg(&mut m, &META) != SK_PASS || m.cork_bytes != 9 {
        return TestResult::Fail("bpf_msg_cork_bytes was not recorded");
    }

    // push / pop / pull, each returning the size the context then reports.
    let then_size = |helper: &str, a: i32, b: i32| {
        asm(&[
            mov_reg(6, 1),
            mov_imm(2, a),
            mov_imm(3, b),
            mov_imm(4, 0),
            call(helper),
            ldx_size(Size::W, 0, 6, 68),
            EXIT,
        ])
    };
    let Ok(push) = msg_prog(then_size("bpf_msg_push_data", 1, 2)) else {
        return TestResult::Fail("load push");
    };
    let mut m = msg_of(b"hello");
    if push.run_msg(&mut m, &META) != 7 || m.bytes() != b"h\0\0ello" {
        return TestResult::Fail("bpf_msg_push_data did not insert two bytes at 1");
    }
    let Ok(pop) = msg_prog(then_size("bpf_msg_pop_data", 1, 3)) else {
        return TestResult::Fail("load pop");
    };
    let mut m = msg_of(b"hello");
    if pop.run_msg(&mut m, &META) != 2 || m.bytes() != b"ho" {
        return TestResult::Fail("bpf_msg_pop_data did not remove three bytes at 1");
    }
    let Ok(pull) = msg_prog(then_size("bpf_msg_pull_data", 1, 3)) else {
        return TestResult::Fail("load pull");
    };
    let mut m = msg_of(b"hello");
    if pull.run_msg(&mut m, &META) != 5 || m.data != 1 || m.data_end != 3 {
        return TestResult::Fail("bpf_msg_pull_data did not move the window to 1..3");
    }
    // Out of range: the helper fails and the message is unchanged.
    let Ok(bad_pop) = msg_prog(then_size("bpf_msg_pop_data", 4, 9)) else {
        return TestResult::Fail("load pop");
    };
    let mut m = msg_of(b"hello");
    if bad_pop.run_msg(&mut m, &META) != 5 || m.bytes() != b"hello" {
        return TestResult::Fail("a pop past the end changed the message");
    }

    // Redirects through a sockmap holding a psock at key 1.
    let Ok(map) = mk(MapKind::SockMap, 4, 4, 4) else {
        return TestResult::Fail("sockmap create failed");
    };
    let Some(sm) = map.sockmap() else {
        return TestResult::Fail("a SockMap map has no sockmap");
    };
    let sock = narf_lib::tcb_arena::TcbArc::new(Sink);
    let psock = sink_psock(&sock, 1);
    if sm.update(&1u32.to_le_bytes(), &psock, 0).is_err() {
        return TestResult::Fail("adding a psock to the sockmap failed");
    }
    let redirect = |key: i32, flags: i32| {
        asm(&[
            ld_map_fd(2, SMOKE_MAP_FD),
            mov_imm(3, key),
            mov_imm(4, flags),
            call("bpf_msg_redirect_map"),
            EXIT,
        ])
    };
    for (key, flags, want) in [
        (1, 0, SK_PASS),
        (1, 1, SK_PASS),
        (2, 0, SK_DROP),
        (1, 2, SK_DROP),
    ] {
        let Ok(prog) = load_sk(BPF_PROG_TYPE_SK_MSG, redirect(key, flags), Some(&map)) else {
            return TestResult::Fail("load redirect");
        };
        let mut m = msg_of(b"hello");
        let got = prog.run_msg(&mut m, &META);
        if got != want {
            return TestResult::Fail("bpf_msg_redirect_map returned the wrong verdict");
        }
        let hit = m
            .redir
            .as_ref()
            .is_some_and(|r| Arc::ptr_eq(&r.target, &psock) && r.ingress == (flags == 1));
        if hit != (want == SK_PASS) {
            return TestResult::Fail("bpf_msg_redirect_map recorded the wrong target");
        }
    }

    // SK_SKB: bpf_sk_redirect_map to the same psock, ingress.
    let Ok(skb) = load_sk(
        BPF_PROG_TYPE_SK_SKB,
        asm(&[
            ld_map_fd(2, SMOKE_MAP_FD),
            mov_imm(3, 1),
            mov_imm(4, 1),
            call("bpf_sk_redirect_map"),
            EXIT,
        ]),
        Some(&map),
    ) else {
        return TestResult::Fail("load sk redirect");
    };
    let mut s = SkSkb {
        data: alloc::vec![1, 2, 3],
        redir: None,
    };
    if skb.run_skb_verdict(&mut s, &META) != SK_PASS
        || !s
            .redir
            .as_ref()
            .is_some_and(|r| Arc::ptr_eq(&r.target, &psock) && r.ingress)
    {
        return TestResult::Fail("bpf_sk_redirect_map did not record the held socket");
    }
    // An SK_MSG program run as an SK_SKB verdict is a drop.
    let mut s = SkSkb {
        data: alloc::vec![1],
        redir: None,
    };
    if size.run_skb_verdict(&mut s, &META) != SK_DROP {
        return TestResult::Fail("an SK_MSG program ran as an SK_SKB verdict");
    }
    TestResult::Pass
}
kernel_test_in!("bpf/sockmap", smoke_sockmap_msg_program_runs);

/// Map shape rules, element flags, and the program slots: the two receive
/// verdicts exclude each other, a link owns its slot against prog
/// attach/detach and other links, link update's checks, and the last user
/// reference releasing the programs.
fn smoke_sockmap_map_slots_and_links() -> TestResult {
    for (kind, k, v, n) in [
        (MapKind::SockMap, 8, 4, 4),
        (MapKind::SockMap, 4, 2, 4),
        (MapKind::SockMap, 4, 4, 0),
        (MapKind::SockHash, 0, 8, 4),
        (MapKind::SockHash, 513, 8, 4),
    ] {
        if mk(kind, k, v, n).is_ok() {
            return TestResult::Fail("a sockmap shape Linux refuses was created");
        }
    }
    let Ok(map) = mk(MapKind::SockMap, 4, 8, 2) else {
        return TestResult::Fail("sockmap create failed");
    };
    let Ok(hash) = mk(MapKind::SockHash, 6, 8, 2) else {
        return TestResult::Fail("sockhash create failed");
    };
    let (Some(sm), Some(sh)) = (map.sockmap(), hash.sockmap()) else {
        return TestResult::Fail("no sockmap behind the maps");
    };
    // Element flags and bounds (sock_map_update_common / sock_hash_update_common).
    let sock = narf_lib::tcb_arena::TcbArc::new(Sink);
    let a = sink_psock(&sock, 0xa);
    let b = sink_psock(&sock, 0xb);
    if sh.update(b"key-01", &a, 0).is_err()
        || sh.update(b"key-02", &b, 0).is_err()
        || sh.update(b"key-03", &a, 0) != Err(E2BIG)
        || sh
            .lookup_psock(b"key-02")
            .is_none_or(|p| !Arc::ptr_eq(&p, &b))
        || sh.lookup_psock(b"key-03").is_some()
    {
        return TestResult::Fail("sockhash update or lookup is wrong");
    }
    if sm.precheck(&5u32.to_le_bytes(), 0) != Err(E2BIG)
        || sm.precheck(&0u32.to_le_bytes(), 3) != Err(EINVAL)
        || sm.update(&0u32.to_le_bytes(), &a, 2) != Err(ENOENT)
        || sm.update(&0u32.to_le_bytes(), &a, 0).is_err()
        || sm.update(&0u32.to_le_bytes(), &b, 1) != Err(EEXIST)
        || sm.update(&0u32.to_le_bytes(), &b, 2).is_err()
        || sm.len() != 1
    {
        return TestResult::Fail("sockmap element flags or bounds are wrong");
    }
    // The replaced entry took `a`'s sockmap link but not its sockhash one.
    if !a.is_live() || a.link_count() != 1 || b.link_count() != 2 {
        return TestResult::Fail("psock link counts are wrong after replace");
    }
    let mut cookie = [0u8; 8];
    if map.ops().lookup(&0u32.to_le_bytes(), &mut cookie).is_err()
        || u64::from_ne_bytes(cookie) != b.cookie()
    {
        return TestResult::Fail("lookup did not return the socket cookie");
    }
    if map.ops().delete(&0u32.to_le_bytes()).is_err()
        || map.ops().delete(&0u32.to_le_bytes()).is_ok()
        || !sm.is_empty()
    {
        return TestResult::Fail("delete did not remove the entry exactly once");
    }

    // The map has a user reference, as if from a descriptor.
    map.uref_get();
    let Ok(v1) = skb_prog(asm(&[mov_imm(0, 1), EXIT])) else {
        return TestResult::Fail("load");
    };
    let Ok(v2) = skb_prog(asm(&[mov_imm(0, 0), EXIT])) else {
        return TestResult::Fail("load");
    };
    let Ok(m1) = msg_prog(asm(&[mov_imm(0, 1), EXIT])) else {
        return TestResult::Fail("load");
    };
    let Ok(m2) = msg_prog(asm(&[mov_imm(0, 0), EXIT])) else {
        return TestResult::Fail("load");
    };
    if sm.prog_attach(Which::StreamVerdict, &v1).is_err()
        || sm.prog_attach(Which::SkbVerdict, &v2) != Err(EBUSY)
        || sm.prog_query(Which::SkbVerdict) != Err(EBUSY)
        || sm.prog_query(Which::StreamVerdict) != Ok(Some(v1.id))
        || sm.prog_detach(Which::StreamVerdict, &v2) != Err(ENOENT)
        || sm.prog_detach(Which::StreamVerdict, &v1).is_err()
        || sm.prog_attach(Which::SkbVerdict, &v2).is_err()
        || sm.prog_detach(Which::SkbVerdict, &v2).is_err()
    {
        return TestResult::Fail("prog attach/detach/query rules are wrong");
    }

    // A link owns the msg verdict slot.
    let Ok(link) = SockmapLink::create(Arc::clone(&map), Which::MsgVerdict, Arc::clone(&m1)) else {
        return TestResult::Fail("link create failed");
    };
    if SockmapLink::create(Arc::clone(&map), Which::MsgVerdict, Arc::clone(&m2)).is_ok()
        || sm.prog_attach(Which::MsgVerdict, &m2) != Err(EBUSY)
        || sm.prog_detach(Which::MsgVerdict, &m1) != Err(EBUSY)
        || link.map_id() != map.id
    {
        return TestResult::Fail("a link did not own its slot");
    }
    if link.update(Arc::clone(&m2), Some(&m2)) != Err(EPERM)
        || link.update(Arc::clone(&v1), None) != Err(EINVAL)
        || link.update(Arc::clone(&m2), Some(&m1)).is_err()
        || sm
            .prog(Which::MsgVerdict)
            .is_none_or(|p| !Arc::ptr_eq(&p, &m2))
    {
        return TestResult::Fail("link update checks are wrong");
    }
    link.detach();
    if link.map_id() != 0
        || sm.prog(Which::MsgVerdict).is_some()
        || link.update(Arc::clone(&m1), None) != Err(ENOLINK)
        || sm.prog_attach(Which::MsgVerdict, &m1).is_err()
    {
        return TestResult::Fail("link detach did not free the slot");
    }

    // The last user reference releases the programs.
    map.uref_put();
    if sm.prog(Which::MsgVerdict).is_some() {
        return TestResult::Fail("the last user reference kept the map's programs");
    }
    TestResult::Pass
}
kernel_test_in!("bpf/sockmap", smoke_sockmap_map_slots_and_links);
