// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/strparser/strparser.c,
// net/core/skmsg.c, net/ipv4/tcp_bpf.c, Documentation/bpf/map_sockmap.rst.
// Linux kernel credits: see LICENSES.md.

//! Stream parser and psock kernel tests (group `net/sockmap`), with Rust
//! stand-ins for the socket and the programs so each verdict is exact.
//!
//! Expectations follow Linux v7.3: `strp_recv` / `__strp_recv` for framing
//! and aborts, `tcp_bpf_sendmsg` / `tcp_bpf_send_verdict` for the send
//! verdicts (including `apply_bytes` re-running the program on the rest of
//! a message and `cork_bytes` holding bytes back), `sk_psock_verdict_apply`
//! and `sk_psock_skb_redirect` for the receive side.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::skmsg::{
    self, Psock, PsockMap, PsockProg, PsockProgs, PsockSocket, Redirect, SkMeta, SkMsg, SkSkb,
    PSOCK_BACKLOG_MAX, SK_DROP, SK_PASS,
};
use crate::strparser::{StrParser, StrpCallbacks};

const EACCES: i32 = 13;
const ENOMEM: i32 = 12;
const EBUSY: i32 = 16;
const EPIPE: i32 = 32;
const EPROTO: i32 = 71;
const EMSGSIZE: i32 = 90;
const EOPNOTSUPP: i32 = 95;

// ── stand-ins ──────────────────────────────────────────────────────

/// A socket whose ingress and egress are byte vectors with a capacity, and
/// whose receive path takes a psock while `hook` is set. A send fails with
/// `tx_err` while that is not 0.
struct FakeSock {
    rx: IrqSafeSpinLock<Vec<u8>>,
    tx: IrqSafeSpinLock<Vec<u8>>,
    rx_cap: usize,
    tx_cap: AtomicUsize,
    tx_err: AtomicI32,
    /// `sk_err`.
    err: AtomicI32,
    hook: AtomicBool,
}

impl FakeSock {
    fn new(rx_cap: usize) -> narf_lib::tcb_arena::TcbArc<Self> {
        narf_lib::tcb_arena::TcbArc::new(Self {
            rx: IrqSafeSpinLock::new(Vec::new()),
            tx: IrqSafeSpinLock::new(Vec::new()),
            rx_cap,
            tx_cap: AtomicUsize::new(usize::MAX),
            tx_err: AtomicI32::new(0),
            err: AtomicI32::new(0),
            hook: AtomicBool::new(true),
        })
    }

    fn rx(&self) -> Vec<u8> {
        self.rx.lock().clone()
    }

    fn tx(&self) -> Vec<u8> {
        self.tx.lock().clone()
    }
}

impl PsockSocket for FakeSock {
    fn psock_ingress(&self, data: &[u8]) -> Option<usize> {
        let mut g = self.rx.lock();
        let n = data.len().min(self.rx_cap.saturating_sub(g.len()));
        g.extend_from_slice(&data[..n]);
        Some(n)
    }

    fn psock_egress(&self, data: &[u8], _depth: u32) -> Result<usize, i32> {
        let err = self.tx_err.load(Ordering::Relaxed);
        if err != 0 {
            return Err(err);
        }
        let mut g = self.tx.lock();
        let room = self.tx_cap.load(Ordering::Relaxed).saturating_sub(g.len());
        let n = data.len().min(room);
        g.extend_from_slice(&data[..n]);
        Ok(n)
    }

    fn psock_meta(&self) -> SkMeta {
        SkMeta {
            family: 2,
            ..SkMeta::default()
        }
    }

    fn psock_set_rx(&self, _psock: &Arc<Psock>, _on: bool) -> bool {
        self.hook.load(Ordering::Relaxed)
    }

    fn psock_error(&self, err: i32) {
        self.err.store(err, Ordering::Relaxed);
    }

    fn psock_detach(&self, _psock: &Psock) {}
}

/// A map that holds nothing; `Psock::link` only needs somewhere to point.
struct FakeMap;

impl PsockMap for FakeMap {
    fn unlink(&self, _key: &[u8], _psock: &Psock) {}
}

/// A program whose verdict, apply / cork bytes and redirect the test sets.
/// `drop_on_d`: a message starting with `D`, or an skb holding a `D`, is
/// dropped.
/// The stream parser reads a 2-byte big-endian length prefix.
#[derive(Debug)]
struct TestProg {
    verdict: AtomicU32,
    apply: AtomicU32,
    cork: AtomicU32,
    drop_on_d: bool,
    redir: IrqSafeSpinLock<Option<Redirect>>,
    runs: AtomicU32,
}

impl Default for TestProg {
    fn default() -> Self {
        Self {
            verdict: AtomicU32::new(SK_PASS),
            apply: AtomicU32::new(0),
            cork: AtomicU32::new(0),
            drop_on_d: false,
            redir: IrqSafeSpinLock::new(None),
            runs: AtomicU32::new(0),
        }
    }
}

impl TestProg {
    fn new(verdict: u32) -> Arc<Self> {
        Arc::new(Self {
            verdict: AtomicU32::new(verdict),
            ..Self::default()
        })
    }

    fn verdict_for(&self, has_d: bool) -> u32 {
        self.runs.fetch_add(1, Ordering::Relaxed);
        if self.drop_on_d && has_d {
            SK_DROP
        } else {
            self.verdict.load(Ordering::Relaxed)
        }
    }
}

impl PsockProg for TestProg {
    fn prog_id(&self) -> u32 {
        1
    }

    fn run_msg(&self, msg: &mut SkMsg, _meta: &SkMeta) -> u32 {
        let first_d = msg.bytes().first() == Some(&b'D');
        msg.apply_bytes = self.apply.load(Ordering::Relaxed);
        let cork = self.cork.load(Ordering::Relaxed);
        if cork != 0 {
            msg.cork_bytes = cork;
        }
        msg.redir = self.redir.lock().clone();
        self.verdict_for(first_d)
    }

    fn run_skb_verdict(&self, skb: &mut SkSkb, _meta: &SkMeta) -> u32 {
        skb.redir = self.redir.lock().clone();
        self.verdict_for(skb.data.contains(&b'D'))
    }

    fn run_skb_parser(&self, head: &[u8], _meta: &SkMeta) -> i64 {
        if head.len() < 2 {
            0
        } else {
            2 + i64::from(u16::from_be_bytes([head[0], head[1]]))
        }
    }
}

fn psock_for(sock: &narf_lib::tcb_arena::TcbArc<FakeSock>) -> Arc<Psock> {
    let w: narf_lib::tcb_arena::TcbWeak<FakeSock> =
        narf_lib::tcb_arena::Tcbnarf_lib::tcb_arena::TcbArc::downgrade(sock);
    let w: narf_lib::tcb_arena::TcbWeak<dyn PsockSocket> = w;
    Psock::new(w, 0, false)
}

fn map() -> Arc<FakeMap> {
    Arc::new(FakeMap)
}

fn link(psock: &Arc<Psock>, m: &Arc<FakeMap>, progs: &PsockProgs) -> Result<(), i32> {
    let w: Weak<FakeMap> = Arc::downgrade(m);
    let w: Weak<dyn PsockMap> = w;
    psock.link(w, alloc::vec![0, 0, 0, 0], progs)
}

fn msg_progs(p: &Arc<TestProg>) -> PsockProgs {
    let p: Arc<dyn PsockProg> = p.clone();
    PsockProgs {
        msg_verdict: Some(p),
        ..PsockProgs::default()
    }
}

/// A psock on a fresh socket with `prog` as its SK_MSG verdict.
fn msg_psock(
    prog: &Arc<TestProg>,
    m: &Arc<FakeMap>,
) -> Result<(narf_lib::tcb_arena::TcbArc<FakeSock>, Arc<Psock>), &'static str> {
    let sock = FakeSock::new(1 << 20);
    let psock = psock_for(&sock);
    link(&psock, m, &msg_progs(prog)).map_err(|_| "linking an SK_MSG verdict failed")?;
    Ok((sock, psock))
}

// ── strparser ──────────────────────────────────────────────────────

/// Collects messages; `parse` decides lengths.
struct Collect {
    parse: fn(&[u8]) -> i64,
    msgs: Vec<Vec<u8>>,
}

impl StrpCallbacks for Collect {
    fn parse_msg(&mut self, head: &[u8]) -> i64 {
        (self.parse)(head)
    }

    fn rcv_msg(&mut self, msg: Vec<u8>) {
        self.msgs.push(msg);
    }
}

fn len_prefix(head: &[u8]) -> i64 {
    if head.len() < 2 {
        0
    } else {
        2 + i64::from(u16::from_be_bytes([head[0], head[1]]))
    }
}

fn collect(parse: fn(&[u8]) -> i64) -> Collect {
    Collect {
        parse,
        msgs: Vec::new(),
    }
}

/// Framing across arbitrary chunk boundaries, and each abort cause with its
/// errno: a length past `max_msg_size` (`EMSGSIZE`), a length the parsed
/// bytes already cover (`EPROTO`), a negative parser return, and
/// `max_msg_size` bytes with no length yet.
fn smoke_strparser_frames_and_aborts() -> TestResult {
    let stream: &[u8] = b"\x00\x03abc\x00\x00\x00\x02de";
    // Every split point gives the same three messages.
    for split in 0..=stream.len() {
        let mut p = StrParser::new(64);
        let mut cb = collect(len_prefix);
        let a = p.process(&stream[..split], &mut cb);
        let b = p.process(&stream[split..], &mut cb);
        if a + b != stream.len()
            || cb.msgs.len() != 3
            || cb.msgs[0] != b"\x00\x03abc"
            || cb.msgs[1] != b"\x00\x00"
            || cb.msgs[2] != b"\x00\x02de"
            || p.pending() != 0
            || p.stats().msgs != 3
        {
            return TestResult::Fail("a split stream did not frame into the three messages");
        }
    }
    // A message in progress stays pending.
    let mut p = StrParser::new(64);
    let mut cb = collect(len_prefix);
    if p.process(b"\x00\x05ab", &mut cb) != 4 || !cb.msgs.is_empty() || p.pending() != 4 {
        return TestResult::Fail("a partial message was not held");
    }

    // Too long for max_msg_size.
    let mut p = StrParser::new(8);
    let mut cb = collect(len_prefix);
    let _ = p.process(b"\x00\x64abcdef", &mut cb);
    if !p.stopped() || p.error() != EMSGSIZE || p.stats().msg_too_big != 1 {
        return TestResult::Fail("a message past max_msg_size did not abort with EMSGSIZE");
    }
    // A stopped parser eats nothing.
    if p.process(b"\x00\x01a", &mut cb) != 0 {
        return TestResult::Fail("a stopped parser consumed bytes");
    }

    // A length no longer than what was parsed.
    let mut p = StrParser::new(64);
    let mut cb = collect(|h| if h.len() < 3 { 0 } else { 2 });
    let _ = p.process(b"ab", &mut cb);
    let _ = p.process(b"cd", &mut cb);
    if !p.stopped() || p.error() != EPROTO {
        return TestResult::Fail("a length the parsed bytes covered did not abort with EPROTO");
    }

    // The parser's own errno.
    let mut p = StrParser::new(64);
    let mut cb = collect(|_| -i64::from(EBUSY));
    let _ = p.process(b"x", &mut cb);
    if !p.stopped() || p.error() != EBUSY || !cb.msgs.is_empty() {
        return TestResult::Fail("a negative parse_msg did not abort with its errno");
    }

    // max_msg_size bytes and still no length.
    let mut p = StrParser::new(4);
    let mut cb = collect(|_| 0);
    let _ = p.process(b"abcdef", &mut cb);
    if !p.stopped() || p.error() != EMSGSIZE {
        return TestResult::Fail("an unmeasurable head past max_msg_size did not abort");
    }

    // A paused parser eats nothing until unpaused.
    let mut p = StrParser::new(64);
    let mut cb = collect(len_prefix);
    p.pause();
    if p.process(b"\x00\x01a", &mut cb) != 0 || !cb.msgs.is_empty() {
        return TestResult::Fail("a paused parser consumed bytes");
    }
    p.unpause();
    if p.process(b"\x00\x01a", &mut cb) != 3 || cb.msgs.len() != 1 {
        return TestResult::Fail("an unpaused parser did not resume");
    }
    TestResult::Pass
}
kernel_test_in!("net/sockmap", smoke_strparser_frames_and_aborts);

// ── send ───────────────────────────────────────────────────────────

/// `tcp_bpf_send_verdict`: pass, drop (`EACCES`, sticky as in Linux),
/// redirect to another psock's egress and ingress, `apply_bytes` (the
/// verdict covers that many bytes, then the program runs on the rest), and
/// `cork_bytes` (bytes held until the cork fills, then judged as one).
fn smoke_skmsg_send_verdicts() -> TestResult {
    let m = map();
    // Pass.
    let pass = TestProg::new(SK_PASS);
    let Ok((sock, psock)) = msg_psock(&pass, &m) else {
        return TestResult::Fail("setup");
    };
    if skmsg::sendmsg(&psock, b"hello", 0) != Ok(5) || sock.tx() != b"hello" {
        return TestResult::Fail("SK_PASS did not send the message unchanged");
    }

    // Drop: EACCES, nothing sent, and the verdict sticks with no apply bytes.
    let drop = TestProg::new(SK_DROP);
    let Ok((sock, psock)) = msg_psock(&drop, &m) else {
        return TestResult::Fail("setup");
    };
    if skmsg::sendmsg(&psock, b"hello", 0) != Err(EACCES) || !sock.tx().is_empty() {
        return TestResult::Fail("SK_DROP did not fail the send with EACCES");
    }
    drop.verdict.store(SK_PASS, Ordering::Relaxed);
    if skmsg::sendmsg(&psock, b"again", 0) != Err(EACCES) || drop.runs.load(Ordering::Relaxed) != 1
    {
        return TestResult::Fail("a dropped psock re-ran its program (Linux keeps __SK_DROP)");
    }

    // A second SK_MSG verdict on the same psock is EBUSY (sock_map_link).
    let Ok((_, psock2)) = msg_psock(&pass, &m) else {
        return TestResult::Fail("setup");
    };
    if link(&psock2, &m, &msg_progs(&pass)) != Err(EBUSY) {
        return TestResult::Fail("a second msg verdict on one psock was not EBUSY");
    }

    // Redirect to egress and to ingress.
    let target_sock = FakeSock::new(1 << 20);
    let target = psock_for(&target_sock);
    if link(&target, &m, &PsockProgs::default()).is_err() {
        return TestResult::Fail("linking the target failed");
    }
    for ingress in [false, true] {
        let redir = TestProg::new(SK_PASS);
        *redir.redir.lock() = Some(Redirect {
            target: target.clone(),
            ingress,
        });
        let Ok((sock, psock)) = msg_psock(&redir, &m) else {
            return TestResult::Fail("setup");
        };
        if skmsg::sendmsg(&psock, b"moved", 0) != Ok(5) || !sock.tx().is_empty() {
            return TestResult::Fail(
                "a redirected message was not counted or went out its own socket",
            );
        }
        let got = if ingress {
            target_sock.rx()
        } else {
            target_sock.tx()
        };
        if got != b"moved" {
            return TestResult::Fail("a redirect did not reach the target's queue");
        }
    }
    if target_sock.tx() != b"moved" || target_sock.rx() != b"moved" {
        return TestResult::Fail("a redirect reached the wrong queue of the target");
    }

    // apply_bytes: PASS covers 4 bytes, the program runs again on the rest
    // and drops it; the application learns 4 bytes went.
    let apply = Arc::new(TestProg {
        verdict: AtomicU32::new(SK_PASS),
        apply: AtomicU32::new(4),
        drop_on_d: true,
        ..TestProg::default()
    });
    let Ok((sock, psock)) = msg_psock(&apply, &m) else {
        return TestResult::Fail("setup");
    };
    if skmsg::sendmsg(&psock, b"PxxxDyyy", 0) != Ok(4)
        || sock.tx() != b"Pxxx"
        || apply.runs.load(Ordering::Relaxed) != 2
    {
        return TestResult::Fail("apply_bytes did not split the verdict at 4 bytes");
    }

    // cork_bytes: 8 bytes held back across two 4-byte sends, then judged
    // and sent as one message.
    let cork = TestProg::new(SK_PASS);
    cork.cork.store(8, Ordering::Relaxed);
    let Ok((sock, psock)) = msg_psock(&cork, &m) else {
        return TestResult::Fail("setup");
    };
    if skmsg::sendmsg(&psock, b"abcd", 0) != Ok(4) || !sock.tx().is_empty() {
        return TestResult::Fail("a corked message was sent before the cork filled");
    }
    if skmsg::sendmsg(&psock, b"efgh", 0) != Ok(4) || sock.tx() != b"abcdefgh" {
        return TestResult::Fail("a filled cork was not sent as one message");
    }
    if cork.runs.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("a filled cork did not re-run the program");
    }

    // A released psock is dead and has no programs.
    skmsg::release(&psock);
    if psock.is_live() || psock.msg_prog().is_some() || psock.link_count() != 0 {
        return TestResult::Fail("release left the psock linked or with its verdict");
    }
    TestResult::Pass
}
kernel_test_in!("net/sockmap", smoke_skmsg_send_verdicts);

// ── receive ────────────────────────────────────────────────────────

fn rx_progs(parser: Option<&Arc<TestProg>>, verdict: &Arc<TestProg>) -> PsockProgs {
    let v: Arc<dyn PsockProg> = verdict.clone();
    PsockProgs {
        stream_parser: parser.map(|p| {
            let p: Arc<dyn PsockProg> = p.clone();
            p
        }),
        stream_verdict: Some(v),
        ..PsockProgs::default()
    }
}

/// The receive side: a stream parser cuts length-prefixed messages out of
/// arbitrary chunks and the verdict judges each (pass to the socket's own
/// reader, drop, redirect to another psock's ingress or egress); without a
/// parser each chunk is judged whole; a full destination holds bytes in the
/// backlog, which is bounded.
fn smoke_skmsg_receive_verdicts() -> TestResult {
    let m = map();
    let parser = TestProg::new(SK_PASS);

    // Parser + verdict: pass everything but messages starting with 'D'.
    let verdict = Arc::new(TestProg {
        verdict: AtomicU32::new(SK_PASS),
        drop_on_d: true,
        ..TestProg::default()
    });
    let sock = FakeSock::new(1 << 20);
    let psock = psock_for(&sock);
    if link(&psock, &m, &rx_progs(Some(&parser), &verdict)).is_err() || !psock.rx_on() {
        return TestResult::Fail("linking a parser and verdict did not start the receive side");
    }
    // "\0\x02ok" "\0\x03Dno" "\0\x01!" in three uneven chunks.
    for chunk in [&b"\x00\x02o"[..], b"k\x00\x03Dn", b"o\x00\x01!"] {
        if skmsg::rx_input(&psock, chunk, 0) != Some(chunk.len()) {
            return TestResult::Fail("rx_input did not take a whole chunk");
        }
    }
    if sock.rx() != b"\x00\x02ok\x00\x01!" || verdict.runs.load(Ordering::Relaxed) != 3 {
        return TestResult::Fail("the parser/verdict pair did not pass and drop per message");
    }
    if psock.stats().strp_msgs != 3 {
        return TestResult::Fail("the stream parser's message count is wrong");
    }

    // Verdict only: each chunk is one skb, redirected to the target.
    let target_sock = FakeSock::new(1 << 20);
    let target = psock_for(&target_sock);
    if link(&target, &m, &PsockProgs::default()).is_err() {
        return TestResult::Fail("linking the target failed");
    }
    for ingress in [true, false] {
        let redir = TestProg::new(SK_PASS);
        *redir.redir.lock() = Some(Redirect {
            target: target.clone(),
            ingress,
        });
        let sock = FakeSock::new(1 << 20);
        let psock = psock_for(&sock);
        if link(&psock, &m, &rx_progs(None, &redir)).is_err() {
            return TestResult::Fail("linking a verdict failed");
        }
        if skmsg::rx_input(&psock, b"chunk", 0) != Some(5) || !sock.rx().is_empty() {
            return TestResult::Fail("a redirected chunk reached its own socket");
        }
        let got = if ingress {
            target_sock.rx()
        } else {
            target_sock.tx()
        };
        if got != b"chunk" {
            return TestResult::Fail("a redirected chunk did not reach the target");
        }
    }

    // A full reader: the passed bytes wait in the backlog and move once
    // there is room.
    let small = FakeSock::new(4);
    let psock = psock_for(&small);
    let pass = TestProg::new(SK_PASS);
    if link(&psock, &m, &rx_progs(None, &pass)).is_err() {
        return TestResult::Fail("linking a verdict failed");
    }
    if skmsg::rx_input(&psock, b"12345678", 0) != Some(8) || small.rx() != b"1234" {
        return TestResult::Fail("a full reader did not take exactly its room");
    }
    if psock.backlog_bytes() != 4 {
        return TestResult::Fail("the rest did not wait in the backlog");
    }
    small.rx.lock().clear();
    skmsg::pump(&psock);
    if small.rx() != b"5678" || psock.backlog_bytes() != 0 {
        return TestResult::Fail("pump did not move the backlog once there was room");
    }

    // The backlog is bounded: with the reader full, input past
    // PSOCK_BACKLOG_MAX is refused.
    let blocked = FakeSock::new(0);
    let psock = psock_for(&blocked);
    if link(&psock, &m, &rx_progs(None, &pass)).is_err() {
        return TestResult::Fail("linking a verdict failed");
    }
    let big = alloc::vec![7u8; PSOCK_BACKLOG_MAX];
    if skmsg::rx_input(&psock, &big, 0) != Some(PSOCK_BACKLOG_MAX)
        || skmsg::rx_input(&psock, b"x", 0) != Some(0)
        || psock.backlog_bytes() > PSOCK_BACKLOG_MAX
    {
        return TestResult::Fail("the psock backlog grew past PSOCK_BACKLOG_MAX");
    }
    skmsg::release(&psock);
    if psock.is_live() || psock.rx_on() {
        return TestResult::Fail("release left the psock running");
    }
    TestResult::Pass
}
kernel_test_in!("net/sockmap", smoke_skmsg_receive_verdicts);

/// Bytes whose value depends on their position.
fn stream(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i ^ (i >> 8) ^ (i >> 16)) as u8).collect()
}

/// A psock whose verdict redirects everything to the egress of `target`.
fn forwarder(
    sock: &narf_lib::tcb_arena::TcbArc<FakeSock>,
    psock: &Arc<Psock>,
    target: &Arc<Psock>,
    m: &Arc<FakeMap>,
) -> Result<(), &'static str> {
    let redir = TestProg::new(SK_PASS);
    *redir.redir.lock() = Some(Redirect {
        target: target.clone(),
        ingress: false,
    });
    sock.tx_cap.store(0, Ordering::Relaxed);
    link(psock, m, &rx_progs(None, &redir)).map_err(|_| "linking a verdict failed")
}

/// Offer `data[*sent..]` in pieces until some of it is refused.
fn offer(psock: &Arc<Psock>, data: &[u8], sent: &mut usize) {
    while *sent < data.len() {
        let end = data.len().min(*sent + 16 * 1024);
        match skmsg::rx_input(psock, &data[*sent..end], 0) {
            Some(n) if n > 0 => *sent += n,
            _ => return,
        }
    }
}

/// Whether `done` holds within a second in which `psock` is pumped: the one
/// drainer of a backlog may be a work item on another CPU.
fn pump_until(psock: &Arc<Psock>, mut done: impl FnMut() -> bool) -> bool {
    narf_scheduler::responsive_spin_until(
        || {
            skmsg::pump(psock);
            done()
        },
        narf_scheduler::narf_time::Deadline::after_ns(1_000_000_000),
    )
}

fn redirect_waits() -> Result<(), &'static str> {
    let m = map();
    let data = stream(1_000_000);
    let (a_sock, b_sock) = (FakeSock::new(1 << 20), FakeSock::new(1 << 20));
    let (a, b) = (psock_for(&a_sock), psock_for(&b_sock));
    forwarder(&a_sock, &a, &b, &m)?;
    forwarder(&b_sock, &b, &a, &m)?;

    // b cannot send: a's stream fills b's egress, then a's own input, and is
    // then refused, with nothing lost.
    let mut sent = 0;
    offer(&a, &data, &mut sent);
    if sent >= data.len() || sent <= PSOCK_BACKLOG_MAX {
        return Err("a redirect to a full target did not stop its source");
    }
    if a.backlog_bytes() > PSOCK_BACKLOG_MAX || b.backlog_bytes() > PSOCK_BACKLOG_MAX {
        return Err("a stalled redirect grew past its bound");
    }

    // The other direction still works.
    if skmsg::rx_input(&b, b"other way", 0) != Some(9) {
        return Err("a socket that cannot send took no input");
    }
    a_sock.tx_cap.store(usize::MAX, Ordering::Relaxed);
    if !pump_until(&a, || a_sock.tx() == b"other way") {
        return Err("two sockets that redirect to each other blocked");
    }

    // b sends a little at a time; the rest of the stream follows.
    let mut got = Vec::new();
    for _ in 0..2_000 {
        b_sock.tx_cap.store(8192, Ordering::Relaxed);
        skmsg::pump(&b);
        got.append(&mut b_sock.tx.lock());
        offer(&a, &data, &mut sent);
        if got.len() == data.len() {
            break;
        }
    }
    if got != data {
        return Err("a redirected stream lost or reordered bytes");
    }
    if a.stats().drops != 0 || b.stats().drops != 0 {
        return Err("a full target counted drops");
    }

    // What a source took outlives it, as Linux judges it on arrival and has it
    // in the target's `ingress_skb` then: the judged message that waits for
    // room, and the ones behind it that no program saw yet.
    b_sock.tx_cap.store(0, Ordering::Relaxed);
    let mut sent = 0;
    offer(&a, &data, &mut sent);
    if sent <= PSOCK_BACKLOG_MAX {
        return Err("the source did not fill again");
    }
    skmsg::release(&a);
    b_sock.tx_cap.store(usize::MAX, Ordering::Relaxed);
    let all = pump_until(&b, || b_sock.tx.lock().len() >= sent);
    if !all || b_sock.tx()[..] != data[..sent] {
        return Err("a redirect went with the socket it came from");
    }
    let done = pump_until(&a, || a.backlog_bytes() == 0 && !a.progs().has_rx());
    if !done || a.stats().drops != 0 {
        return Err("a released source kept or dropped something");
    }

    // Nobody reads what passes once the socket is gone, and that is counted.
    let c_sock = FakeSock::new(2);
    let c = psock_for(&c_sock);
    let pass = TestProg::new(SK_PASS);
    link(&c, &m, &rx_progs(None, &pass)).map_err(|_| "linking a pass verdict failed")?;
    if skmsg::rx_input(&c, b"12345", 0) != Some(5) || c_sock.rx() != b"12" {
        return Err("a pass did not reach the reader");
    }
    skmsg::release(&c);
    if c.stats().drops != 3 || c.backlog_bytes() != 0 {
        return Err("bytes left for the reader of a closed socket were not counted");
    }
    skmsg::release(&b);
    Ok(())
}

/// `sk_psock_skb_redirect` never loses a judged message, whatever the target
/// can send, and a socket's stream is judged whether or not it can send
/// itself. Linux queues without a bound; here the source waits.
fn smoke_skmsg_redirect_waits_for_target() -> TestResult {
    match redirect_waits() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("net/sockmap", smoke_skmsg_redirect_waits_for_target);

fn broken_pipe() -> Result<(), &'static str> {
    let m = map();
    let (a_sock, b_sock) = (FakeSock::new(1 << 20), FakeSock::new(1 << 20));
    let (a, b) = (psock_for(&a_sock), psock_for(&b_sock));
    forwarder(&a_sock, &a, &b, &m)?;
    let pass = TestProg::new(SK_PASS);
    link(&b, &m, &rx_progs(None, &pass)).map_err(|_| "linking a pass verdict failed")?;

    // No memory: the bytes wait.
    b_sock.tx_err.store(ENOMEM, Ordering::Relaxed);
    if skmsg::rx_input(&a, b"one", 0) != Some(3) || b.backlog_bytes() != 3 {
        return Err("a send without memory did not keep its bytes");
    }
    b_sock.tx_err.store(0, Ordering::Relaxed);
    if !pump_until(&b, || b_sock.tx() == b"one") {
        return Err("a send without memory was not tried again");
    }
    if b.stats().drops != 0 || b_sock.err.load(Ordering::Relaxed) != 0 {
        return Err("a send without memory broke the pipe");
    }

    // Any other error is the end: the socket reports it, and neither a
    // redirect nor a pass gets in any more.
    b_sock.tx_err.store(EPIPE, Ordering::Relaxed);
    if skmsg::rx_input(&a, b"three", 0) != Some(5)
        || !pump_until(&b, || b_sock.err.load(Ordering::Relaxed) == EPIPE)
        || !pump_until(&b, || b.backlog_bytes() == 0)
        || b.stats().drops != 5
    {
        return Err("a failed send was not reported and dropped");
    }
    b_sock.tx_err.store(0, Ordering::Relaxed);
    if skmsg::rx_input(&a, b"seven77", 0) != Some(7)
        || !pump_until(&a, || a.stats().drops == 7)
        || b_sock.tx() != b"one"
    {
        return Err("a broken socket took another redirect");
    }
    if skmsg::rx_input(&b, b"own", 0) != Some(3)
        || !pump_until(&b, || b.stats().drops == 8)
        || !b_sock.rx().is_empty()
    {
        return Err("a broken socket passed bytes to its reader");
    }
    skmsg::release(&a);
    skmsg::release(&b);
    Ok(())
}

/// `sk_psock_backlog`: `-EAGAIN` keeps the message for later, any other error
/// is reported on the socket and clears `SK_PSOCK_TX_ENABLED`, after which
/// `sk_psock_skb_redirect` and `sk_psock_verdict_apply` drop.
fn smoke_skmsg_failed_send_breaks_pipe() -> TestResult {
    match broken_pipe() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("net/sockmap", smoke_skmsg_failed_send_breaks_pipe);

/// A receive verdict on a socket whose receive path takes no psock is refused
/// and leaves nothing behind; `sock_map_del_link` frees the program slots of
/// the map that goes (`sk_psock_stop_strp`, `sk_psock_stop_verdict`).
fn smoke_skmsg_link_and_unlink_programs() -> TestResult {
    let m = map();
    let pass = TestProg::new(SK_PASS);
    let progs = rx_progs(Some(&pass), &pass);
    let sock = FakeSock::new(1 << 20);
    let psock = psock_for(&sock);
    sock.hook.store(false, Ordering::Relaxed);
    if link(&psock, &m, &progs) != Err(EOPNOTSUPP) {
        return TestResult::Fail("a verdict that cannot run was linked");
    }
    let have = psock.progs();
    if psock.link_count() != 0 || have.has_rx() || have.stream_parser.is_some() || psock.rx_on() {
        return TestResult::Fail("a refused link left programs behind");
    }
    sock.hook.store(true, Ordering::Relaxed);
    let plain = map();
    if link(&psock, &m, &progs).is_err()
        || link(&psock, &plain, &PsockProgs::default()).is_err()
        || !psock.rx_on()
    {
        return TestResult::Fail("linking after a refusal failed");
    }
    if psock.unlink_from(Arc::as_ptr(&m) as *const (), &[0, 0, 0, 0]) || psock.rx_on() {
        return TestResult::Fail("removing the verdict's map did not stop the receive side");
    }
    if link(&psock, &m, &progs).is_err() || !psock.rx_on() {
        return TestResult::Fail("the programs of a removed map still held their slots");
    }
    skmsg::release(&psock);
    TestResult::Pass
}
kernel_test_in!("net/sockmap", smoke_skmsg_link_and_unlink_programs);

/// A socket that lets go of the reference in `me` while it sends, as a
/// close(2) on another CPU would.
struct Closing {
    me: IrqSafeSpinLock<Option<narf_lib::tcb_arena::TcbArc<Closing>>>,
    sent: AtomicBool,
    drain: Arc<TheDrain>,
}

/// The drain that a [`Closing`] must outlive.
struct TheDrain {
    /// The task it runs in.
    task: u64,
    runs: AtomicBool,
    /// It destroyed the socket.
    destroyed: AtomicBool,
}

impl Drop for Closing {
    fn drop(&mut self) {
        // The work item may be quick, and run on another CPU meanwhile.
        if self.drain.runs.load(Ordering::Relaxed)
            && narf_scheduler::current_task_id().raw() == self.drain.task
        {
            self.drain.destroyed.store(true, Ordering::Relaxed);
        }
    }
}

impl PsockSocket for Closing {
    fn psock_ingress(&self, _data: &[u8]) -> Option<usize> {
        None
    }

    fn psock_egress(&self, data: &[u8], _depth: u32) -> Result<usize, i32> {
        let me = self.me.lock().take();
        drop(me);
        self.sent.store(true, Ordering::Relaxed);
        Ok(data.len())
    }

    fn psock_meta(&self) -> SkMeta {
        SkMeta::default()
    }

    fn psock_set_rx(&self, _psock: &Arc<Psock>, _on: bool) -> bool {
        true
    }

    fn psock_detach(&self, _psock: &Psock) {}
}

/// A socket closed while its psock's backlog is drained is not destroyed by
/// the drain, which may run on TCP's receive path: the psock keeps the last
/// reference for its work item (`sk_psock_destroy` is one).
fn smoke_skmsg_last_reference_waits_for_work() -> TestResult {
    let m = map();
    let the_drain = Arc::new(TheDrain {
        task: narf_scheduler::current_task_id().raw(),
        runs: AtomicBool::new(false),
        destroyed: AtomicBool::new(false),
    });
    let closing = narf_lib::tcb_arena::TcbArc::new(Closing {
        me: IrqSafeSpinLock::new(None),
        sent: AtomicBool::new(false),
        drain: Arc::clone(&the_drain),
    });
    let weak: narf_lib::tcb_arena::TcbWeak<Closing> =
        narf_lib::tcb_arena::Tcbnarf_lib::tcb_arena::TcbArc::downgrade(&closing);
    let target = Psock::new(weak.clone(), 0, false);
    let sock = FakeSock::new(1 << 20);
    let psock = psock_for(&sock);
    if link(&target, &m, &PsockProgs::default()).is_err()
        || forwarder(&sock, &psock, &target, &m).is_err()
    {
        return TestResult::Fail("setup");
    }
    *closing.me.lock() = Some(Arc::clone(&closing));
    drop(closing);
    the_drain.runs.store(true, Ordering::Relaxed);
    let taken = skmsg::rx_input(&psock, b"last", 0);
    the_drain.runs.store(false, Ordering::Relaxed);
    if taken != Some(4) {
        return TestResult::Fail("the redirect was refused");
    }
    if the_drain.destroyed.load(Ordering::Relaxed) {
        return TestResult::Fail("the drain destroyed the socket it worked for");
    }
    // The work item has the socket now, or is through with it.
    if weak
        .upgrade()
        .is_some_and(|sock| !sock.sent.load(Ordering::Relaxed))
        || target.backlog_bytes() != 0
    {
        return TestResult::Fail("the redirect was not sent");
    }
    skmsg::release(&psock);
    skmsg::release(&target);
    TestResult::Pass
}
kernel_test_in!("net/sockmap", smoke_skmsg_last_reference_waits_for_work);
