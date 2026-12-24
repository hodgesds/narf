// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/ipv4/tcp_bpf.c, net/core/skmsg.c,
//   net/core/sock_map.c
// Linux kernel credits: see LICENSES.md.

//! A psock on kernel-TCP connections (group `net/sockmap`), over the wire
//! rig of [`super`]: a receive verdict judges what TCP receives, and a
//! connection that ends leaves its maps.

use super::*;
use crate::skmsg::{
    Psock, PsockMap, PsockProg, PsockProgs, PsockSocket, Redirect, SkMeta, SkMsg, SkSkb,
    PSOCK_BACKLOG_MAX, SK_DROP, SK_PASS,
};
use crate::tcp_bpf;
use alloc::sync::{Arc, Weak};

/// The socket of connection `tcb`, wired as the socket layer wires it.
struct BpfSock {
    tcb: u32,
}

impl PsockSocket for BpfSock {
    fn psock_ingress(&self, data: &[u8]) -> Option<usize> {
        tcp_bpf::ingress(self.tcb, data)
    }
    fn psock_egress(&self, data: &[u8], _depth: u32) -> Result<usize, i32> {
        match tcp_core::send_errno(self.tcb, data) {
            Err(EAGAIN) => Ok(0),
            r => r,
        }
    }
    fn psock_meta(&self) -> SkMeta {
        SkMeta::default()
    }
    fn psock_set_rx(&self, psock: Option<&Arc<Psock>>) -> bool {
        tcp_bpf::set_rx(self.tcb, psock.is_some())
    }
    fn psock_detach(&self, psock: &Psock) {
        tcp_bpf::detach(self.tcb, psock);
    }
}

/// Counts the entries taken out of it.
struct CountMap {
    unlinked: AtomicU32,
}

impl PsockMap for CountMap {
    fn unlink(&self, _key: &[u8], _psock: &Psock) {
        self.unlinked.fetch_add(1, Ordering::Relaxed);
    }
}

/// While `pick` is set: a chunk that starts with `D` is dropped and one that
/// starts with `R` redirected; everything else passes.
#[derive(Debug)]
struct Verdict {
    pick: AtomicBool,
    redir: IrqSafeSpinLock<Option<Redirect>>,
}

impl PsockProg for Verdict {
    fn prog_id(&self) -> u32 {
        1
    }
    fn run_msg(&self, _msg: &mut SkMsg, _meta: &SkMeta) -> u32 {
        SK_PASS
    }
    fn run_skb_verdict(&self, skb: &mut SkSkb, _meta: &SkMeta) -> u32 {
        if !self.pick.load(Ordering::Relaxed) {
            return SK_PASS;
        }
        match skb.data.first() {
            Some(b'D') => SK_DROP,
            Some(b'R') => {
                skb.redir = self.redir.lock().clone();
                SK_PASS
            }
            _ => SK_PASS,
        }
    }
    fn run_skb_parser(&self, head: &[u8], _meta: &SkMeta) -> i64 {
        head.len() as i64
    }
}

fn psock_on(sock: &Arc<BpfSock>) -> Arc<Psock> {
    let me: Weak<BpfSock> = Arc::downgrade(sock);
    let me: Weak<dyn PsockSocket> = me;
    let p = Psock::new(me, u64::from(sock.tcb), false);
    tcp_bpf::attach(sock.tcb, &p);
    p
}

fn link(p: &Arc<Psock>, m: &Arc<CountMap>, progs: &PsockProgs) -> Result<(), &'static str> {
    let weak: Weak<CountMap> = Arc::downgrade(m);
    let weak: Weak<dyn PsockMap> = weak;
    p.link(weak, alloc::vec![0; 4], progs)
        .map_err(|_| "link refused")
}

/// What a reader of connection `tcb` gets now.
fn read_all(tcb: u32) -> Result<Vec<u8>, i32> {
    let mut buf = [0u8; 256];
    match tcp_bpf::recv(tcb, &mut buf, false) {
        Some(r) => r.map(|n| buf[..n].to_vec()),
        None => tcp_core::recv_errno(tcb, &mut buf).map(|n| buf[..n].to_vec()),
    }
}

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err(what)
    }
}

/// `sk_psock_verdict_data_ready` on a connection of the TCP stack: a pass
/// reaches the socket's reader through `ingress_msg` (poll and `SIOCINQ` see
/// it), a drop and a redirect do not. A reader that waits closes TCP's
/// window; no byte is lost or reordered. Then `sock_map_unhash`: the peer's
/// FIN leaves the socket in its map, the connection's end takes it out.
fn verdict_over_tcp() -> Result<(), &'static str> {
    reset();
    let c = open()?;
    settle();
    let server = Arc::new(BpfSock { tcb: c.server });
    let client = Arc::new(BpfSock { tcb: c.client });
    let (sp, cp) = (psock_on(&server), psock_on(&client));
    let map = Arc::new(CountMap {
        unlinked: AtomicU32::new(0),
    });
    let prog = Arc::new(Verdict {
        pick: AtomicBool::new(true),
        redir: IrqSafeSpinLock::new(Some(Redirect {
            target: cp.clone(),
            ingress: true,
        })),
    });
    let r = judged(&c, &sp, &cp, &map, &prog);
    *prog.redir.lock() = None;
    crate::skmsg::release(&sp);
    crate::skmsg::release(&cp);
    check(
        tcp_bpf::inq(c.server).is_none() && tcp_bpf::inq(c.client).is_none(),
        "a released psock stayed on its connection",
    )?;
    r
}

fn judged(
    c: &Conn,
    sp: &Arc<Psock>,
    cp: &Arc<Psock>,
    map: &Arc<CountMap>,
    prog: &Arc<Verdict>,
) -> Result<(), &'static str> {
    let progs = PsockProgs {
        skb_verdict: Some(prog.clone()),
        ..PsockProgs::default()
    };
    link(cp, map, &PsockProgs::default())?;
    link(sp, map, &progs)?;
    check(sp.rx_on() && !cp.rx_on(), "the receive side did not start")?;
    let put = |data: &[u8]| {
        let r = send(c.client, data).map_err(|_| "send failed");
        settle();
        r
    };

    put(b"pass")?;
    check(
        tcp_core::queued_bytes(c.server) == 0 && tcp_bpf::queued(c.server) == 4,
        "TCP kept bytes the verdict passed",
    )?;
    let p = tcp_core::poll_state(c.server);
    check(
        p.readable && p.rcv_bytes == 4,
        "poll missed a passed message",
    )?;
    let inq = tcp_core::queue_ioctl(c.server, tcp_core::TcpQueueIoctl::Inq);
    check(inq == Ok(4), "SIOCINQ missed a passed message")?;
    let mut peek = [0u8; 2];
    check(
        tcp_bpf::recv(c.server, &mut peek, true) == Some(Ok(2)) && peek == *b"pa",
        "MSG_PEEK of a passed message",
    )?;
    check(read_all(c.server) == Ok(b"pass".to_vec()), "pass not read")?;
    check(read_all(c.server) == Err(EAGAIN), "read past the message")?;

    put(b"Drop")?;
    check(
        read_all(c.server) == Err(EAGAIN),
        "a dropped message was read",
    )?;
    check(!tcp_core::readable(c.server), "a drop left poll readable")?;

    put(b"Redirect")?;
    check(
        read_all(c.server) == Err(EAGAIN),
        "a redirect was read here",
    )?;
    check(
        read_all(c.client) == Ok(b"Redirect".to_vec()),
        "a redirect to the ingress of a kernel-TCP socket was lost",
    )?;

    // More than the psock and TCP's window hold, with a reader that starts
    // once `ingress_msg` is full.
    prog.pick.store(false, Ordering::Relaxed);
    let data = pattern(1_200_000, 0x5EED);
    let mut sent = 0;
    let mut got: Vec<u8> = Vec::with_capacity(data.len());
    let mut reading = false;
    let mut buf = alloc::vec![0u8; 8192];
    let done = run_until(BUDGET_BULK, || {
        while sent < data.len() {
            match send(c.client, &data[sent..]) {
                Ok(n) if n > 0 => sent += n,
                _ => break,
            }
        }
        reading |= tcp_bpf::queued(c.server) >= PSOCK_BACKLOG_MAX;
        if !reading {
            return false;
        }
        while let Some(Ok(n)) = tcp_bpf::recv(c.server, &mut buf, false) {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        got.len() == data.len()
    });
    check(done, "the judged stream stalled")?;
    check(got == data, "the judged stream was changed")?;

    // The peer's FIN: end of stream, and the socket stays in its map.
    shutdown(c.client, Shutdown::Write).map_err(|_| "shutdown failed")?;
    settle();
    check(read_all(c.server) == Ok(Vec::new()), "no end of stream")?;
    check(
        sp.is_live() && cp.is_live() && map.unlinked.load(Ordering::Relaxed) == 0,
        "a half-closed connection left its map",
    )?;
    // Ours: TIME-WAIT there, CLOSED here. Both leave.
    shutdown(c.server, Shutdown::Write).map_err(|_| "shutdown failed")?;
    settle();
    check(
        !sp.is_live() && !cp.is_live() && map.unlinked.load(Ordering::Relaxed) == 2,
        "a finished connection stayed in its map",
    )?;
    check(
        tcp_bpf::recv(c.client, &mut buf, false).is_none(),
        "a psock outlived its connection",
    )
}

fn smoke_sockmap_verdict_over_tcp() -> TestResult {
    finish(verdict_over_tcp())
}
kernel_test_in!("net/sockmap", smoke_sockmap_verdict_over_tcp);

/// `tcp_reset` → `tcp_done` unhashes: a reset connection leaves its map at
/// once, and its reader gets the reset from TCP. A listener takes no
/// programs (`sock_map_link`: `no_progs`), so two maps with verdicts can
/// both hold it.
fn reset_leaves_map() -> Result<(), &'static str> {
    reset();
    let c = open()?;
    settle();
    let sock = Arc::new(BpfSock { tcb: c.server });
    let p = psock_on(&sock);
    let map = Arc::new(CountMap {
        unlinked: AtomicU32::new(0),
    });
    let prog = Arc::new(Verdict {
        pick: AtomicBool::new(false),
        redir: IrqSafeSpinLock::new(None),
    });
    let progs = PsockProgs {
        stream_verdict: Some(prog),
        ..PsockProgs::default()
    };
    let r = (|| {
        link(&p, &map, &progs)?;
        tcp_core::close_linger(c.client, true).map_err(|_| "abort failed")?;
        settle();
        check(
            !p.is_live() && map.unlinked.load(Ordering::Relaxed) == 1,
            "a reset connection stayed in its map",
        )?;
        check(
            read_all(c.server) == Err(ECONNRESET),
            "the reset was not reported",
        )?;
        let me: Weak<BpfSock> = Arc::downgrade(&sock);
        let me: Weak<dyn PsockSocket> = me;
        let listener = Psock::new(me, 1, true);
        link(&listener, &map, &progs)?;
        link(&listener, &map, &progs)?;
        check(!listener.rx_on(), "a listener runs a receive verdict")
    })();
    crate::skmsg::release(&p);
    r
}

fn smoke_sockmap_reset_leaves_map() -> TestResult {
    finish(reset_leaves_map())
}
kernel_test_in!("net/sockmap", smoke_sockmap_reset_leaves_map);
