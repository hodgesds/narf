// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/tls/tls_sw.c
// Linux kernel credits: see LICENSES.md.

//! Kernel tests (`net/ktls/async`) for `tls_sw`'s asynchronous AEAD path,
//! against a test engine whose requests complete only when the test says
//! (an interrupt in the real thing): in-order transmission of records
//! completed out of order, pending counts, the waker as completion
//! callback, error latching, and `TlsDecryptError` on asynchronous
//! authentication failures. Keys are NARF's own test values.

use super::async_crypto::{rx_async_capable, RxBatch, TxQueue};
use super::stats::{self, Stat};
use super::{cipher_desc, RecordCipher, TLS_1_2_VERSION, TLS_1_3_VERSION, TLS_CIPHER_AES_GCM_128};
use alloc::{boxed::Box, collections::BTreeSet, string::String, sync::Arc, task::Wake, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use narf_crypto::api::{self, AeadImpl, CryptoError, CryptoFuture, Dir, Imp};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

const DRIVER: &str = "gcm-aes-ktls-async-test";

/// Requests park until released while `GATED`; otherwise they finish on
/// their second poll (still asynchronous: the first poll is pending).
static GATED: AtomicBool = AtomicBool::new(false);
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Gate {
    released: BTreeSet<u64>,
    failed: BTreeSet<u64>,
    wakers: Vec<(u64, Waker)>,
}

static GATE: SharedRegistryLock<Gate> = SharedRegistryLock::new(Gate {
    released: BTreeSet::new(),
    failed: BTreeSet::new(),
    wakers: Vec::new(),
});

/// Complete request `id` (an engine interrupt): wake its submitter.
fn release(id: u64, fail: bool) {
    let wakers: Vec<Waker> = {
        let mut g = GATE.lock();
        g.released.insert(id);
        if fail {
            g.failed.insert(id);
        }
        let (mine, rest): (Vec<_>, Vec<_>) = core::mem::take(&mut g.wakers)
            .into_iter()
            .partition(|(w, _)| *w == id);
        g.wakers = rest;
        mine.into_iter().map(|(_, w)| w).collect()
    };
    for w in wakers {
        w.wake();
    }
}

fn reset_gate() {
    let mut g = GATE.lock();
    g.released.clear();
    g.failed.clear();
    g.wakers.clear();
}

struct Request {
    id: u64,
    polls: u32,
    inner: Option<CryptoFuture>,
}

impl core::future::Future for Request {
    type Output = Result<Vec<u8>, CryptoError>;

    fn poll(mut self: core::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.polls += 1;
        let id = self.id;
        if GATED.load(Ordering::Acquire) {
            let mut g = GATE.lock();
            if !g.released.contains(&id) {
                g.wakers.retain(|(w, _)| *w != id);
                g.wakers.push((id, cx.waker().clone()));
                return Poll::Pending;
            }
            if g.failed.contains(&id) {
                return Poll::Ready(Err(CryptoError::Auth));
            }
        } else if self.polls < 2 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        match self.inner.as_mut() {
            Some(f) => f.as_mut().poll(cx),
            None => Poll::Ready(Err(CryptoError::NotFound)),
        }
    }
}

/// An "engine" in front of `gcm-aes-generic`.
struct AsyncGcm;

impl AeadImpl for AsyncGcm {
    fn tag_ok(&self, tag_len: usize) -> bool {
        matches!(tag_len, 4 | 8 | 12..=16)
    }

    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: Vec<u8>,
        data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        let tfm = api::alloc_aead_driver("gcm-aes-generic").and_then(|mut t| {
            t.setkey(key)?;
            t.set_tag_len(tag_len)?;
            Ok(t)
        });
        let inner = match (tfm, dir) {
            (Ok(t), Dir::Encrypt) => t.seal(nonce, aad, data),
            (Ok(t), Dir::Decrypt) => t.open(nonce, aad, data),
            (Err(e), _) => api::ready(Err(e)),
        };
        Box::pin(Request {
            id: NEXT.fetch_add(1, Ordering::AcqRel),
            polls: 0,
            inner: Some(inner),
        })
    }
}

/// Register the engine below the generic priority (no other user picks
/// it by name) and run `f`; always unregister.
fn with_engine(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    let Ok(generic) = api::alloc_aead_driver("gcm-aes-generic") else {
        return TestResult::Fail("gcm-aes-generic");
    };
    let mut info = generic.info().clone();
    info.driver = String::from(DRIVER);
    info.priority = 1;
    info.offload = true;
    GATED.store(false, Ordering::Release);
    if api::register(info, Imp::Aead(Arc::new(AsyncGcm))).is_err() {
        api::unregister(DRIVER);
        return TestResult::Fail("the async engine failed registration");
    }
    reset_gate();
    let r = f();
    GATED.store(false, Ordering::Release);
    reset_gate();
    api::unregister(DRIVER);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => {
            narf_console::klog!("ktls async: {}", e);
            TestResult::Fail(e)
        }
    }
}

struct CountWake(AtomicUsize);

impl Wake for CountWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

fn info(version: u16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&version.to_ne_bytes());
    b.extend_from_slice(&TLS_CIPHER_AES_GCM_128.to_ne_bytes());
    b.extend((0..8).map(|i| 0x10 + i as u8));
    b.extend((0..16).map(|i| 0xa5 ^ (i as u8).wrapping_mul(13)));
    b.extend_from_slice(&[9, 8, 7, 6]);
    b.extend_from_slice(&3u64.to_be_bytes());
    b
}

fn ensure(ok: bool, what: &'static str) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err(what)
    }
}

/// TX: records whose encryptions complete out of order leave in
/// submission order (`tx_ready` at the list head), `encrypt_pending`
/// counts what is in flight, each completion wakes the submitter, and
/// the wire bytes are the synchronous path's. `tls_encrypt_async_wait`
/// collects the rest. A failed completion latches its error and stops
/// the queue.
fn ktls_async_tx_in_order() -> TestResult {
    with_engine(|| {
        let desc = cipher_desc(TLS_CIPHER_AES_GCM_128).ok_or("desc")?;
        for version in [TLS_1_2_VERSION, TLS_1_3_VERSION] {
            let inf = info(version);
            let mut c = RecordCipher::new_with_driver(desc, &inf, DRIVER).map_err(|_| "cipher")?;
            ensure(
                c.async_capable() && c.driver() == DRIVER,
                "engine not async",
            )?;
            ensure(
                rx_async_capable(&c) == (version == TLS_1_2_VERSION),
                "rx async_capable",
            )?;
            let mut sync = RecordCipher::new_with_driver(desc, &inf, "gcm-aes-generic")
                .map_err(|_| "cipher")?;
            ensure(!sync.async_capable(), "generic is async")?;
            let wakes = Arc::new(CountWake(AtomicUsize::new(0)));
            let mut q = TxQueue::new(Waker::from(wakes.clone()));
            GATED.store(true, Ordering::Release);
            let first = NEXT.load(Ordering::Acquire);
            let msgs: [&[u8]; 4] = [b"one", b"second record", &[0x42; 3000], b""];
            for m in msgs {
                q.submit(&mut c, 23, m).map_err(|_| "submit")?;
            }
            ensure(q.pending() == 4, "encrypt_pending")?;
            ensure(
                q.ready().map_err(|_| "ready")?.is_empty(),
                "nothing is done yet",
            )?;
            // Completions 2, 3 arrive first: still nothing to send.
            release(first + 1, false);
            release(first + 2, false);
            ensure(
                wakes.0.load(Ordering::Acquire) == 2,
                "completions did not wake",
            )?;
            ensure(
                q.ready().map_err(|_| "ready")?.is_empty(),
                "sent past an in-flight head",
            )?;
            ensure(q.pending() == 2, "pending after two completions")?;
            release(first, false);
            let out = q.ready().map_err(|_| "ready")?;
            ensure(out.len() == 3, "head completion did not release three")?;
            release(first + 3, false);
            let rest = q.wait().map_err(|_| "wait")?;
            ensure(
                rest.len() == 1 && q.is_empty() && q.pending() == 0,
                "wait left records",
            )?;
            for (got, m) in out.iter().chain(rest.iter()).zip(msgs) {
                let want = sync.seal(23, m).map_err(|_| "seal")?.wire;
                ensure(*got == want, "async record differs from sync")?;
            }
            // A failed completion: the error latches and the queue stops.
            let base = NEXT.load(Ordering::Acquire);
            q.submit(&mut c, 23, b"a").map_err(|_| "submit")?;
            q.submit(&mut c, 23, b"b").map_err(|_| "submit")?;
            release(base + 1, false);
            release(base, true);
            ensure(q.ready() == Err(74), "failed completion not reported")?;
            ensure(q.error() == 74 && q.is_empty(), "error not latched")?;
            ensure(q.submit(&mut c, 23, b"c") == Err(74), "submit after error")?;
            GATED.store(false, Ordering::Release);
            reset_gate();
        }
        // Ungated, a request completes on its second poll: `wait` gets it.
        let inf = info(TLS_1_2_VERSION);
        let mut c = RecordCipher::new_with_driver(desc, &inf, DRIVER).map_err(|_| "cipher")?;
        let mut q = TxQueue::new(Waker::noop().clone());
        q.submit(&mut c, 23, b"x").map_err(|_| "submit")?;
        ensure(q.wait().map_err(|_| "wait")?.len() == 1, "wait")?;
        Ok(())
    })
}
kernel_test_in!("net/ktls/async", ktls_async_tx_in_order);

/// RX: one `recvmsg`'s decryptions complete out of order and come back
/// in record order (`tls_decrypt_async_wait`); a record failing
/// authentication asynchronously is `EBADMSG` and counts
/// `TlsDecryptError` without disturbing its neighbours.
fn ktls_async_rx_batch() -> TestResult {
    with_engine(|| {
        let desc = cipher_desc(TLS_CIPHER_AES_GCM_128).ok_or("desc")?;
        let inf = info(TLS_1_2_VERSION);
        let mut peer =
            RecordCipher::new_with_driver(desc, &inf, "gcm-aes-generic").map_err(|_| "cipher")?;
        let mut c = RecordCipher::new_with_driver(desc, &inf, DRIVER).map_err(|_| "cipher")?;
        let msgs: [&[u8]; 3] = [b"alpha", &[7; 1200], b"gamma"];
        let mut recs = Vec::new();
        for m in msgs {
            recs.push(peer.seal(23, m).map_err(|_| "seal")?.wire);
        }
        // Record 2's tag is corrupted on the wire.
        let last = recs[1].len() - 1;
        recs[1][last] ^= 1;
        let ns = 0;
        let err0 = stats::get(ns, Stat::DecryptError);
        let wakes = Arc::new(CountWake(AtomicUsize::new(0)));
        let mut b = RxBatch::new(Waker::from(wakes.clone()));
        GATED.store(true, Ordering::Release);
        let first = NEXT.load(Ordering::Acquire);
        for r in &recs {
            b.submit(&mut c, r).map_err(|_| "submit")?;
        }
        ensure(b.pending() == 3, "decrypt_pending")?;
        release(first + 2, false);
        release(first + 1, false);
        ensure(b.pending() == 1, "pending after two")?;
        release(first, false);
        ensure(
            wakes.0.load(Ordering::Acquire) == 3,
            "completions did not wake",
        )?;
        let out = b.wait(ns);
        ensure(out.len() == 3, "results")?;
        ensure(
            out[0].as_ref().map(|o| o.data.as_slice()) == Ok(msgs[0]),
            "record 1",
        )?;
        ensure(
            out[1].as_ref().err() == Some(&74),
            "tampered record not EBADMSG",
        )?;
        ensure(
            out[2].as_ref().map(|o| o.data.as_slice()) == Ok(msgs[2]),
            "record 3",
        )?;
        ensure(
            stats::get(ns, Stat::DecryptError) == err0 + 1,
            "TlsDecryptError",
        )?;
        ensure(
            c.rec_seq() == peer.rec_seq(),
            "sequence did not advance per record",
        )?;
        Ok(())
    })
}
kernel_test_in!("net/ktls/async", ktls_async_rx_batch);
