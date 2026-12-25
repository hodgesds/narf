// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none.
// Linux kernel credits: see LICENSES.md.

//! SecureRing smokes (subsystem `crypto/secure_ring`); the host build
//! runs the same functions as `#[test]`s.
//!
//! Tampering tests put a "wire" between the endpoints: each direction
//! is two rings with the test moving (and editing) frames between
//! them, which is what a writer with access to a cross-domain ring
//! could do.

use alloc::vec::Vec;
use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use narf_capabilities::Cap;
use narf_ipc::{Consumer, Producer};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use super::{
    ring_pair, Aead, Config, Error, Frame, Handshake, Kem, KeyCap, LocalIdentity, PeerIdentity,
    Progress, RingEnd, Role, SecureRing, SigAlg, INLINE_MAX,
};
use crate::api;

const MEAS: [u8; 32] = [0x5a; 32];
const DIRECT: [u8; 32] = [0x11; 32];

fn cap() -> KeyCap {
    Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)")
}

fn cfg_with(aead: Aead) -> Config {
    Config {
        aeads: alloc::vec![aead],
        ..Config::default()
    }
}

/// One direction of a tapped link: frames the sender wrote arrive in
/// `rx`; the test forwards (or edits, drops, replays) them into `tx`.
struct Wire<const N: usize> {
    rx: Consumer<Frame, N>,
    tx: Producer<Frame, N>,
}

impl<const N: usize> Wire<N> {
    fn take(&mut self) -> Option<Frame> {
        self.rx.try_recv().ok().flatten()
    }

    fn put(&mut self, f: Frame) -> bool {
        self.tx.try_send(f).is_ok()
    }

    fn pump(&mut self) {
        while let Some(f) = self.take() {
            self.put(f);
        }
    }
}

/// Two endpoints joined through two wires (a→b, b→a).
fn tapped<const N: usize>() -> (RingEnd<N>, RingEnd<N>, Wire<N>, Wire<N>) {
    let (a_tx, ab_rx) = narf_ipc::channel::<Frame, N>();
    let (ab_tx, b_rx) = narf_ipc::channel::<Frame, N>();
    let (b_tx, ba_rx) = narf_ipc::channel::<Frame, N>();
    let (ba_tx, a_rx) = narf_ipc::channel::<Frame, N>();
    (
        RingEnd::new(a_tx, a_rx),
        RingEnd::new(b_tx, b_rx),
        Wire {
            rx: ab_rx,
            tx: ab_tx,
        },
        Wire {
            rx: ba_rx,
            tx: ba_tx,
        },
    )
}

/// A co-trusted pair from a fixed direct key over `a`/`b`.
fn direct<const N: usize>(
    a: RingEnd<N>,
    b: RingEnd<N>,
    k: KeyCap,
    cfg: &Config,
) -> Result<(SecureRing<N>, SecureRing<N>), Error> {
    Ok((
        SecureRing::from_direct_key(a, k, Role::Initiator, &DIRECT, &MEAS, cfg)?,
        SecureRing::from_direct_key(b, k, Role::Responder, &DIRECT, &MEAS, cfg)?,
    ))
}

fn recv_is<const N: usize>(r: &mut SecureRing<N>, want: &[u8]) -> bool {
    matches!(r.try_recv(), Ok(Some(m)) if m[..] == *want)
}

fn recv_err<const N: usize>(r: &mut SecureRing<N>) -> Option<Error> {
    r.try_recv().err()
}

fn all_zero(v: &[u8]) -> bool {
    !v.is_empty() && v.iter().all(|&b| b == 0)
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + 3) as u8).collect()
}

// ── co-trusted mode and the record layer ────────────────────────────

fn sr_co_trusted_roundtrip() -> TestResult {
    let k = cap();
    let (mut a, mut b) = match SecureRing::<16>::co_trusted_pair(&k, &MEAS, &Config::default()) {
        Ok(p) => p,
        Err(Error::Entropy) => return TestResult::Skip("no key-material entropy"),
        Err(_) => return TestResult::Fail("co_trusted_pair failed"),
    };
    kt_assert_eq!(a.role(), Role::Initiator);
    kt_assert_eq!(b.role(), Role::Responder);
    kt_assert!(matches!(b.try_recv(), Ok(None)));
    kt_assert!(a.try_send(b"ping").is_ok());
    kt_assert!(recv_is(&mut b, b"ping"));
    let big = pattern(5000);
    kt_assert!(b.try_send(&big).is_ok());
    kt_assert!(recv_is(&mut a, &big));
    kt_assert!(a.try_send(b"").is_ok());
    kt_assert!(recv_is(&mut b, b""));

    // Both AEADs, inline and out-of-line.
    for aead in [Aead::ChaCha20Poly1305, Aead::Aes256Gcm] {
        let (ea, eb) = ring_pair::<8>();
        let Ok((mut a, mut b)) = direct(ea, eb, k, &cfg_with(aead)) else {
            return TestResult::Fail("from_direct_key failed");
        };
        kt_assert_eq!(a.suite(), aead);
        for n in [0, 1, INLINE_MAX, INLINE_MAX + 1, 70_000] {
            let m = pattern(n);
            kt_assert!(a.try_send(&m).is_ok());
            kt_assert!(recv_is(&mut b, &m));
            kt_assert!(b.try_send(&m).is_ok());
            kt_assert!(recv_is(&mut a, &m));
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_co_trusted_roundtrip);

fn sr_co_trusted_measurement_binds_keys() -> TestResult {
    let k = cap();
    let cfg = Config::default();
    let (ea, eb) = ring_pair::<8>();
    let other = [0xa5u8; 32];
    let (Ok(mut a), Ok(mut b)) = (
        SecureRing::from_direct_key(ea, k, Role::Initiator, &DIRECT, &MEAS, &cfg),
        SecureRing::from_direct_key(eb, k, Role::Responder, &DIRECT, &other, &cfg),
    ) else {
        return TestResult::Fail("from_direct_key failed");
    };
    kt_assert!(a.try_send(b"x").is_ok());
    kt_assert_eq!(recv_err(&mut b), Some(Error::Auth));
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_co_trusted_measurement_binds_keys);

fn sr_inline_and_bulk_frames() -> TestResult {
    let (ea, eb, mut ab, _ba) = tapped::<8>();
    let Ok((mut a, mut b)) = direct(ea, eb, cap(), &Config::default()) else {
        return TestResult::Fail("from_direct_key failed");
    };
    kt_assert!(a.try_send(&pattern(INLINE_MAX)).is_ok());
    kt_assert!(a.try_send(&pattern(INLINE_MAX + 1)).is_ok());
    let f1 = ab.take();
    let f2 = ab.take();
    kt_assert!(matches!(&f1, Some(Frame::Inline(r)) if r.hdr.len as usize == INLINE_MAX));
    kt_assert!(
        matches!(&f2, Some(Frame::Bulk(r)) if r.body.len() == INLINE_MAX + 1 && r.body != pattern(INLINE_MAX + 1))
    );
    for f in [f1, f2].into_iter().flatten() {
        ab.put(f);
    }
    kt_assert!(recv_is(&mut b, &pattern(INLINE_MAX)));
    kt_assert!(recv_is(&mut b, &pattern(INLINE_MAX + 1)));
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_inline_and_bulk_frames);

fn sr_replay_and_reorder() -> TestResult {
    let (ea, eb, mut ab, _ba) = tapped::<256>();
    let Ok((mut a, mut b)) = direct(ea, eb, cap(), &Config::default()) else {
        return TestResult::Fail("from_direct_key failed");
    };
    // Reordering inside the window is accepted; a duplicate is not.
    for i in 0..5u8 {
        kt_assert!(a.try_send(&[i]).is_ok());
    }
    let f: Vec<Frame> = core::iter::from_fn(|| ab.take()).collect();
    kt_assert_eq!(f.len(), 5);
    for i in [0usize, 2, 1, 4, 3] {
        ab.put(f[i].clone());
        kt_assert!(recv_is(&mut b, &[i as u8]));
    }
    ab.put(f[2].clone());
    kt_assert_eq!(recv_err(&mut b), Some(Error::Replay));

    // Beyond the window: sequence numbers 5..205; hold back 5 and 105.
    for i in 0..200u32 {
        kt_assert!(a.try_send(&i.to_be_bytes()).is_ok());
    }
    let g: Vec<Frame> = core::iter::from_fn(|| ab.take()).collect();
    kt_assert_eq!(g.len(), 200);
    for (i, fr) in g.iter().enumerate() {
        if i == 0 || i == 100 {
            continue;
        }
        ab.put(fr.clone());
        kt_assert!(recv_is(&mut b, &(i as u32).to_be_bytes()));
    }
    // Top is 204: 5 is 199 behind (out of the 128 window), 105 is 99.
    ab.put(g[0].clone());
    kt_assert_eq!(recv_err(&mut b), Some(Error::TooOld));
    ab.put(g[100].clone());
    kt_assert!(recv_is(&mut b, &100u32.to_be_bytes()));
    ab.put(g[100].clone());
    kt_assert_eq!(recv_err(&mut b), Some(Error::Replay));
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_replay_and_reorder);

fn sr_tampered_record_rejected() -> TestResult {
    let (ea, eb, mut ab, _ba) = tapped::<8>();
    let Ok((mut a, mut b)) = direct(ea, eb, cap(), &Config::default()) else {
        return TestResult::Fail("from_direct_key failed");
    };
    kt_assert!(a.try_send(b"hello there").is_ok());
    let Some(orig) = ab.take() else {
        return TestResult::Fail("no frame");
    };
    type Edit = fn(&mut Frame);
    let edits: [(Edit, Error); 7] = [
        (
            |f| {
                if let Frame::Inline(r) = f {
                    r.body[0] ^= 1;
                }
            },
            Error::Auth,
        ),
        (
            |f| {
                if let Frame::Inline(r) = f {
                    r.body[11] ^= 0x80; // first tag byte
                }
            },
            Error::Auth,
        ),
        (
            |f| {
                if let Frame::Inline(r) = f {
                    r.hdr.seq += 7;
                }
            },
            Error::Auth,
        ),
        (
            |f| {
                if let Frame::Inline(r) = f {
                    r.hdr.ctype = super::ContentType::Close as u8;
                }
            },
            Error::Auth,
        ),
        (
            |f| {
                if let Frame::Inline(r) = f {
                    r.hdr.len -= 1;
                }
            },
            Error::Auth,
        ),
        (
            |f| {
                if let Frame::Inline(r) = f {
                    r.hdr.dir ^= 1;
                }
            },
            Error::Direction,
        ),
        (
            |f| {
                if let Frame::Inline(r) = f {
                    r.hdr.epoch += 2;
                }
            },
            Error::Epoch,
        ),
    ];
    for (edit, want) in edits {
        let mut t = orig.clone();
        edit(&mut t);
        ab.put(t);
        kt_assert_eq!(recv_err(&mut b), Some(want));
    }
    // Nothing above changed the receiver: the real record still opens.
    ab.put(orig);
    kt_assert!(recv_is(&mut b, b"hello there"));

    // Out-of-line records: tag, body and length.
    let big = pattern(1000);
    kt_assert!(a.try_send(&big).is_ok());
    let Some(orig) = ab.take() else {
        return TestResult::Fail("no bulk frame");
    };
    let mut t = orig.clone();
    if let Frame::Bulk(r) = &mut t {
        r.tag[15] ^= 1;
    }
    ab.put(t);
    kt_assert_eq!(recv_err(&mut b), Some(Error::Auth));
    let mut t = orig.clone();
    if let Frame::Bulk(r) = &mut t {
        r.body[999] ^= 1;
    }
    ab.put(t);
    kt_assert_eq!(recv_err(&mut b), Some(Error::Auth));
    let mut t = orig.clone();
    if let Frame::Bulk(r) = &mut t {
        r.body.pop();
    }
    ab.put(t);
    kt_assert_eq!(recv_err(&mut b), Some(Error::Decode));
    ab.put(orig);
    kt_assert!(recv_is(&mut b, &big));

    // A plaintext handshake frame is not a record.
    ab.put(Frame::Hello(alloc::vec![1, 0, 0, 0]));
    kt_assert_eq!(recv_err(&mut b), Some(Error::Unexpected));
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_tampered_record_rejected);

fn sr_counter_exhaustion_rekeys() -> TestResult {
    let (ea, eb, mut ab, _ba) = tapped::<32>();
    let cfg = Config {
        rekey_after: 3,
        ..Config::default()
    };
    let Ok((mut a, mut b)) = direct(ea, eb, cap(), &cfg) else {
        return TestResult::Fail("from_direct_key failed");
    };
    // Ten records at three per epoch: epochs 0, 1, 2 full, 3 holds one.
    for i in 0..10u8 {
        kt_assert!(a.try_send(&[i]).is_ok());
        ab.pump();
        kt_assert!(recv_is(&mut b, &[i]));
    }
    kt_assert_eq!(a.tx_epoch(), 3);
    kt_assert_eq!(b.rx_epoch(), 3);

    // (3,1) (3,2) (4,0) (4,1) (4,2): skip to (4,1), then the stale
    // (3,2) is refused and the late (4,0) still opens.
    for i in 10..15u8 {
        kt_assert!(a.try_send(&[i]).is_ok());
    }
    let f: Vec<Frame> = core::iter::from_fn(|| ab.take()).collect();
    kt_assert_eq!(f.len(), 5);
    ab.put(f[0].clone());
    kt_assert!(recv_is(&mut b, &[10]));
    ab.put(f[3].clone());
    kt_assert!(recv_is(&mut b, &[13]));
    kt_assert_eq!(b.rx_epoch(), 4);
    ab.put(f[1].clone());
    kt_assert_eq!(recv_err(&mut b), Some(Error::Epoch));
    ab.put(f[2].clone());
    kt_assert!(recv_is(&mut b, &[12]));
    ab.put(f[4].clone());
    kt_assert!(recv_is(&mut b, &[14]));

    // Two epochs ahead cannot be followed.
    for i in 15..21u8 {
        kt_assert!(a.try_send(&[i]).is_ok());
    }
    let g: Vec<Frame> = core::iter::from_fn(|| ab.take()).collect();
    kt_assert_eq!(a.tx_epoch(), 6);
    ab.put(g[3].clone()); // (6,0) while the receiver is at 4
    kt_assert_eq!(recv_err(&mut b), Some(Error::Epoch));
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_counter_exhaustion_rekeys);

fn sr_close_zeroizes() -> TestResult {
    let (ea, eb) = ring_pair::<8>();
    let Ok((mut a, mut b)) = direct(ea, eb, cap(), &Config::default()) else {
        return TestResult::Fail("from_direct_key failed");
    };
    kt_assert!(a.try_send(b"x").is_ok());
    kt_assert!(recv_is(&mut b, b"x"));
    let live = a.__key_material_for_test();
    kt_assert_eq!(live.len(), 88);
    kt_assert!(!all_zero(&live));
    kt_assert!(a.close().is_ok());
    kt_assert!(all_zero(&a.__key_material_for_test()));
    kt_assert_eq!(a.try_send(b"y").err(), Some(Error::Closed));
    kt_assert_eq!(recv_err(&mut b), Some(Error::Closed));
    kt_assert!(all_zero(&b.__key_material_for_test()));
    kt_assert_eq!(b.dead(), Some(Error::Closed));
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_close_zeroizes);

fn sr_revocation_wipes() -> TestResult {
    let k = cap();
    let (ea, eb) = ring_pair::<8>();
    let Ok((mut a, mut b)) = direct(ea, eb, k, &Config::default()) else {
        return TestResult::Fail("from_direct_key failed");
    };
    kt_assert!(a.try_send(b"before").is_ok());
    k.revoke();
    kt_assert_eq!(a.try_send(b"after").err(), Some(Error::KeyRevoked));
    kt_assert!(all_zero(&a.__key_material_for_test()));
    kt_assert_eq!(recv_err(&mut b), Some(Error::KeyRevoked));
    kt_assert!(all_zero(&b.__key_material_for_test()));
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_revocation_wipes);

fn sr_auth_failures_poison() -> TestResult {
    let (ea, eb, mut ab, _ba) = tapped::<8>();
    let cfg = Config {
        max_auth_failures: 3,
        ..Config::default()
    };
    let Ok((mut a, mut b)) = direct(ea, eb, cap(), &cfg) else {
        return TestResult::Fail("from_direct_key failed");
    };
    kt_assert!(a.try_send(b"m").is_ok());
    let Some(orig) = ab.take() else {
        return TestResult::Fail("no frame");
    };
    for i in 0..3 {
        let mut t = orig.clone();
        if let Frame::Inline(r) = &mut t {
            r.body[0] ^= 1;
        }
        ab.put(t);
        let want = if i < 2 { Error::Auth } else { Error::Poisoned };
        kt_assert_eq!(recv_err(&mut b), Some(want));
    }
    ab.put(orig);
    kt_assert_eq!(recv_err(&mut b), Some(Error::Poisoned));
    kt_assert!(all_zero(&b.__key_material_for_test()));
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_auth_failures_poison);

/// Poll `f` once with a no-op waker.
fn poll_once<F: Future>(f: core::pin::Pin<&mut F>) -> Poll<F::Output> {
    f.poll(&mut Context::from_waker(Waker::noop()))
}

fn sr_async_backpressure() -> TestResult {
    let (ea, eb) = ring_pair::<2>();
    let Ok((mut a, mut b)) = direct(ea, eb, cap(), &Config::default()) else {
        return TestResult::Fail("from_direct_key failed");
    };
    kt_assert!(a.try_send(b"1").is_ok());
    kt_assert!(a.try_send(b"2").is_ok());
    kt_assert_eq!(a.try_send(b"lost").err(), Some(Error::Full));
    {
        // A full ring parks `send` on the ring's waker.
        let mut send = pin!(a.send(b"3"));
        kt_assert!(poll_once(send.as_mut()).is_pending());
        kt_assert!(recv_is(&mut b, b"1"));
        kt_assert!(matches!(poll_once(send.as_mut()), Poll::Ready(Ok(()))));
    }
    {
        let mut recv = pin!(b.recv());
        kt_assert!(matches!(poll_once(recv.as_mut()), Poll::Ready(Ok(m)) if m[..] == *b"2"));
    }
    // The refused "lost" burned its sequence number: a gap, accepted.
    kt_assert!(recv_is(&mut b, b"3"));
    let mut recv = pin!(b.recv());
    kt_assert!(poll_once(recv.as_mut()).is_pending());
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_async_backpressure);

// ── handshake ───────────────────────────────────────────────────────

fn have_kem(k: Kem) -> bool {
    api::alloc_kem(k.api_name()).is_ok()
}

fn have_sig(s: SigAlg) -> bool {
    api::alloc_sig(s.api_name()).is_ok()
}

fn identity(algs: &[SigAlg], seed: u8) -> Result<LocalIdentity, Error> {
    let mut id = LocalIdentity::new();
    for (i, &alg) in algs.iter().enumerate() {
        id.add(alg, &[seed.wrapping_add(i as u8); 32])?;
    }
    Ok(id)
}

/// Poll both sides until both are established (or one fails).
fn drive<const N: usize>(
    a: &mut Handshake<N>,
    b: &mut Handshake<N>,
) -> Result<(), (Option<Error>, Option<Error>)> {
    for _ in 0..16 {
        let pa = a.poll();
        let pb = b.poll();
        match (pa, pb) {
            (Ok(Progress::Established), Ok(Progress::Established)) => return Ok(()),
            (Ok(_), Ok(_)) => {}
            (pa, pb) => return Err((pa.err(), pb.err())),
        }
    }
    Err((a.failure(), b.failure()))
}

fn handshake_pair(
    kem: Kem,
    algs: &[SigAlg],
) -> Result<(SecureRing<8>, SecureRing<8>), &'static str> {
    let cfg = Config {
        kems: alloc::vec![kem],
        ..Config::default()
    };
    let (ia, ib) = (
        identity(algs, 1).map_err(|_| "identity a")?,
        identity(algs, 101).map_err(|_| "identity b")?,
    );
    let (ea, eb) = ring_pair::<8>();
    let mut ha = Handshake::initiate(ea, cap(), &ia, &ib.public(), &cfg).map_err(|_| "initiate")?;
    let mut hb = Handshake::respond(eb, cap(), &ib, &ia.public(), &cfg).map_err(|_| "respond")?;
    drive(&mut ha, &mut hb).map_err(|_| "handshake failed")?;
    if ha.__holds_handshake_secrets_for_test() || hb.__holds_handshake_secrets_for_test() {
        return Err("handshake secrets kept after establishment");
    }
    Ok((
        ha.into_ring().map_err(|_| "into_ring a")?,
        hb.into_ring().map_err(|_| "into_ring b")?,
    ))
}

fn exchange<const N: usize>(a: &mut SecureRing<N>, b: &mut SecureRing<N>) -> bool {
    let big = pattern(3000);
    a.try_send(b"from initiator").is_ok()
        && recv_is(b, b"from initiator")
        && b.try_send(b"from responder").is_ok()
        && recv_is(a, b"from responder")
        && b.try_send(&big).is_ok()
        && recv_is(a, &big)
        && a.try_send(&big).is_ok()
        && recv_is(b, &big)
}

fn sr_handshake_both_directions() -> TestResult {
    if !have_kem(Kem::XWing) {
        return TestResult::Skip("xwing not registered");
    }
    let (mut a, mut b) = match handshake_pair(Kem::XWing, &[SigAlg::Ed25519]) {
        Ok(p) => p,
        Err(e) => return TestResult::Fail(e),
    };
    kt_assert_eq!(a.role(), Role::Initiator);
    kt_assert!(exchange(&mut a, &mut b));
    // Same identities, roles swapped: the old responder initiates.
    let cfg = Config::default();
    let (Ok(ia), Ok(ib)) = (
        identity(&[SigAlg::Ed25519], 1),
        identity(&[SigAlg::Ed25519], 101),
    ) else {
        return TestResult::Fail("identity");
    };
    let (eb, ea) = ring_pair::<8>();
    let (Ok(mut hb), Ok(mut ha)) = (
        Handshake::initiate(eb, cap(), &ib, &ia.public(), &cfg),
        Handshake::respond(ea, cap(), &ia, &ib.public(), &cfg),
    ) else {
        return TestResult::Fail("handshake setup");
    };
    kt_assert!(drive(&mut hb, &mut ha).is_ok());
    let (Ok(mut b), Ok(mut a)) = (hb.into_ring(), ha.into_ring()) else {
        return TestResult::Fail("into_ring");
    };
    kt_assert_eq!(b.role(), Role::Initiator);
    kt_assert!(exchange(&mut b, &mut a));
    kt_assert!(exchange(&mut b, &mut a));
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_handshake_both_directions);

fn sr_handshake_x25519_mlkem768() -> TestResult {
    if !have_kem(Kem::X25519MlKem768) {
        return TestResult::Skip("x25519-mlkem768 not registered");
    }
    match handshake_pair(Kem::X25519MlKem768, &[SigAlg::Ed25519]) {
        Ok((mut a, mut b)) => {
            kt_assert!(exchange(&mut a, &mut b));
            TestResult::Pass
        }
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("crypto/secure_ring", sr_handshake_x25519_mlkem768);

fn sr_handshake_mldsa65_identity() -> TestResult {
    if !have_kem(Kem::XWing) {
        return TestResult::Skip("xwing not registered");
    }
    if !have_sig(SigAlg::MlDsa65) {
        return TestResult::Skip("mldsa65 not registered");
    }
    for algs in [
        &[SigAlg::MlDsa65][..],
        &[SigAlg::Ed25519, SigAlg::MlDsa65][..],
    ] {
        match handshake_pair(Kem::XWing, algs) {
            Ok((mut a, mut b)) => kt_assert!(exchange(&mut a, &mut b)),
            Err(e) => return TestResult::Fail(e),
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_handshake_mldsa65_identity);

fn sr_handshake_wrong_identity_rejected() -> TestResult {
    if !have_kem(Kem::XWing) {
        return TestResult::Skip("xwing not registered");
    }
    let cfg = Config::default();
    let ed = &[SigAlg::Ed25519][..];
    let (Ok(ia), Ok(ib), Ok(ic)) = (identity(ed, 1), identity(ed, 101), identity(ed, 201)) else {
        return TestResult::Fail("identity");
    };
    // The initiator expects C; B answers.
    let (ea, eb) = ring_pair::<8>();
    let (Ok(mut ha), Ok(mut hb)) = (
        Handshake::initiate(ea, cap(), &ia, &ic.public(), &cfg),
        Handshake::respond(eb, cap(), &ib, &ia.public(), &cfg),
    ) else {
        return TestResult::Fail("handshake setup");
    };
    kt_assert_eq!(
        drive(&mut ha, &mut hb),
        Err((Some(Error::BadIdentity), None))
    );
    kt_assert!(!ha.__holds_handshake_secrets_for_test());
    kt_assert_eq!(ha.into_ring().err(), Some(Error::BadIdentity));

    // The responder expects C; A initiates. A finishes its side (it
    // has verified B), B refuses A's flight.
    let (ea, eb) = ring_pair::<8>();
    let (Ok(mut ha), Ok(mut hb)) = (
        Handshake::initiate(ea, cap(), &ia, &ib.public(), &cfg),
        Handshake::respond(eb, cap(), &ib, &ic.public(), &cfg),
    ) else {
        return TestResult::Fail("handshake setup");
    };
    kt_assert_eq!(
        drive(&mut ha, &mut hb),
        Err((None, Some(Error::BadIdentity)))
    );
    kt_assert!(!hb.__holds_handshake_secrets_for_test());

    // A pin set the peer cannot satisfy (two algorithms, one signed).
    let mut both = ib.public();
    both.pin(SigAlg::Ed25519, &ic.public().keys[0].1);
    if have_sig(SigAlg::MlDsa65) {
        let Ok(ml) = identity(&[SigAlg::MlDsa65], 7) else {
            return TestResult::Fail("mldsa identity");
        };
        both = ib.public();
        both.pin(SigAlg::MlDsa65, &ml.public().keys[0].1);
    }
    let (ea, eb) = ring_pair::<8>();
    let (Ok(mut ha), Ok(mut hb)) = (
        Handshake::initiate(ea, cap(), &ia, &both, &cfg),
        Handshake::respond(eb, cap(), &ib, &ia.public(), &cfg),
    ) else {
        return TestResult::Fail("handshake setup");
    };
    kt_assert_eq!(
        drive(&mut ha, &mut hb),
        Err((Some(Error::BadIdentity), None))
    );
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_handshake_wrong_identity_rejected);

/// Run a tapped handshake whose `step`-th frame (0: Hello, 1: Reply,
/// 2: responder flight, 3: initiator flight) is edited; returns both
/// sides' errors.
fn tampered_handshake(step: usize, edit: fn(&mut Frame)) -> (Option<Error>, Option<Error>, bool) {
    let cfg = Config::default();
    let ed = &[SigAlg::Ed25519][..];
    let (Ok(ia), Ok(ib)) = (identity(ed, 1), identity(ed, 101)) else {
        return (Some(Error::Config), None, true);
    };
    let (ea, eb, mut ab, mut ba) = tapped::<8>();
    let (Ok(mut ha), Ok(mut hb)) = (
        Handshake::initiate(ea, cap(), &ia, &ib.public(), &cfg),
        Handshake::respond(eb, cap(), &ib, &ia.public(), &cfg),
    ) else {
        return (Some(Error::Config), None, true);
    };
    let mut n = 0;
    for _ in 0..8 {
        let _ = ha.poll();
        for w in [&mut ab, &mut ba] {
            while let Some(mut f) = w.take() {
                if n == step {
                    edit(&mut f);
                }
                n += 1;
                w.put(f);
            }
        }
        let _ = hb.poll();
        for w in [&mut ba, &mut ab] {
            while let Some(mut f) = w.take() {
                if n == step {
                    edit(&mut f);
                }
                n += 1;
                w.put(f);
            }
        }
    }
    let kept = ha.__holds_handshake_secrets_for_test() && ha.failure().is_some();
    (ha.failure(), hb.failure(), kept)
}

fn sr_handshake_tampering_rejected() -> TestResult {
    if !have_kem(Kem::XWing) {
        return TestResult::Skip("xwing not registered");
    }
    fn flip_hello_nonce(f: &mut Frame) {
        // type(1) len(3) ver kem n aead[n] nonce...
        if let Frame::Hello(m) = f {
            let n = m[6] as usize;
            m[7 + n] ^= 1;
        }
    }
    fn flip_reply_nonce(f: &mut Frame) {
        // type(1) len(3) ver kem aead nonce...
        if let Frame::Hello(m) = f {
            m[7] ^= 1;
        }
    }
    fn flip_record(f: &mut Frame) {
        match f {
            Frame::Inline(r) => r.body[10] ^= 1,
            Frame::Bulk(r) => r.body[10] ^= 1,
            Frame::Hello(_) => {}
        }
    }
    fn swap_kem(f: &mut Frame) {
        if let Frame::Hello(m) = f {
            m[5] = 0x7f;
        }
    }
    // A changed Hello or Reply splits the transcripts: the initiator's
    // handshake keys no longer match the responder's flight.
    let (ea, eb, kept) = tampered_handshake(0, flip_hello_nonce);
    kt_assert_eq!(ea, Some(Error::Auth));
    kt_assert_eq!(eb, None);
    kt_assert!(!kept);
    let (ea, _, kept) = tampered_handshake(1, flip_reply_nonce);
    kt_assert_eq!(ea, Some(Error::Auth));
    kt_assert!(!kept);
    // A changed responder flight fails its AEAD.
    let (ea, _, _) = tampered_handshake(2, flip_record);
    kt_assert_eq!(ea, Some(Error::Auth));
    // A changed initiator flight fails at the responder.
    let (_, eb, _) = tampered_handshake(3, flip_record);
    kt_assert_eq!(eb, Some(Error::Auth));
    // An unknown KEM is refused.
    let (_, eb, _) = tampered_handshake(0, swap_kem);
    kt_assert_eq!(eb, Some(Error::Unsupported));
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_handshake_tampering_rejected);

fn sr_handshake_async_complete() -> TestResult {
    if !have_kem(Kem::XWing) {
        return TestResult::Skip("xwing not registered");
    }
    let cfg = Config::default();
    let ed = &[SigAlg::Ed25519][..];
    let (Ok(ia), Ok(ib)) = (identity(ed, 1), identity(ed, 101)) else {
        return TestResult::Fail("identity");
    };
    let (ea, eb) = ring_pair::<4>();
    let (Ok(ha), Ok(hb)) = (
        Handshake::initiate(ea, cap(), &ia, &ib.public(), &cfg),
        Handshake::respond(eb, cap(), &ib, &ia.public(), &cfg),
    ) else {
        return TestResult::Fail("handshake setup");
    };
    let mut fa = pin!(ha.complete());
    let mut fb = pin!(hb.complete());
    let (mut ra, mut rb) = (None, None);
    for _ in 0..16 {
        if ra.is_none() {
            if let Poll::Ready(r) = poll_once(fa.as_mut()) {
                ra = Some(r);
            }
        }
        if rb.is_none() {
            if let Poll::Ready(r) = poll_once(fb.as_mut()) {
                rb = Some(r);
            }
        }
        if ra.is_some() && rb.is_some() {
            break;
        }
    }
    let (Some(Ok(mut a)), Some(Ok(mut b))) = (ra, rb) else {
        return TestResult::Fail("async handshake did not complete");
    };
    kt_assert!(exchange(&mut a, &mut b));
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_handshake_async_complete);

fn sr_identity_config_checks() -> TestResult {
    let (ea, _eb) = ring_pair::<4>();
    let Ok(ia) = identity(&[SigAlg::Ed25519], 1) else {
        return TestResult::Fail("identity");
    };
    kt_assert_eq!(
        Handshake::initiate(ea, cap(), &ia, &PeerIdentity::new(), &Config::default()).err(),
        Some(Error::Config)
    );
    let mut dup = LocalIdentity::new();
    kt_assert!(dup.add(SigAlg::Ed25519, &[1; 32]).is_ok());
    kt_assert_eq!(dup.add(SigAlg::Ed25519, &[2; 32]), Err(Error::Config));
    let k = cap();
    k.revoke();
    let (ea, _eb) = ring_pair::<4>();
    kt_assert_eq!(
        Handshake::initiate(ea, k, &ia, &ia.public(), &Config::default()).err(),
        Some(Error::KeyRevoked)
    );
    TestResult::Pass
}
kernel_test_in!("crypto/secure_ring", sr_identity_config_checks);

#[cfg(test)]
mod host {
    extern crate std;

    use super::*;

    // The ring code links narf-ipc, which pulls narf-memory objects that
    // name linker-script anchors. The host test binary has no kernel
    // linker script; supply inert anchors for paths these tests never
    // run (same technique as block/src/luks2.rs `host_tests`).
    #[no_mangle]
    static __kernel_phys_bounds: [u64; 2] = [0; 2];
    #[no_mangle]
    static __text_start: u8 = 0;

    #[test]
    fn secure_ring_smokes() {
        let tests: &[(&str, fn() -> TestResult)] = &[
            ("co_trusted_roundtrip", sr_co_trusted_roundtrip),
            ("measurement", sr_co_trusted_measurement_binds_keys),
            ("inline_and_bulk", sr_inline_and_bulk_frames),
            ("replay_and_reorder", sr_replay_and_reorder),
            ("tampered_record", sr_tampered_record_rejected),
            ("rekey", sr_counter_exhaustion_rekeys),
            ("close_zeroizes", sr_close_zeroizes),
            ("revocation", sr_revocation_wipes),
            ("poison", sr_auth_failures_poison),
            ("async_backpressure", sr_async_backpressure),
            ("handshake_both", sr_handshake_both_directions),
            ("handshake_x25519_mlkem768", sr_handshake_x25519_mlkem768),
            ("handshake_mldsa65", sr_handshake_mldsa65_identity),
            ("wrong_identity", sr_handshake_wrong_identity_rejected),
            ("tampering", sr_handshake_tampering_rejected),
            ("async_complete", sr_handshake_async_complete),
            ("config_checks", sr_identity_config_checks),
        ];
        for (name, t) in tests {
            let r = t();
            assert!(!matches!(r, TestResult::Fail(_)), "{name}: {r:?}");
            if let TestResult::Skip(why) = r {
                std::eprintln!("secure_ring smoke {name} skipped: {why}");
            }
        }
    }
}
