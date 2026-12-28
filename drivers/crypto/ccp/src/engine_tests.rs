// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2013-2019 Advanced Micro Devices, Inc.
// Linux sources for portions of this file:
// - drivers/crypto/ccp/ccp-dev-v5.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev-v5.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-ops.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-ops.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// Related Linux source (v7.3-rc4): crypto/testmgr.c, drivers/dma/dmatest.c.
// Linux kernel credits: see LICENSES.md.
// Modified for NARF. Attribution updated 2026-12-16.

//! Smokes for the module's no-alloc engine (`engine.rs`) and its
//! module ABI callbacks (`algs.rs`), subsystem `drivers/crypto`.
//!
//! No emulator models the CCP and a `.ko` cannot be pointed at the
//! register model, so the engine is tested here as a library: over
//! the same register-level model (`ccp_model.rs`) the built-in
//! driver's smokes use, against the built-in driver's own flows and
//! the crypto API's generic implementations, and through the module
//! crypto / DMA engine ABIs' kernel side (`narf_modules::kabi_crypto`,
//! `kabi_dmaengine`) registered under the kernel's own id — the
//! self-tests and the differential fuzz against generic then run
//! through the very callbacks a loaded `ccp.ko` registers.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use narf_crypto::api::{self as capi, CryptoError};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_modules::kabi_crypto::{self as kc, STATE_LIVE, STATE_PENDING};

use crate::algs::{self, ALGS};
use crate::amd_ccp::{
    queue_reg, AesAction, AesMode, CcpError, CcpMmio, Des3Mode, ShaType, Variant, BOUNCE_BYTES,
    CMD5_CONFIG_0, DMA_MASK, P256_A_BE, P256_P_BE, Q_CONTROL, Q_HEAD_LO, Q_INT_ENABLE, Q_TAIL_LO,
};
use crate::ccp::CcpDevice;
use crate::ccp_model::{CcpModel, ModelHandle};
use crate::ccp_tests::{
    bytes, identity_dma, unhex, LSB_MASK, Q_MASK, REMAPPED, RSA_C, RSA_M, RSA_PRIV, RSA_PUB,
};
use crate::engine::{DmaRegion, Engine, InitError, Platform, QueueInfo};

/// The engine's host over the register model: coherent DMA buffers
/// from `narf_io`, and a virtual clock that advances on every read and
/// delay so timeouts are deterministic.
struct ModelPlatform {
    m: ModelHandle,
    bufs: IrqSafeSpinLock<Vec<(u64, narf_io::DmaBuffer)>>,
    next: AtomicU64,
    clock: AtomicU64,
}

impl ModelPlatform {
    fn new(m: ModelHandle) -> Self {
        Self {
            m,
            bufs: IrqSafeSpinLock::new(Vec::new()),
            next: AtomicU64::new(1),
            clock: AtomicU64::new(0),
        }
    }

    fn live_buffers(&self) -> usize {
        self.bufs.lock().len()
    }
}

impl Platform for ModelPlatform {
    fn read32(&self, off: u32) -> u32 {
        self.m.0.lock().read(off)
    }

    fn write32(&self, off: u32, val: u32) {
        self.m.0.lock().write(off, val);
    }

    fn dma_alloc(&self, len: usize) -> Option<DmaRegion> {
        let buf =
            narf_io::alloc_coherent_masked(len, narf_lib::id::DomainId::DRIVER_4, DMA_MASK).ok()?;
        let handle = self.next.fetch_add(1, Ordering::Relaxed);
        let r = DmaRegion {
            cpu: buf.cpu_mut_ptr::<u8>(),
            bus: buf.dma_addr().raw(),
            len: buf.len(),
            handle,
        };
        self.bufs.lock().push((handle, buf));
        Some(r)
    }

    fn dma_free(&self, region: DmaRegion) {
        let buf = {
            let mut b = self.bufs.lock();
            b.iter()
                .position(|(h, _)| *h == region.handle)
                .map(|i| b.swap_remove(i).1)
        };
        if let Some(buf) = buf {
            narf_io::free_coherent(buf);
        }
    }

    fn now_ns(&self) -> u64 {
        self.clock.fetch_add(1_000, Ordering::Relaxed) + 1_000
    }

    fn delay_ns(&self, ns: u64) {
        self.clock.fetch_add(ns, Ordering::Relaxed);
    }
}

type ModelEngine = Engine<ModelPlatform>;

fn model_engine(q_mask: u32, lsb: u64, variant: Variant) -> Option<(ModelEngine, ModelHandle)> {
    let h = ModelHandle::new(CcpModel::new(q_mask, lsb));
    let e = Engine::init(ModelPlatform::new(h.clone()), variant).ok()?;
    Some((e, h))
}

fn builtin_dev(variant: Variant) -> Option<(alloc::sync::Arc<CcpDevice>, ModelHandle)> {
    let h = ModelHandle::new(CcpModel::new(Q_MASK, LSB_MASK));
    let d = CcpDevice::init(Box::new(h.clone()), variant, String::from("ccp-model")).ok()?;
    Some((d, h))
}

/// `ccp_dev_suspend` and `ccp_dev_resume` of the module's engine: a sleep
/// takes no request, and the registers that D3 lost are there again.
fn smoke_ccp_engine_sleeps() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((eng, h)) = model_engine(Q_MASK, LSB_MASK, Variant::V5b) else {
        return TestResult::Fail("engine init failed on the model");
    };
    kt_assert!(eng.suspend());
    kt_assert!(matches!(eng.acquire(), Err(CcpError::QueueFull)));
    kt_assert_eq!(eng.trng_word(), Some(0));
    {
        let mut m = h.0.lock();
        for q in eng.queues() {
            for reg in [Q_CONTROL, Q_TAIL_LO, Q_HEAD_LO, Q_INT_ENABLE] {
                m.write(queue_reg(q.id, reg), 0);
            }
        }
    }
    eng.resume();
    {
        let m = h.0.lock();
        for q in eng.queues() {
            kt_assert_eq!(m.reg(queue_reg(q.id, Q_TAIL_LO)), q.ring as u32);
            kt_assert_eq!(m.reg(queue_reg(q.id, Q_HEAD_LO)), q.ring as u32);
            kt_assert_eq!(m.reg(queue_reg(q.id, Q_INT_ENABLE)), 3);
        }
        kt_assert_eq!(m.reg(CMD5_CONFIG_0), 3);
    }
    kt_assert!(
        eng.memcpy_selftest(),
        "the engine does not copy after a sleep"
    );
    // A removal in the sleep still gives everything back.
    kt_assert!(eng.suspend());
    kt_assert!(retire(eng), "engine buffers leaked after a sleep");
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_engine_sleeps);

/// Stop the engine and give its buffers back; whether every one went.
fn retire(mut e: ModelEngine) -> bool {
    if !e.stop() {
        return false;
    }
    e.release();
    e.platform().live_buffers() == 0
}

fn smoke_ccp_engine_bring_up_matches_builtin() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    for variant in [Variant::V5a, Variant::V5b] {
        let Some((eng, h)) = model_engine(Q_MASK, LSB_MASK, variant) else {
            return TestResult::Fail("engine init failed on the model");
        };
        let Some((dev, hb)) = builtin_dev(variant) else {
            return TestResult::Fail("built-in init failed on the model");
        };
        let qs: Vec<QueueInfo> = eng.queues().collect();
        // V5a uses the queues and LSB regions firmware left it; V5b opens
        // all of them itself before it reads the masks (`ccp5other_config`
        // writes 0x1f to register 0, which is also `Q_MASK_REG`).
        let (mask, want): (u32, &[(u32, u32, u32, u32)]) = match variant {
            Variant::V5a => (Q_MASK, &[(1, 3, 48, 50), (2, 1, 16, 18)]),
            Variant::V5b => (
                0x1f,
                &[
                    (0, 1, 16, 18),
                    (1, 2, 32, 34),
                    (2, 3, 48, 50),
                    (3, 4, 64, 66),
                    (4, 5, 80, 82),
                ],
            ),
        };
        let got: Vec<(u32, u32, u32, u32)> = qs
            .iter()
            .map(|q| (q.id, q.lsb, q.sb_key, q.sb_ctx))
            .collect();
        kt_assert_eq!(got.as_slice(), want);
        kt_assert_eq!(qs.len(), dev.queues().len());
        for (a, b) in qs.iter().zip(dev.queues()) {
            kt_assert_eq!(
                (a.id, a.lsb, a.sb_key, a.sb_ctx),
                (b.id, b.lsb, b.sb_key, b.sb_ctx)
            );
        }
        kt_assert_eq!(eng.available(), mask);
        // The same registers in the same order with the same values;
        // only the ring addresses differ.
        let we = h.0.lock().writes.clone();
        let wb = hb.0.lock().writes.clone();
        kt_assert_eq!(we.len(), wb.len());
        let ring_reg = |off: u32| {
            qs.iter().any(|q| {
                [Q_TAIL_LO, Q_HEAD_LO, Q_CONTROL]
                    .iter()
                    .any(|&r| queue_reg(q.id, r) == off)
            })
        };
        for (&(oe, ve), &(ob, vb)) in we.iter().zip(wb.iter()) {
            kt_assert_eq!(oe, ob);
            if !ring_reg(oe) {
                kt_assert_eq!(ve, vb);
            }
        }
        {
            let m = h.0.lock();
            for q in &qs {
                kt_assert_eq!(q.ring % 512, 0);
                kt_assert_eq!(m.reg(queue_reg(q.id, Q_TAIL_LO)), q.ring as u32);
                kt_assert_eq!(m.reg(queue_reg(q.id, Q_HEAD_LO)), q.ring as u32);
                kt_assert_eq!(
                    m.reg(queue_reg(q.id, Q_CONTROL)) >> 16,
                    ((q.ring >> 32) & 0xffff) as u32
                );
            }
        }
        // 3 buffers per queue; all of them go back.
        kt_assert_eq!(eng.platform().live_buffers(), 3 * qs.len());
        kt_assert!(retire(eng), "engine buffers leaked");
        kt_assert_eq!(
            h.0.lock().reg(queue_reg(1, crate::amd_ccp::Q_INT_ENABLE)),
            0
        );
    }
    // ccp5_init's refusals.
    let h = |q, l| ModelPlatform::new(ModelHandle::new(CcpModel::new(q, l)));
    kt_assert_eq!(
        Engine::init(h(u32::MAX, LSB_MASK), Variant::V5a).err(),
        Some(InitError::NoAccess)
    );
    kt_assert_eq!(
        Engine::init(h(0, LSB_MASK), Variant::V5a).err(),
        Some(InitError::NoQueues)
    );
    kt_assert_eq!(
        Engine::init(h(Q_MASK, 0), Variant::V5a).err(),
        Some(InitError::NoLsb)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_engine_bring_up_matches_builtin);

/// Run `f` on a queue of `e`, as a `Vec` result.
fn on<T>(
    e: &ModelEngine,
    f: impl FnOnce(&mut crate::engine::Grant<'_, ModelPlatform>) -> Result<T, CcpError>,
) -> Result<T, CcpError> {
    e.on_queue(f)
}

fn smoke_ccp_engine_flows_match_builtin() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((eng, _h)) = model_engine(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("engine init failed on the model");
    };
    let Some((dev, _hb)) = builtin_dev(Variant::V5a) else {
        return TestResult::Fail("built-in init failed on the model");
    };
    let big = BOUNCE_BYTES;

    // AES ECB / CBC / CTR, across the bounce-buffer boundary.
    for (mode, lens) in [
        (AesMode::Ecb, [16usize, 64, big + 48]),
        (AesMode::Cbc, [16, 80, big + 48]),
        (AesMode::Ctr, [1, 33, big + 21]),
    ] {
        for klen in [16usize, 24, 32] {
            let key = bytes(klen, klen as u8);
            let iv: Vec<u8> = if mode == AesMode::Ecb {
                Vec::new()
            } else {
                bytes(16, 0xf0)
            };
            for len in lens {
                let plain = bytes(len, 7);
                let mut want = plain.clone();
                kt_assert!(dev
                    .aes(&key, mode, AesAction::Encrypt, &iv, &mut want)
                    .is_ok());
                let mut got = vec![0u8; len];
                kt_assert!(on(&eng, |g| g.aes(
                    &key,
                    mode,
                    AesAction::Encrypt,
                    &iv,
                    &plain,
                    &mut got
                ))
                .is_ok());
                kt_assert!(got == want, "engine AES encrypt differs from the built-in");
                let mut back = vec![0u8; len];
                kt_assert!(on(&eng, |g| g.aes(
                    &key,
                    mode,
                    AesAction::Decrypt,
                    &iv,
                    &got,
                    &mut back
                ))
                .is_ok());
                kt_assert!(back == plain, "engine AES decrypt mismatch");
            }
        }
    }

    // SHA-1/2, one part and split, and HMAC with short and long keys.
    for ty in [
        ShaType::Sha1,
        ShaType::Sha224,
        ShaType::Sha256,
        ShaType::Sha384,
        ShaType::Sha512,
    ] {
        for len in [3usize, 64, 200, big + 77] {
            let data = bytes(len, 3);
            let want = dev.sha(ty, &data);
            let mut out = [0u8; 64];
            let got = on(&eng, |g| g.sha(ty, &[&data], &mut out)).map(|n| out[..n].to_vec());
            kt_assert!(got == want, "engine SHA differs from the built-in");
            let mut out2 = [0u8; 64];
            let split = on(&eng, |g| g.sha(ty, &[&data[..1], &data[1..]], &mut out2))
                .map(|n| out2[..n].to_vec());
            kt_assert!(split == want, "engine SHA over parts differs");
        }
        for klen in [0usize, 20, 200] {
            let key = bytes(klen, 9);
            let data = bytes(100, 4);
            let want = CcpDevice::wait(dev.hmac_async(ty, &key, data.clone()));
            let mut out = [0u8; 64];
            let got = on(&eng, |g| g.hmac(ty, &key, &data, &mut out)).map(|n| out[..n].to_vec());
            kt_assert!(got == want, "engine HMAC differs from the built-in");
        }
    }

    // XTS on every unit size the engine has.
    for klen in [32usize, 64] {
        let key = bytes(klen, 0x31);
        let iv = bytes(16, 0x42);
        for len in [16usize, 512, 4096] {
            let plain = bytes(len, 5);
            let want = CcpDevice::wait(dev.xts_async(&key, AesAction::Encrypt, &iv, plain.clone()));
            let mut got = vec![0u8; len];
            let r = on(&eng, |g| {
                g.xts(&key, AesAction::Encrypt, &iv, &plain, &mut got)
            });
            kt_assert!(r.is_ok() && Ok(&got) == want.as_ref(), "engine XTS differs");
        }
    }

    // CMAC: complete and padded final blocks.
    for klen in [16usize, 24, 32] {
        let key = bytes(klen, 0x51);
        for len in [0usize, 16, 33, big + 5] {
            let data = bytes(len, 6);
            let want = CcpDevice::wait(dev.cmac_async(&key, data.clone()));
            let got = on(&eng, |g| g.cmac(&key, &data)).map(|t| t.to_vec());
            kt_assert!(got == want, "engine CMAC differs");
        }
    }

    // GCM, both directions, with partial final blocks.
    for klen in [16usize, 32] {
        let key = bytes(klen, 0x61);
        let iv = bytes(12, 0x62);
        for alen in [0usize, 20] {
            let aad = bytes(alen, 0x63);
            for len in [0usize, 15, 64, big + 7] {
                let plain = bytes(len, 8);
                let want = CcpDevice::wait(dev.gcm_async(
                    &key,
                    &iv,
                    aad.clone(),
                    plain.clone(),
                    AesAction::Encrypt,
                ));
                let mut ct = vec![0u8; len];
                let tag = on(&eng, |g| {
                    g.gcm(&key, &iv, &aad, &plain, &mut ct, AesAction::Encrypt)
                });
                let got = tag.map(|t| {
                    let mut v = ct.clone();
                    v.extend_from_slice(&t);
                    v
                });
                kt_assert!(got == want, "engine GCM seal differs");
                let mut pt = vec![0u8; len];
                let tag2 = on(&eng, |g| {
                    g.gcm(&key, &iv, &aad, &ct, &mut pt, AesAction::Decrypt)
                });
                kt_assert!(pt == plain, "engine GCM open mismatch");
                kt_assert!(
                    want.as_ref().ok().map(|w| &w[len..]) == tag2.as_ref().ok().map(|t| &t[..]),
                    "engine GCM open tag mismatch"
                );
            }
        }
    }

    // 3DES ECB and CBC.
    for (mode, iv) in [(Des3Mode::Ecb, Vec::new()), (Des3Mode::Cbc, bytes(8, 0x71))] {
        let key = bytes(24, 0x72);
        for len in [8usize, 64, big + 8] {
            let plain = bytes(len, 9);
            let want =
                CcpDevice::wait(dev.des3_async(&key, mode, AesAction::Encrypt, &iv, plain.clone()));
            let mut got = vec![0u8; len];
            let r = on(&eng, |g| {
                g.des3(&key, mode, AesAction::Encrypt, &iv, &plain, &mut got)
            });
            kt_assert!(
                r.is_ok() && Ok(&got) == want.as_ref(),
                "engine 3DES differs"
            );
        }
    }

    // RSA against an OpenSSL-generated key and message.
    let (sk, pk) = (unhex(RSA_PRIV), unhex(RSA_PUB));
    let (Ok((n, e)), Ok((n2, d))) = (algs::rsa_key(&pk, false), algs::rsa_key(&sk, true)) else {
        return TestResult::Fail("RSA test key did not parse");
    };
    kt_assert!(n == n2);
    let m = unhex(RSA_M);
    let mut c = vec![0u8; n.len()];
    kt_assert_eq!(on(&eng, |g| g.rsa(e, n, &m, &mut c)), Ok(n.len()));
    kt_assert!(c == unhex(RSA_C), "engine RSA encrypt mismatch");
    let mut back = vec![0u8; n.len()];
    kt_assert_eq!(on(&eng, |g| g.rsa(d, n, &c, &mut back)), Ok(n.len()));
    kt_assert!(
        back[n.len() - m.len()..] == m[..],
        "engine RSA decrypt mismatch"
    );

    // ECC: k·G on P-256 against the software curve.
    {
        use narf_crypto::p256::point::{scalar_mul_base, AffinePoint};
        use narf_crypto::p256::scalar::Scalar;
        let g = AffinePoint::generator().to_encoded();
        kt_assert!(
            g.is_some_and(|g| g[..32] == algs::P256_GX_BE && g[32..] == algs::P256_GY_BE),
            "P-256 base point constants"
        );
        for seed in 1..4u8 {
            let mut k = [0u8; 32];
            k.copy_from_slice(&bytes(32, seed));
            k[0] &= 0x7f;
            let Some(s) = Scalar::from_bytes_be(&k) else {
                return TestResult::Fail("test scalar out of range");
            };
            let want = scalar_mul_base(&s).to_encoded();
            let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
            let r = on(&eng, |gr| {
                gr.ecc_mul(
                    &P256_P_BE,
                    &P256_A_BE,
                    &algs::P256_GX_BE,
                    &algs::P256_GY_BE,
                    &k,
                    &mut x,
                    &mut y,
                )
            });
            kt_assert!(r.is_ok());
            kt_assert!(
                want.is_some_and(|w| w[..32] == x && w[32..] == y),
                "engine ECC differs from software"
            );
        }
    }
    kt_assert!(eng.buffers_clear(), "a flow left data in a staging buffer");
    kt_assert!(retire(eng), "engine buffers leaked");
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_engine_flows_match_builtin);

fn smoke_ccp_engine_errors_timeouts_and_stop() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((eng, h)) = model_engine(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("engine init failed on the model");
    };
    let key = [7u8; 16];
    let data = bytes(64, 1);
    let mut out = vec![0u8; 64];
    let ecb = |e: &ModelEngine, out: &mut [u8]| {
        e.on_queue(|g| g.aes(&key, AesMode::Ecb, AesAction::Encrypt, &[], &data, out))
    };
    kt_assert!(ecb(&eng, &mut out).is_ok());
    let want = out.clone();

    // A failed command reports the queue's error code, flushes the
    // queue and leaves it usable.
    h.0.lock().fail_next = Some(0x5);
    kt_assert_eq!(ecb(&eng, &mut out), Err(CcpError::HardwareError(0x5)));
    for _ in 0..4 {
        out.fill(0);
        kt_assert!(ecb(&eng, &mut out).is_ok());
        kt_assert!(out == want, "a queue is unusable after a hardware error");
    }
    kt_assert!(eng.counters().1 >= 1);

    // A command that never completes times out and halts its queue;
    // the next request on it clears the slots and runs.
    eng.set_timeouts(200_000, 2_000_000);
    h.0.lock().defer = true;
    kt_assert_eq!(ecb(&eng, &mut out), Err(CcpError::Timeout));
    h.0.lock().defer = false;
    for _ in 0..4 {
        out.fill(0);
        kt_assert!(ecb(&eng, &mut out).is_ok());
        kt_assert!(out == want, "a queue is unusable after a timeout");
    }

    // Argument checks fail before any command.
    let before = eng.counters().0;
    let mut o16 = [0u8; 16];
    kt_assert_eq!(
        on(&eng, |g| g.aes(
            &[0; 20],
            AesMode::Ecb,
            AesAction::Encrypt,
            &[],
            &[0; 16],
            &mut o16
        )),
        Err(CcpError::BadKey)
    );
    kt_assert_eq!(
        on(&eng, |g| g.aes(
            &key,
            AesMode::Cbc,
            AesAction::Encrypt,
            &[0; 16],
            &[0; 17],
            &mut [0; 17]
        )),
        Err(CcpError::UnalignedLength)
    );
    kt_assert_eq!(
        on(&eng, |g| g.aes(
            &key,
            AesMode::Cbc,
            AesAction::Encrypt,
            &[0; 8],
            &[0; 16],
            &mut o16
        )),
        Err(CcpError::BadIv)
    );
    kt_assert_eq!(
        on(&eng, |g| g.gcm(
            &key,
            &[0; 16],
            &[],
            &[0; 16],
            &mut o16,
            AesAction::Encrypt
        )),
        Err(CcpError::BadIv)
    );
    kt_assert_eq!(
        on(&eng, |g| g.xts(
            &[0; 48],
            AesAction::Encrypt,
            &[0; 16],
            &[0; 16],
            &mut o16
        )),
        Err(CcpError::BadKey)
    );
    kt_assert_eq!(
        on(&eng, |g| g.xts(
            &[0; 32],
            AesAction::Encrypt,
            &[0; 16],
            &[0; 32],
            &mut [0; 32]
        )),
        Err(CcpError::UnalignedLength)
    );
    kt_assert_eq!(
        on(&eng, |g| g.rsa(&[1; 65], &[0xc1; 64], &[2], &mut [0; 64])),
        Err(CcpError::InvalidKeySize)
    );
    kt_assert_eq!(
        on(&eng, |g| g.ecc_mul(
            &[],
            &[],
            &[],
            &[],
            &[1],
            &mut [0; 32],
            &mut [0; 32]
        )),
        Err(CcpError::BadEccParam)
    );
    kt_assert_eq!(eng.counters().0, before);

    // Every queue held: a request waits, bounded, then is refused.
    let (Ok(g1), Ok(g2)) = (eng.acquire(), eng.acquire()) else {
        return TestResult::Fail("could not take both queues");
    };
    kt_assert!(g1.queue().id != g2.queue().id);
    kt_assert_eq!(eng.acquire().err(), Some(CcpError::QueueFull));
    // Stopping with a request inside does not complete.
    kt_assert!(!eng.stop());
    kt_assert_eq!(eng.acquire().err(), Some(CcpError::Stopped));
    drop(g1);
    drop(g2);
    kt_assert_eq!(eng.acquire().err(), Some(CcpError::Stopped));
    kt_assert_eq!(eng.trng_word(), None);
    kt_assert!(retire(eng), "engine buffers leaked after stop");
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_engine_errors_timeouts_and_stop);

fn smoke_ccp_engine_scrubs_key_material() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((eng, h)) = model_engine(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("engine init failed on the model");
    };
    let key = [0x5au8; 32];
    let data = bytes(48, 2);
    let mut out = vec![0u8; 48];
    for _ in 0..2 {
        kt_assert!(on(&eng, |g| g.aes(
            &key,
            AesMode::Cbc,
            AesAction::Encrypt,
            &[3; 16],
            &data,
            &mut out
        ))
        .is_ok());
    }
    let mut mac = [0u8; 32];
    kt_assert!(on(&eng, |g| g.hmac(
        ShaType::Sha256,
        &[0x77; 40],
        &data,
        &mut mac
    ))
    .is_ok());
    let m = h.0.lock();
    // The key reached the LSB (byte-swapped into a slot) ...
    kt_assert!(
        m.sb_writes
            .iter()
            .any(|(_, w)| w.windows(32).any(|x| x == key)),
        "the key never reached the LSB"
    );
    // ... and every queue's key and context slots are zero again.
    for q in eng.queues() {
        let at = (q.sb_key * 32) as usize;
        kt_assert!(
            m.lsb[at..at + 4 * 32].iter().all(|&b| b == 0),
            "key material left in the LSB"
        );
    }
    drop(m);
    kt_assert!(eng.buffers_clear(), "key material left in a DMA buffer");
    kt_assert!(retire(eng), "engine buffers leaked");
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_engine_scrubs_key_material);

fn smoke_ccp_engine_trng_and_memcpy() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((eng, h)) = model_engine(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("engine init failed on the model");
    };
    let mut buf = [0u8; 10];
    kt_assert_eq!(eng.trng_read(&mut buf), Ok(10));
    kt_assert!(buf.iter().any(|&b| b != 0));
    // ccp_trng_read: zeros are "nothing yet" until more than
    // TRNG_RETRIES in a row, then a failure; data resets the count.
    h.0.lock().trng_zeros = 12;
    for _ in 0..=crate::engine::TRNG_RETRIES {
        kt_assert_eq!(eng.trng_read(&mut buf), Ok(0));
    }
    kt_assert!(eng.trng_read(&mut buf).is_err());
    kt_assert_eq!(eng.trng_read(&mut buf), Ok(10));
    // Through the module ABI body.
    // SAFETY: `buf` is a live, writable 10-byte buffer.
    let got = unsafe { algs::rng_callback(&eng, buf.as_mut_ptr(), buf.len()) };
    kt_assert_eq!(got, 10);
    // SAFETY: a null buffer with a length is refused before any access.
    kt_assert!(unsafe { algs::rng_callback(&eng, core::ptr::null_mut(), 4) } < 0);

    kt_assert!(
        eng.memcpy_selftest(),
        "memcpy self-test failed on the model"
    );
    kt_assert_eq!(
        eng.memcpy(0x1000, 0x2000, 0),
        Err(CcpError::UnalignedLength)
    );
    kt_assert_eq!(
        eng.memcpy(DMA_MASK, 0x2000, 16),
        Err(CcpError::UnalignedLength)
    );
    kt_assert_eq!(
        algs::memcpy_callback(&eng, 1, 0x1000, 0x2000, 16),
        crate::algs::crypto_abi::EINVAL
    );
    kt_assert!(retire(eng), "engine buffers leaked");
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_engine_trng_and_memcpy);

fn smoke_ccp_engine_request_parsing() -> TestResult {
    use crate::algs::crypto_abi::{EINVAL, REQ_HEADER_LEN};
    let rec = |k: u32, iv: u32, aad: u32, data: u32, tag: u32, reserved: u32, body: usize| {
        let mut v = Vec::new();
        for w in [k, iv, aad, data, tag, reserved] {
            v.extend_from_slice(&w.to_ne_bytes());
        }
        v.extend_from_slice(&vec![0xabu8; body]);
        v
    };
    let ok = rec(16, 16, 0, 32, 0, 0, 64);
    let r = algs::parse(&ok);
    kt_assert!(r.is_ok_and(|r| r.key.len() == 16 && r.iv.len() == 16 && r.data.len() == 32));
    // Short, long, overflowing and reserved-bit records are refused.
    kt_assert_eq!(algs::parse(&ok[..REQ_HEADER_LEN - 1]).err(), Some(EINVAL));
    kt_assert_eq!(
        algs::parse(&rec(16, 16, 0, 32, 0, 0, 63)).err(),
        Some(EINVAL)
    );
    kt_assert_eq!(
        algs::parse(&rec(16, 16, 0, 32, 0, 0, 65)).err(),
        Some(EINVAL)
    );
    kt_assert_eq!(
        algs::parse(&rec(u32::MAX, u32::MAX, u32::MAX, u32::MAX, 0, 0, 0)).err(),
        Some(EINVAL)
    );
    kt_assert_eq!(algs::parse(&rec(0, 0, 0, 0, 0, 1, 0)).err(), Some(EINVAL));
    // Every table entry encodes, and the names are the built-in's.
    for spec in ALGS {
        let Some(d) = algs::desc(spec, "ccp", 300) else {
            return TestResult::Fail("an algorithm descriptor did not encode");
        };
        kt_assert_eq!(d.priority, 300);
        kt_assert!(d.driver.starts_with(spec.stem.as_bytes()));
    }
    kt_assert!(algs::desc(&ALGS[0], &"x".repeat(60), 300).is_none());
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_engine_request_parsing);

// ── Through the module ABI ──────────────────────────────────────────

/// The engine the module-ABI callbacks below serve from.
static KABI_ENG: AtomicPtr<ModelEngine> = AtomicPtr::new(core::ptr::null_mut());

fn kabi_eng<'a>() -> Option<&'a ModelEngine> {
    let p = KABI_ENG.load(Ordering::Acquire);
    // SAFETY: the smoke leaks the engine it publishes, so a published
    // pointer stays valid (a late call finds it stopped).
    (!p.is_null()).then(|| unsafe { &*p })
}

extern "C" fn kabi_alg_cb(
    cookie: u64,
    op: u32,
    req: *const u8,
    req_len: usize,
    reply: *mut u8,
    reply_cap: usize,
    out_len: *mut usize,
) -> i32 {
    match kabi_eng() {
        // SAFETY: the kernel's call follows the `AlgCallback` contract.
        Some(e) => unsafe {
            algs::alg_callback(e, cookie, op, req, req_len, reply, reply_cap, out_len)
        },
        None => algs::ENODEV,
    }
}

extern "C" fn kabi_rng_cb(_cookie: u64, buf: *mut u8, len: usize, _wait: u32) -> i64 {
    match kabi_eng() {
        // SAFETY: the kernel's call follows the `RngCallback` contract.
        Some(e) => unsafe { algs::rng_callback(e, buf, len) },
        None => i64::from(algs::ENODEV),
    }
}

extern "C" fn kabi_memcpy_cb(_cookie: u64, ch: u32, dst: u64, src: u64, len: u64) -> i32 {
    match kabi_eng() {
        Some(e) => algs::memcpy_callback(e, ch, dst, src, len),
        None => algs::ENODEV,
    }
}

const _: kc::AlgCallback = kabi_alg_cb;
const _: kc::RngCallback = kabi_rng_cb;
const _: narf_modules::kabi_dmaengine::MemcpyCallback = kabi_memcpy_cb;

const KSUFFIX: &str = "ccp-kabi";

/// The module's descriptor as the kernel's type: the two sides compile
/// the same ABI file separately.
fn kernel_desc(d: &algs::crypto_abi::AlgDescV2) -> kc::AlgDescV2 {
    kc::AlgDescV2 {
        name: d.name,
        driver: d.driver,
        kind: d.kind,
        priority: d.priority,
        block_size: d.block_size,
        out_size: d.out_size,
        iv_size: d.iv_size,
        tag_mask: d.tag_mask,
        n_key_sizes: d.n_key_sizes,
        key_sizes: d.key_sizes,
        flags: d.flags,
        reserved: d.reserved,
    }
}

fn settle(handle: u64) -> i32 {
    kc::flush_pending();
    let mut spins = 0u64;
    loop {
        let state = kc::alg_state(0, handle);
        if state != STATE_PENDING || spins > 2_000_000_000 {
            return state;
        }
        spins += 1;
        core::hint::spin_loop();
    }
}

fn smoke_ccp_engine_module_abi_registration() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((eng, _h)) = model_engine(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("engine init failed on the model");
    };
    // Leaked: a callback the kernel is still running when the smoke
    // ends finds a stopped engine, never freed memory.
    let eng: &'static mut ModelEngine = Box::leak(Box::new(eng));
    KABI_ENG.store(eng, Ordering::Release);

    // Every algorithm, at offload priority: the known-answer self-test
    // and the differential fuzz against generic run through
    // `kabi_alg_cb` → `algs::alg_callback` → the engine.
    let mut handles = Vec::new();
    let mut refused = 0;
    for (i, spec) in ALGS.iter().enumerate() {
        let Some(d) = algs::desc(spec, KSUFFIX, capi::PRIORITY_OFFLOAD) else {
            refused += 1;
            continue;
        };
        match kc::register_alg_v2(0, &kernel_desc(&d), kabi_alg_cb as usize, i as u64) {
            Ok(h) => handles.push((spec.stem, h)),
            Err(_) => refused += 1,
        }
    }
    let states: Vec<(&str, i32)> = handles.iter().map(|&(s, h)| (s, settle(h))).collect();
    let failed: Vec<&str> = states
        .iter()
        .filter(|(_, st)| *st != STATE_LIVE)
        .map(|(s, _)| *s)
        .collect();

    let checks = (|| {
        kt_assert_eq!(refused, 0);
        if !failed.is_empty() {
            let _ = core::fmt::write(
                &mut narf_console::Writer,
                format_args!("  ccp module ABI: not live: {failed:?}\n"),
            );
            return TestResult::Fail("a module-ABI CCP algorithm failed its self-test");
        }
        let d = |stem: &str| alloc::format!("{stem}-{KSUFFIX}");
        // XTS outside the engine's cases goes to the fallback.
        let (Ok(mut x), Ok(mut gen)) = (
            capi::alloc_skcipher_driver(&d("xts-aes")),
            capi::alloc_skcipher_driver("xts-aes-generic"),
        ) else {
            return TestResult::Fail("xts lookup failed");
        };
        let key48 = bytes(48, 0x21);
        kt_assert!(x.setkey(&key48).is_ok() && gen.setkey(&key48).is_ok());
        let p = bytes(100, 3);
        let iv = bytes(16, 4);
        let a = x.encrypt_sync(&iv, &p);
        kt_assert!(
            a.is_ok() && a == gen.encrypt_sync(&iv, &p),
            "xts fallback mismatch"
        );
        // GCM: a wrong tag is an authentication failure.
        let Ok(mut gcm) = capi::alloc_aead_driver(&d("gcm-aes")) else {
            return TestResult::Fail("gcm lookup failed");
        };
        kt_assert!(gcm.setkey(&[9; 16]).is_ok());
        let Ok(mut sealed) = gcm.seal_sync(&[1; 12], b"aad", b"some plaintext") else {
            return TestResult::Fail("gcm seal failed");
        };
        kt_assert_eq!(
            gcm.open_sync(&[1; 12], b"aad", &sealed),
            Ok(b"some plaintext".to_vec())
        );
        if let Some(last) = sealed.last_mut() {
            *last ^= 1;
        }
        kt_assert_eq!(
            gcm.open_sync(&[1; 12], b"aad", &sealed),
            Err(CryptoError::Auth)
        );
        // RSA against the OpenSSL vector, and a malformed key.
        let Ok(mut rsa) = capi::alloc_akcipher_driver(&d("rsa")) else {
            return TestResult::Fail("rsa lookup failed");
        };
        rsa.set_pub_key(&unhex(RSA_PUB));
        kt_assert!(capi::run_sync(rsa.encrypt(unhex(RSA_M))).ok() == Some(unhex(RSA_C)));
        rsa.set_pub_key(&unhex(RSA_PUB)[..20]);
        kt_assert_eq!(
            capi::run_sync(rsa.encrypt(unhex(RSA_M))),
            Err(CryptoError::BadKey)
        );
        TestResult::Pass
    })();

    // The TRNG and the memcpy channel.
    let feeder = narf_crypto::hwrng::__test_set_feeder_autostart(false);
    let snap = narf_crypto::hwrng::__test_snapshot();
    let rng_reg = kc::register_hwrng(0, "ccp-kabi-rng", 0, kabi_rng_cb as usize, 0);
    let _ = narf_crypto::hwrng::store_current("ccp-kabi-rng");
    let mut rb = [0u8; 16];
    let rng_read = narf_crypto::hwrng::read(&mut rb, false);
    let rng_unreg = kc::unregister_hwrng(0, "ccp-kabi-rng");
    narf_crypto::hwrng::__test_restore(&snap);
    narf_crypto::hwrng::__test_set_feeder_autostart(feeder);

    let dma = narf_modules::kabi_dmaengine::register_memcpy(
        0,
        0,
        "ccp-kabi-dma",
        1,
        u64::from(u32::MAX),
        kabi_memcpy_cb as usize,
        0,
    );
    let dma_report = dma.ok().map(|h| {
        let r = narf_drivers_dma::request_by_name("ccp-kabi-dma", 0).map(|chan| {
            narf_drivers_dma::dmatest::run(
                &chan,
                &narf_drivers_dma::dmatest::CoherentMemory,
                &narf_drivers_dma::dmatest::Params {
                    iterations: 16,
                    buf_len: 8192,
                    ..narf_drivers_dma::dmatest::Params::default()
                },
            )
        });
        let gone = narf_modules::kabi_dmaengine::unregister(0, h);
        (r.is_ok_and(|r| r.is_ok_and(|r| r.passed())), gone)
    });

    for &(_, h) in &handles {
        let _ = kc::unregister_alg(0, h);
    }
    let left = capi::list()
        .iter()
        .filter(|r| r.info.driver.ends_with(KSUFFIX))
        .count();
    KABI_ENG.store(core::ptr::null_mut(), Ordering::Release);
    let stopped = eng.stop();
    if stopped {
        eng.release();
    }

    if checks != TestResult::Pass {
        return checks;
    }
    kt_assert_eq!(rng_reg, 0);
    kt_assert_eq!(rng_read, Ok(16));
    kt_assert_eq!(rng_unreg, 0);
    kt_assert_eq!(dma_report, Some((true, 0)));
    kt_assert_eq!(left, 0);
    kt_assert!(stopped, "engine did not stop after its registrations went");
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_engine_module_abi_registration);
