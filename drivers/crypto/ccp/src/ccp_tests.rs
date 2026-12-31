// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2013-2019 Advanced Micro Devices, Inc.
// Linux sources for portions of this file:
// - drivers/crypto/ccp/ccp-dev.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dev-v5.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev-v5.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-ops.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-ops.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-aes-galois.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-aes-galois.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/sp-pci.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/sp-pci.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// Related Linux source (v7.3-rc4): crypto/testmgr.c (fuzz_driver).
// Linux kernel credits: see LICENSES.md.
// Modified for NARF. Attribution updated 2026-12-15.

//! Smokes for the CCP binding (subsystem `drivers/crypto`), run
//! against the register-level model in `ccp_model.rs`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use narf_crypto::api::{self as capi, CryptoError, Imp};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use crate::amd_ccp::{
    queue_reg, AesAction, AesMode, CcpError, CcpMmio, ShaType, CCP_PCI_TABLE, ENGINE_AES,
    ENGINE_XTS_AES_128, MEMTYPE_SB, PSP_PCI_TABLE, Q_CONTROL, Q_HEAD_LO, Q_INT_ENABLE, Q_TAIL_LO,
};
use crate::ccp::{self, CcpDevice, InitError, Variant};
use crate::ccp_model::{CcpModel, ModelHandle};

/// Queues 1 and 2 exposed; LSB region 1 open to queue 2 only and
/// region 3 open to queue 1, so bring-up must give queue 1 LSB 3 and
/// queue 2 LSB 1.
pub(crate) const Q_MASK: u32 = 0b00110;
pub(crate) const LSB_MASK: u64 = (1 << 2) | (1 << (2 * 5 + 1));

/// The model reaches memory through the direct map, which needs bus
/// addresses to be physical addresses.
pub(crate) fn identity_dma() -> bool {
    match narf_io::alloc_coherent(64, narf_lib::id::DomainId::DRIVER_4) {
        Ok(b) => {
            let same = b.dma_addr().raw() == b.phys_addr().raw();
            narf_io::free_coherent(b);
            same
        }
        Err(_) => false,
    }
}

pub(crate) const REMAPPED: TestResult =
    TestResult::Skip("DMA addresses are remapped; the CCP model needs bus == phys");

fn model_dev(q_mask: u32, lsb: u64, variant: Variant) -> Option<(Arc<CcpDevice>, ModelHandle)> {
    let h = ModelHandle::new(CcpModel::new(q_mask, lsb));
    let dev = CcpDevice::init(Box::new(h.clone()), variant, String::from("ccp-model")).ok()?;
    Some((dev, h))
}

/// Deterministic test bytes.
pub(crate) fn bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) ^ ((i >> 8) as u8))
        .collect()
}

pub(crate) fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or(0))
        .collect()
}

/// A waker that counts its wakes.
struct Count(AtomicUsize);

impl alloc::task::Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counter() -> (Arc<Count>, Waker) {
    let c = Arc::new(Count(AtomicUsize::new(0)));
    (c.clone(), Waker::from(c))
}

/// The algorithm `driver` from [`ccp::algorithms`], unregistered.
fn imp_of(dev: &Arc<CcpDevice>, driver: &str) -> Option<Imp> {
    ccp::algorithms(dev, "probe")
        .into_iter()
        .find(|(i, _)| i.driver == driver)
        .map(|(_, imp)| imp)
}

fn smoke_ccp_pci_table_matches_linux() -> TestResult {
    let ids: Vec<u16> = CCP_PCI_TABLE.iter().map(|&(_, d)| d).collect();
    kt_assert!(CCP_PCI_TABLE.iter().all(|&(v, _)| v == 0x1022));
    kt_assert_eq!(ids, alloc::vec![0x1456, 0x1468, 0x1486, 0x15DF]);
    // PSP-only functions (Cezanne, Phoenix / Hawk Point) and the v3
    // CCP have no engine to drive.
    for d in [0x1537u16, 0x1649, 0x1134, 0x14CA, 0x15C7, 0x17E0] {
        kt_assert!(ccp::variant_for(d).is_none());
    }
    kt_assert_eq!(ccp::variant_for(0x1468), Some(Variant::V5b));
    kt_assert_eq!(ccp::variant_for(0x15DF), Some(Variant::V5a));
    let psp: Vec<u16> = PSP_PCI_TABLE.iter().map(|&(_, d)| d).collect();
    kt_assert_eq!(
        psp,
        alloc::vec![0x14CA, 0x15C7, 0x1649, 0x1134, 0x17E0, 0x156E, 0x17D8, 0x115A]
    );
    kt_assert!(psp.iter().all(|&d| ccp::variant_for(d).is_none()));
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_pci_table_matches_linux);

fn smoke_ccp_init_programs_queues() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    let qs = dev.queues().to_vec();
    kt_assert_eq!(qs.len(), 2);
    kt_assert_eq!(
        (qs[0].id, qs[0].lsb, qs[0].sb_key, qs[0].sb_ctx),
        (1, 3, 48, 50)
    );
    kt_assert_eq!(
        (qs[1].id, qs[1].lsb, qs[1].sb_key, qs[1].sb_ctx),
        (2, 1, 16, 18)
    );
    kt_assert_eq!(qs[0].available, Q_MASK);
    let m = h.0.lock();
    kt_assert!(m.writes.contains(&(ccp::CMD5_REQID_CONFIG, 0)));
    kt_assert_eq!(
        m.reg(ccp::LSB_PUBLIC_MASK_LO),
        m.reg(ccp::LSB_PRIVATE_MASK_LO)
    );
    kt_assert_eq!(
        m.reg(ccp::LSB_PUBLIC_MASK_HI),
        m.reg(ccp::LSB_PRIVATE_MASK_HI)
    );
    for q in &qs {
        kt_assert_eq!(m.reg(queue_reg(q.id, Q_TAIL_LO)), q.ring as u32);
        kt_assert_eq!(m.reg(queue_reg(q.id, Q_HEAD_LO)), q.ring as u32);
        kt_assert_eq!(
            m.reg(queue_reg(q.id, Q_CONTROL)),
            (3 << 3) | ((((q.ring >> 32) & 0xffff) as u32) << 16)
        );
        // ccp5_enable_queue_interrupts: completion and error.
        kt_assert_eq!(m.reg(queue_reg(q.id, Q_INT_ENABLE)), 3);
        kt_assert_eq!(q.ring & 0x1ff, 0);
    }
    kt_assert!(qs[0].ring != qs[1].ring);
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_init_programs_queues);

/// `ccp_dev_suspend` and `ccp_dev_resume`: a request in the sleep waits, and
/// the registers that D3 lost are there again before it runs.
fn smoke_ccp_sleeps() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    kt_assert!(dev.suspend());
    kt_assert_eq!(dev.trng_word(), Some(0));
    let waiting = dev.acquire(true);
    kt_assert!(waiting.is_ok());
    kt_assert_eq!(dev.queue_stats().waiting, 1);
    kt_assert_eq!(dev.queue_stats().busy, 0);
    {
        let mut m = h.0.lock();
        for q in dev.queues() {
            for reg in [Q_CONTROL, Q_TAIL_LO, Q_HEAD_LO, Q_INT_ENABLE] {
                m.write(queue_reg(q.id, reg), 0);
            }
        }
        m.writes.clear();
    }
    dev.resume();
    {
        let m = h.0.lock();
        for q in dev.queues() {
            kt_assert_eq!(m.reg(queue_reg(q.id, Q_TAIL_LO)), q.ring as u32);
            kt_assert_eq!(m.reg(queue_reg(q.id, Q_HEAD_LO)), q.ring as u32);
            kt_assert_eq!(m.reg(queue_reg(q.id, Q_INT_ENABLE)), 3);
        }
    }
    // The request has its queue now, and gives it back.
    kt_assert_eq!(dev.queue_stats().busy, 1);
    drop(waiting);
    kt_assert!(dev.idle());
    // Without a sleep nothing is programmed again.
    h.0.lock().writes.clear();
    dev.resume();
    kt_assert!(h.0.lock().writes.is_empty());
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_sleeps);

fn smoke_ccp_init_refusals() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let init = |q: u32, lsb: u64| {
        let h = ModelHandle::new(CcpModel::new(q, lsb));
        CcpDevice::init(Box::new(h), Variant::V5a, String::from("x")).map(|_| ())
    };
    kt_assert_eq!(init(0xffff_ffff, LSB_MASK), Err(InitError::NoAccess));
    kt_assert_eq!(init(0, LSB_MASK), Err(InitError::NoQueues));
    kt_assert_eq!(init(0b1, 0), Err(InitError::NoLsb));
    // v5b: the host opens every queue and LSB itself; each of the
    // five queues gets its own region.
    let Some((dev, h)) = model_dev(0, 0, Variant::V5b) else {
        return TestResult::Fail("v5b init failed");
    };
    kt_assert_eq!((dev.queue().id, dev.queue().lsb), (0, 1));
    let lsbs: Vec<u32> = dev.queues().iter().map(|q| q.lsb).collect();
    kt_assert_eq!(lsbs, alloc::vec![1, 2, 3, 4, 5]);
    let m = h.0.lock();
    kt_assert!(m.writes.contains(&(ccp::CMD5_QUEUE_MASK, 0x1f)));
    kt_assert!(m.writes.contains(&(ccp::CMD5_CLK_GATE_CTL, 0x0010_8823)));
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_init_refusals);

fn smoke_ccp_aes_matches_generic() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, _h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    let big = ccp::BOUNCE_BYTES;
    for (mode, name, lens) in [
        (AesMode::Ecb, "ecb", [16usize, 64, big + 48]),
        (AesMode::Cbc, "cbc", [16, 80, big + 48]),
        (AesMode::Ctr, "ctr", [1, 33, big + 21]),
    ] {
        for klen in [16usize, 24, 32] {
            let key = bytes(klen, klen as u8);
            let iv = bytes(16, 0xf0);
            let Ok(mut gen) = capi::alloc_skcipher_driver(&alloc::format!("{name}-aes-generic"))
            else {
                return TestResult::Fail("generic AES missing");
            };
            kt_assert!(gen.setkey(&key).is_ok());
            let iv_arg: &[u8] = if mode == AesMode::Ecb { &[] } else { &iv };
            for len in lens {
                let plain = bytes(len, 7);
                let want = gen.encrypt_sync(iv_arg, &plain);
                kt_assert!(want.is_ok());
                let mut got = plain.clone();
                kt_assert!(dev
                    .aes(&key, mode, AesAction::Encrypt, iv_arg, &mut got)
                    .is_ok());
                kt_assert!(Ok(&got) == want.as_ref(), "CCP AES encrypt mismatch");
                kt_assert!(dev
                    .aes(&key, mode, AesAction::Decrypt, iv_arg, &mut got)
                    .is_ok());
                kt_assert!(got == plain, "CCP AES decrypt mismatch");
            }
        }
    }
    let mut odd = bytes(17, 1);
    kt_assert_eq!(
        dev.aes(
            &[0; 16],
            AesMode::Cbc,
            AesAction::Encrypt,
            &[0; 16],
            &mut odd
        ),
        Err(CcpError::UnalignedLength)
    );
    kt_assert_eq!(
        dev.aes(
            &[0; 20],
            AesMode::Ecb,
            AesAction::Encrypt,
            &[],
            &mut odd[..16]
        ),
        Err(CcpError::BadKey)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_aes_matches_generic);

fn smoke_ccp_aes_lsb_layout_and_scrub() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    let q = dev.queue();
    let key = bytes(24, 3);
    let mut data = bytes(32, 4);
    kt_assert!(dev
        .aes(&key, AesMode::Cbc, AesAction::Encrypt, &[9; 16], &mut data)
        .is_ok());
    let m = h.0.lock();
    // The key went into its slot as a little-endian number
    // (ccp_run_aes_cmd's 256-bit swap of a right-aligned key).
    let at = (q.sb_key * 32) as usize;
    let mut rev = key.clone();
    rev.reverse();
    rev.resize(32, 0);
    kt_assert!(
        m.sb_writes.iter().any(|(a, d)| *a == at && *d == rev),
        "key not loaded swapped into the key slot"
    );
    // ... and nothing is left in the key or context slots.
    kt_assert!(m.lsb[at..at + 4 * 32].iter().all(|&b| b == 0));
    let Some(d) = m.executed.iter().find(|d| d.engine() == ENGINE_AES) else {
        return TestResult::Fail("no AES command ran");
    };
    kt_assert_eq!(d.key_mem(), MEMTYPE_SB);
    kt_assert_eq!(d.key_lo(), q.sb_key * 32);
    kt_assert_eq!((d.dw[3] >> 18) & 0xff, q.sb_ctx);
    kt_assert!(d.dw[0] & (1 << 3) != 0, "CBC must set INIT");
    // Every command asks for an interrupt (ccp5_perform_*: IOC = 1).
    // `struct dword0` is soc, ioc, rsvd1, init, eom: IOC is bit 1 and
    // bit 2 is reserved, left clear.
    const IOC: u32 = 1 << 1;
    const RSVD1: u32 = 1 << 2;
    kt_assert!(m.executed.iter().all(|d| d.dw[0] & (IOC | RSVD1) == IOC));
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_aes_lsb_layout_and_scrub);

fn smoke_ccp_sha_matches_generic() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, _h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    let lens = [
        0usize,
        1,
        55,
        56,
        64,
        111,
        112,
        127,
        128,
        129,
        ccp::BOUNCE_BYTES + 77,
    ];
    for (ty, name) in [
        (ShaType::Sha1, "sha1"),
        (ShaType::Sha224, "sha224"),
        (ShaType::Sha256, "sha256"),
        (ShaType::Sha384, "sha384"),
        (ShaType::Sha512, "sha512"),
    ] {
        let Ok(gen) = capi::alloc_hash_driver(&alloc::format!("{name}-generic")) else {
            return TestResult::Fail("generic hash missing");
        };
        for len in lens {
            let data = bytes(len, 0x42);
            let want = gen.digest_sync(&data);
            let got = dev.sha(ty, &data);
            kt_assert!(want.is_ok() && got.is_ok());
            kt_assert!(got.ok() == want.ok(), "CCP digest mismatch");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_sha_matches_generic);

fn smoke_ccp_hw_error_flushes() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    h.0.lock().fail_next = Some(0x7);
    kt_assert_eq!(
        dev.sha(ShaType::Sha256, b"abc"),
        Err(CcpError::HardwareError(0x7))
    );
    {
        let m = h.0.lock();
        // ccp5_do_cmd flushes by moving the head to the tail.
        kt_assert_eq!(
            m.reg(queue_reg(1, Q_HEAD_LO)),
            m.reg(queue_reg(1, Q_TAIL_LO))
        );
    }
    kt_assert_eq!(dev.counters().1, 1);
    let abc = dev.sha(ShaType::Sha256, b"abc");
    kt_assert!(abc.is_ok());
    // SHA-256("abc"): FIPS 180-4 example (NIST CSRC "SHA256.pdf").
    let want: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    kt_assert!(abc.ok().as_deref() == Some(&want[..]));
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_hw_error_flushes);

fn smoke_ccp_requests_spread_over_queues() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    for i in 0..4u8 {
        kt_assert!(dev.sha(ShaType::Sha256, &[i; 3]).is_ok());
    }
    let per = dev.queue_commands();
    kt_assert_eq!(per.len(), 2);
    kt_assert!(
        per[0] > 0 && per[0] == per[1],
        "requests not spread round-robin"
    );
    let m = h.0.lock();
    kt_assert!(m.executed_on.contains(&1) && m.executed_on.contains(&2));
    drop(m);
    kt_assert!(dev.idle());
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_requests_spread_over_queues);

fn smoke_ccp_backlog_and_queue_full() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, _h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    kt_assert_eq!(dev.queue_stats().waiting, 0);
    dev.set_max_qlen(1);
    let (count, waker) = counter();
    let mut cx = Context::from_waker(&waker);
    let poll = |a: &mut ccp::Acquire, cx: &mut Context<'_>| core::pin::Pin::new(a).poll(cx);

    // Both queues go straight out, round-robin.
    let (Ok(mut a), Ok(mut b)) = (dev.acquire(true), dev.acquire(true)) else {
        return TestResult::Fail("idle queues refused");
    };
    let (Poll::Ready(Ok(ga)), Poll::Ready(Ok(gb))) = (poll(&mut a, &mut cx), poll(&mut b, &mut cx))
    else {
        return TestResult::Fail("idle queue not granted at once");
    };
    kt_assert_eq!((ga.queue().id, gb.queue().id), (1, 2));

    // One waits, the next is backlogged (-EBUSY), and one that may
    // not backlog is refused (-ENOSPC).
    let Ok(mut c) = dev.acquire(true) else {
        return TestResult::Fail("waiter refused");
    };
    kt_assert!(!c.backlogged());
    kt_assert!(poll(&mut c, &mut cx).is_pending());
    let Ok(mut d) = dev.acquire(true) else {
        return TestResult::Fail("backlog refused");
    };
    kt_assert!(d.backlogged());
    kt_assert!(poll(&mut d, &mut cx).is_pending());
    kt_assert_eq!(dev.acquire(false).err(), Some(CcpError::QueueFull));
    let s = dev.queue_stats();
    kt_assert_eq!(
        (s.busy, s.waiting, s.backlog, s.backlogged_total),
        (2, 1, 1, 1)
    );

    // Releasing a queue hands it to the oldest waiter and moves the
    // backlogged request onto the command list.
    let woken = count.0.load(Ordering::SeqCst);
    let first_id = ga.queue().id;
    drop(ga);
    kt_assert_eq!(count.0.load(Ordering::SeqCst), woken + 1);
    kt_assert_eq!(dev.queue_stats().backlog, 0);
    let Poll::Ready(Ok(gc)) = poll(&mut c, &mut cx) else {
        return TestResult::Fail("waiter not granted the released queue");
    };
    kt_assert_eq!(gc.queue().id, first_id);
    kt_assert!(poll(&mut d, &mut cx).is_pending());
    drop(gb);
    let Poll::Ready(Ok(gd)) = poll(&mut d, &mut cx) else {
        return TestResult::Fail("backlogged request never ran");
    };
    kt_assert_eq!(gd.queue().id, 2);

    // A waiter that gives up leaves the line.
    let Ok(e) = dev.acquire(true) else {
        return TestResult::Fail("waiter refused");
    };
    kt_assert_eq!(dev.queue_stats().waiting, 1);
    drop(e);
    kt_assert_eq!(dev.queue_stats().waiting, 0);
    drop(gc);
    drop(gd);
    drop((a, b, c, d));
    kt_assert!(dev.idle());
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_backlog_and_queue_full);

fn smoke_ccp_shutdown_fails_waiters() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, _h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    let (count, waker) = counter();
    let mut cx = Context::from_waker(&waker);
    let poll = |a: &mut ccp::Acquire, cx: &mut Context<'_>| core::pin::Pin::new(a).poll(cx);
    let (Ok(mut a), Ok(mut b), Ok(mut c)) =
        (dev.acquire(true), dev.acquire(true), dev.acquire(true))
    else {
        return TestResult::Fail("acquire refused");
    };
    let (Poll::Ready(Ok(ga)), Poll::Ready(Ok(gb))) = (poll(&mut a, &mut cx), poll(&mut b, &mut cx))
    else {
        return TestResult::Fail("idle queue not granted");
    };
    kt_assert!(poll(&mut c, &mut cx).is_pending());
    dev.shutdown();
    kt_assert!(count.0.load(Ordering::SeqCst) >= 1, "waiter not woken");
    kt_assert!(matches!(
        poll(&mut c, &mut cx),
        Poll::Ready(Err(CcpError::Stopped))
    ));
    kt_assert_eq!(dev.acquire(true).err(), Some(CcpError::Stopped));
    // Requests holding a queue finish normally.
    kt_assert!(!dev.idle());
    drop((ga, gb));
    kt_assert!(dev.idle());
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_shutdown_fails_waiters);

fn smoke_ccp_irq_completion_wakes_waiter() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    h.0.lock().defer = true;
    let weak = Arc::downgrade(&dev);
    h.set_irq(Arc::new(move || {
        if let Some(d) = weak.upgrade() {
            d.service_irq();
        }
    }));
    dev.set_irq_driven(true);
    let (count, waker) = counter();
    let mut cx = Context::from_waker(&waker);
    let mut fut = Box::pin(dev.sha_async(ShaType::Sha256, b"abc".to_vec()));
    let mut irqs = 0;
    let result = loop {
        let before = count.0.load(Ordering::SeqCst);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(r) => break r,
            Poll::Pending => {
                kt_assert_eq!(
                    count.0.load(Ordering::SeqCst),
                    before,
                    "an interrupt-driven wait re-polled itself"
                );
                kt_assert!(h.step(), "no command was waiting for the engine");
                kt_assert_eq!(
                    count.0.load(Ordering::SeqCst),
                    before + 1,
                    "the interrupt did not wake the request"
                );
                irqs += 1;
                kt_assert!(irqs < 16);
            }
        }
    };
    // State load, digest, read-back, LSB scrub.
    kt_assert_eq!(irqs, 4);
    // SHA-256("abc"): FIPS 180-4 example.
    let want = unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    kt_assert!(result.ok() == Some(want));
    // An interrupt with nothing pending is not ours (shared vector).
    kt_assert!(!dev.service_irq());
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_irq_completion_wakes_waiter);

fn smoke_ccp_unregister_with_request_in_flight() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    let suffix = "ccp-flight";
    let (ok, _) = ccp::register_algs(&dev, suffix);
    kt_assert!(ok.iter().any(|d| d == "sha256-ccp-flight"));
    let Ok(tfm) = capi::alloc_hash_driver("sha256-ccp-flight") else {
        ccp::unregister_algs(&dev, suffix);
        return TestResult::Fail("sha256-ccp-flight not allocatable");
    };
    h.0.lock().defer = true;
    let weak = Arc::downgrade(&dev);
    h.set_irq(Arc::new(move || {
        if let Some(d) = weak.upgrade() {
            d.service_irq();
        }
    }));
    dev.set_irq_driven(true);
    let (_count, waker) = counter();
    let mut cx = Context::from_waker(&waker);
    let mut fut = tfm.digest(b"abc".to_vec());
    let first = fut.as_mut().poll(&mut cx);
    ccp::unregister_algs(&dev, suffix);
    kt_assert!(first.is_pending(), "request did not reach the engine");
    kt_assert!(capi::list().iter().all(|r| !r.info.driver.contains(suffix)));
    kt_assert_eq!(
        capi::alloc_hash_driver("sha256-ccp-flight").err(),
        Some(CryptoError::NotFound)
    );
    // The request already submitted still completes on the engine
    // (SHA-256("abc"), FIPS 180-4 example).
    let mut steps = 0;
    let r = loop {
        if let Poll::Ready(r) = fut.as_mut().poll(&mut cx) {
            break r;
        }
        h.step();
        steps += 1;
        kt_assert!(steps < 16);
    };
    let want = unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    kt_assert!(r.ok() == Some(want));
    kt_assert!(dev.idle());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/crypto",
    smoke_ccp_unregister_with_request_in_flight
);

/// The algorithms this binding registers (`rsa-*` only once a generic
/// RSA gives the API vectors to test it against).
const DRIVERS: &[&str] = &[
    "ecb-aes",
    "cbc-aes",
    "ctr-aes",
    "xts-aes",
    "cmac-aes",
    "gcm-aes",
    "ecb-des3",
    "cbc-des3",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "hmac-sha1",
    "hmac-sha224",
    "hmac-sha256",
    "hmac-sha384",
    "hmac-sha512",
    "ecdh-nist-p256",
];

fn smoke_ccp_crypto_api_registration() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, _h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    let suffix = "ccp-model";
    let (ok, failed) = ccp::register_algs(&dev, suffix);
    let result = (|| {
        kt_assert!(failed.is_empty(), "a CCP algorithm failed its self-test");
        for d in DRIVERS {
            kt_assert!(
                ok.iter().any(|o| *o == alloc::format!("{d}-{suffix}")),
                "a CCP algorithm was not registered"
            );
        }
        // The offload outranks the generic driver; a CPU driver (AES-NI,
        // SHA-NI, ...) may outrank the offload, as Linux's 400 > 300
        // does, so check that selection takes the highest priority
        // rather than that the CCP wins.
        let all = capi::list();
        for rec in &all {
            if rec.info.driver.ends_with("-ccp-model") {
                kt_assert_eq!(rec.state, capi::TestState::Passed);
                kt_assert!(rec.info.offload);
                kt_assert_eq!(rec.info.priority, capi::PRIORITY_OFFLOAD);
                kt_assert!(rec.info.priority > capi::PRIORITY_GENERIC);
                let best = all
                    .iter()
                    .filter(|r| r.info.name == rec.info.name && r.selected)
                    .map(|r| r.info.priority)
                    .max();
                kt_assert!(
                    best.is_some_and(|p| p >= rec.info.priority),
                    "selection must take the highest priority"
                );
            }
        }
        let Ok(mut cbc) = capi::alloc_skcipher_driver("cbc-aes-ccp-model") else {
            return TestResult::Fail("cbc-aes-ccp-model lookup failed");
        };
        kt_assert!(cbc.setkey(&[1; 32]).is_ok());
        let ct = cbc.encrypt_sync(&[2; 16], &[3; 48]);
        kt_assert!(ct.is_ok());
        // The engine's own HMAC (hmac-sha256-ccp), RFC 4231 §4.2 test
        // case 1.
        let Ok(mut hm) = capi::alloc_hash_driver("hmac-sha256-ccp-model") else {
            return TestResult::Fail("hmac-sha256-ccp-model lookup failed");
        };
        kt_assert!(hm.setkey(&[0x0b; 20]).is_ok());
        let mac = hm.digest_sync(b"Hi There");
        let want = unhex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        kt_assert!(mac.ok() == Some(want));
        TestResult::Pass
    })();
    ccp::unregister_algs(&dev, suffix);
    kt_assert!(capi::list()
        .iter()
        .all(|r| !r.info.driver.contains("ccp-model")));
    result
}
kernel_test_in!("drivers/crypto", smoke_ccp_crypto_api_registration);

/// Register under `suffix`, fuzz each of `drivers` 300 times against
/// generic, unregister.
fn fuzz_set(suffix: &str, drivers: &[&str]) -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, _h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    let (_, failed) = ccp::register_algs(&dev, suffix);
    let result = (|| {
        kt_assert!(failed.is_empty(), "a CCP algorithm failed its self-test");
        for d in drivers {
            let driver = alloc::format!("{d}-{suffix}");
            let r = capi::fuzz_driver(&driver, 300);
            if r != Ok(true) {
                let _ = core::fmt::write(
                    &mut narf_console::Writer,
                    format_args!("  ccp fuzz: {driver} -> {r:?}\n"),
                );
                return TestResult::Fail("CCP driver disagrees with generic");
            }
        }
        TestResult::Pass
    })();
    ccp::unregister_algs(&dev, suffix);
    result
}

fn smoke_ccp_fuzz_aes_modes() -> TestResult {
    fuzz_set("ccp-fz1", &["ecb-aes", "cbc-aes", "ctr-aes"])
}
kernel_test_in!("drivers/crypto", smoke_ccp_fuzz_aes_modes);

fn smoke_ccp_fuzz_xts_cmac() -> TestResult {
    fuzz_set("ccp-fz2", &["xts-aes", "cmac-aes"])
}
kernel_test_in!("drivers/crypto", smoke_ccp_fuzz_xts_cmac);

fn smoke_ccp_fuzz_gcm() -> TestResult {
    fuzz_set("ccp-fz3", &["gcm-aes"])
}
kernel_test_in!("drivers/crypto", smoke_ccp_fuzz_gcm);

fn smoke_ccp_fuzz_hmac() -> TestResult {
    fuzz_set(
        "ccp-fz5",
        &[
            "hmac-sha1",
            "hmac-sha224",
            "hmac-sha256",
            "hmac-sha384",
            "hmac-sha512",
        ],
    )
}
kernel_test_in!("drivers/crypto", smoke_ccp_fuzz_hmac);

fn smoke_ccp_fuzz_des3_sha() -> TestResult {
    fuzz_set(
        "ccp-fz4",
        &[
            "ecb-des3", "cbc-des3", "sha1", "sha224", "sha256", "sha384", "sha512",
        ],
    )
}
kernel_test_in!("drivers/crypto", smoke_ccp_fuzz_des3_sha);

fn smoke_ccp_xts_engine_or_fallback() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    let Some(Imp::Skcipher(xts)) = imp_of(&dev, "xts-aes-probe") else {
        return TestResult::Fail("xts-aes missing");
    };
    let Ok(mut gen) = capi::alloc_skcipher_driver("xts-aes-generic") else {
        return TestResult::Fail("generic xts missing");
    };
    let engine_runs = |h: &ModelHandle| {
        h.0.lock()
            .executed
            .iter()
            .filter(|d| d.engine() == ENGINE_XTS_AES_128)
            .count()
    };
    for (klen, len, hw) in [
        (32usize, 512usize, true),
        (64, 4096, true),
        (32, 16, true),
        (64, 100, false),
        (48, 512, false),
        (32, 8192, false),
    ] {
        let key = bytes(klen, 0x31);
        let iv = bytes(16, 0x99);
        let data = bytes(len, 5);
        kt_assert!(gen.setkey(&key).is_ok());
        let want = gen.encrypt_sync(&iv, &data);
        let before = engine_runs(&h);
        let got = capi::run_sync(xts.crypt(&key, &iv, data.clone(), capi::Dir::Encrypt));
        kt_assert!(want.is_ok() && got == want, "CCP XTS mismatch");
        kt_assert_eq!(engine_runs(&h) > before, hw);
        let back =
            capi::run_sync(xts.crypt(&key, &iv, got.unwrap_or_default(), capi::Dir::Decrypt));
        kt_assert!(back.ok() == Some(data));
    }
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_xts_engine_or_fallback);

fn smoke_ccp_gcm_tags_and_auth() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, _h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    let Some(Imp::Aead(gcm)) = imp_of(&dev, "gcm-aes-probe") else {
        return TestResult::Fail("gcm-aes missing");
    };
    let Ok(gen) = capi::alloc_aead_driver("gcm-aes-generic") else {
        return TestResult::Fail("generic gcm missing");
    };
    drop(gen);
    // Test Case 4 of McGrew & Viega, "The Galois/Counter Mode of
    // Operation (GCM)", rev. 2005, Appendix B (AES-128, 60-byte text,
    // 20-byte AAD).
    let key = unhex("feffe9928665731c6d6a8f9467308308");
    let iv = unhex("cafebabefacedbaddecaf888");
    let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let pt = unhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let ct_tag = unhex(
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
         21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091\
         5bc94fbc3221a5db94fae95ae7121a47",
    );
    let seal = |tag: usize| {
        capi::run_sync(gcm.crypt(&key, &iv, aad.clone(), pt.clone(), tag, capi::Dir::Encrypt))
    };
    kt_assert!(seal(16).ok().as_deref() == Some(&ct_tag[..]));
    // Linux's authsizes: 4, 8, 12..16 (ccp_aes_gcm_setauthsize).
    kt_assert!(gcm.tag_ok(4) && gcm.tag_ok(8) && gcm.tag_ok(13) && !gcm.tag_ok(10));
    let short = seal(12);
    kt_assert!(short.as_deref().ok() == Some(&ct_tag[..pt.len() + 12]));
    let opened = capi::run_sync(gcm.crypt(
        &key,
        &iv,
        aad.clone(),
        short.clone().unwrap_or_default(),
        12,
        capi::Dir::Decrypt,
    ));
    kt_assert!(opened.ok() == Some(pt.clone()));
    let mut bad = short.unwrap_or_default();
    bad[3] ^= 0x40;
    kt_assert_eq!(
        capi::run_sync(gcm.crypt(&key, &iv, aad, bad, 12, capi::Dir::Decrypt)),
        Err(CryptoError::Auth)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_gcm_tags_and_auth);

// Generated for NARF with OpenSSL 3.5: a throwaway 512-bit key (`openssl
// genrsa`, written as PKCS#1 DER with `openssl rsa -traditional -outform
// DER`), an arbitrary 41-byte message left-padded with zeros to 64 bytes,
// and its raw encryption (`openssl pkeyutl -encrypt -pkeyopt
// rsa_padding_mode:none`), re-checked with OpenSSL 3.5.10.
pub(crate) const RSA_PRIV: &str =
    "3082013a0201000241009d253811a1cedfcb54804f785b431d586d2e200fab129800\
d3aa70adb66fb23ff1345ed84f00d5ecb515286ef453b7f30cdb03b6a501791aab8b8e9d7bc69955020301000102\
40231a9d5bd2f993a4a84bc174f16e1cb01433a995d67160e34e6554a6798a9a16b4f416a7ae701745fda23f6da3\
ff54f62c1416bdbf0a3831f01e3ac609ecd841022100cec6862238dc9b300907f5014848966ab123d6fa3d9004c9\
ba74232edef2508f022100c28e19228d78e7417b815c8ee7f83a9de21c68047c913911d877c0f87672e1db022100\
888899c53b1a9ff625e0752cf597c88a86910dc08aa9f01f6bd887eac917e38d02202881c76fef3ea5ff774476cd\
f63433981db4c65f70c417bac474228458bd10930220340b9890a0bb526fd60a490e8bd7a512f46fd0e68f5e66ac\
1e6135eee43d60e4";
pub(crate) const RSA_PUB: &str =
    "30480241009d253811a1cedfcb54804f785b431d586d2e200fab129800d3aa70adb66f\
b23ff1345ed84f00d5ecb515286ef453b7f30cdb03b6a501791aab8b8e9d7bc699550203010001";
pub(crate) const RSA_M: &str =
    "5a0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186abd0f51a3f6489ae";
pub(crate) const RSA_C: &str =
    "86a79fe4a0ba3a1068e8200cd364992f18aab9e031afdf0f529487963e7f9fbbb30406c6795e\
1e51e15b6e548d48eefc80ff92a5a5e23dd23b508cac0ef86d7a";

fn smoke_ccp_rsa_matches_openssl() -> TestResult {
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, _h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    let Some(Imp::Akcipher(rsa)) = imp_of(&dev, "rsa-probe") else {
        return TestResult::Fail("rsa missing");
    };
    let (sk, pk) = (unhex(RSA_PRIV), unhex(RSA_PUB));
    let (m, c) = (unhex(RSA_M), unhex(RSA_C));
    let enc = capi::run_sync(rsa.encrypt(&pk, m.clone()));
    kt_assert!(enc.ok() == Some(c.clone()), "rsa-ccp encrypt mismatch");
    let dec = capi::run_sync(rsa.decrypt(&sk, c.clone()));
    // The result is n-length, big-endian.
    let mut want = alloc::vec![0u8; 64 - m.len()];
    want.extend_from_slice(&m);
    kt_assert!(dec.ok() == Some(want), "rsa-ccp decrypt mismatch");
    // m >= n is refused; malformed DER is a bad key.
    kt_assert_eq!(
        capi::run_sync(rsa.encrypt(&pk, alloc::vec![0xff; 64])),
        Err(CryptoError::BadLength)
    );
    kt_assert_eq!(
        capi::run_sync(rsa.encrypt(&pk[..20], m)),
        Err(CryptoError::BadKey)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_rsa_matches_openssl);

fn smoke_ccp_ecdh_matches_software() -> TestResult {
    use narf_crypto::p256::point::{scalar_mul, scalar_mul_base, AffinePoint};
    use narf_crypto::p256::scalar::Scalar;
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, _h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    let Some(Imp::Kpp(ecdh)) = imp_of(&dev, "ecdh-nist-p256-probe") else {
        return TestResult::Fail("ecdh missing");
    };
    for seed in 1..6u8 {
        let mut a = bytes(32, seed);
        a[0] &= 0x7f;
        let mut b = bytes(32, seed.wrapping_mul(17));
        b[0] &= 0x7f;
        let (Some(sa), Some(sb)) = (
            Scalar::from_bytes_be(&a.clone().try_into().unwrap_or([0; 32])),
            Scalar::from_bytes_be(&b.clone().try_into().unwrap_or([0; 32])),
        ) else {
            return TestResult::Fail("test scalar out of range");
        };
        let want_pub = scalar_mul_base(&sa).to_encoded().map(|e| e.to_vec());
        let got_pub = capi::run_sync(ecdh.public_key(&a));
        kt_assert!(
            got_pub.as_ref().ok() == want_pub.as_ref(),
            "public key mismatch"
        );
        let Some(peer) = scalar_mul_base(&sb).to_encoded() else {
            return TestResult::Fail("peer at infinity");
        };
        let Some(q) = AffinePoint::from_encoded(&peer) else {
            return TestResult::Fail("peer decode");
        };
        let want = scalar_mul(&sa, &q).to_encoded().map(|e| e[..32].to_vec());
        let got = capi::run_sync(ecdh.shared_secret(&a, peer.to_vec()));
        kt_assert!(got.ok() == want, "shared secret mismatch");
    }
    // Invalid peer (off the curve) and secret (zero) are bad keys.
    let mut off = [0u8; 64];
    off[31] = 1;
    off[63] = 1;
    kt_assert_eq!(
        capi::run_sync(ecdh.shared_secret(&bytes(32, 3), off.to_vec())),
        Err(CryptoError::BadKey)
    );
    kt_assert_eq!(
        capi::run_sync(ecdh.public_key(&[0u8; 32])),
        Err(CryptoError::BadKey)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_ecdh_matches_software);

fn smoke_ccp_dma_memcpy_dmatest() -> TestResult {
    use narf_drivers_dma::dmatest;
    if !identity_dma() {
        return REMAPPED;
    }
    let Some((dev, _h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    kt_assert!(
        ccp::memcpy_selftest(&dev),
        "probe-time memcpy self-test failed"
    );
    let Ok(dma) = ccp::register_dma(&dev, "ccp-model-dma") else {
        return TestResult::Fail("DMA registration failed");
    };
    let report = {
        let Ok(chan) = narf_drivers_dma::request_by_name("ccp-model-dma", 0) else {
            narf_drivers_dma::unregister(&dma);
            return TestResult::Fail("channel request failed");
        };
        let slave = chan.prep_slave_sg(&[], narf_drivers_dma::Direction::MemToDev);
        let r = dmatest::run(
            &chan,
            &dmatest::CoherentMemory,
            &dmatest::Params {
                iterations: 24,
                buf_len: 8192,
                ..dmatest::Params::default()
            },
        );
        (r, slave.is_err())
    };
    narf_drivers_dma::unregister(&dma);
    kt_assert!(report.1, "a memcpy-only device must refuse slave transfers");
    kt_assert!(
        report.0.is_ok_and(|r| r.passed()),
        "dmatest over the CCP failed"
    );
    kt_assert!(dev.counters().0 >= 24);
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_dma_memcpy_dmatest);
