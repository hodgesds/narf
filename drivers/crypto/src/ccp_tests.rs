// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the CCP binding (subsystem `drivers/crypto`), run
//! against the register-level model in `ccp_model.rs`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_crypto::api as capi;
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use crate::amd_ccp::{
    queue_reg, AesAction, AesMode, CcpError, ShaType, CCP_PCI_TABLE, ENGINE_AES, MEMTYPE_SB,
    Q_CONTROL, Q_HEAD_LO, Q_INT_ENABLE, Q_TAIL_LO,
};
use crate::ccp::{self, CcpDevice, InitError, Variant};
use crate::ccp_model::{CcpModel, ModelHandle};

/// Queues 1 and 2 exposed; LSB region 1 open to queue 2 only and
/// region 3 open to queue 1, so bring-up must pick queue 1 / LSB 3.
const Q_MASK: u32 = 0b00110;
const LSB_MASK: u64 = (1 << 2) | (1 << (2 * 5 + 1));

/// The model reaches memory through the direct map, which needs bus
/// addresses to be physical addresses.
fn identity_dma() -> bool {
    match narf_io::alloc_coherent(64, narf_lib::id::DomainId::DRIVER_0) {
        Ok(b) => {
            let same = b.dma_addr().raw() == b.phys_addr().raw();
            narf_io::free_coherent(b);
            same
        }
        Err(_) => false,
    }
}

fn model_dev(q_mask: u32, lsb: u64, variant: Variant) -> Option<(Arc<CcpDevice>, ModelHandle)> {
    let h = ModelHandle::new(CcpModel::new(q_mask, lsb));
    let dev = CcpDevice::init(Box::new(h.clone()), variant, String::from("ccp-model")).ok()?;
    Some((dev, h))
}

/// Deterministic test bytes.
fn bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) ^ ((i >> 8) as u8))
        .collect()
}

fn smoke_ccp_pci_table_matches_linux() -> TestResult {
    let ids: Vec<u16> = CCP_PCI_TABLE.iter().map(|&(_, d)| d).collect();
    kt_assert!(CCP_PCI_TABLE.iter().all(|&(v, _)| v == 0x1022));
    kt_assert_eq!(ids, alloc::vec![0x1456, 0x1468, 0x1486, 0x15DF]);
    // PSP-only functions (Cezanne, Phoenix / Hawk Point) and the v3
    // CCP must not bind.
    for d in [0x1537u16, 0x1649, 0x1134, 0x14CA, 0x15C7, 0x17E0] {
        kt_assert!(ccp::variant_for(d).is_none());
    }
    kt_assert_eq!(ccp::variant_for(0x1468), Some(Variant::V5b));
    kt_assert_eq!(ccp::variant_for(0x15DF), Some(Variant::V5a));
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_pci_table_matches_linux);

fn smoke_ccp_init_programs_queue() -> TestResult {
    if !identity_dma() {
        return TestResult::Skip("DMA addresses are remapped; the CCP model needs bus == phys");
    }
    let Some((dev, h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    let q = dev.queue();
    kt_assert_eq!((q.id, q.lsb, q.sb_key, q.sb_ctx), (1, 3, 48, 50));
    kt_assert_eq!(q.available, Q_MASK);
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
    kt_assert_eq!(m.reg(queue_reg(1, Q_TAIL_LO)), q.ring as u32);
    kt_assert_eq!(m.reg(queue_reg(1, Q_HEAD_LO)), q.ring as u32);
    kt_assert_eq!(
        m.reg(queue_reg(1, Q_CONTROL)),
        (3 << 3) | ((((q.ring >> 32) & 0xffff) as u32) << 16)
    );
    kt_assert_eq!(m.reg(queue_reg(1, Q_INT_ENABLE)), 3);
    // The unused exposed queue stays off and masked.
    kt_assert!(m.writes.contains(&(queue_reg(2, Q_CONTROL), 0)));
    kt_assert_eq!(m.reg(queue_reg(2, Q_INT_ENABLE)), 0);
    kt_assert_eq!(q.ring & 0x1ff, 0);
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_init_programs_queue);

fn smoke_ccp_init_refusals() -> TestResult {
    if !identity_dma() {
        return TestResult::Skip("DMA addresses are remapped; the CCP model needs bus == phys");
    }
    let init = |q: u32, lsb: u64| {
        let h = ModelHandle::new(CcpModel::new(q, lsb));
        CcpDevice::init(Box::new(h), Variant::V5a, String::from("x")).map(|_| ())
    };
    kt_assert_eq!(init(0xffff_ffff, LSB_MASK), Err(InitError::NoAccess));
    kt_assert_eq!(init(0, LSB_MASK), Err(InitError::NoQueues));
    kt_assert_eq!(init(0b1, 0), Err(InitError::NoLsb));
    // v5b: the host opens every queue and LSB itself.
    let Some((dev, h)) = model_dev(0, 0, Variant::V5b) else {
        return TestResult::Fail("v5b init failed");
    };
    kt_assert_eq!((dev.queue().id, dev.queue().lsb), (0, 1));
    let m = h.0.lock();
    kt_assert!(m.writes.contains(&(ccp::CMD5_QUEUE_MASK, 0x1f)));
    kt_assert!(m.writes.contains(&(ccp::CMD5_CLK_GATE_CTL, 0x0010_8823)));
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_init_refusals);

fn smoke_ccp_aes_matches_generic() -> TestResult {
    if !identity_dma() {
        return TestResult::Skip("DMA addresses are remapped; the CCP model needs bus == phys");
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

fn smoke_ccp_aes_lsb_layout() -> TestResult {
    if !identity_dma() {
        return TestResult::Skip("DMA addresses are remapped; the CCP model needs bus == phys");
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
    // The key sits in its slot as a little-endian number
    // (ccp_run_aes_cmd's 256-bit swap of a right-aligned key).
    let at = (q.sb_key * 32) as usize;
    let mut rev = key.clone();
    rev.reverse();
    kt_assert!(m.lsb[at..at + 24] == rev[..]);
    kt_assert!(m.lsb[at + 24..at + 32].iter().all(|&b| b == 0));
    let Some(d) = m.executed.iter().find(|d| d.engine() == ENGINE_AES) else {
        return TestResult::Fail("no AES command ran");
    };
    kt_assert_eq!(d.key_mem(), MEMTYPE_SB);
    kt_assert_eq!(d.key_lo(), q.sb_key * 32);
    kt_assert_eq!((d.dw[3] >> 18) & 0xff, q.sb_ctx);
    kt_assert!(d.dw[0] & (1 << 3) != 0, "CBC must set INIT");
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_aes_lsb_layout);

fn smoke_ccp_sha_matches_generic() -> TestResult {
    if !identity_dma() {
        return TestResult::Skip("DMA addresses are remapped; the CCP model needs bus == phys");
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
        return TestResult::Skip("DMA addresses are remapped; the CCP model needs bus == phys");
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
    let want: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    kt_assert!(abc.ok().as_deref() == Some(&want[..]));
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_hw_error_flushes);

fn smoke_ccp_crypto_api_registration() -> TestResult {
    if !identity_dma() {
        return TestResult::Skip("DMA addresses are remapped; the CCP model needs bus == phys");
    }
    let Some((dev, _h)) = model_dev(Q_MASK, LSB_MASK, Variant::V5a) else {
        return TestResult::Fail("init failed on the model");
    };
    let suffix = "ccp-model";
    let (ok, failed) = ccp::register_algs(&dev, suffix);
    let result = (|| {
        kt_assert!(failed.is_empty(), "a CCP algorithm failed its self-test");
        kt_assert_eq!(ok.len(), 8);
        // The offload outranks the generic driver; a CPU driver (AES-NI,
        // SHA-NI, ...) may outrank the offload, as Linux's 400 > 300 does,
        // so check selection takes the highest priority rather than that
        // the CCP wins.
        let all = capi::list();
        for rec in &all {
            if rec.info.driver.ends_with("-ccp-model") {
                kt_assert_eq!(rec.state, capi::TestState::Passed);
                kt_assert!(rec.info.offload);
                kt_assert!(
                    rec.info.priority > capi::PRIORITY_GENERIC,
                    "offload should outrank generic"
                );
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
        kt_assert_eq!(cbc.info().driver.as_str(), "cbc-aes-ccp-model");
        kt_assert!(cbc.setkey(&[1; 32]).is_ok());
        let ct = cbc.encrypt_sync(&[2; 16], &[3; 48]);
        kt_assert!(ct.is_ok());
        let Ok(h) = capi::alloc_hash_driver("sha512-ccp-model") else {
            return TestResult::Fail("sha512-ccp-model lookup failed");
        };
        kt_assert_eq!(h.info().driver.as_str(), "sha512-ccp-model");
        // HMAC over the offloaded hash through the template
        // (RFC 4231 test case 1).
        let Ok(mut hm) = capi::alloc_hash("hmac(sha256)") else {
            return TestResult::Fail("hmac(sha256) lookup failed");
        };
        kt_assert!(hm.setkey(&[0x0b; 20]).is_ok());
        let mac = hm.digest_sync(b"Hi There");
        let want: [u8; 32] = [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
            0x2e, 0x32, 0xcf, 0xf7,
        ];
        kt_assert!(mac.ok().as_deref() == Some(&want[..]));
        TestResult::Pass
    })();
    ccp::unregister_algs(&dev, suffix);
    kt_assert!(capi::list()
        .iter()
        .all(|r| !r.info.driver.contains("ccp-model")));
    result
}
kernel_test_in!("drivers/crypto", smoke_ccp_crypto_api_registration);

fn smoke_ccp_dma_memcpy_dmatest() -> TestResult {
    use narf_drivers_dma::dmatest;
    if !identity_dma() {
        return TestResult::Skip("DMA addresses are remapped; the CCP model needs bus == phys");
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
