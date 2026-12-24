// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF references: modules/src/kabi_crypto_tests.rs, drivers/dma/src/dma_tests.rs.
// Related Linux source (v7.3-rc4): drivers/dma/dmaengine.c,
// drivers/crypto/ccp/ccp-dmaengine.c.
// Linux kernel credits: see LICENSES.md.

//! In-kernel smokes for the module DMA engine surface
//! (`kabi_dmaengine.rs`), group `modules/kabi`.
//!
//! The registrations belong to the kernel's own id, whose callbacks the
//! module call gate runs directly and which needs no device context.
//! The DMA core never dereferences transfer addresses, so the smokes
//! pass their own buffers' addresses as the "bus addresses" and the
//! callback copies through them.

use core::sync::atomic::{AtomicU32, Ordering::SeqCst};

use narf_drivers_dma::{self as dma, Caps, DmaError, DmaStatus};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use super::*;

const OWNER: u64 = 0;

static CALLS: AtomicU32 = AtomicU32::new(0);
static LAST_CH: AtomicU32 = AtomicU32::new(u32::MAX);

/// A module memcpy: copies, or fails when `cookie` is 1.
extern "C" fn copy_cb(cookie: u64, ch: u32, dst: u64, src: u64, len: u64) -> i32 {
    CALLS.fetch_add(1, SeqCst);
    LAST_CH.store(ch, SeqCst);
    if cookie == 1 {
        return -5;
    }
    // SAFETY: the smokes pass the addresses of their own live,
    // non-overlapping buffers of at least `len` bytes.
    unsafe { core::ptr::copy_nonoverlapping(src as *const u8, dst as *mut u8, len as usize) };
    0
}

fn smoke_kabi_dmaengine_memcpy() -> TestResult {
    let Ok(h) = register_memcpy(OWNER, 0, "kabi-dma-test", 2, 4096, copy_cb as usize, 0) else {
        return TestResult::Fail("register_memcpy refused a valid device");
    };
    let dup = register_memcpy(OWNER, 0, "kabi-dma-test", 1, 4096, copy_cb as usize, 0);
    let src: [u8; 256] = core::array::from_fn(|i| (i as u8).wrapping_mul(7) ^ 0x5a);
    let mut dst = [0u8; 256];
    let (dst_addr, src_addr) = (dst.as_mut_ptr() as u64, src.as_ptr() as u64);
    let calls = CALLS.load(SeqCst);
    let copied = dma::request_by_name("kabi-dma-test", 1).and_then(|ch| {
        let caps = (ch.caps().contains(Caps::MEMCPY), ch.max_segment());
        let cookie = ch.prep_memcpy(dst_addr, src_addr, 256)?.submit()?;
        ch.issue_pending()?;
        let status = ch.wait_spin(cookie, 1_000)?;
        // Longer than one segment, and a transfer type it lacks.
        let long = ch.prep_memcpy(dst_addr, src_addr, 8192).err();
        let memset = ch.prep_memset(dst_addr, 0, 16).err();
        Ok((caps, status, long, memset, ch))
    });
    let Ok((caps, status, long, memset, ch)) = copied else {
        let _ = unregister(OWNER, h);
        return TestResult::Fail("memcpy channel unusable");
    };
    let foreign = unregister(OWNER + 1, h);
    let removed = unregister(OWNER, h);
    let after = ch.prep_memcpy(dst_addr, src_addr, 16).err();
    drop(ch);

    kt_assert_eq!(dup, Err(EEXIST));
    kt_assert_eq!(caps, (true, 4096));
    kt_assert_eq!(status, DmaStatus::Complete);
    kt_assert!(dst == src);
    kt_assert_eq!(CALLS.load(SeqCst), calls + 1);
    kt_assert_eq!(LAST_CH.load(SeqCst), 1);
    kt_assert_eq!(long, Some(DmaError::Invalid));
    kt_assert!(memset.is_some());
    kt_assert_eq!(foreign, EPERM);
    kt_assert_eq!(removed, 0);
    kt_assert_eq!(after, Some(DmaError::Gone));
    kt_assert!(dma::device_by_name("kabi-dma-test").is_none());
    kt_assert_eq!(unregister(OWNER, h), ENOENT);
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_dmaengine_memcpy);

fn smoke_kabi_dmaengine_failure_and_retire() -> TestResult {
    // A module that reports a failed copy fails the transaction.
    let failed = register_memcpy(OWNER, 0, "kabi-dma-fail", 1, 4096, copy_cb as usize, 1)
        .map_err(|_| DmaError::NoChannel)
        .and_then(|_| {
            let ch = dma::request_by_name("kabi-dma-fail", 0)?;
            let mut a = [0u8; 16];
            let b = [1u8; 16];
            let cookie = ch
                .prep_memcpy(a.as_mut_ptr() as u64, b.as_ptr() as u64, 16)?
                .submit()?;
            ch.issue_pending()?;
            Ok((
                ch.wait_spin(cookie, 1_000),
                ch.tx_error(cookie),
                a == [0u8; 16],
            ))
        });
    // Device-context and owner retirement.
    let a = register_memcpy(OWNER, 7, "kabi-dma-retire-a", 1, 4096, copy_cb as usize, 0);
    let b = register_memcpy(OWNER, 8, "kabi-dma-retire-b", 1, 4096, copy_cb as usize, 0);
    retire_token(OWNER, 7);
    let after_token = (
        dma::device_by_name("kabi-dma-retire-a").is_none(),
        dma::device_by_name("kabi-dma-retire-b").is_some(),
    );
    retire_owner(OWNER);
    let after_owner = dma::devices()
        .iter()
        .all(|d| !d.info().name.starts_with("kabi-dma-"));

    kt_assert!(failed
        .as_ref()
        .is_ok_and(|(_, err, untouched)| { *err == Some(DmaError::Transfer) && *untouched }));
    kt_assert!(a.is_ok() && b.is_ok());
    kt_assert_eq!(after_token, (true, true));
    kt_assert!(after_owner);
    // Refusals.
    let cb = copy_cb as usize;
    kt_assert_eq!(register_memcpy(OWNER, 0, "", 1, 4096, cb, 0), Err(EINVAL));
    kt_assert_eq!(
        register_memcpy(OWNER, 0, "kabi dma", 1, 4096, cb, 0),
        Err(EINVAL)
    );
    kt_assert_eq!(
        register_memcpy(OWNER, 0, "kabi-dma-x", 0, 4096, cb, 0),
        Err(EINVAL)
    );
    kt_assert_eq!(
        register_memcpy(OWNER, 0, "kabi-dma-x", MAX_CHANNELS + 1, 4096, cb, 0),
        Err(EINVAL)
    );
    kt_assert_eq!(
        register_memcpy(OWNER, 0, "kabi-dma-x", 1, 0, cb, 0),
        Err(EINVAL)
    );
    kt_assert_eq!(
        register_memcpy(OWNER, 0, "kabi-dma-x", 1, 4096, 0, 0),
        Err(EINVAL)
    );
    kt_assert!(dma::device_by_name("kabi-dma-x").is_none());
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_dmaengine_failure_and_retire);
