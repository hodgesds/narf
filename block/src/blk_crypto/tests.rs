// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): block/blk-crypto.c,
// block/blk-crypto-profile.c, block/blk-crypto-fallback.c,
// include/uapi/linux/blk-crypto.h, Documentation/block/inline-encryption.rst.
// Linux kernel credits: see LICENSES.md.

//! blk-crypto against the model engine ([`super::model`]) and the fallback.
//!
//! The AES-256-XTS known answer takes its key, plaintext pattern and first
//! data unit number from IEEE 1619-2007 XTS-AES test vector 10 (512-byte
//! data units); the expected ciphertext of the two units (DUNs 0xff and
//! 0x100) was computed with the Python `cryptography` package's AES-XTS,
//! and its first 16 bytes are the vector's published ciphertext.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use narf_capabilities::{Read, Write};
use narf_crypto::api;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use super::ioctl::{self, UserMemory};
use super::model::{ModelCaps, ModelInlineDevice};
use super::*;
use crate::ram::RamBlockDevice;
use crate::{BlockOp, QosHint};

const XTS_KEY: &str = "27182818284590452353602874713526624977572470936999595749669676273141592653589793238462643383279502884197169399375105820974944592";
const XTS_CT_HEAD: &str = "1c3b3a102f770386e4836c99e370cf9b";
const XTS_CT_UNIT2_HEAD: &str = "d2681225948d7b026a19c3d8ec02e686";
const XTS_CT_SHA256: &str = "9078e33c053708fe5b4e676941fd68b33719712e68c02c6c51a6748d562fdf88";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or(0))
        .collect()
}

fn sha256(data: &[u8]) -> Vec<u8> {
    api::alloc_hash("sha256")
        .and_then(|h| h.digest_sync(data))
        .unwrap_or_default()
}

fn plaintext() -> Vec<u8> {
    (0..1024).map(|i| i as u8).collect()
}

/// Poll `fut` to completion (the devices here complete synchronously).
fn run<F: Future>(fut: F) -> Option<F::Output> {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1000 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return Some(v);
        }
    }
    None
}

fn xts_key(key_type: KeyType, bytes: &[u8]) -> Option<Arc<BlkCryptoKey>> {
    BlkCryptoKey::new(bytes, key_type, CryptoMode::Aes256Xts, 8, 512, CFG_ALLOW_HW)
        .ok()
        .map(narf_lib::sync::shared_arc)
}

/// A registered DMA buffer of `len` bytes holding `data`.
fn dma(len: usize, data: &[u8]) -> Option<narf_capabilities::Cap<narf_io::DmaBuffer, Write>> {
    let mut buf = narf_io::alloc_coherent(len, DomainId::FRAME).ok()?;
    buf.as_mut_slice()[..data.len()].copy_from_slice(data);
    Some(narf_io::register_with_cap(buf))
}

fn contents(cap: &narf_capabilities::Cap<narf_io::DmaBuffer, Write>, len: usize) -> Vec<u8> {
    narf_io::resolve_cap(cap).map_or_else(Vec::new, |b| b.as_slice()[..len].to_vec())
}

/// Write `data` at `lba` under `crypt` and read it back.
fn write_read<D: BlockDevice>(
    dev: &D,
    lba: u64,
    data: &[u8],
    crypt: Option<&BioCryptContext>,
) -> Result<Vec<u8>, &'static str> {
    let blocks = (data.len() / dev.logical_block_size() as usize) as u32;
    let cap = dma(data.len(), data).ok_or("DMA buffer")?;
    let req = |op, cap: &narf_capabilities::Cap<narf_io::DmaBuffer, Write>| BlockRequest {
        op,
        lba,
        blocks,
        buffer: cap.derive::<Read>().unwrap_or_else(|_| unreachable!()),
        qos: QosHint::Latency,
        user_tag: 7,
    };
    let written = run(submit(dev, req(BlockOp::Write { fua: false }, &cap), crypt));
    if contents(&cap, data.len()) != data {
        narf_io::unregister(cap);
        return Err("the write changed the caller's plaintext");
    }
    if written.map(|c| c.result) != Some(Ok(())) {
        narf_io::unregister(cap);
        return Err("write failed");
    }
    if let Some(b) = narf_io::resolve_cap(&cap) {
        // SAFETY: the buffer is this test's, not under I/O.
        unsafe { core::ptr::write_bytes(b.as_mut_ptr(), 0, data.len()) };
    }
    let read = run(submit(dev, req(BlockOp::Read, &cap), crypt));
    let out = contents(&cap, data.len());
    narf_io::unregister(cap);
    if read.map(|c| c.result) != Some(Ok(())) {
        return Err("read failed");
    }
    Ok(out)
}

fn smoke_blk_crypto_key_and_dun_rules() -> TestResult {
    let raw = [7u8; 64];
    let ok = |r: Result<BlkCryptoKey, BlkCryptoError>| r.is_ok();
    let einval =
        |r: Result<BlkCryptoKey, BlkCryptoError>| matches!(r, Err(BlkCryptoError::InvalidArgument));
    let new = BlkCryptoKey::new;
    let x = CryptoMode::Aes256Xts;
    let checks = [
        (ok(new(&raw, KeyType::Raw, x, 8, 4096, 0)), "raw key"),
        (
            einval(new(&raw[..32], KeyType::Raw, x, 8, 4096, 0)),
            "raw size",
        ),
        (
            einval(new(&raw, KeyType::Raw, x, 8, 4096, 2)),
            "unknown flag",
        ),
        (
            einval(new(&raw, KeyType::Raw, x, 0, 4096, 0)),
            "no DUN bytes",
        ),
        (
            einval(new(&raw, KeyType::Raw, x, 17, 4096, 0)),
            "DUN past the IV",
        ),
        (
            einval(new(&raw, KeyType::Raw, x, 8, 3000, 0)),
            "data unit size",
        ),
        (
            einval(new(&raw[..32], KeyType::HwWrapped, x, 8, 4096, 0)),
            "wrapped without ALLOW_HW",
        ),
        (
            ok(new(
                &raw[..32],
                KeyType::HwWrapped,
                x,
                8,
                4096,
                CFG_ALLOW_HW,
            )),
            "wrapped key",
        ),
        (
            einval(new(
                &raw[..31],
                KeyType::HwWrapped,
                x,
                8,
                4096,
                CFG_ALLOW_HW,
            )),
            "wrapped below strength",
        ),
        (
            einval(new(&[0; 129], KeyType::HwWrapped, x, 8, 4096, CFG_ALLOW_HW)),
            "wrapped too long",
        ),
        (
            CryptoMode::from_num(0).is_none() && CryptoMode::from_num(5).is_none(),
            "mode numbers",
        ),
    ];
    if let Some((_, what)) = checks.iter().find(|(pass, _)| !pass) {
        return TestResult::Fail(what);
    }
    let mut dun = [u64::MAX, u64::MAX, 3, 0];
    dun_increment(&mut dun, 2);
    if dun != [1, 0, 4, 0] {
        return TestResult::Fail("DUN increment carry");
    }
    if !dun_is_contiguous(&[u64::MAX, 0, 0, 0], 1024, 9, &[1, 1, 0, 0])
        || dun_is_contiguous(&[u64::MAX; 4], 512, 9, &[0; 4])
    {
        return TestResult::Fail("DUN contiguity");
    }
    let iv = dun_to_iv(&[0x0102, 0x0304, 5, 6], 16);
    if iv[..2] != [2, 1] || iv[8..10] != [4, 3] || iv[16..] != [0; 16] {
        return TestResult::Fail("DUN to IV");
    }
    TestResult::Pass
}
kernel_test_in!("block/crypto", smoke_blk_crypto_key_and_dun_rules);

/// The keyslot manager: a key in a slot is shared, the least recently
/// used idle slot is reprogrammed, a request waits while every slot is in
/// use, eviction of a key in use is `EBUSY`, and an idle slot keeps its
/// key until then.
fn smoke_blk_crypto_keyslot_management() -> TestResult {
    let Ok(dev) = ModelInlineDevice::new(512, vec![0; 4096], ModelCaps::default()) else {
        return TestResult::Fail("model device");
    };
    let profile = dev.profile().clone();
    let engine = dev.engine().clone();
    let keys: Vec<_> = (1..=3u8)
        .filter_map(|b| xts_key(KeyType::Raw, &[b; 64]))
        .collect();
    if keys.len() != 3 {
        return TestResult::Fail("keys");
    }
    let get = |k: &Arc<BlkCryptoKey>| run(profile.get_keyslot(k)).and_then(Result::ok);
    let (Some(a), Some(b)) = (get(&keys[0]), get(&keys[1])) else {
        return TestResult::Fail("first two keys got no slot");
    };
    let Some(a2) = get(&keys[0]) else {
        return TestResult::Fail("a key already in a slot got no slot");
    };
    if a2.index() != a.index() || engine.programs() != 2 {
        return TestResult::Fail("a programmed key was not shared");
    }
    // Every slot in use: the third key waits.
    let mut waiting = pin!(profile.get_keyslot(&keys[2]));
    let mut cx = Context::from_waker(Waker::noop());
    if !waiting.as_mut().poll(&mut cx).is_pending() {
        return TestResult::Fail("a request did not wait for a busy keyslot");
    }
    if profile.evict_key(&keys[1]) != Err(BlkCryptoError::Busy) {
        return TestResult::Fail("evicting a key in use was not EBUSY");
    }
    drop(b);
    // keys[1]'s slot is idle now (and unlinked by the failed eviction).
    let Poll::Ready(Ok(c)) = waiting.as_mut().poll(&mut cx) else {
        return TestResult::Fail("the waiting request did not get the idle slot");
    };
    if engine.slot_key(c.index().unwrap_or(9)) != Some(keys[2].id()) || engine.programs() != 3 {
        return TestResult::Fail("the idle slot was not programmed with the new key");
    }
    drop((a, a2, c));
    // Both idle and programmed: reuse without programming.
    if get(&keys[2]).is_none() || engine.programs() != 3 {
        return TestResult::Fail("an idle slot lost its key");
    }
    // LRU: keys[0]'s slot went idle first, so keys[1] takes it.
    let Some(b) = get(&keys[1]) else {
        return TestResult::Fail("no slot for a re-used key");
    };
    if engine.slot_key(b.index().unwrap_or(9)) != Some(keys[1].id()) || engine.programs() != 4 {
        return TestResult::Fail("the least recently used slot was not the one reused");
    }
    drop(b);
    let evicts = engine.evicts();
    if profile.evict_key(&keys[1]).is_err()
        || engine.evicts() != evicts + 1
        || profile.evict_key(&keys[0]).is_err()
        || engine.evicts() != evicts + 1
    {
        return TestResult::Fail("eviction of an idle / absent key");
    }
    if profile.reprogram_all_keys().is_err() || engine.programs() != 5 {
        return TestResult::Fail("reprogramming after a reset");
    }
    TestResult::Pass
}
kernel_test_in!("block/crypto", smoke_blk_crypto_keyslot_management);

/// A file's key is made in the domain that adds it, from a buffer of its own,
/// and used and dropped by the requests of a system call: the fallback's
/// transforms hold it in KEYS memory.
fn smoke_blk_crypto_key_of_another_domain() -> TestResult {
    use narf_scheduler::domain_scope::BuiltinDomainScope;
    if !fallback::mode_available(CryptoMode::Aes256Xts) {
        return TestResult::Skip("xts(aes) is not registered");
    }
    let key = {
        let _owner = BuiltinDomainScope::enter(DomainId::DRIVER_2);
        xts_key(KeyType::Raw, &hex(XTS_KEY))
    };
    let _task = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
    let Some(key) = key else {
        return TestResult::Fail("key");
    };
    let ctx = BioCryptContext {
        key,
        dun: [0xff, 0, 0, 0],
    };
    let ram = RamBlockDevice::new(512, 16);
    let pt = plaintext();
    let back = write_read(&*ram, 4, &pt, Some(&ctx));
    drop(ctx);
    match back {
        Ok(back) if back == pt && ram.snapshot()[2048..2064] == hex(XTS_CT_HEAD)[..] => {
            TestResult::Pass
        }
        Ok(_) => TestResult::Fail("the key of another domain gives other bytes"),
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("block/crypto", smoke_blk_crypto_key_of_another_domain);

/// The same key and DUN give the same medium bytes natively (the model
/// engine) and through the fallback (a RAM disk without a profile), equal
/// to the IEEE 1619 XTS-AES-256 known answer, and read back as plaintext;
/// the caller's buffer keeps its plaintext either way.
fn smoke_blk_crypto_native_and_fallback_known_answer() -> TestResult {
    if !fallback::mode_available(CryptoMode::Aes256Xts) {
        return TestResult::Skip("xts(aes) is not registered");
    }
    let Some(key) = xts_key(KeyType::Raw, &hex(XTS_KEY)) else {
        return TestResult::Fail("key");
    };
    let ctx = BioCryptContext {
        key: key.clone(),
        dun: [0xff, 0, 0, 0],
    };
    let pt = plaintext();
    let Ok(model) = ModelInlineDevice::new(512, vec![0; 8192], ModelCaps::default()) else {
        return TestResult::Fail("model device");
    };
    let ram = RamBlockDevice::new(512, 16);
    for (name, readback, medium) in [
        (
            "native",
            write_read(&*model, 4, &pt, Some(&ctx)),
            model.snapshot(),
        ),
        (
            "fallback",
            write_read(&*ram, 4, &pt, Some(&ctx)),
            ram.snapshot(),
        ),
    ] {
        match readback {
            Ok(back) if back == pt => {}
            Ok(_) => return TestResult::Fail("read back differs from the plaintext"),
            Err(e) => return TestResult::Fail(e),
        }
        let ct = &medium[2048..3072];
        if ct[..16] != hex(XTS_CT_HEAD)[..]
            || ct[512..528] != hex(XTS_CT_UNIT2_HEAD)[..]
            || sha256(ct) != hex(XTS_CT_SHA256)
        {
            let _ = name;
            return TestResult::Fail("medium bytes differ from the XTS-AES-256 known answer");
        }
    }
    if model.inline_requests() != 2 {
        return TestResult::Fail("the model engine did not serve the native requests");
    }
    // A DUN wider than the profile takes goes through the fallback, with
    // the same result.
    let mut caps = ModelCaps::default();
    caps.caps.max_dun_bytes_supported = 4;
    let Ok(narrow) = ModelInlineDevice::new(512, vec![0; 8192], caps) else {
        return TestResult::Fail("model device");
    };
    if config_supported_natively(Some(narrow.profile()), key.config())
        || write_read(&*narrow, 4, &pt, Some(&ctx)).ok() != Some(pt.clone())
        || narrow.inline_requests() != 0
        || narrow.snapshot()[2048..3072] != model.snapshot()[2048..3072]
    {
        return TestResult::Fail("fallback beside a profile without the configuration");
    }
    // A key without ALLOW_HW never uses the hardware.
    let Ok(sw) = BlkCryptoKey::new(
        &hex(XTS_KEY),
        KeyType::Raw,
        CryptoMode::Aes256Xts,
        8,
        512,
        0,
    ) else {
        return TestResult::Fail("software-only key");
    };
    if config_supported_natively(Some(model.profile()), sw.config()) {
        return TestResult::Fail("a key without ALLOW_HW is supported natively");
    }
    // Not a whole number of data units: refused.
    let Ok(big) = BlkCryptoKey::new(
        &[9; 64],
        KeyType::Raw,
        CryptoMode::Aes256Xts,
        8,
        1024,
        CFG_ALLOW_HW,
    ) else {
        return TestResult::Fail("key");
    };
    let odd = BioCryptContext {
        key: Arc::new(big),
        dun: [0; 4],
    };
    if write_read(&*ram, 0, &pt[..512], Some(&odd)).is_ok() {
        return TestResult::Fail("a request of a partial data unit was accepted");
    }
    for k in [&key, &odd.key] {
        let _ = evict_key(Some(model.profile()), k);
    }
    TestResult::Pass
}
kernel_test_in!(
    "block/crypto",
    smoke_blk_crypto_native_and_fallback_known_answer
);

/// `struct UserMemory` for the ioctl tests: a byte window at `BASE`.
struct Mem(IrqSafeSpinLock<Vec<u8>>);
const BASE: u64 = 0x10_0000;

impl UserMemory for Mem {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), BlkCryptoError> {
        let off = address.checked_sub(BASE).ok_or(BlkCryptoError::Fault)? as usize;
        let m = self.0.lock();
        let src = m
            .get(off..off + destination.len())
            .ok_or(BlkCryptoError::Fault)?;
        destination.copy_from_slice(src);
        Ok(())
    }
    fn write(&self, address: u64, source: &[u8]) -> Result<(), BlkCryptoError> {
        let off = address.checked_sub(BASE).ok_or(BlkCryptoError::Fault)? as usize;
        let mut m = self.0.lock();
        let dst = m
            .get_mut(off..off + source.len())
            .ok_or(BlkCryptoError::Fault)?;
        dst.copy_from_slice(source);
        Ok(())
    }
}

impl Mem {
    fn new() -> Self {
        Self(IrqSafeSpinLock::new(vec![0; 1024]))
    }
    fn put(&self, off: usize, bytes: &[u8]) {
        self.0.lock()[off..off + bytes.len()].copy_from_slice(bytes);
    }
    fn get(&self, off: usize, len: usize) -> Vec<u8> {
        self.0.lock()[off..off + len].to_vec()
    }
    fn words(&self, words: &[u64]) {
        let mut m = self.0.lock();
        m[..64].fill(0);
        for (i, w) in words.iter().enumerate() {
            m[i * 8..i * 8 + 8].copy_from_slice(&w.to_ne_bytes());
        }
    }
    fn word(&self, i: usize) -> u64 {
        u64::from_ne_bytes(self.get(i * 8, 8).try_into().unwrap_or([0; 8]))
    }
}

/// `BLKCRYPTOIMPORTKEY` / `GENERATEKEY` / `PREPAREKEY` with Linux's
/// argument checks and errnos, then the wrapped key through the model
/// engine: the software secret is stable, a wrapped key works inline (the
/// medium holds AES-256-XTS under the engine's inline key) and never
/// through the fallback, and a reboot invalidates ephemerally-wrapped keys.
fn smoke_blk_crypto_wrapped_key_ioctls() -> TestResult {
    let Ok(dev) = ModelInlineDevice::new(512, vec![0; 8192], ModelCaps::default()) else {
        return TestResult::Fail("model device");
    };
    let profile = Some(&**dev.profile());
    let mem = Mem::new();
    let call = |cmd| ioctl::ioctl(profile, cmd, BASE, &mem);
    // Unknown command / no profile.
    if ioctl::ioctl(profile, 0x1268, BASE, &mem).is_some()
        || ioctl::ioctl(None, ioctl::BLKCRYPTOIMPORTKEY, BASE, &mem)
            != Some(Err(BlkCryptoError::NotSupported))
    {
        return TestResult::Fail("dispatch");
    }
    // import: raw key at +256, long-term key out at +512.
    mem.put(256, &[0x5a; 32]);
    mem.words(&[BASE + 256, 15, BASE + 512, 128]);
    if call(ioctl::BLKCRYPTOIMPORTKEY) != Some(Err(BlkCryptoError::InvalidArgument)) {
        return TestResult::Fail("a 15-byte raw key was not EINVAL");
    }
    mem.words(&[BASE + 256, 32, BASE + 512, 128, 0, 0, 1]);
    if call(ioctl::BLKCRYPTOIMPORTKEY) != Some(Err(BlkCryptoError::InvalidArgument)) {
        return TestResult::Fail("reserved words were not checked");
    }
    mem.words(&[BASE + 256, 32, BASE + 512, 8]);
    if call(ioctl::BLKCRYPTOIMPORTKEY) != Some(Err(BlkCryptoError::Overflow)) {
        return TestResult::Fail("a short output buffer was not EOVERFLOW");
    }
    mem.words(&[BASE + 256, 32, BASE + 512, 128]);
    if call(ioctl::BLKCRYPTOIMPORTKEY) != Some(Ok(())) {
        return TestResult::Fail("import failed");
    }
    let lt_len = mem.word(3) as usize;
    let lt = mem.get(512, lt_len);
    if lt_len == 0 || lt.windows(32).any(|w| w == [0x5a; 32]) {
        return TestResult::Fail("the long-term key is empty or holds the raw key");
    }
    // prepare: long-term key at +512, ephemeral key out at +768.
    mem.words(&[BASE + 512, 129, BASE + 768, 128]);
    if call(ioctl::BLKCRYPTOPREPAREKEY) != Some(Err(BlkCryptoError::InvalidArgument)) {
        return TestResult::Fail("a long-term key past 128 bytes was not EINVAL");
    }
    mem.put(512, &[0; 128]);
    mem.words(&[BASE + 512, lt_len as u64, BASE + 768, 128]);
    if call(ioctl::BLKCRYPTOPREPAREKEY) != Some(Err(BlkCryptoError::BadMessage)) {
        return TestResult::Fail("a forged long-term key was not EBADMSG");
    }
    mem.put(512, &lt);
    if call(ioctl::BLKCRYPTOPREPAREKEY) != Some(Ok(())) {
        return TestResult::Fail("prepare failed");
    }
    let eph = mem.get(768, mem.word(3) as usize);
    // generate.
    mem.words(&[BASE + 512, 128]);
    if call(ioctl::BLKCRYPTOGENERATEKEY) != Some(Ok(())) || mem.word(1) == 0 {
        return TestResult::Fail("generate failed");
    }
    // The software secret.
    let (mut s1, mut s2) = ([0u8; SW_SECRET_SIZE], [0u8; SW_SECRET_SIZE]);
    if derive_sw_secret(profile, &eph, &mut s1).is_err()
        || derive_sw_secret(profile, &eph, &mut s2).is_err()
        || s1 != s2
        || s1 == [0; SW_SECRET_SIZE]
    {
        return TestResult::Fail("derive_sw_secret");
    }
    if derive_sw_secret(None, &eph, &mut s2) != Err(BlkCryptoError::NotSupported) {
        return TestResult::Fail("derive_sw_secret without a profile");
    }
    // The wrapped key inline; never through the fallback.
    let Some(key) = xts_key(KeyType::HwWrapped, &eph) else {
        return TestResult::Fail("wrapped blk-crypto key");
    };
    if start_using_key(profile, &key).is_err()
        || start_using_key(None, &key) != Err(BlkCryptoError::NotSupported)
    {
        return TestResult::Fail("start_using_key for a wrapped key");
    }
    let ctx = BioCryptContext {
        key: key.clone(),
        dun: [0xff, 0, 0, 0],
    };
    let pt = plaintext();
    match write_read(&*dev, 4, &pt, Some(&ctx)) {
        Ok(back) if back == pt => {}
        _ => return TestResult::Fail("wrapped key inline round trip"),
    }
    let Ok(inline) = dev.engine().inline_key_of(&eph, CryptoMode::Aes256Xts) else {
        return TestResult::Fail("inline key");
    };
    let Some(sw) = xts_key(KeyType::Raw, &inline) else {
        return TestResult::Fail("inline key as a raw key");
    };
    let ram = RamBlockDevice::new(512, 16);
    let sw_ctx = BioCryptContext {
        key: sw,
        dun: ctx.dun,
    };
    if write_read(&*ram, 4, &pt, Some(&sw_ctx)).is_err()
        || ram.snapshot()[2048..3072] != dev.snapshot()[2048..3072]
    {
        return TestResult::Fail("the medium is not XTS under the engine's inline key");
    }
    if write_read(&*ram, 4, &pt, Some(&ctx)).is_ok() {
        return TestResult::Fail("the fallback used a wrapped key");
    }
    let _ = evict_key(profile, &key);
    if dev.engine().reboot().is_err() || derive_sw_secret(profile, &eph, &mut s2).is_ok() {
        return TestResult::Fail("an ephemeral key survived a reboot");
    }
    TestResult::Pass
}
kernel_test_in!("block/crypto", smoke_blk_crypto_wrapped_key_ioctls);

/// The `queue/crypto/` view of a profile.
fn smoke_blk_crypto_sysfs_view() -> TestResult {
    let Ok(dev) = ModelInlineDevice::new(512, vec![0; 512], ModelCaps::default()) else {
        return TestResult::Fail("model device");
    };
    let attrs = dev.profile().sysfs_attrs();
    let want = [
        ("hw_wrapped_keys", "supported\n"),
        ("max_dun_bits", "64\n"),
        ("num_keyslots", "2\n"),
        ("raw_keys", "supported\n"),
    ];
    if attrs.len() != want.len()
        || attrs
            .iter()
            .zip(want)
            .any(|((n, v), (wn, wv))| *n != wn || v != wv)
    {
        return TestResult::Fail("crypto attributes");
    }
    let modes = dev.profile().sysfs_modes();
    if modes.len() != 2
        || modes[0].0 != "AES-256-XTS"
        || modes[0].1 != "0x1e00\n"
        || modes[1].0 != "AES-128-CBC-ESSIV"
    {
        return TestResult::Fail("crypto modes");
    }
    let mut caps = ModelCaps::default();
    caps.caps.key_types_supported = KeyType::Raw as u32;
    let Ok(raw_only) = ModelInlineDevice::new(512, vec![0; 512], caps) else {
        return TestResult::Fail("model device");
    };
    if raw_only
        .profile()
        .sysfs_attrs()
        .iter()
        .any(|(n, _)| *n == "hw_wrapped_keys")
    {
        return TestResult::Fail("hw_wrapped_keys shown without wrapped-key support");
    }
    let mut mem = [0u8; 128];
    if raw_only.profile().import_key(&[1; 32], &mut mem) != Err(BlkCryptoError::NotSupported) {
        return TestResult::Fail("import without wrapped-key support");
    }
    TestResult::Pass
}
kernel_test_in!("block/crypto", smoke_blk_crypto_sysfs_view);
