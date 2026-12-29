// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): include/linux/blk-crypto-profile.h,
// Documentation/block/inline-encryption.rst ("Hardware-wrapped keys").
// Linux kernel credits: see LICENSES.md.

//! A register-level MODEL of an inline encryption engine, for tests.
//!
//! No NARF driver drives inline encryption hardware (UFS / eMMC crypto
//! engines) yet, so the blk-crypto paths that need one are tested against
//! this model: [`ModelEngine`] is the engine — keyslots a driver programs
//! and evicts, and the hardware-wrapped key operations — and
//! [`ModelInlineDevice`] a RAM disk in front of it that en/decrypts
//! [`BlockDevice::submit_inline`] requests with the keyslot the request
//! names, failing a request whose slot does not hold its key.
//!
//! The wrapped-key scheme follows the shape inline-encryption.rst gives
//! (a long-term wrapped key, re-wrapped per boot into an ephemerally-wrapped
//! key, from which the hardware derives the inline encryption key and,
//! separately, the software secret) but its format is this model's own and
//! matches no vendor's: a blob is a 12-byte nonce and AES-256-GCM of the
//! secret under the engine's long-term or per-boot key, and the inline key
//! and software secret are HMAC-SHA256 expansions of the secret under
//! distinct labels.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_crypto::api::{self, Dir, SkcipherTfm};
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock};
use zeroize::Zeroizing;

use super::profile::{CryptoCaps, CryptoLlOps, CryptoProfile};
use super::{
    dun_increment, dun_to_iv, BlkCryptoError, BlkCryptoKey, CryptoMode, InlineCrypt, KeyType,
    ENCRYPTION_MODE_MAX, MAX_HW_WRAPPED_KEY_SIZE, SW_SECRET_SIZE,
};
use crate::{
    BlockCompletion, BlockDevice, BlockError, BlockFeature, BlockOp, BlockRequest, CancelResult,
    LbaRange,
};

const NONCE: usize = 12;
const TAG: usize = 16;
const AAD: &[u8] = b"narf model wrapped key";

/// What the model engine supports.
#[derive(Clone, Copy, Debug)]
pub struct ModelCaps {
    pub num_slots: u32,
    pub caps: CryptoCaps,
}

impl Default for ModelCaps {
    /// Two keyslots; AES-256-XTS and AES-128-CBC-ESSIV with 512..4096-byte
    /// data units; 8-byte DUNs; raw and hardware-wrapped keys.
    fn default() -> Self {
        let mut modes = [0u32; ENCRYPTION_MODE_MAX];
        modes[CryptoMode::Aes256Xts as usize] = 0x1e00;
        modes[CryptoMode::Aes128CbcEssiv as usize] = 0x1e00;
        Self {
            num_slots: 2,
            caps: CryptoCaps {
                max_dun_bytes_supported: 8,
                key_types_supported: KeyType::Raw as u32 | KeyType::HwWrapped as u32,
                modes_supported: modes,
            },
        }
    }
}

/// One programmed keyslot.
struct ModelSlot {
    key_id: u64,
    data_unit_size: u32,
    ivsize: usize,
    tfm: Arc<SkcipherTfm>,
}

/// The engine: keyslots and the wrapping keys.
pub struct ModelEngine {
    slots: IrqSafeSpinLock<Vec<Option<ModelSlot>>>,
    long_term_kek: Zeroizing<[u8; 32]>,
    ephemeral_kek: IrqSafeSpinLock<Zeroizing<[u8; 32]>>,
    programs: AtomicU32,
    evicts: AtomicU32,
}

impl core::fmt::Debug for ModelEngine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModelEngine")
            .field("programs", &self.programs)
            .field("evicts", &self.evicts)
            .finish_non_exhaustive()
    }
}

fn random32() -> Result<Zeroizing<[u8; 32]>, BlkCryptoError> {
    let mut k = Zeroizing::new([0u8; 32]);
    narf_crypto::try_fill_random_bytes(&mut *k).map_err(|_| BlkCryptoError::Io)?;
    Ok(k)
}

/// HMAC-SHA256 counter-mode expansion of `secret` under `label`.
fn expand(secret: &[u8], label: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, BlkCryptoError> {
    let mut mac = api::alloc_hash("hmac(sha256)").map_err(|_| BlkCryptoError::Io)?;
    mac.setkey(secret).map_err(|_| BlkCryptoError::Io)?;
    let mut out = Zeroizing::new(Vec::with_capacity(len + 32));
    let mut counter = 1u8;
    while out.len() < len {
        let mut msg = Zeroizing::new(label.to_vec());
        msg.push(counter);
        let block = Zeroizing::new(mac.digest_sync(&msg).map_err(|_| BlkCryptoError::Io)?);
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(len);
    Ok(out)
}

fn gcm(kek: &[u8; 32]) -> Result<api::AeadTfm, BlkCryptoError> {
    let mut aead = api::alloc_aead("gcm(aes)").map_err(|_| BlkCryptoError::Io)?;
    aead.setkey(kek).map_err(|_| BlkCryptoError::Io)?;
    Ok(aead)
}

fn wrap(kek: &[u8; 32], secret: &[u8], out: &mut [u8]) -> Result<usize, BlkCryptoError> {
    let len = NONCE + secret.len() + TAG;
    if len > out.len() {
        return Err(BlkCryptoError::InvalidArgument);
    }
    let mut nonce = [0u8; NONCE];
    narf_crypto::try_fill_random_bytes(&mut nonce).map_err(|_| BlkCryptoError::Io)?;
    let sealed = gcm(kek)?
        .seal_sync(&nonce, AAD, secret)
        .map_err(|_| BlkCryptoError::Io)?;
    out[..NONCE].copy_from_slice(&nonce);
    out[NONCE..len].copy_from_slice(&sealed);
    Ok(len)
}

/// The secret inside `blob`; `EBADMSG` when `kek` did not wrap it.
fn unwrap(kek: &[u8; 32], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, BlkCryptoError> {
    if blob.len() < NONCE + TAG + 16 {
        return Err(BlkCryptoError::BadMessage);
    }
    gcm(kek)?
        .open_sync(&blob[..NONCE], AAD, &blob[NONCE..])
        .map(Zeroizing::new)
        .map_err(|_| BlkCryptoError::BadMessage)
}

/// What a driver writes into the key registers. The model's registers are
/// ordinary shared memory.
fn key_registers(key: &BlkCryptoKey) -> Zeroizing<Vec<u8>> {
    key.with_bytes(|bytes| Zeroizing::new(with_shared_alloc(|| bytes.to_vec())))
}

impl ModelEngine {
    pub fn new(num_slots: u32) -> Result<Arc<Self>, BlkCryptoError> {
        let _shared = SharedAllocScope::enter();
        Ok(Arc::new(Self {
            slots: IrqSafeSpinLock::new((0..num_slots).map(|_| None).collect()),
            long_term_kek: random32()?,
            ephemeral_kek: IrqSafeSpinLock::new(random32()?),
            programs: AtomicU32::new(0),
            evicts: AtomicU32::new(0),
        }))
    }

    /// Keyslot programmings so far.
    pub fn programs(&self) -> u32 {
        self.programs.load(Ordering::Relaxed)
    }

    /// Keyslot evictions so far.
    pub fn evicts(&self) -> u32 {
        self.evicts.load(Ordering::Relaxed)
    }

    /// The key id programmed in `slot`.
    pub fn slot_key(&self, slot: u32) -> Option<u64> {
        self.slots
            .lock()
            .get(slot as usize)
            .and_then(|s| s.as_ref().map(|s| s.key_id))
    }

    /// A reboot: a new per-boot key, so ephemerally-wrapped keys from
    /// before stop unwrapping; keyslots are lost.
    pub fn reboot(&self) -> Result<(), BlkCryptoError> {
        *self.ephemeral_kek.lock() = random32()?;
        self.slots.lock().iter_mut().for_each(|s| *s = None);
        Ok(())
    }

    /// The inline encryption key the engine uses for an ephemerally-wrapped
    /// key in `mode` — what a test computes the expected ciphertext with.
    pub fn inline_key_of(
        &self,
        eph_key: &[u8],
        mode: CryptoMode,
    ) -> Result<Zeroizing<Vec<u8>>, BlkCryptoError> {
        let secret = unwrap(&self.ephemeral_kek.lock(), eph_key)?;
        expand(
            &secret,
            &[b"inline key ".as_slice(), &[mode as u8]].concat(),
            mode.info().keysize,
        )
    }

    fn key_material(&self, key: &BlkCryptoKey) -> Result<Zeroizing<Vec<u8>>, BlkCryptoError> {
        match key.config().key_type {
            KeyType::Raw => Ok(key_registers(key)),
            KeyType::HwWrapped => self.inline_key_of(&key_registers(key), key.config().mode),
        }
    }

    /// En/decrypt `data` the way the engine does for `crypt`.
    fn crypt(&self, crypt: &InlineCrypt, data: &mut [u8], dir: Dir) -> Result<(), BlockError> {
        let slots = self.slots.lock();
        let slot = crypt
            .slot
            .and_then(|i| slots.get(i as usize))
            .and_then(Option::as_ref)
            .filter(|s| s.key_id == crypt.key.id())
            .ok_or(BlockError::IOError)?;
        let (unit, ivsize, tfm) = (slot.data_unit_size as usize, slot.ivsize, slot.tfm.clone());
        drop(slots);
        if data.len() % unit != 0 {
            return Err(BlockError::IOError);
        }
        let mut dun = crypt.dun;
        let mut ivs = Vec::with_capacity(data.len() / unit * ivsize);
        for _ in 0..data.len() / unit {
            ivs.extend_from_slice(&dun_to_iv(&dun, ivsize)[..ivsize]);
            dun_increment(&mut dun, 1);
        }
        tfm.crypt_units_sync(&ivs, unit, data, dir)
            .map_err(|_| BlockError::IOError)
    }
}

impl CryptoLlOps for ModelEngine {
    fn keyslot_program(&self, key: &BlkCryptoKey, slot: u32) -> Result<(), BlkCryptoError> {
        let material = self.key_material(key)?;
        let mode = key.config().mode.info();
        let mut tfm = api::alloc_skcipher(mode.cipher_str).map_err(|_| BlkCryptoError::Io)?;
        tfm.setkey(&material)
            .map_err(|_| BlkCryptoError::InvalidArgument)?;
        let mut slots = self.slots.lock();
        let entry = slots
            .get_mut(slot as usize)
            .ok_or(BlkCryptoError::InvalidArgument)?;
        *entry = Some(ModelSlot {
            key_id: key.id(),
            data_unit_size: key.config().data_unit_size,
            ivsize: mode.ivsize,
            tfm: Arc::new(tfm),
        });
        self.programs.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn keyslot_evict(&self, key: &BlkCryptoKey, slot: Option<u32>) -> Result<(), BlkCryptoError> {
        let mut slots = self.slots.lock();
        let entry = slot
            .and_then(|i| slots.get_mut(i as usize))
            .ok_or(BlkCryptoError::InvalidArgument)?;
        if entry.as_ref().is_some_and(|s| s.key_id == key.id()) {
            *entry = None;
        }
        self.evicts.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn derive_sw_secret(
        &self,
        eph_key: &[u8],
        sw_secret: &mut [u8; SW_SECRET_SIZE],
    ) -> Result<(), BlkCryptoError> {
        let secret = unwrap(&self.ephemeral_kek.lock(), eph_key)?;
        sw_secret.copy_from_slice(&expand(&secret, b"software secret", SW_SECRET_SIZE)?);
        Ok(())
    }

    fn import_key(
        &self,
        raw_key: &[u8],
        lt_key: &mut [u8; MAX_HW_WRAPPED_KEY_SIZE],
    ) -> Result<usize, BlkCryptoError> {
        wrap(&self.long_term_kek, raw_key, lt_key)
    }

    fn generate_key(
        &self,
        lt_key: &mut [u8; MAX_HW_WRAPPED_KEY_SIZE],
    ) -> Result<usize, BlkCryptoError> {
        let secret = random32()?;
        wrap(&self.long_term_kek, &*secret, lt_key)
    }

    fn prepare_key(
        &self,
        lt_key: &[u8],
        eph_key: &mut [u8; MAX_HW_WRAPPED_KEY_SIZE],
    ) -> Result<usize, BlkCryptoError> {
        let secret = unwrap(&self.long_term_kek, lt_key)?;
        wrap(&self.ephemeral_kek.lock(), &secret, eph_key)
    }
}

/// A RAM disk in front of a [`ModelEngine`].
pub struct ModelInlineDevice {
    lbs: u32,
    storage: IrqSafeSpinLock<Vec<u8>>,
    engine: Arc<ModelEngine>,
    profile: Arc<CryptoProfile>,
    inline_requests: AtomicU32,
}

impl core::fmt::Debug for ModelInlineDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModelInlineDevice")
            .field("lbs", &self.lbs)
            .field("engine", &self.engine)
            .finish_non_exhaustive()
    }
}

impl ModelInlineDevice {
    /// A device of `lbs`-byte blocks holding `image` (padded to whole
    /// blocks), with an engine of `caps`.
    pub fn new(lbs: u32, mut image: Vec<u8>, caps: ModelCaps) -> Result<Arc<Self>, BlkCryptoError> {
        let _shared = SharedAllocScope::enter();
        let lbs_bytes = lbs as usize;
        image.resize(image.len().div_ceil(lbs_bytes) * lbs_bytes, 0);
        let engine = ModelEngine::new(caps.num_slots)?;
        let profile = CryptoProfile::new(engine.clone(), caps.num_slots, caps.caps);
        Ok(Arc::new(Self {
            lbs,
            storage: IrqSafeSpinLock::new(image),
            engine,
            profile,
            inline_requests: AtomicU32::new(0),
        }))
    }

    pub fn engine(&self) -> &Arc<ModelEngine> {
        &self.engine
    }

    pub fn profile(&self) -> &Arc<CryptoProfile> {
        &self.profile
    }

    /// The medium's bytes.
    pub fn snapshot(&self) -> Vec<u8> {
        self.storage.lock().clone()
    }

    /// Requests the engine en/decrypted.
    pub fn inline_requests(&self) -> u32 {
        self.inline_requests.load(Ordering::Relaxed)
    }

    fn range(&self, req: &BlockRequest) -> Result<(usize, usize), BlockError> {
        let start = req.lba as usize * self.lbs as usize;
        let len = req.blocks as usize * self.lbs as usize;
        if start + len > self.storage.lock().len() {
            return Err(BlockError::InvalidRange);
        }
        Ok((start, len))
    }

    fn io(&self, req: &BlockRequest, crypt: Option<&InlineCrypt>) -> Result<(), BlockError> {
        let (start, len) = self.range(req)?;
        let buffer = narf_io::resolve_cap(&req.buffer).ok_or(BlockError::PermissionDenied)?;
        if buffer.len() < len {
            return Err(BlockError::InvalidRange);
        }
        // SAFETY: the registered buffer is the request's, alive while
        // `buffer` holds it, and at least `len` bytes long.
        let data = unsafe { core::slice::from_raw_parts_mut(buffer.as_mut_ptr(), len) };
        match req.op {
            BlockOp::Read => {
                let mut bytes = self.storage.lock()[start..start + len].to_vec();
                if let Some(crypt) = crypt {
                    self.engine.crypt(crypt, &mut bytes, Dir::Decrypt)?;
                }
                data.copy_from_slice(&bytes);
                Ok(())
            }
            BlockOp::Write { .. } => {
                let mut bytes = data.to_vec();
                if let Some(crypt) = crypt {
                    self.engine.crypt(crypt, &mut bytes, Dir::Encrypt)?;
                }
                self.storage.lock()[start..start + len].copy_from_slice(&bytes);
                Ok(())
            }
            BlockOp::WriteZeroes if crypt.is_none() => {
                self.storage.lock()[start..start + len].fill(0);
                Ok(())
            }
            _ => Err(BlockError::IOError),
        }
    }
}

impl BlockDevice for ModelInlineDevice {
    fn logical_block_size(&self) -> u32 {
        self.lbs
    }
    fn physical_block_size(&self) -> u32 {
        self.lbs
    }
    fn capacity_blocks(&self) -> u64 {
        (self.storage.lock().len() / self.lbs as usize) as u64
    }
    fn supports(&self, f: BlockFeature) -> bool {
        matches!(f, BlockFeature::Flush)
    }
    fn submit(&self, req: BlockRequest) -> impl Future<Output = BlockCompletion> + Send {
        let result = self.io(&req, None);
        core::future::ready(BlockCompletion {
            tag: 0,
            user_tag: req.user_tag,
            result,
        })
    }
    async fn flush(&self) {}
    async fn discard(&self, _range: LbaRange) {}
    async fn cancel(&self, _tag: u64) -> CancelResult {
        CancelResult::NotFound
    }
    fn crypto_profile(&self) -> Option<Arc<CryptoProfile>> {
        Some(self.profile.clone())
    }
    fn submit_inline(
        &self,
        req: BlockRequest,
        crypt: InlineCrypt,
    ) -> impl Future<Output = BlockCompletion> + Send {
        self.inline_requests.fetch_add(1, Ordering::Relaxed);
        let result = self.io(&req, Some(&crypt));
        core::future::ready(BlockCompletion {
            tag: 0,
            user_tag: req.user_tag,
            result,
        })
    }
}

/// A zero-filled image of `blocks` blocks of `lbs` bytes.
pub fn blank(lbs: u32, blocks: usize) -> Vec<u8> {
    vec![0u8; lbs as usize * blocks]
}
