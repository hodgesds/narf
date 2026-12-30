// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): block/blk-crypto-fallback.c,
// block/blk-crypto-internal.h, Documentation/block/inline-encryption.rst.
// Linux kernel credits: see LICENSES.md.

//! blk-crypto-fallback: inline encryption in software, for a device whose
//! profile does not support a key's configuration (or that has none).
//!
//! Written from `Documentation/block/inline-encryption.rst` ("blk-crypto
//! fallback"): a write's plaintext is encrypted into a bounce buffer, which
//! is what reaches the device, so the caller's pages stay plaintext; a read
//! is decrypted in place once the device completed it. Each data unit is
//! en/decrypted with the crypto API algorithm of the key's mode, under the
//! IV its DUN gives ([`super::dun_to_iv`]), the DUN advancing by one per
//! data unit. Only raw keys can be used: the fallback cannot unwrap a
//! hardware-wrapped key.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_crypto::api::{self, Dir, SkcipherTfm};
use narf_lib::sync::{shared_arc, with_shared_alloc};

use super::{dun_increment, dun_to_iv, BioCryptContext, BlkCryptoKey, CryptoMode, KeyType};
use crate::encrypted::KeysScope;
use crate::{BlockCompletion, BlockDevice, BlockError, BlockOp, BlockRequest};

/// Whether the crypto API has `mode`'s algorithm
/// (`blk_crypto_fallback_start_using_mode`).
pub(super) fn mode_available(mode: CryptoMode) -> bool {
    api::alloc_skcipher(mode.info().cipher_str).is_ok()
}

/// A transform keyed in KEYS. What it holds of the key is KEYS memory, so it
/// is used, wiped and freed there, whoever submits and whoever is the last to
/// let go of the key.
pub(super) struct KeyedTfm(Option<SkcipherTfm>);

impl KeyedTfm {
    fn crypt_units(
        &self,
        ivs: &[u8],
        unit: usize,
        data: &mut [u8],
        dir: Dir,
    ) -> Result<(), BlockError> {
        let tfm = self.0.as_ref().ok_or(BlockError::IOError)?;
        let _keys = KeysScope::enter();
        tfm.crypt_units_sync(ivs, unit, data, dir)
            .map_err(|_| BlockError::IOError)
    }
}

impl Drop for KeyedTfm {
    fn drop(&mut self) {
        let _keys = KeysScope::enter();
        self.0 = None;
    }
}

/// The fallback's transform for `key`, keyed on first use (the fallback's
/// keyslot programming).
fn tfm(key: &BlkCryptoKey) -> Result<Arc<KeyedTfm>, BlockError> {
    if key.config().key_type != KeyType::Raw {
        return Err(BlockError::IOError);
    }
    if let Some(tfm) = key.fallback_tfm.lock().as_ref() {
        return Ok(tfm.clone());
    }
    let mut tfm = api::alloc_skcipher(key.config().mode.info().cipher_str)
        .map_err(|_| BlockError::IOError)?;
    let keyed = key.with_bytes(|bytes| tfm.setkey(bytes));
    let tfm = shared_arc(KeyedTfm(Some(tfm)));
    keyed.map_err(|_| BlockError::IOError)?;
    Ok(key
        .fallback_tfm
        .lock()
        .get_or_insert_with(|| tfm.clone())
        .clone())
}

/// `blk_crypto_fallback_evict_key`: forget the keyed transform.
pub(super) fn evict_key(key: &BlkCryptoKey) {
    key.fallback_tfm.lock().take();
}

/// En/decrypt `data` (whole data units of `crypt`'s key) in place. `data` is
/// pages of a request, which every domain reaches.
pub(super) fn crypt_in_place(
    crypt: &BioCryptContext,
    data: &mut [u8],
    dir: Dir,
) -> Result<(), BlockError> {
    let tfm = tfm(&crypt.key)?;
    let unit = crypt.key.config().data_unit_size as usize;
    let ivsize = crypt.key.config().mode.info().ivsize;
    let units = data.len() / unit;
    // Shared: the transform reads them in KEYS.
    let mut ivs = with_shared_alloc(|| Vec::with_capacity(units * ivsize));
    let mut dun = crypt.dun;
    for _ in 0..units {
        ivs.extend_from_slice(&dun_to_iv(&dun, ivsize)[..ivsize]);
        dun_increment(&mut dun, 1);
    }
    tfm.crypt_units(&ivs, unit, data, dir)
}

fn failed(user_tag: u64) -> BlockCompletion {
    super::failed(user_tag, BlockError::IOError)
}

/// `blk_crypto_fallback_bio_prep`: `bytes` (whole data units, checked by
/// the caller) of `req` through the fallback.
pub(super) async fn submit<D: BlockDevice>(
    dev: &D,
    req: BlockRequest,
    crypt: &BioCryptContext,
    bytes: usize,
) -> BlockCompletion {
    let user_tag = req.user_tag;
    if tfm(&crypt.key).is_err() {
        return failed(user_tag);
    }
    let Some(buffer) = narf_io::resolve_cap(&req.buffer) else {
        return failed(user_tag);
    };
    if buffer.len() < bytes {
        return failed(user_tag);
    }
    match req.op {
        BlockOp::Read => {
            let completion = dev.submit(req).await;
            if completion.result.is_err() {
                return completion;
            }
            // SAFETY: the device completed its DMA into the buffer, which
            // the caller owns for the request's lifetime; `bytes` fits it.
            let data = unsafe { core::slice::from_raw_parts_mut(buffer.as_mut_ptr(), bytes) };
            match crypt_in_place(crypt, data, Dir::Decrypt) {
                Ok(()) => completion,
                Err(_) => failed(user_tag),
            }
        }
        BlockOp::Write { .. } => {
            let Ok(mut bounce) = narf_io::alloc_staging(bytes, buffer.domain()) else {
                return failed(user_tag);
            };
            let out = &mut bounce.as_mut_slice()[..bytes];
            // SAFETY: the caller's buffer holds the request's plaintext
            // and is not written while the request is outstanding.
            out.copy_from_slice(unsafe { core::slice::from_raw_parts(buffer.as_ptr(), bytes) });
            if crypt_in_place(crypt, out, Dir::Encrypt).is_err() {
                return failed(user_tag);
            }
            let cap = narf_io::register_with_cap(bounce);
            let Ok(read_cap) = cap.derive::<narf_capabilities::Read>() else {
                narf_io::unregister(cap);
                return failed(user_tag);
            };
            let completion = dev
                .submit(BlockRequest {
                    op: req.op,
                    lba: req.lba,
                    blocks: req.blocks,
                    buffer: read_cap,
                    qos: req.qos,
                    user_tag,
                })
                .await;
            narf_io::unregister(cap);
            completion
        }
        _ => failed(user_tag),
    }
}
