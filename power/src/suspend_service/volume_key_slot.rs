// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Volume-key slot service (#1005): the suspend slot service's
//! custody anchors as the block layer's
//! [`narf_block::encrypted::VolumeKeySlotService`], so a volume
//! key is wrapped by the same machinery that wraps suspend keys
//! instead of the retired hardcoded placeholder.
//!
//! Framing: the on-disk slot record carries a policy digest and
//! a sealed blob. The 64-byte volume key wraps as two 32-byte
//! custody secrets under one factor; the digest is SHA-256 of
//! both halves' anchor params (verified before unwrap, so
//! tampered params fail closed without touching the factor).
//! Volume keys are not epoch-bound — a disk must open after any
//! number of suspend epochs — so the wrap context epoch is
//! always 0 and the anchor params record exactly that.

use alloc::vec::Vec;
use narf_block::encrypted::{
    SlotFactor, SlotHeader, SlotServiceError, VkBytes, VolumeKeySlotService, WrappedVolumeKey,
};
use narf_crypto::sha256::Sha256;

use super::anchor::{AnchorError, KeyCustodyAnchor, UnwrapCtx, WrapCtx, WrappedSlot};
use super::custody::Secret32;
use super::tpm_anchor::TpmAnchor;

/// A custody anchor exposed as a volume-key slot service.
pub struct AnchorVolumeKeySlot<A: KeyCustodyAnchor> {
    anchor: A,
    factor: SlotFactor,
}

impl<A: KeyCustodyAnchor> core::fmt::Debug for AnchorVolumeKeySlot<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AnchorVolumeKeySlot")
            .field("factor", &self.factor)
            .finish_non_exhaustive()
    }
}

impl<A: KeyCustodyAnchor> AnchorVolumeKeySlot<A> {
    pub fn new(anchor: A, factor: SlotFactor) -> Self {
        Self { anchor, factor }
    }
}

impl AnchorVolumeKeySlot<TpmAnchor> {
    /// The production TPM slot service, or `None` on a TPM-less
    /// machine (the factor is simply absent there).
    pub fn production_tpm() -> Option<Self> {
        TpmAnchor::production().map(|anchor| Self::new(anchor, SlotFactor::TpmPcrPolicy))
    }
}

fn map_error(error: AnchorError) -> SlotServiceError {
    match error {
        AnchorError::Unavailable => SlotServiceError::Unavailable,
        AnchorError::Refused => SlotServiceError::Refused,
        AnchorError::Failed => SlotServiceError::Failed,
    }
}

fn params_digest(params: &[u8]) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(params);
    hash.finalize().to_vec()
}

impl<A: KeyCustodyAnchor> AnchorVolumeKeySlot<A> {
    fn wrap_half(&self, half: &[u8]) -> Result<WrappedSlot, SlotServiceError> {
        let raw: [u8; 32] = half.try_into().map_err(|_| SlotServiceError::Failed)?;
        self.anchor
            .wrap(&WrapCtx { sms_epoch: 0 }, &Secret32::mint(raw))
            .map_err(map_error)
    }

    fn unwrap_half(
        &self,
        epoch: u64,
        params: &[u8],
        blob: &[u8],
    ) -> Result<Secret32, SlotServiceError> {
        self.anchor
            .unwrap(
                &UnwrapCtx { sms_epoch: epoch },
                &WrappedSlot {
                    params: params.to_vec(),
                    blob: blob.to_vec(),
                },
            )
            .map_err(map_error)
    }
}

/// One framed half: `epoch u64 LE || params_len u16 BE ||
/// params || blob_len u32 BE || blob`.
fn frame_half(out: &mut Vec<u8>, wrapped: &WrappedSlot) -> Result<(), SlotServiceError> {
    if wrapped.params.len() > u16::MAX as usize || wrapped.blob.len() > u32::MAX as usize {
        return Err(SlotServiceError::Failed);
    }
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&(wrapped.params.len() as u16).to_be_bytes());
    out.extend_from_slice(&wrapped.params);
    out.extend_from_slice(&(wrapped.blob.len() as u32).to_be_bytes());
    out.extend_from_slice(&wrapped.blob);
    Ok(())
}

/// One unframed half: `(epoch, params, blob, bytes consumed)`.
type UnframedHalf<'a> = (u64, &'a [u8], &'a [u8], usize);

fn unframe_half(bytes: &[u8]) -> Result<UnframedHalf<'_>, SlotServiceError> {
    if bytes.len() < 10 {
        return Err(SlotServiceError::Failed);
    }
    let epoch = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    let params_len = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
    let params = bytes
        .get(10..10 + params_len)
        .ok_or(SlotServiceError::Failed)?;
    let blob_len_off = 10 + params_len;
    let blob_len = u32::from_be_bytes(
        bytes
            .get(blob_len_off..blob_len_off + 4)
            .ok_or(SlotServiceError::Failed)?
            .try_into()
            .unwrap(),
    ) as usize;
    let blob = bytes
        .get(blob_len_off + 4..blob_len_off + 4 + blob_len)
        .ok_or(SlotServiceError::Failed)?;
    Ok((epoch, params, blob, blob_len_off + 4 + blob_len))
}

impl<A: KeyCustodyAnchor> VolumeKeySlotService for AnchorVolumeKeySlot<A> {
    fn factor(&self) -> SlotFactor {
        self.factor
    }

    fn wrap_volume_key(&self, volume_key: &VkBytes) -> Result<WrappedVolumeKey, SlotServiceError> {
        // The custody secret is 32 bytes; the volume key is 64
        // (AES-256-XTS), wrapped as two halves under one factor.
        let halves = volume_key.with_bytes(|bytes| {
            if bytes.len() != 64 {
                return Err(SlotServiceError::Failed);
            }
            Ok::<_, SlotServiceError>((
                self.wrap_half(&bytes[..32])?,
                self.wrap_half(&bytes[32..])?,
            ))
        })?;
        let mut sealed_blob = Vec::new();
        frame_half(&mut sealed_blob, &halves.0)?;
        frame_half(&mut sealed_blob, &halves.1)?;
        let mut digest_input = halves.0.params.clone();
        digest_input.extend_from_slice(&halves.1.params);
        Ok(WrappedVolumeKey {
            factor: self.factor,
            policy_digest: params_digest(&digest_input),
            sealed_blob,
        })
    }

    fn unwrap_volume_key(
        &self,
        header: &SlotHeader,
        policy_digest: &[u8],
        sealed_blob: &[u8],
    ) -> Result<VkBytes, SlotServiceError> {
        if header.factor != self.factor {
            return Err(SlotServiceError::Failed);
        }
        let (epoch0, params0, blob0, used) = unframe_half(sealed_blob)?;
        let (epoch1, params1, blob1, used1) = unframe_half(&sealed_blob[used..])?;
        if used + used1 != sealed_blob.len() {
            return Err(SlotServiceError::Failed);
        }
        let mut digest_input = params0.to_vec();
        digest_input.extend_from_slice(params1);
        if params_digest(&digest_input) != policy_digest {
            return Err(SlotServiceError::Refused);
        }
        let first = self.unwrap_half(epoch0, params0, blob0)?;
        let second = self.unwrap_half(epoch1, params1, blob1)?;
        let mut raw = [0u8; 64];
        first.with_bytes(|bytes| raw[..32].copy_from_slice(bytes));
        second.with_bytes(|bytes| raw[32..].copy_from_slice(bytes));
        VkBytes::from_slice(&raw).map_err(|_| SlotServiceError::Failed)
    }
}
