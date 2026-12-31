// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Inline-crypto boundary for UFS (#5687).
//!
//! GS201's UFS host supports inline encryption (UFSHCI crypto
//! capability, per-transfer CCI selection in the UTRD; the stock DT
//! associates the host with a secure-side FMP unit via `fmp-id` /
//! `smu-id`, whose programming interface is not AP-visible on
//! current evidence). Android uses
//! it for file-based encryption on `userdata`: the keys are wrapped
//! by the secure world / keystore and programmed into crypto
//! configuration slots by the platform, never exposed to a host
//! driver. The boundary this module enforces:
//!
//! - **The UFS driver never holds key material.** It can only carry
//!   an opaque [`CryptoGrant`] — a CCI slot index issued by the
//!   crypto subsystem after it programs a key — and stamp it onto a
//!   transfer descriptor.
//! - **No grant, no crypto bit.** [`sanitize_utrd`] clears the UTRD
//!   crypto bit and CCI unless a grant is presented, so a caller
//!   cannot accidentally (or maliciously) route plaintext through a
//!   stale Android-programmed slot, or ciphertext through none.
//! - **Grants require SysMMU attach.** Inline crypto transforms data
//!   in the DMA path; issuing it while DMA is unisolated
//!   (`SysMmu::BootloaderOpen`) would put plaintext on an
//!   unprotected bus master. Grant issuance refuses until #5680
//!   attaches.
//! - **`userdata` plaintext is unavailable, by design.** Its FBE keys
//!   belong to Android's keystore/secure world; NARF has no path to
//!   them and this module offers none. Enumeration reads of
//!   `userdata` return ciphertext. The designated rootfs is either
//!   plaintext or encrypted under NARF's own stack (LUKS above the
//!   block layer), not UFS inline crypto, until a Daniel decision
//!   says otherwise.

use narf_drivers_storage_core::ufs::Utrd;

use crate::glue::SysMmu;

/// Who owns the keys for a partition's contents.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KeyOwner {
    /// Android keystore/secure world (userdata FBE). Unavailable to
    /// NARF; contents are opaque ciphertext.
    AndroidKeystore,
    /// No inline crypto: plaintext on the device (designated rootfs
    /// default), or encryption handled above the block layer.
    None,
}

/// Key ownership by partition class: `userdata` is Android-keystore
/// territory; everything NARF may read for enumeration is either
/// plaintext Android system data or the designated rootfs.
pub fn key_owner(partition_name: &str) -> KeyOwner {
    if crate::policy::base_name(partition_name) == crate::policy::USERDATA {
        KeyOwner::AndroidKeystore
    } else {
        KeyOwner::None
    }
}

/// An opaque inline-crypto grant: a programmed CCI slot, issued by
/// the crypto subsystem. Carries no key material.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CryptoGrant {
    cci: u8,
}

/// Why a grant was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GrantError {
    /// DMA is not SysMMU-isolated yet (#5680 not attached).
    SysMmuNotAttached,
    /// The host reports no inline-crypto capability, or the slot
    /// index is beyond the reported configuration count.
    NoSuchSlot,
}

impl CryptoGrant {
    /// Issue a grant for CCI slot `cci` of `slots` reported crypto
    /// configurations, once DMA is isolated. The crypto subsystem
    /// programs the key into the slot; this type only proves the
    /// slot may be referenced by transfers.
    pub fn issue(sysmmu: SysMmu, cci: u8, slots: u8) -> Result<Self, GrantError> {
        if !sysmmu.dma_authorized() {
            return Err(GrantError::SysMmuNotAttached);
        }
        if slots == 0 || cci >= slots {
            return Err(GrantError::NoSuchSlot);
        }
        Ok(Self { cci })
    }

    /// The CCI slot this grant references.
    pub const fn cci(self) -> u8 {
        self.cci
    }
}

/// Stamp `grant` onto a transfer descriptor, or strip any crypto
/// marking when no grant is presented. Every UTRD the datapath
/// builds passes through here, so the crypto bit is never set
/// without a grant and never left set from a reused descriptor.
pub fn sanitize_utrd(mut utrd: Utrd, grant: Option<CryptoGrant>) -> Utrd {
    match grant {
        Some(g) => {
            utrd.crypto = true;
            utrd.cci = g.cci();
        }
        None => {
            utrd.crypto = false;
            utrd.cci = 0;
        }
    }
    utrd
}
