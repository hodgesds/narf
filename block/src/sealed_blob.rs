// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Sealed blob framing (issue #1005).
//!
//! A slot persists a sealed blob wrapping the volume key.
//! Before open() hands bytes to a token or TPM, the framing
//! must validate: magic, version, factor kind and length
//! bounds. Fail closed on anything else — a corrupt header is
//! not a reason to try harder.

pub const SEALED_BLOB_MAGIC: [u8; 4] = *b"NKSB";
pub const SEALED_BLOB_VERSION: u16 = 1;
pub const SEALED_BLOB_HEADER_LEN: usize = 16;
pub const SEALED_BLOB_MIN_LEN: usize = 32;
pub const SEALED_BLOB_MAX_LEN: usize = 8192;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SealedBlobHeader {
    pub version: u16,
    /// Factor kind byte (1=token, 2=TPM, 3=passphrase).
    pub factor_kind: u8,
    /// Total blob length including this header.
    pub total_len: u32,
    /// PCR policy digest length carried in the blob.
    pub pcr_digest_len: u16,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BlobError {
    TooShort,
    BadMagic,
    UnsupportedVersion,
    UnknownFactor,
    LengthOutOfBounds,
    Truncated,
}

impl SealedBlobHeader {
    pub fn encode(&self) -> [u8; SEALED_BLOB_HEADER_LEN] {
        let mut buf = [0u8; SEALED_BLOB_HEADER_LEN];
        buf[0..4].copy_from_slice(&SEALED_BLOB_MAGIC);
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6] = self.factor_kind;
        buf[8..12].copy_from_slice(&self.total_len.to_le_bytes());
        buf[12..14].copy_from_slice(&self.pcr_digest_len.to_le_bytes());
        buf
    }

    /// Parse and validate framing against the actual buffer:
    /// the declared total length must match the buffer exactly
    /// (no trailing garbage, no truncation).
    pub fn parse(buf: &[u8]) -> Result<Self, BlobError> {
        if buf.len() < SEALED_BLOB_HEADER_LEN {
            return Err(BlobError::TooShort);
        }
        if buf[0..4] != SEALED_BLOB_MAGIC {
            return Err(BlobError::BadMagic);
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != SEALED_BLOB_VERSION {
            return Err(BlobError::UnsupportedVersion);
        }
        let factor_kind = buf[6];
        if !(1..=3).contains(&factor_kind) {
            return Err(BlobError::UnknownFactor);
        }
        let total_len = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        if !(SEALED_BLOB_MIN_LEN..=SEALED_BLOB_MAX_LEN).contains(&(total_len as usize)) {
            return Err(BlobError::LengthOutOfBounds);
        }
        if total_len as usize != buf.len() {
            return Err(BlobError::Truncated);
        }
        Ok(Self {
            version,
            factor_kind,
            total_len,
            pcr_digest_len: u16::from_le_bytes([buf[12], buf[13]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob() -> [u8; 64] {
        let header = SealedBlobHeader {
            version: SEALED_BLOB_VERSION,
            factor_kind: 2,
            total_len: 64,
            pcr_digest_len: 32,
        };
        let mut buf = [0u8; 64];
        buf[..SEALED_BLOB_HEADER_LEN].copy_from_slice(&header.encode());
        buf
    }

    #[test]
    fn valid_blob_parses() {
        let parsed = SealedBlobHeader::parse(&blob()).expect("valid");
        assert_eq!(parsed.factor_kind, 2);
        assert_eq!(parsed.pcr_digest_len, 32);
    }

    #[test]
    fn corrupt_framing_fails_closed() {
        let mut buf = blob();
        buf[0] = b'X';
        assert_eq!(SealedBlobHeader::parse(&buf), Err(BlobError::BadMagic));
        assert_eq!(
            SealedBlobHeader::parse(&blob()[..40]),
            Err(BlobError::Truncated)
        );
        assert_eq!(
            SealedBlobHeader::parse(&blob()[..8]),
            Err(BlobError::TooShort)
        );
        let mut buf = blob();
        buf[6] = 9;
        assert_eq!(SealedBlobHeader::parse(&buf), Err(BlobError::UnknownFactor));
    }
}
