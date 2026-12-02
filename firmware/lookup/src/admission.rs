//! Which firmware bytes may be handed to a driver.
//!
//! A file under `/lib/firmware` is one of two things:
//!
//! * a packed NARF blob: payload followed by the NRFW signature trailer
//!   (`firmware/specification/spec.md` §6). It is verified exactly as an
//!   initramfs or hot-installed blob is, so a signed blob stays signed
//!   whether it arrives packed, compressed or not;
//! * a raw vendor file, which is what every distro ships. It carries no
//!   signature, so it is an unsigned blob. It is accepted only when the
//!   build accepts unsigned blobs (`firmware-allow-unsigned`), under the
//!   same per-hand-out warning, and refused otherwise.
//!
//! Decompression happens before this decision: the trailer, when there is
//! one, sits at the end of the decompressed bytes.

/// Trailing magic of a packed NARF blob (`narf_firmware::BLOB_TRAILER_MAGIC`).
pub const NRFW_MAGIC: [u8; 4] = *b"NRFW";

/// What a file's bytes are.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Ends in the NRFW trailer: decode and verify it.
    Packed,
    /// No trailer: the whole file is the payload, and it is unsigned.
    Raw,
}

/// A raw file was refused because the build accepts only signed blobs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UnsignedRefused;

/// Classify `bytes` (already decompressed).
pub fn classify(bytes: &[u8]) -> Kind {
    if bytes.ends_with(&NRFW_MAGIC) {
        Kind::Packed
    } else {
        Kind::Raw
    }
}

/// Decide whether `bytes` may proceed. A packed blob always proceeds to
/// trailer verification, which applies the unsigned rule to its own all-zero
/// sentinel. A raw blob proceeds only when `allow_unsigned`.
pub fn admit(bytes: &[u8], allow_unsigned: bool) -> Result<Kind, UnsignedRefused> {
    match classify(bytes) {
        Kind::Packed => Ok(Kind::Packed),
        Kind::Raw if allow_unsigned => Ok(Kind::Raw),
        Kind::Raw => Err(UnsignedRefused),
    }
}
