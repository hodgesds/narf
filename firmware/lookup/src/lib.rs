//! The part of NARF's firmware loader that reads a distro's `/lib/firmware`,
//! kept free of the kernel so it can be tested on the host.
//!
//! `narf-firmware` drives it from `request()`: the kernel supplies a
//! [`search::Source`] over the mounted root and a signature verifier, and
//! this crate supplies everything else:
//!
//! * [`search`]: the candidate order of Linux `_request_firmware` →
//!   `fw_get_filesystem_firmware`. Paths come before suffixes, a suffix pass
//!   runs only when the previous one ended in ENOENT, and a pass's result is
//!   that of its last candidate path.
//! * [`zstd`]: one-shot decompression for `.zst` files, with the limits of
//!   Linux `fw_decompress_zstd`. The header must declare the content size, the
//!   output is allocated once at that size, and anything that disagrees with
//!   the header is refused.
//! * [`admission`]: what may be handed out. A packed NARF blob (NRFW trailer)
//!   goes through the normal signature check. A raw vendor file is an
//!   unsigned blob and is refused unless the build allows unsigned firmware.
//!
//! Nothing here trusts its input: malformed bytes produce an error value,
//! never a panic, and every allocation is fallible and bounded by the
//! caller's limit.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod admission;
pub mod fixture;
pub mod search;
mod xxh64;
pub mod zstd;

pub use xxh64::xxh64;

/// Largest firmware image the loader will read or decompress, in bytes.
///
/// Linux caps a firmware read at `INT_MAX`. NARF uses libzstd's default
/// decoder window limit (`ZSTD_WINDOWLOG_LIMIT_DEFAULT` = 27, 128 MiB) for
/// both the file read and the decompressed image. That is about twice the
/// largest file linux-firmware ships, and it bounds what one hostile
/// `.zst` can make the kernel allocate.
pub const MAX_FIRMWARE_BYTES: usize = 128 << 20;

#[cfg(test)]
mod tests;
