//! The order in which a firmware name is looked for on the root filesystem.
//!
//! Linux reference: `drivers/base/firmware_loader/main.c`.
//! `_request_firmware` runs `fw_get_filesystem_firmware` once per suffix:
//! `""`, then `".zst"` (CONFIG_FW_LOADER_COMPRESS_ZSTD), then `".xz"`
//! (CONFIG_FW_LOADER_COMPRESS_XZ), each only `if (ret == -ENOENT)`. One pass
//! tries every directory of `fw_path[]` in order. A candidate that cannot be
//! read, or does not decompress, sets `rc` and the pass moves on (`continue`)
//! to the next directory. The first one that loads ends the request, and a
//! pass that loads nothing returns the `rc` of its LAST candidate. So a
//! corrupt `updates/x.zst` does not hide a good `/lib/firmware/x.zst`, and a
//! corrupt last candidate stops the suffix chain.
//!
//! NARF searches the two `fw_path[]` entries that do not depend on the
//! kernel release, relative to the root of the mounted root filesystem:
//! [`SEARCH_DIRS`]. `firmware_class.path=` and the `UTS_RELEASE` directories
//! are not searched.
//!
//! The signature check is part of "loads" here. A candidate the verifier
//! refuses is treated like one that failed to read: it sets `rc` and the
//! pass continues. Linux does the same when a security hook refuses the read
//! (`security_kernel_post_read_file`).
//!
//! There is no xz decoder in the kernel. The `.xz` pass looks only for
//! existence, so that a firmware tree compressed with xz produces
//! [`Miss::XzUnsupported`] instead of a silent ENOENT.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::zstd::{self, ZstdError};

/// Searched in this order (Linux `fw_path[2]`, then `fw_path[4]`).
pub const SEARCH_DIRS: [&str; 2] = ["lib/firmware/updates", "lib/firmware"];

/// Linux `PATH_MAX`. A longer candidate ends the request with
/// `-ENAMETOOLONG`.
pub const PATH_MAX: usize = 4096;

/// How a candidate file is encoded.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// `<name>`: read as is.
    Plain,
    /// `<name>.zst`: one zstd frame.
    Zstd,
    /// `<name>.xz`: recognised but not decoded.
    Xz,
}

impl Encoding {
    /// The suffix appended to the firmware name.
    pub const fn suffix(self) -> &'static str {
        match self {
            Encoding::Plain => "",
            Encoding::Zstd => ".zst",
            Encoding::Xz => ".xz",
        }
    }
}

/// The suffix passes, in order.
pub const PASSES: [Encoding; 3] = [Encoding::Plain, Encoding::Zstd, Encoding::Xz];

/// Why a candidate file could not be read.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FileError {
    /// Nothing at the path (`-ENOENT`). The only result that lets the next
    /// suffix pass run.
    NotFound,
    /// The path resolves to something other than a regular file.
    NotRegular,
    /// The file is larger than the limit (`-EFBIG`).
    TooLarge,
    /// The read failed.
    Io,
    /// The read buffer could not be allocated.
    OutOfMemory,
    /// The candidate path exceeds [`PATH_MAX`].
    NameTooLong,
}

/// The root filesystem, as the search sees it.
pub trait Source {
    /// Read the whole regular file at `path` (relative to the root, final
    /// symlinks followed), refusing a file larger than `limit` bytes before
    /// reading it.
    fn read(&mut self, path: &str, limit: usize) -> Result<Vec<u8>, FileError>;

    /// Whether anything exists at `path`. Used only by the `.xz` pass.
    fn exists(&mut self, path: &str) -> bool;
}

/// Why the search loaded nothing. `E` is the verifier's refusal.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Miss<E> {
    /// A candidate could not be read.
    File(FileError),
    /// A `.zst` candidate did not decompress.
    Zstd(ZstdError),
    /// Only an `.xz` candidate exists, and the kernel has no xz decoder.
    XzUnsupported,
    /// The verifier refused the bytes.
    Refused(E),
}

impl<E> Miss<E> {
    /// `-ENOENT`: nothing by that name under any suffix.
    pub fn is_not_found(&self) -> bool {
        matches!(self, Miss::File(FileError::NotFound))
    }
}

/// The candidate that loaded, and what the verifier made of it.
#[derive(Debug)]
pub struct Found<T> {
    /// The directory it was found in, one of [`SEARCH_DIRS`].
    pub dir: &'static str,
    /// How it was encoded.
    pub encoding: Encoding,
    /// The verifier's result.
    pub value: T,
}

/// Every candidate path for `name`, in search order.
pub fn candidates(name: &str) -> impl Iterator<Item = (Encoding, &'static str, String)> + '_ {
    PASSES.into_iter().flat_map(move |encoding| {
        SEARCH_DIRS
            .into_iter()
            .map(move |dir| (encoding, dir, format!("{dir}/{name}{}", encoding.suffix())))
    })
}

/// Look for `name`. Every file read and every decompressed image is bounded
/// by `limit` bytes. `admit` receives the decoded bytes of each candidate
/// that reads and decompresses, and decides whether it loads.
///
/// `name` must already be a valid firmware name (not empty, not absolute,
/// no `..` component); `narf_firmware::request` checks that first.
pub fn search<S, T, E, F>(
    source: &mut S,
    name: &str,
    limit: usize,
    mut admit: F,
) -> Result<Found<T>, Miss<E>>
where
    S: Source + ?Sized,
    F: FnMut(Vec<u8>) -> Result<T, E>,
{
    for encoding in PASSES {
        let mut rc = Miss::File(FileError::NotFound);
        for dir in SEARCH_DIRS {
            let path = format!("{dir}/{name}{}", encoding.suffix());
            if path.len() >= PATH_MAX {
                return Err(Miss::File(FileError::NameTooLong));
            }
            if encoding == Encoding::Xz {
                if source.exists(&path) {
                    rc = Miss::XzUnsupported;
                }
                continue;
            }
            let bytes = match source.read(&path, limit) {
                Ok(bytes) => bytes,
                Err(error) => {
                    rc = Miss::File(error);
                    continue;
                }
            };
            let bytes = match encoding {
                Encoding::Zstd => match zstd::decompress(&bytes, limit) {
                    Ok(decoded) => decoded,
                    Err(error) => {
                        rc = Miss::Zstd(error);
                        continue;
                    }
                },
                _ => bytes,
            };
            match admit(bytes) {
                Ok(value) => {
                    return Ok(Found {
                        dir,
                        encoding,
                        value,
                    })
                }
                Err(error) => rc = Miss::Refused(error),
            }
        }
        if !rc.is_not_found() {
            return Err(rc);
        }
    }
    Err(Miss::File(FileError::NotFound))
}
