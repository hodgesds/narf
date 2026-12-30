//! `request()`: Linux `request_firmware` over the mounted root filesystem.
//!
//! `open()` only consults the registry, so it never sleeps and is safe
//! under any lock. `request()` first looks the name up in the root
//! filesystem's `/lib/firmware`, as Linux's `fw_get_filesystem_firmware`
//! does, and then opens it from the registry. The lookup is lazy: one
//! name, at the moment a driver asks for it. Nothing walks the distro's
//! firmware tree.
//!
//! * Candidates and their order come from
//!   [`narf_firmware_lookup::search`]: `<name>`, then `<name>.zst`, under
//!   `lib/firmware/updates` then `lib/firmware`, relative to the root
//!   mount. Paths resolve through the VFS, so `/lib -> usr/lib` (a
//!   usr-merged distro such as CachyOS or Arch) and per-file symlinks
//!   (`psp_13_0_4_toc.bin.zst -> psp_13_0_11_toc.bin.zst`) are followed.
//! * `.zst` files are decompressed by [`narf_firmware_lookup::zstd`],
//!   bounded by [`narf_firmware_lookup::MAX_FIRMWARE_BYTES`].
//! * A packed NRFW blob is verified exactly as an initramfs blob is. A raw
//!   vendor file is an unsigned blob: admitted only when the build accepts
//!   unsigned blobs, and refused otherwise.
//! * What loads lands in the `Rootfs` tier, so priority stays
//!   HotInstall → Rootfs → Initramfs → InTree. A name already held by
//!   HotInstall or Rootfs is not looked up again. A refused or unreadable
//!   file does not shadow a lower tier: the request then falls back to the
//!   initramfs or in-tree copy, as a rejected file in the eager rootfs scan
//!   does.
//!
//! Disk reads use `narf_scheduler::block_on`, so `request()` must be called
//! from a context that may sleep, without an `IrqSafeSpinLock` held. From
//! inside an executor poll or an IRQ handler it skips the filesystem and
//! behaves as `open()`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use narf_lib::tcb_arena::TcbArc;

use narf_capabilities::{Cap, Read};
use narf_filesystem::{DirOps, FileType, FsError};
use narf_firmware_lookup::admission::{self, Kind};
use narf_firmware_lookup::search::{self, FileError, Miss, Source};
use narf_firmware_lookup::MAX_FIRMWARE_BYTES;

use crate::{registry, signature, BlobSource, FirmwareBlob, FirmwareError, FirmwareRegistry};

/// Which blobs a root-filesystem lookup may admit. A policy can only be
/// stricter than the build: no value admits an unsigned blob in a build
/// without `firmware-allow-unsigned`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Policy {
    /// The build's rule: unsigned blobs (raw vendor files, or NRFW blobs
    /// with the all-zero sentinel) only under `firmware-allow-unsigned`.
    Build,
    /// Signed blobs only, whatever the build allows.
    SignedOnly,
}

impl Policy {
    pub(crate) fn allow_unsigned(self) -> bool {
        matches!(self, Policy::Build) && signature::ALLOW_UNSIGNED
    }
}

/// Look `name` up in the root filesystem's `/lib/firmware` (when the
/// caller may sleep), then open it from the registry.
///
/// Linux: `request_firmware()` → `_request_firmware()` →
/// `fw_get_filesystem_firmware()` for the suffixes `""` and `".zst"`.
/// Errors are those of [`crate::open`]: a name found nowhere is
/// `NotFound`, whatever went wrong on the filesystem (the reason is
/// logged).
pub fn request(
    name: &str,
    auth: &Cap<FirmwareRegistry, Read>,
) -> Result<Cap<FirmwareBlob, Read>, FirmwareError> {
    if auth.check_live().is_err() {
        return Err(FirmwareError::AuthorityRevoked);
    }
    crate::validate_name(name)?;
    if may_sleep() {
        if let Some(root) = narf_filesystem::registry().with_mount("/", |m| m.root()) {
            let _ = load(root, name, Policy::Build);
        }
    }
    registry::open_blob(name)
}

/// [`request`] against an explicit root directory and policy. Test
/// support: kernel tests point it at an in-memory root.
#[doc(hidden)]
pub fn __request_from(
    root: TcbArc<dyn DirOps>,
    name: &str,
    auth: &Cap<FirmwareRegistry, Read>,
    policy: Policy,
) -> Result<Cap<FirmwareBlob, Read>, FirmwareError> {
    if auth.check_live().is_err() {
        return Err(FirmwareError::AuthorityRevoked);
    }
    crate::validate_name(name)?;
    if !may_sleep() {
        return Err(FirmwareError::NotFound);
    }
    let _ = load(root, name, policy);
    registry::open_blob(name)
}

/// The disk is read through `block_on`, which must not run inside an
/// executor poll or an interrupt handler.
fn may_sleep() -> bool {
    narf_scheduler::current_task_id() == narf_scheduler::TaskId::NONE
        && !narf_lib::context::in_irq()
        && !narf_lib::context::in_trap_handler()
}

/// Load `name` from `root` into the Rootfs tier, unless a tier at or above
/// Rootfs already holds it. The error says why nothing loaded;
/// `is_not_found()` when no candidate exists. Every other miss is logged.
pub(crate) fn load(
    root: TcbArc<dyn DirOps>,
    name: &str,
    policy: Policy,
) -> Result<(), Miss<FirmwareError>> {
    if matches!(
        registry::source_for(name),
        Some(BlobSource::HotInstall | BlobSource::Rootfs)
    ) {
        return Ok(());
    }
    let allow_unsigned = policy.allow_unsigned();
    // The driver that asks is in its own domain, and the read leaves inodes
    // and page cache behind that every task uses.
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    let mut source = RootSource { root };
    let found = search::search(&mut source, name, MAX_FIRMWARE_BYTES, |bytes: Vec<u8>| {
        let kind = admission::admit(&bytes, allow_unsigned)
            .map_err(|_| FirmwareError::UnsignedRejected)?;
        let len = bytes.len();
        match kind {
            Kind::Packed => registry::install_blob_with(
                String::from(name),
                &bytes,
                BlobSource::Rootfs,
                allow_unsigned,
            )?,
            Kind::Raw => {
                registry::install_raw_unsigned(String::from(name), &bytes, BlobSource::Rootfs)?
            }
        }
        Ok::<_, FirmwareError>((kind, len))
    });
    match found {
        Ok(found) => {
            let (kind, len) = found.value;
            let _ = writeln!(
                narf_console::Writer,
                "  firmware: loaded '{name}' from /{}/{name}{} ({len} bytes, {})",
                found.dir,
                found.encoding.suffix(),
                match kind {
                    Kind::Packed => "NRFW blob",
                    Kind::Raw => "raw, unsigned",
                }
            );
            Ok(())
        }
        Err(miss) => {
            if !miss.is_not_found() {
                registry::note_rejection(name);
                let _ = writeln!(
                    narf_console::Writer,
                    "  firmware: /lib/firmware has no usable '{name}': {miss:?}"
                );
            }
            Err(miss)
        }
    }
}

/// The mounted root, read through the VFS.
struct RootSource {
    root: TcbArc<dyn DirOps>,
}

fn file_error(error: FsError) -> FileError {
    match error {
        FsError::NotFound => FileError::NotFound,
        FsError::OutOfMemory => FileError::OutOfMemory,
        _ => FileError::Io,
    }
}

impl Source for RootSource {
    fn read(&mut self, path: &str, limit: usize) -> Result<Vec<u8>, FileError> {
        let file =
            narf_scheduler::block_on(narf_filesystem::resolve_async(self.root.clone(), path))
                .map_err(file_error)?;
        let stat = file.stat();
        if stat.mode.file_type != FileType::File {
            return Err(FileError::NotRegular);
        }
        let size = usize::try_from(stat.size).map_err(|_| FileError::TooLarge)?;
        if size > limit {
            return Err(FileError::TooLarge);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(size)
            .map_err(|_| FileError::OutOfMemory)?;
        bytes.resize(size, 0);
        narf_scheduler::block_on(crate::read_exact_at(file.as_ref(), 0, &mut bytes))
            .map_err(|_| FileError::Io)?;
        Ok(bytes)
    }

    fn exists(&mut self, path: &str) -> bool {
        narf_scheduler::block_on(narf_filesystem::resolve_async(self.root.clone(), path)).is_ok()
    }
}
