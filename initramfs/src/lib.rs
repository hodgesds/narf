// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-initramfs — initramfs staging static + boot-path handoff.
//!
//! Spec: `initramfs/specification/spec.md`.
//!
//! Owns the process-global staging static (`install` / `staged`),
//! the `Stage::Early` `initramfs-stage` initcall, and the
//! `mount_at_boot` helper that mounts the staged initramfs at
//! `/boot` through the standard VFS surface.
//!
//! The CPIO newc parser + `Initramfs` value still live in
//! `narf-filesystem` (for the orphan-rule reasons documented in
//! the spec §6 migration plan). This crate re-exports them so
//! consumers can import everything from one place:
//!
//! ```ignore
//! use narf_initramfs::{Initramfs, CpioError, install, staged};
//! ```

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use zeroize::Zeroizing;

mod credentials;
mod tests;

// Re-exports of the CPIO parser surface that lives in
// `narf-filesystem`. New code should import from
// `narf_initramfs::*` so the eventual move (spec §6 step 3) is
// invisible to call sites.
pub use narf_filesystem::{CpioError, Initramfs};

// ── Process-global staging static ──────────────────────────────────
//
// The boot path stages the parsed `Initramfs` here exactly once;
// later consumers (firmware, init binary loader, etc.) borrow
// `&'static Initramfs` from `staged()` thereafter. There is no
// unstaging — initramfs is a boot artifact that lives until
// kernel shutdown.

static STAGED: IrqSafeSpinLock<Option<&'static Initramfs>> = IrqSafeSpinLock::new(None);

/// Stage a parsed initramfs for later consumers. Idempotent —
/// first install wins.
pub fn install(fs: &'static Initramfs) {
    let mut g = STAGED.lock();
    if g.is_none() {
        *g = Some(fs);
    }
}

/// Replace an already-installed archive.
///
/// [`install`] is first-wins, which is right for the normal boot handoff
/// but wrong for the direct-map re-stage: the first staging necessarily
/// runs before `init_mmu`, so it mints the archive slice from identity
/// addresses. Those stop resolving once user address spaces drop the low
/// identity map, and the slice is `&'static` -- read on every later
/// `exec`. The boot path re-parses against the direct map and calls this
/// to swap the instance. The superseded one is leaked, as it already was.
pub fn install_replacing(fs: &'static Initramfs) {
    *STAGED.lock() = Some(fs);
}

/// Borrow the staged initramfs. `None` until `install` runs.
pub fn staged() -> Option<&'static Initramfs> {
    *STAGED.lock()
}

/// `true` once an initramfs has been staged.
pub fn is_staged() -> bool {
    STAGED.lock().is_some()
}

const MAX_LUKS_KEYFILE_BYTES: usize = 64 * 1024;

fn canonical_archive_name(name: &str) -> &str {
    let name = name.strip_prefix("./").unwrap_or(name);
    name.strip_prefix('/').unwrap_or(name)
}

fn luks_keyfile_provider(
    volume: &narf_block::encrypted::LuksVolumeInfo,
) -> Result<Zeroizing<alloc::vec::Vec<u8>>, narf_block::encrypted::LuksCredentialError> {
    let args = narf_boot::args();
    if let Some(selected) = args.value("rd.luks.uuid") {
        let selected = selected.strip_prefix("luks-").unwrap_or(selected);
        if !selected.eq_ignore_ascii_case(&volume.uuid) {
            return Err(narf_block::encrypted::LuksCredentialError::Declined);
        }
    }
    let path = args
        .value("rd.luks.key")
        .ok_or(narf_block::encrypted::LuksCredentialError::Unavailable)?;
    let target = path.strip_prefix('/').unwrap_or(path);
    let (_, bytes) = staged()
        .and_then(|archive| {
            archive
                .iter_files()
                .find(|(name, _)| canonical_archive_name(name) == target)
        })
        .ok_or(narf_block::encrypted::LuksCredentialError::Unavailable)?;
    if bytes.len() > MAX_LUKS_KEYFILE_BYTES {
        return Err(narf_block::encrypted::LuksCredentialError::TooLarge);
    }
    Ok(Zeroizing::new(bytes.to_vec()))
}

#[doc(hidden)]
pub fn __reset_staged() {
    *STAGED.lock() = None;
}

/// Stage the parsed initramfs from a bootloader-supplied phys
/// region, then call `install` so subsequent consumers see it.
///
/// The boot path calls this once, immediately after constructing
/// `BootInfo`, with `boot_info.initramfs` if present. The phys
/// range is identity-mapped at this point in boot. The parsed
/// `Initramfs` is allocated on the heap and leaked via
/// `Box::leak` so it lives for the kernel's lifetime, matching
/// the spec's "stage once, borrow forever" principle.
///
/// # Safety
/// `phys` + `len` must point at a readable CPIO newc archive of exactly
/// `len` bytes, addressed by a pointer that stays valid for the life of
/// the kernel IN EVERY ADDRESS SPACE — the archive slice is `&'static`
/// and is read on every `exec`, long after boot, with a user CR3 live.
/// Callers pass the kernel direct-map address, not a raw physical one.
pub unsafe fn stage_from_phys(
    name: &'static str,
    phys: u64,
    len: u64,
    replacing: bool,
) -> Result<(), CpioError> {
    if len == 0 {
        return Ok(());
    }
    // SAFETY: caller-asserted readability + kernel-wide mapping.
    let archive: &'static [u8] =
        // SAFETY: Valid memory or trusted environment
        unsafe { core::slice::from_raw_parts(narf_lib::directmap::pv_ptr::<u8>(phys).cast_const(), len as usize) };
    let fs = Initramfs::from_cpio(name, archive)?;
    let leaked: &'static Initramfs = alloc::boxed::Box::leak(alloc::boxed::Box::new(fs));
    if replacing {
        install_replacing(leaked);
    } else {
        install(leaked);
    }
    Ok(())
}

/// Mount the staged initramfs at `/boot` through the standard
/// VFS surface. Idempotent — the FS registry rejects duplicate
/// mount points, so a second call is a structural no-op. Returns
/// `Ok(())` on successful mount, `Err(())` when no initramfs has
/// been staged or the mount call rejected the request.
pub fn mount_at_boot(
    auth: &narf_capabilities::Cap<narf_filesystem::MountPoint, narf_capabilities::Grant>,
) -> Result<(), ()> {
    mount_at_path(auth, "/boot")
}

/// Mount the staged initramfs at an arbitrary VFS path. Used by
/// the boot-path's `root-mount-auto` to mount the initramfs at "/"
/// when no on-disk FAT volume turned up — the boot-init `init` /
/// `shell` loader then resolves `/init` and `/shell` against the
/// CPIO entries.
pub fn mount_at_path(
    auth: &narf_capabilities::Cap<narf_filesystem::MountPoint, narf_capabilities::Grant>,
    path: &str,
) -> Result<(), ()> {
    let fs = staged().ok_or(())?;
    let proxy = MountProxy { fs };
    narf_filesystem::registry()
        .mount(auth, path, proxy)
        .map(|_handle| ())
        .map_err(|_| ())
}

/// Newtype around `&'static Initramfs` that re-implements
/// `FsInstance` by delegating to the underlying value. Used so
/// `mount_at_boot` can hand the registry an owned value while
/// preserving the canonical `'static` reference held by `STAGED`.
#[derive(Debug)]
struct MountProxy {
    fs: &'static Initramfs,
}

impl narf_filesystem::FsInstance for MountProxy {
    fn root(&self) -> TcbArc<dyn narf_filesystem::DirOps> {
        self.fs.root()
    }
    fn name(&self) -> &str {
        self.fs.name()
    }
    fn fs_type(&self) -> &str {
        self.fs.fs_type()
    }
    fn inode_identity(&self) -> usize {
        self.fs.inode_identity()
    }
    fn superblock_identity(&self) -> (usize, u64) {
        self.fs.superblock_identity()
    }
}

/// Stage::Early `initramfs-stage` initcall reports whether
/// `staged()` is populated by the boot-path handoff. Stage::Late
/// `initramfs-mount-at-boot` mounts the staged FS at `/boot` so
/// in-kernel + userspace consumers can resolve paths through the
/// VFS rather than reaching `staged()` directly.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Early, "initramfs-stage", || {
        if is_staged() {
            InitResult::Ok
        } else {
            InitResult::NotPresent
        }
    });
    // Opt-in non-interactive encrypted-root policy. The key file is an exact
    // byte string in the measured initramfs; no newline trimming or text
    // decoding occurs. `rd.luks.uuid=` optionally pins the intended container.
    narf_init::register(Stage::Early, "luks-credential-provider", || {
        let args = narf_boot::args();
        if args.value("rd.luks.prompt").is_some() || args.value("rd.luks.key").is_some() {
            for key in [
                "rd.luks.prompt",
                "rd.luks.key",
                "rd.luks.uuid",
                "rd.luks.timeout",
                "rd.luks.tries",
            ] {
                assert!(
                    args.values(key).count() <= 1,
                    "repeated LUKS boot policy option"
                );
            }
            assert!(
                narf_filesystem::root_selector::RootSelector::from_cmdline(narf_boot::cmdline())
                    .is_some(),
                "LUKS boot policy requires an explicit valid root= selector"
            );
        }
        if let Some(prompt) = args.value("rd.luks.prompt") {
            let Some(source) = credentials::Source::from_arg(prompt) else {
                panic!("rd.luks.prompt= must be `serial` or `console`");
            };
            if args.value("rd.luks.key").is_some() || args.value("rd.luks.uuid").is_none() {
                panic!("LUKS passphrase prompt requires rd.luks.uuid and no rd.luks.key");
            }
            let selected = args.value("rd.luks.uuid").unwrap();
            assert!(
                narf_block::partition::parse_uuid(
                    selected.strip_prefix("luks-").unwrap_or(selected)
                )
                .is_some(),
                "LUKS passphrase prompt requires a canonical container UUID"
            );
            let attempts = args
                .value("rd.luks.tries")
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(3);
            let provider = match source {
                credentials::Source::Serial => credentials::serial_provider,
                credentials::Source::Console => credentials::console_provider,
            };
            narf_block::encrypted::install_luks_passphrase_provider_with_attempts(
                provider, attempts,
            );
            return InitResult::Ok;
        }
        if args.value("rd.luks.key").is_none() {
            return InitResult::NotPresent;
        }
        narf_block::encrypted::install_luks_passphrase_provider(luks_keyfile_provider);
        InitResult::Ok
    });
    narf_init::register(Stage::Late, "initramfs-mount-at-boot", || {
        if !is_staged() {
            return InitResult::NotPresent;
        }
        let auth = narf_filesystem::bootstrap_mount_authority();
        match mount_at_boot(&auth) {
            Ok(()) => InitResult::Ok,
            Err(()) => InitResult::Error("mount_at_boot rejected"),
        }
    });
}
