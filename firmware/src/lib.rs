// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-firmware — kernel firmware blob registry.
//!
//! Spec: `firmware/specification/spec.md` (Stage-6 v0.1).
//!
//! Drivers fetch their device firmware via a cap-gated `open()` call:
//!
//! ```ignore
//! use narf_firmware::{open, FirmwareError};
//! let cap   = open("qcom/qcnfa765/amss.bin", &fw_authority)?;
//! let view  = cap.view()?;
//! // Stage verified bytes in the transport's own DMA buffers. A direct
//! // coherent address is available only when view.phys is Some(...).
//! self.stage_and_load(view.bytes)?;
//! ```
//!
//! ## Sources
//!
//! The in-tree fallback has the lowest priority. The initramfs scan
//! at `Stage::Fs` makes boot firmware available before PCI probing.
//! The root filesystem can override those entries at `Stage::Late`.
//! Blobs installed through `install()` with `Cap<FirmwareRegistry, Write>`
//! take precedence over all boot sources.
//!
//! `open()` reads only the registry. `request()` is Linux's
//! `request_firmware()`: it first looks the one name up in the mounted
//! root's `/lib/firmware` (`<name>`, then `<name>.zst`, symlinks followed)
//! and registers what it finds in the `Rootfs` tier. See [`request`].
//!
//! Signature verification uses `narf-crypto`. Deployment public keys
//! are embedded through `NARF_FIRMWARE_TRUSTED_KEYS` and registered
//! before discovery. The explicit `firmware-allow-unsigned` feature
//! accepts the all-zero signature/fingerprint developer sentinel.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

use core::sync::atomic::{AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_capabilities::{Cap, CapKind, CapType, Read, Write};
use narf_lib::sync::SharedRegistryLock;

mod creator;
/// Loadable-module firmware blob fetch broker (`narf_firmware_*` exports).
pub mod module_fetch;
pub mod registry;
mod request;
/// SCMI message framing, base/clock protocol client (#1051);
/// transport execution and providers live in
/// `drivers/platform/src/scmi.rs`.
pub mod scmi;
pub mod scmi_perf;
pub mod scmi_provider;
pub mod scmi_sensor;
pub mod scmi_voltage;
mod signature;

#[doc(hidden)]
pub mod __test_support;
mod request_tests;
mod tests;

pub use request::{Policy, __request_from, request};

pub use signature::{
    register_trusted_signer, trusted_signer_count, BlobTrailer, BLOB_TRAILER_MAGIC,
};

/// Unchanged Linux wireless-regdb v20 bytes, authenticated during the build
/// against the upstream regdb public certificates. Runtime firmware cannot
/// replace this read-only kernel asset or add a signer. Wireless owns country
/// selection and conservative translation into its live regulatory policy.
pub fn linux_regulatory_database() -> &'static [u8] {
    include_bytes!(concat!(env!("OUT_DIR"), "/linux-regulatory.db"))
}

/// Cap-type marker for a loaded firmware blob.
///
/// `Cap<FirmwareBlob, Read>` lets the holder borrow the blob's
/// bytes through `view()`. Revoking the cap (or dropping the last
/// outstanding cap pointing at a blob) returns the blob's
/// DMA-coherent backing pages after an RCU grace period.
#[derive(Debug)]
pub struct FirmwareBlob;
impl CapType for FirmwareBlob {
    const KIND: CapKind = CapKind::Firmware;
}

/// Cap-type marker for the registry authority.
///
/// `Cap<FirmwareRegistry, Read>` lets the holder call `open()` to
/// fetch a blob; `Cap<FirmwareRegistry, Write>` additionally lets
/// the holder call `install()` to add or replace blobs at runtime.
/// Both are bootstrapped once at boot — typically by the firmware-
/// load daemon (Write) and the trusted-driver loader (Read).
#[derive(Debug)]
pub struct FirmwareRegistry;
impl CapType for FirmwareRegistry {
    const KIND: CapKind = CapKind::FirmwareRegistry;
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FirmwareError {
    /// No blob registered under this canonical name.
    NotFound,
    /// Blob was found but its signature didn't verify.
    SignatureInvalid,
    /// Blob trailer didn't decode (magic / format).
    BadFormat,
    /// Allocation failed minting the cap or staging the bytes.
    OutOfMemory,
    /// The registry authority cap has been revoked.
    AuthorityRevoked,
    /// Build profile rejects unsigned blobs.
    UnsignedRejected,
    /// Firmware name is empty, absolute, or contains a `..` component.
    InvalidName,
    /// A caller-provided destination cannot hold the firmware payload.
    BufferTooSmall,
}

/// Read-only view of a loaded blob. Returned by `Cap::view()`.
///
/// `bytes` lives in DMA-coherent memory; `phys` is the address the
/// device-side loader uses (BHI on Qualcomm, ACP RI_LOAD on AMD,
/// iwlwifi UCODE_* phases on Intel, …). The slice is valid until
/// the cap is dropped.
#[derive(Copy, Clone, Debug)]
pub struct BlobView<'a> {
    /// Canonical name, e.g. "qcom/qcnfa765/amss.bin".
    pub name: &'static str,
    /// Vendor-supplied version string parsed from the blob trailer.
    /// `None` when the trailer carried no version metadata.
    pub version: Option<&'a str>,
    /// BLAKE3 of the blob's raw firmware bytes (everything before
    /// the signature trailer). Recorded in the bound-driver
    /// inventory so kernel snapshots correlate driver behaviour
    /// with firmware version.
    pub sha256: [u8; 32],
    /// Signer fingerprint (Ed25519 public-key hash). `None` when
    /// the blob was unsigned and the build accepts unsigned blobs.
    pub signer: Option<[u8; 32]>,
    /// Verified bytes in contiguous kernel virtual memory. The physical
    /// backing may consist of separate pages; drivers stage transport DMA.
    pub bytes: &'a [u8],
    /// Physical address of contiguous CPU backing, when available. This is
    /// not a device DMA address: hardware consumers stage or map the verified
    /// bytes for their own requester, including when this is `Some`.
    pub phys: Option<u64>,
}

/// One blob's identity for `snapshot()`. Used by observability +
/// the bound-driver inventory.
#[derive(Clone, Debug)]
pub struct BlobIdentity {
    pub name: &'static str,
    pub size: usize,
    pub sha256: [u8; 32],
    pub signer: Option<[u8; 32]>,
    pub source: BlobSource,
    pub version: Option<String>,
}

/// Where a blob came from — set when the blob is registered.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BlobSource {
    /// `register_initcalls` time; an `include_bytes!` blob.
    InTree,
    /// `Stage::Fs` initramfs scan (firmware-scan-initramfs).
    Initramfs,
    /// `Stage::Late` root-partition scan (firmware-scan-rootfs).
    /// Registered AFTER `root-mount-auto`; a Rootfs entry for the
    /// same name shadows an Initramfs entry (later wins).
    Rootfs,
    /// Post-boot via `install()`.
    HotInstall,
}

// ── Public API ─────────────────────────────────────────────────────

/// Look up a firmware blob by canonical name. Returns a fresh
/// `Cap<FirmwareBlob, Read>` on success.
///
/// Resolution walks the registry in priority order: hot-installed
/// entries override rootfs entries which override initramfs entries
/// which override in-tree fallbacks. `source_for(name)` reports
/// which source served a given name.
///
/// Linux convention (`firmware_loader/main.c::fw_get_filesystem_firmware`):
/// drivers' request_firmware() searches both initramfs and /lib/firmware/;
/// root-partition (Rootfs) entries take precedence on conflict.
pub fn open(
    name: &str,
    auth: &Cap<FirmwareRegistry, Read>,
) -> Result<Cap<FirmwareBlob, Read>, FirmwareError> {
    if auth.check_live().is_err() {
        return Err(FirmwareError::AuthorityRevoked);
    }
    validate_name(name)?;
    registry::open_blob(name)
}

/// Copy a firmware payload into caller-owned storage.
///
/// This is the NARF equivalent of Linux
/// `request_firmware_into_buf()`: it avoids allocating another
/// firmware-sized buffer at the request site and returns the number
/// of payload bytes copied. The registry's verified DMA-coherent
/// backing remains the authoritative cached copy.
pub fn read_into(
    name: &str,
    auth: &Cap<FirmwareRegistry, Read>,
    dst: &mut [u8],
) -> Result<usize, FirmwareError> {
    let cap = open(name, auth)?;
    let view = view_of(&cap)?;
    if dst.len() < view.bytes.len() {
        return Err(FirmwareError::BufferTooSmall);
    }
    let len = view.bytes.len();
    dst[..len].copy_from_slice(view.bytes);
    Ok(len)
}

fn validate_name(name: &str) -> Result<(), FirmwareError> {
    if name.is_empty() || name.starts_with('/') || name.split('/').any(|part| part == "..") {
        return Err(FirmwareError::InvalidName);
    }
    Ok(())
}

/// Install (or replace) a blob. Cap-gated against
/// `Cap<FirmwareRegistry, Write>`. Validates the signature trailer
/// before accepting.
///
/// `name` is the canonical lookup key — `bytes` carries the raw
/// firmware payload followed by the signature trailer described in
/// the spec §6.
///
/// On success the new blob lives at priority `BlobSource::HotInstall`;
/// existing caps pointing at the prior entry of this name continue
/// to see the old bytes (RCU grace) until they're dropped.
pub fn install(
    name: &'static str,
    bytes: &[u8],
    auth: &Cap<FirmwareRegistry, Write>,
) -> Result<(), FirmwareError> {
    if auth.check_live().is_err() {
        return Err(FirmwareError::AuthorityRevoked);
    }
    validate_name(name)?;
    registry::install_blob(name, bytes, BlobSource::HotInstall)
}

/// Snapshot of every loaded blob's identity. Used by the
/// observability layer to roll firmware versions into the kernel's
/// system-state report.
pub fn snapshot() -> Vec<BlobIdentity> {
    registry::snapshot_all()
}

/// Where a given blob currently resolves from. `None` when the
/// name isn't registered.
pub fn source_for(name: &str) -> Option<BlobSource> {
    registry::source_for(name)
}

/// `true` if the registry has at least one blob loaded. Used by
/// the test harness + the bound-driver inventory.
pub fn is_populated() -> bool {
    registry::has_any()
}

/// Bootstrap the registry-authority caps. Returns `(write, read)`.
/// Called once at boot by the trusted bootstrap path. `Read` is
/// derived from `Write` via the standard cap-rights lattice.
pub fn bootstrap_authority() -> (Cap<FirmwareRegistry, Write>, Cap<FirmwareRegistry, Read>) {
    let write: Cap<FirmwareRegistry, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read = write.derive().expect("Read derivation from Write");
    (write, read)
}

/// Trusted-loader authority — a process-global Write cap minted
/// once at boot and stored here for the kernel-side syscall
/// trampoline (`sys_install`). Userspace callers reach the
/// authority through the syscall's privilege check rather than
/// holding the cap directly.
///
/// In-kernel callers should NOT touch this static; they bootstrap
/// their own cap pair via `bootstrap_authority()` and revoke at
/// will. The static is for the syscall layer only.
static TRUSTED_LOADER: SharedRegistryLock<Option<Cap<FirmwareRegistry, Write>>> =
    SharedRegistryLock::new(None);

/// Install (idempotently) the trusted-loader authority used by the
/// `sys_firmware_install` syscall. The first caller wins;
/// subsequent calls are no-ops. Called once from the kernel boot
/// path.
pub fn install_trusted_loader_authority(cap: Cap<FirmwareRegistry, Write>) {
    let mut g = TRUSTED_LOADER.lock();
    if g.is_none() {
        *g = Some(cap);
    }
}

/// Borrow the trusted-loader authority. `None` until
/// `install_trusted_loader_authority` runs at boot.
pub fn trusted_loader_authority() -> Option<Cap<FirmwareRegistry, Write>> {
    TRUSTED_LOADER.lock().as_ref().cloned()
}

// ── Per-task firmware-loader cap table ─────────────────────────────
//
// Replaces the earlier `TRUSTED_LOADERS: Vec<u64>` pid allowlist
// with a real cap table: each privileged task holds its own
// `Cap<FirmwareRegistry, Write>`, kept here so the syscall trap
// handler can pull the calling task's cap and feed it into
// `sys_install`. Revoking the cap (or removing the entry) revokes
// the task's authority instantly.
//
// Backwards-compatible accessors `add_trusted_firmware_loader_task`
// and `is_trusted_firmware_loader_task` mint / probe entries here
// without exposing the cap directly — those are kept for the boot
// path's bootstrap shape (it grants task 0 by pid alone) and for
// the existing pid-allowlist smoke. The cap-aware API
// (`grant_firmware_authority` / `firmware_authority_of`) replaces
// them as call sites move over to cap-typed grants.

static LOADER_AUTHORITIES: SharedRegistryLock<
    alloc::vec::Vec<(u64, Cap<FirmwareRegistry, Write>)>,
> = SharedRegistryLock::new(alloc::vec::Vec::new());

/// Grant `task_id` a fresh `Cap<FirmwareRegistry, Write>` minted
/// from the trusted-loader authority. The trap handler for
/// `sys_firmware_install` uses this cap to gate the call.
///
/// Returns the granted cap so the granting code can also hand it
/// to userspace if the cap-mint syscall plumbing is wired (today
/// kernel-side only; the cap stays in the kernel's per-task table
/// and the trap handler reaches for it via `firmware_authority_of`).
///
/// Idempotent on `task_id` — re-granting replaces the prior cap
/// (the prior cap is implicitly revoked by being dropped from the
/// table).
pub fn grant_firmware_authority(task_id: u64) -> Cap<FirmwareRegistry, Write> {
    let cap: Cap<FirmwareRegistry, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let mut g = LOADER_AUTHORITIES.lock();
    if let Some(pos) = g.iter().position(|(t, _)| *t == task_id) {
        g[pos] = (task_id, cap);
    } else {
        g.push((task_id, cap));
    }
    cap
}

/// Borrow `task_id`'s firmware-registry authority cap. `None` if
/// the task hasn't been granted one (or its grant was revoked).
pub fn firmware_authority_of(task_id: u64) -> Option<Cap<FirmwareRegistry, Write>> {
    LOADER_AUTHORITIES
        .lock()
        .iter()
        .find(|(t, _)| *t == task_id)
        .map(|(_, c)| *c)
}

/// Revoke `task_id`'s firmware-registry authority. The cap is
/// dropped from the per-task table; subsequent
/// `firmware_authority_of(task_id)` calls return `None` so the
/// trap handler rejects the next syscall from that task.
/// Returns `true` if an entry was actually removed.
pub fn revoke_firmware_authority(task_id: u64) -> bool {
    let mut g = LOADER_AUTHORITIES.lock();
    let n = g.len();
    g.retain(|(t, _)| *t != task_id);
    g.len() != n
}

/// Backwards-compatible: mint an authority cap for `task_id`
/// without exposing it to the caller. Equivalent to
/// `grant_firmware_authority(task_id)` followed by dropping the
/// returned cap (the table keeps a clone). Kept so existing call
/// sites that just want pid-level grants stay terse.
pub fn add_trusted_firmware_loader_task(task_id: u64) {
    let _ = grant_firmware_authority(task_id);
}

/// `true` if `task_id` holds a live firmware-loader authority.
pub fn is_trusted_firmware_loader_task(task_id: u64) -> bool {
    LOADER_AUTHORITIES
        .lock()
        .iter()
        .any(|(t, c)| *t == task_id && c.check_live().is_ok())
}

#[doc(hidden)]
pub fn __reset_trusted_loader_tasks() {
    LOADER_AUTHORITIES.lock().clear();
}

/// In-tree blob registration. Drivers can register a blob shipped
/// via `include_bytes!` from their `register_initcalls` step. The
/// blob's bytes are copied into a DMA-coherent page at
/// registration time; the source slice may live in `.rodata`.
///
/// Bypasses the cap gate (in-tree blobs are kernel-trusted by
/// definition) but still runs signature verification.
pub fn register_in_tree(name: &'static str, bytes: &[u8]) -> Result<(), FirmwareError> {
    validate_name(name)?;
    registry::install_blob(name, bytes, BlobSource::InTree)
}

/// Convenience: register multiple in-tree blobs in one shot. Used
/// from `register_initcalls`-like driver bootstraps that ship a
/// small bundle of `(name, &[u8])` pairs.
///
/// Bytes whose trailer is malformed or whose signature is rejected
/// surface a panic; in-tree blobs are kernel build-time inputs and
/// failure here means the kernel image is wrong, not a runtime
/// fault.
pub fn register_in_tree_bundle(blobs: &[(&'static str, &'static [u8])]) {
    for (name, bytes) in blobs {
        match register_in_tree(name, bytes) {
            Ok(()) => {}
            Err(e) => panic!(
                "narf-firmware: in-tree blob {:?} rejected by registry: {:?}",
                name, e
            ),
        }
    }
}

/// Register firmware initcalls for the staged boot sources.
///
/// `Stage::Subsys` slot reserved for build profiles that ship
/// kernel-baked vendor firmware images via `register_in_tree_bundle`.
///
/// The initramfs and root partition populate the registry in boot order:
///
/// - `firmware-scan-initramfs`: scans the multiboot2 initramfs for
///   `firmware/*` entries (populated only when `--initramfs-firmware`
///   globs were passed to `cargo narf build image`). With no globs the initramfs
///   is firmware-free and this slot returns `NotPresent` — that is
///   documented as OK.
///
/// - `firmware-scan-rootfs`: registered AFTER `root-mount-auto` and
///   after `firmware-scan-initramfs`. Walks `/lib/firmware/` on the
///   mounted root partition and registers every blob under
///   `BlobSource::Rootfs`. Rootfs entries shadow Initramfs entries
///   for the same name (later registration wins).
///
/// Linux convention (`linux/drivers/base/firmware_loader/main.c`
/// `fw_get_filesystem_firmware`): drivers' `request_firmware()` finds
/// blobs from both sources; the root partition takes precedence.
pub fn register_initcalls() {
    register_initramfs_scan_initcall();
}

/// Register the staged CPIO scan before PCI drivers request firmware at Device.
pub fn register_initramfs_scan_initcall() {
    use narf_init::{InitResult, Stage};
    // Install image-owned trust roots before an in-tree registration or
    // either filesystem scan can attempt to verify a signed blob.
    signature::install_build_trusted_signers();
    narf_init::register(Stage::Subsys, "firmware-init", || InitResult::Ok);

    // Linux populates initramfs at rootfs_initcall, before device_initcall.
    // Linux convention: initramfs holds only what must be available
    // BEFORE root mounts (CPU microcode, early-FB GPU firmware, storage
    // controller quirk blobs). Default builds carry zero firmware here.
    narf_init::register(Stage::Fs, "firmware-scan-initramfs", || {
        // The staged initramfs lives in `narf-initramfs` (spec §6
        // step-2 consolidation). When the boot path stages one,
        // we pick up `firmware/*` entries; otherwise no-op.
        let fs = match narf_initramfs::staged() {
            Some(f) => f,
            None => return InitResult::NotPresent,
        };
        let auth = match trusted_loader_authority() {
            Some(a) => a,
            None => return InitResult::Error("no trusted-loader authority"),
        };
        match scan_initramfs(fs, &auth) {
            Ok(n) => {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "  firmware: registered {} blob(s) from initramfs",
                    n
                );
                InitResult::Ok
            }
            Err(_) => {
                use core::fmt::Write as _;
                let _ = writeln!(narf_console::Writer, "  firmware: scan_initramfs failed");
                InitResult::Error("scan_initramfs failed")
            }
        }
    });
}

/// Register the `firmware-scan-rootfs` initcall at `Stage::Late`.
/// Must be called AFTER `root-mount-auto` and `root-mount-settled` so the root
/// partition is mounted when the scan executes.
pub fn register_rootfs_scan_initcall() {
    use narf_init::{InitResult, Stage};
    // ── firmware-scan-rootfs (Stage::Late, registered AFTER
    //    firmware-scan-initramfs and root-mount-auto) ─────────────────
    //
    // Stage::Late initcalls run in registration order (narf-init
    // spec), so root-mount-auto is guaranteed to complete before
    // firmware-scan-rootfs executes.
    //
    // If root was not mounted (ISO-only QEMU boot, no root= on
    // cmdline), the initcall returns NotPresent — that is expected
    // and logged by the harness without flagging it as failure.
    narf_init::register(Stage::Late, "firmware-scan-rootfs", || {
        let auth = match trusted_loader_authority() {
            Some(a) => a,
            None => return InitResult::Error("no trusted-loader authority"),
        };
        match scan_rootfs(&auth) {
            Ok(n) => {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "  firmware: registered {n} blob(s) from rootfs"
                );
                InitResult::Ok
            }
            Err(FirmwareError::NotFound) => {
                // /lib/firmware/ absent on root — normal for ISO-only
                // boots (QEMU CD-only, no root partition mounted).
                InitResult::NotPresent
            }
            Err(_) => InitResult::Error("scan_rootfs failed"),
        }
    });
}

/// Stage an initramfs for the Stage::Fs firmware scanner.
///
/// Deprecated: thin shim around `narf_initramfs::install`. New
/// callers should reach `narf-initramfs` directly so the eventual
/// removal of this re-export (spec §6 step-3) is invisible.
#[deprecated(note = "use narf_initramfs::install instead")]
pub fn install_initramfs(fs: &'static narf_filesystem::Initramfs) {
    narf_initramfs::install(fs);
}

/// `true` once a kernel-supplied initramfs has been staged.
///
/// Deprecated: thin shim around `narf_initramfs::is_staged`.
#[deprecated(note = "use narf_initramfs::is_staged instead")]
pub fn initramfs_staged() -> bool {
    narf_initramfs::is_staged()
}

#[doc(hidden)]
pub fn __reset_staged_initramfs() {
    narf_initramfs::__reset_staged();
}

/// Walk every `firmware/*` entry in an initramfs and register it
/// with the registry under `BlobSource::Initramfs`. Per spec §5,
/// this is the mid-priority population path — it overrides
/// in-tree fallbacks but is overridden by `Rootfs` and `HotInstall`.
///
/// Naming: each archive entry whose path starts with `"firmware/"`
/// is registered under the suffix as its canonical name. So
/// `firmware/qcom/qcnfa765/amss.bin` lands in the registry under
/// `"qcom/qcnfa765/amss.bin"`.
///
/// Linux convention: initramfs is scanned first; rootfs entries
/// registered later by `scan_rootfs` shadow these on name collision.
///
/// Returns the number of entries successfully registered. Any
/// entry whose trailer is malformed or whose signature is rejected
/// surfaces a warning (best-effort; one bad blob doesn't poison
/// the rest) and decrements the count.
pub fn scan_initramfs(
    fs: &narf_filesystem::Initramfs,
    auth: &Cap<FirmwareRegistry, Write>,
) -> Result<usize, FirmwareError> {
    if auth.check_live().is_err() {
        return Err(FirmwareError::AuthorityRevoked);
    }
    let mut n_ok = 0usize;
    for (name, bytes) in fs.iter_files() {
        // Only entries under `firmware/`.
        let suffix = match name.strip_prefix("firmware/") {
            Some(s) => s,
            None => continue,
        };
        // Empty suffix or a directory-marker — skip.
        if suffix.is_empty() {
            continue;
        }
        match registry::install_blob(suffix, bytes, BlobSource::Initramfs) {
            Ok(()) => {
                n_ok += 1;
                use core::fmt::Write as _;
                let _ = writeln!(narf_console::Writer, "  firmware: registered '{}'", suffix);
            }
            Err(e) => {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "  firmware: FAILED to register '{}': {:?}",
                    suffix,
                    e
                );
            }
        }
    }
    Ok(n_ok)
}

/// Walk `/lib/firmware/` on the mounted root filesystem and register
/// every regular file with the registry under `BlobSource::Rootfs`.
///
/// Naming: strips the `/lib/firmware/` prefix so that
/// `/lib/firmware/amdgpu/raven_dmcu.bin` is registered under
/// `"amdgpu/raven_dmcu.bin"` — the canonical name drivers open
/// via `narf_firmware::open(name, auth)`.
///
/// Priority: `Rootfs` entries shadow `Initramfs` entries for the
/// same name (later registration wins) but are overridden by
/// `HotInstall`. This matches the Linux convention where the root
/// partition's `/lib/firmware/` copy takes precedence over the
/// initramfs copy.
///
/// Returns `Err(FirmwareError::NotFound)` when `/lib/firmware/` is
/// absent on the mounted root (normal for ISO-only boots where no
/// root partition is mounted — QEMU CD-only, for example).
///
/// Internally uses `narf_scheduler::block_on` to drive the async
/// ext2/ext4 directory traversal from the synchronous initcall
/// context. Same pattern as `ext_factory` in the ext2 driver crate.
pub fn scan_rootfs(auth: &Cap<FirmwareRegistry, Write>) -> Result<usize, FirmwareError> {
    use alloc::string::String;

    if auth.check_live().is_err() {
        return Err(FirmwareError::AuthorityRevoked);
    }

    // Obtain the root DirOps from the VFS registry.
    let root_dir = narf_filesystem::registry()
        .with_mount("/", |m| m.root())
        .ok_or(FirmwareError::NotFound)?;

    // Walk lib → firmware asynchronously (ext2/ext4 lookups are async;
    // block_on bridges from the sync initcall context).
    let lib_dir = narf_scheduler::block_on(root_dir.lookup_dir_async("lib"))
        .map_err(|_| FirmwareError::NotFound)?;
    let lib_firmware_dir = narf_scheduler::block_on(lib_dir.lookup_dir_async("firmware"))
        .map_err(|_| FirmwareError::NotFound)?;

    walk_and_register_dir(lib_firmware_dir, String::new(), BlobSource::Rootfs, auth)
}

/// Read all requested bytes, including short reads from disk-backed files.
async fn read_exact_at(
    file: &dyn narf_filesystem::FileOps,
    mut offset: u64,
    mut dst: &mut [u8],
) -> Result<(), FirmwareError> {
    while !dst.is_empty() {
        let count = dst.len().min(64 * 1024);
        let n = file
            .read(offset, &mut dst[..count])
            .await
            .map_err(|_| FirmwareError::BadFormat)?;
        if n == 0 || n > count {
            return Err(FirmwareError::BadFormat);
        }
        offset += n as u64;
        dst = &mut dst[n..];
    }
    Ok(())
}

/// A distro's firmware tree contains raw vendor files as well as any packed
/// NARF blobs. Inspect the footer before reserving payload-sized storage.
async fn read_rootfs_blob(
    file: &dyn narf_filesystem::FileOps,
) -> Result<alloc::vec::Vec<u8>, FirmwareError> {
    let size = file.stat().size;
    let mut footer = [0u8; 8];
    let offset = size
        .checked_sub(footer.len() as u64)
        .ok_or(FirmwareError::BadFormat)?;
    read_exact_at(file, offset, &mut footer).await?;
    signature::payload_end(size, &footer)?;

    let size = usize::try_from(size).map_err(|_| FirmwareError::OutOfMemory)?;
    let mut bytes = alloc::vec::Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|_| FirmwareError::OutOfMemory)?;
    bytes.resize(size, 0);
    read_exact_at(file, 0, &mut bytes).await?;
    Ok(bytes)
}

/// Recursive directory walker for `scan_rootfs`.
///
/// Iterates `dir` via `enumerate_async` (the async-safe path that
/// ext2 implements) and descends into subdirectories with
/// `lookup_dir_async`. Files are read fully via `FileOps::read` then
/// handed to `registry::install_blob` under `source`.
///
/// `path_prefix` accumulates the `/`-separated path relative to the
/// original starting directory so the canonical name reconstructed
/// here matches the name a driver would pass to `open()`.
fn walk_and_register_dir(
    dir: TcbArc<dyn narf_filesystem::DirOps>,
    path_prefix: alloc::string::String,
    source: BlobSource,
    auth: &Cap<FirmwareRegistry, Write>,
) -> Result<usize, FirmwareError> {
    use alloc::string::String;
    use alloc::vec::Vec;

    // Re-validate the authority at every directory level so a
    // revocation that lands part-way through a deep walk aborts the
    // rest of it — the recursive call sites propagate
    // `AuthorityRevoked` upward rather than swallowing it.
    if auth.check_live().is_err() {
        return Err(FirmwareError::AuthorityRevoked);
    }

    let mut n_ok = 0usize;

    // Snapshot the directory. `enumerate_async` is the async-safe
    // version ext2/ext4 implements; the sync `iter()` returns empty
    // for disk-backed FSes (DirOps::iter contract).
    let entries: Vec<(String, narf_filesystem::FileType)> =
        narf_scheduler::block_on(dir.enumerate_async(0, usize::MAX)).unwrap_or_default();

    for (name, file_type) in entries {
        // Skip the two POSIX self/parent entries.
        if name == "." || name == ".." {
            continue;
        }
        let canonical = if path_prefix.is_empty() {
            name.clone()
        } else {
            alloc::format!("{}/{}", path_prefix, name)
        };

        match file_type {
            narf_filesystem::FileType::Dir => {
                // Descend into subdirectory.
                let subdir = narf_scheduler::block_on(dir.lookup_dir_async(&name));
                match subdir {
                    Ok(d) => {
                        match walk_and_register_dir(d, canonical, source, auth) {
                            Ok(n) => n_ok += n,
                            Err(FirmwareError::AuthorityRevoked) => {
                                return Err(FirmwareError::AuthorityRevoked);
                            }
                            Err(_) => {
                                // Best-effort: one bad subtree doesn't
                                // abort the rest of the walk.
                            }
                        }
                    }
                    Err(_) => continue,
                }
            }
            narf_filesystem::FileType::File => {
                // Read file bytes, then register.
                let file = narf_scheduler::block_on(dir.lookup_async(&name));
                let file = match file {
                    Ok(f) => f,
                    Err(_) => continue,
                };
                match narf_scheduler::block_on(read_rootfs_blob(file.as_ref())) {
                    Ok(bytes) => {
                        if registry::install_blob(canonical, &bytes, source).is_ok() {
                            n_ok += 1;
                        }
                    }
                    Err(_) => registry::note_rejection(&canonical),
                }
            }
            _ => continue,
        }
    }
    Ok(n_ok)
}

/// Cap-gated entry point for the userspace `sys_firmware_install`
/// syscall. Wraps `install()` with the byte-pointer translation
/// the syscall layer needs.
///
/// # Safety
/// `bytes_ptr` must point at exactly `bytes_len` valid bytes
/// readable by the kernel. The caller (the syscall trap handler)
/// is responsible for validating the user-mode pointer + length
/// against the calling task's address space.
pub unsafe fn sys_install(
    name: &'static str,
    bytes_ptr: *const u8,
    bytes_len: usize,
    auth: &Cap<FirmwareRegistry, Write>,
) -> Result<(), FirmwareError> {
    if auth.check_live().is_err() {
        return Err(FirmwareError::AuthorityRevoked);
    }
    // SAFETY: forwarded from caller — pointer + length validated
    // against the user task's AS by the syscall handler.
    // SAFETY: Valid memory or trusted environment
    let bytes = unsafe { core::slice::from_raw_parts(bytes_ptr, bytes_len) };
    registry::install_blob(name, bytes, BlobSource::HotInstall)
}

// ── Cap::view() — accessor ────────────────────────────────────────

/// Per-cap sequence number used to bind a `BlobView` lifetime to
/// the cap's revocation state without leaking the slot index. The
/// cap stores this in its handle; the registry keeps a parallel
/// table.
static SEQ_NEXT: AtomicUsize = AtomicUsize::new(1);

#[doc(hidden)]
pub fn __seq_next() -> usize {
    SEQ_NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Borrow a blob's view through a previously-issued cap. The view
/// is valid until the cap is dropped or revoked.
pub fn view_of<'a>(cap: &'a Cap<FirmwareBlob, Read>) -> Result<BlobView<'a>, FirmwareError> {
    if cap.check_live().is_err() {
        return Err(FirmwareError::AuthorityRevoked);
    }
    registry::view_for(cap)
}

// Re-exports of internal types used by the `Cap::view()` helper +
// the bus-side bound-driver inventory.
pub use registry::Entry as RegistryEntry;
