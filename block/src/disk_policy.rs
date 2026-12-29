// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Block-layer disk write policy (`narf.disks=`).
//!
//! A bare-metal NARF boot must never write to a disk except as the operator
//! explicitly allowed: the machine's disks hold the user's real operating
//! system. `narf.disks=` turns that into a block-layer guarantee instead of a
//! property every mount path has to get right. Every device entering the
//! registry is wrapped in a [`PolicyGuard`]; reads always pass through, so
//! every disk can still be enumerated, partition-scanned and identified.
//!
//! | value       | writable                                                    |
//! | ----------- | ----------------------------------------------------------- |
//! | `all`       | every device (the default; what QEMU test boots rely on)    |
//! | `boot-only` | only the disk positively identified as the boot medium      |
//! | `root-ro`   | nothing; the designated root may be mounted read-only       |
//! | `root-rw`   | designated btrfs/ext4 root and its verified EFI partition   |
//!
//! `narf.esp_rw=PARTUUID=<uuid>` (under `boot-only` or `root-ro` only) adds
//! exactly one GPT EFI System Partition to what is writable: the one whose
//! GPT unique partition GUID is `<uuid>`, once it proves FAT and unique (see
//! [`designate_esp`]). It is the dedicated allowance a self-update boot uses
//! to stage a new EFI image on the machine's own ESP; its disk, its sibling
//! partitions and every other disk stay read-only.
//!
//! `boot-only`:
//! - The guard rejects every [`BlockDeviceSync::write`] with
//!   [`BlockIoError::ReadOnly`] (logged once per device) unless the device's
//!   *disk* has been positively identified as the medium NARF booted from via
//!   [`trust_boot_medium`].
//! - A partition shares its parent disk's [`DiskId`], so identifying one
//!   partition of the stick trusts the stick and nothing else.
//! - [`DiskId`]s are never reused. A device that is unplugged and replaced
//!   by another one under the same name (`usb-msc0`) starts untrusted.
//!
//! `root-ro` / `root-rw` (booting an installed distro, e.g. CachyOS):
//! - Nothing is writable until root mounting calls [`designate_root`] for the
//!   partition whose filesystem UUID matched `root=UUID=`. The designation
//!   re-reads the UUID from the device itself, requires it to equal the
//!   command line's, requires it to be unique among every registered device
//!   (a cloned disk or a multi-device btrfs carries the same UUID: refused),
//!   refuses an ESP / vfat partition, and under `root-rw` requires btrfs or
//!   ext4 (the writers with a mount-time write-safety gate: btrfs `rw_gate`,
//!   ext4 `sb_state`). It can succeed once.
//! - Under `root-rw` the designated partition's guard — identified by
//!   its never-reused [`DevId`], never by name — passes writes. The whole
//!   disk device and every other disk stay read-only. The root's unique,
//!   verified GPT ESP is also writable; see `block/specification/spec.md` §3.5.
//! - Under `root-ro` no guard passes a write (but the boot-log stick's and a
//!   `narf.esp_rw=` ESP's); the distro path's tmpfs overlay provides the
//!   writable view.
//! - The designation is revoked for the rest of the boot (every write refused
//!   again, banner printed) if the designated device is unregistered or
//!   replaced, or another device carrying the same filesystem UUID appears.
//! - [`automount_allowed`] admits only the root candidate (before
//!   designation), the designated root, and vfat partitions on the root's
//!   physical disk (including the ESP).
//!
//! An unrecognised (or repeated) value fails closed to `boot-only`. The
//! resolved policy is printed as a framed console banner either way, and a
//! designation prints a second banner naming exactly which device and UUID
//! is writable.
//!
//! A device that keeps its data in RAM only ([`BlockDeviceSync::is_ram_backed`],
//! zram) is writable under every policy: no disk changes.
//!
//! Limits: the guard covers every write that goes through the registry
//! (filesystems, devfs block nodes, the bootlog). A driver writing through a
//! private controller handle it never registered is outside this layer;
//! see the boot-time audit in `docs/BOOTING_ON_CACHYOS.md`.

use crate::stats::{Accounting, Operation};
use crate::tcb_map::ArenaString;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;

use narf_lib::shared_alloc::{shared_future, SharedAllocScope};
use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock};

use crate::partition::{format_uuid_bytes, parse_uuid};
use crate::registry::{BlockDeviceSync, BlockIoError, RegisteredBlockDevice};

mod esp;

/// Kernel argument selecting the policy.
pub const ARG: &str = "narf.disks";

/// Kernel argument naming the EFI System Partition (`PARTUUID=<uuid>`) that
/// `boot-only` / `root-ro` may write ([`designate_esp`]).
pub const ESP_RW_ARG: &str = "narf.esp_rw";

/// Which block devices may be written.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DiskPolicy {
    /// Every registered device is writable (default).
    All,
    /// Only the positively identified boot medium is writable; every other
    /// device is read-only at the block layer and never auto-mounted.
    BootOnly,
    /// Nothing is writable. The partition named by `root=UUID=` may be
    /// mounted read-only once designated ([`designate_root`]).
    RootRo,
    /// The designated root (`root=UUID=`, btrfs or ext4) and its verified
    /// ESP may be written.
    RootRw,
}

impl DiskPolicy {
    /// The `narf.disks=` spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            DiskPolicy::All => "all",
            DiskPolicy::BootOnly => "boot-only",
            DiskPolicy::RootRo => "root-ro",
            DiskPolicy::RootRw => "root-rw",
        }
    }

    /// `root-ro` or `root-rw`.
    pub fn is_root_policy(self) -> bool {
        matches!(self, DiskPolicy::RootRo | DiskPolicy::RootRw)
    }
}

/// Parse a `narf.disks=` value. `None` (argument absent) is
/// [`DiskPolicy::All`]; an unknown value is an error the caller turns into
/// [`DiskPolicy::BootOnly`] (fail closed).
pub fn parse(value: Option<&str>) -> Result<DiskPolicy, &'static str> {
    match value {
        None => Ok(DiskPolicy::All),
        Some(v) if v.eq_ignore_ascii_case("all") => Ok(DiskPolicy::All),
        Some(v) if v.eq_ignore_ascii_case("boot-only") || v.eq_ignore_ascii_case("boot") => {
            Ok(DiskPolicy::BootOnly)
        }
        Some(v) if v.eq_ignore_ascii_case("root-ro") => Ok(DiskPolicy::RootRo),
        Some(v) if v.eq_ignore_ascii_case("root-rw") => Ok(DiskPolicy::RootRw),
        Some(_) => Err("expected `all`, `boot-only`, `root-ro` or `root-rw`"),
    }
}

const UNSET: u8 = 0;
const ALL: u8 = 1;
const BOOT_ONLY: u8 = 2;
const ROOT_RO: u8 = 3;
const ROOT_RW: u8 = 4;

static POLICY: AtomicU8 = AtomicU8::new(UNSET);

fn encode(policy: DiskPolicy) -> u8 {
    match policy {
        DiskPolicy::All => ALL,
        DiskPolicy::BootOnly => BOOT_ONLY,
        DiskPolicy::RootRo => ROOT_RO,
        DiskPolicy::RootRw => ROOT_RW,
    }
}

/// The `narf.disks=` value on the command line. More than one is ambiguous
/// and fails closed like an unknown value.
fn cmdline_value() -> Result<Option<&'static str>, &'static str> {
    let mut values = narf_boot::args().values(ARG);
    let first = values.next();
    if values.next().is_some() {
        return Err("given more than once");
    }
    Ok(first)
}

fn from_cmdline() -> DiskPolicy {
    cmdline_value()
        .and_then(parse)
        .unwrap_or(DiskPolicy::BootOnly)
}

/// The active policy. Resolved from the command line on first use; the
/// result is cached once a command line is present.
pub fn policy() -> DiskPolicy {
    match POLICY.load(Ordering::Acquire) {
        ALL => DiskPolicy::All,
        BOOT_ONLY => DiskPolicy::BootOnly,
        ROOT_RO => DiskPolicy::RootRo,
        ROOT_RW => DiskPolicy::RootRw,
        _ => {
            let policy = from_cmdline();
            if !narf_boot::cmdline().is_empty() {
                let _ = POLICY.compare_exchange(
                    UNSET,
                    encode(policy),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
            policy
        }
    }
}

const RULE: &str = "disks: ==================================================================";

fn framed(line: &str) {
    let _ = writeln!(narf_console::Writer, "{RULE}");
    let _ = writeln!(narf_console::Writer, "{line}");
    let _ = writeln!(narf_console::Writer, "{RULE}");
}

/// Resolve the policy from the command line and log it. Called once early
/// in boot, before any storage driver probes, so the console states the
/// policy before any device appears.
pub fn init_from_cmdline() -> DiskPolicy {
    let value = cmdline_value();
    let policy = match value.and_then(parse) {
        Ok(policy) => policy,
        Err(why) => {
            let _ = writeln!(
                narf_console::Writer,
                "disks: {ARG}={} not understood ({why}); failing closed to boot-only",
                value.ok().flatten().unwrap_or("")
            );
            DiskPolicy::BootOnly
        }
    };
    POLICY.store(encode(policy), Ordering::Release);
    // Every outcome is announced, framed so the line stands out of the
    // probe noise: on a bare-metal boot the operator must be able to see at
    // a glance whether the internal disks are protected.
    let root = root_arg_text();
    let explicit = !matches!(value, Ok(None));
    let mut line = banner_with_root(policy, explicit, root.as_deref());
    let bootlog = narf_boot::args()
        .value("narf.bootlog")
        .is_some_and(|v| !v.is_empty() && v != "off");
    if policy.is_root_policy() && bootlog {
        line.push_str(
            "; plus the boot-log USB stick partition once its /NARFLOG.ID matches narf.bootlog= (the log stick)",
        );
    }
    let esp_rw = esp_rw_arg_text();
    if let Some(note) = esp_rw_note(policy, esp_rw.as_deref()) {
        line.push_str(&note);
    }
    framed(&line);
    policy
}

/// What [`init_from_cmdline`]'s banner adds for `narf.esp_rw=` (`arg`: its
/// single value, `None` when absent or repeated).
pub fn esp_rw_note(policy: DiskPolicy, arg: Option<&str>) -> Option<String> {
    let arg = arg?;
    Some(match (policy, parse_esp_rw(arg)) {
        (DiskPolicy::BootOnly | DiskPolicy::RootRo, Some(_)) => alloc::format!(
            "; plus the EFI System Partition whose PARTUUID matches {ESP_RW_ARG}={arg} \
             (once verified; nothing else on its disk)"
        ),
        (DiskPolicy::BootOnly | DiskPolicy::RootRo, None) => alloc::format!(
            "; {ESP_RW_ARG}={arg} not understood (expected PARTUUID=<uuid>): no ESP is writable"
        ),
        (DiskPolicy::All | DiskPolicy::RootRw, _) => alloc::format!(
            "; {ESP_RW_ARG}= is ignored under {ARG}={} (it applies to boot-only and root-ro)",
            policy.as_str()
        ),
    })
}

/// The console line [`init_from_cmdline`] prints for the active policy.
/// `explicit` is whether `narf.disks=` was on the command line.
pub fn banner(policy: DiskPolicy, explicit: bool) -> String {
    banner_with_root(policy, explicit, None)
}

/// [`banner`] naming the `root=` value a root policy will designate.
pub fn banner_with_root(policy: DiskPolicy, explicit: bool, root: Option<&str>) -> String {
    let root = root.unwrap_or("<missing: nothing will be writable>");
    match (policy, explicit) {
        (DiskPolicy::BootOnly, _) => String::from(
            "disks: POLICY narf.disks=boot-only: every disk is read-only until identified as the boot medium",
        ),
        (DiskPolicy::All, true) => String::from(
            "disks: POLICY narf.disks=all: EVERY disk is writable (internal disks NOT protected)",
        ),
        (DiskPolicy::All, false) => String::from(
            "disks: POLICY all (no narf.disks= argument): EVERY disk is writable (internal disks NOT protected)",
        ),
        (DiskPolicy::RootRo, _) => alloc::format!(
            "disks: POLICY narf.disks=root-ro: NOTHING is writable; root={root} may be mounted read-only"
        ),
        (DiskPolicy::RootRw, _) => alloc::format!(
            "disks: POLICY narf.disks=root-rw: ONLY the partition whose filesystem UUID matches root={root} \
             and its verified EFI partition will be WRITABLE; every other disk and partition is read-only"
        ),
    }
}

/// Test-only: force the policy (and with `None`, return to the unresolved
/// state).
#[doc(hidden)]
pub fn __set_policy_for_test(policy: Option<DiskPolicy>) {
    POLICY.store(policy.map_or(UNSET, encode), Ordering::Release);
}

// ── Disk identity and trust ─────────────────────────────────────────

/// Identity of one physical disk registration. Partitions inherit their
/// parent's id. Never reused.
pub type DiskId = u64;

/// Identity of one registry entry (one [`PolicyGuard`]). Never reused, never
/// zero: a device re-registered under the same name gets a fresh id.
pub type DevId = u64;

static NEXT_DISK: AtomicU64 = AtomicU64::new(1);
static NEXT_DEV: AtomicU64 = AtomicU64::new(1);

pub(crate) fn new_disk_id() -> DiskId {
    NEXT_DISK.fetch_add(1, Ordering::Relaxed)
}

fn new_dev_id() -> DevId {
    NEXT_DEV.fetch_add(1, Ordering::Relaxed)
}

/// Disks identified as the boot medium.
static TRUSTED: IrqSafeSpinLock<TcbVec<DiskId>> = IrqSafeSpinLock::new(TcbVec::new());

fn disk_trusted(disk: DiskId) -> bool {
    TRUSTED.lock().contains(&disk)
}

/// Record that the disk `disk` — the [`crate::RegisteredBlockDevice::disk`]
/// of the registry entry `device_name` whose contents were just verified —
/// was positively identified as the medium NARF booted from. Under
/// `boot-only` the whole disk becomes writable and eligible for automatic
/// mounts; under every other policy this grants nothing.
///
/// Callers pass the id from the *same* registry snapshot as the device they
/// read the proof from, so a device swapped in under the same name (a
/// different stick on `usb-msc0`) can never inherit the trust. Callers must
/// only do this after matching a boot-specific secret on the medium (the
/// `/NARFLOG.ID` token) — never from a name, size or label alone.
pub fn trust_boot_medium(device_name: &str, disk: DiskId) {
    if policy().is_root_policy() {
        trust_log_stick(device_name, disk);
        return;
    }
    let newly = {
        let mut trusted = TRUSTED.lock();
        if trusted.contains(&disk) {
            false
        } else {
            trusted.push(disk);
            true
        }
    };
    if newly && policy() == DiskPolicy::BootOnly {
        let _ = writeln!(
            narf_console::Writer,
            "disks: {device_name}: identified as the boot medium; its disk is writable"
        );
    }
}

// ── The boot-log stick under root-ro / root-rw ──────────────────────

/// Registry entry of the boot-log stick partition (0 = none): under the root
/// policies the one device writable besides the designated root.
static LOG_STICK_DEV: AtomicU64 = AtomicU64::new(0);
/// That entry's disk, so a stick that turns out to be the root's own disk is
/// never writable through this rule.
static LOG_STICK_DISK: AtomicU64 = AtomicU64::new(0);
/// The designated root's disk (0 = none), for the check above.
static DESIGNATED_DISK: AtomicU64 = AtomicU64::new(0);

/// Under `root-ro`/`root-rw`, [`trust_boot_medium`] trusts only the one
/// registry entry it names, and only a USB mass-storage one: the FAT
/// volume whose `/NARFLOG.ID` matched the `narf.bootlog=` token. Its disk's
/// other partitions, and every other disk, stay read-only. At most one stick
/// per boot; it is forgotten if that entry is unregistered or replaced.
fn trust_log_stick(device_name: &str, disk: DiskId) {
    let Some(entry) = entry_named(device_name) else {
        return;
    };
    // A partition of a USB mass-storage disk, or the whole disk of an
    // unpartitioned ("superfloppy") stick whose FAT volume carried the token.
    let usb_partition = entry.disk == disk
        && entry.name.starts_with("usb-msc")
        && entry
            .parent
            .is_none_or(|parent| parent.starts_with("usb-msc"));
    // Userspace runs by now: a window it made or widened itself (`BLKPG`) may
    // cover more than the stick's own partition.
    let unread =
        |entry: &RegisteredBlockDevice| entry.window.as_ref().is_some_and(|w| w.is_unread());
    if unread(&entry) {
        return refuse_unread_stick(device_name);
    }
    let root_disk = DESIGNATED_DISK.load(Ordering::Acquire);
    if !usb_partition || (root_disk != 0 && root_disk == disk) {
        let _ = writeln!(
            narf_console::Writer,
            "disks: {device_name}: not accepted as the boot-log stick under {ARG}={} \
             (only a USB mass-storage partition off the root's disk is)",
            policy().as_str()
        );
        return;
    }
    if LOG_STICK_DEV
        .compare_exchange(0, entry.dev_id, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    LOG_STICK_DISK.store(disk, Ordering::Release);
    // Again now that the choice is made: a change from here on is refused
    // (`singled_out`, under the registry's lock).
    if entry_named(device_name).as_ref().is_some_and(unread) {
        LOG_STICK_DEV.store(0, Ordering::Release);
        return refuse_unread_stick(device_name);
    }
    framed(&alloc::format!(
        "disks: WRITABLE (log stick): {device_name} — the boot-log USB stick whose /NARFLOG.ID \
         matches narf.bootlog= ({ARG}={}); nothing else on that stick or any other disk",
        policy().as_str()
    ));
}

fn refuse_unread_stick(device_name: &str) {
    let _ = writeln!(
        narf_console::Writer,
        "disks: {device_name}: not accepted as the boot-log stick: \
         its extent does not come from the partition table"
    );
}

/// The boot-log stick partition guard `dev` may be written.
fn log_stick_writable(dev: DevId) -> bool {
    let stick = LOG_STICK_DEV.load(Ordering::Acquire);
    let root_disk = DESIGNATED_DISK.load(Ordering::Acquire);
    stick != 0
        && stick == dev
        && (root_disk == 0 || root_disk != LOG_STICK_DISK.load(Ordering::Acquire))
}

/// Set once boot-time root mounting has finished (mounted or failed).
static ROOT_MOUNT_SETTLED: AtomicBool = AtomicBool::new(false);

/// Record that boot-time root mounting finished. Under the root policies the
/// boot log probes the USB stick only after this, so the stick's I/O never
/// competes with designating and mounting the root.
pub fn mark_root_mount_settled() {
    ROOT_MOUNT_SETTLED.store(true, Ordering::Release);
}

/// Whether [`mark_root_mount_settled`] ran.
pub fn root_mount_settled() -> bool {
    ROOT_MOUNT_SETTLED.load(Ordering::Acquire)
}

/// The registry name of the boot-log stick, if one is identified.
pub fn log_stick() -> Option<&'static str> {
    let dev = LOG_STICK_DEV.load(Ordering::Acquire);
    (dev != 0)
        .then(|| {
            crate::registry::block_devices()
                .into_iter()
                .find(|e| e.dev_id == dev)
                .map(|e| e.name)
        })
        .flatten()
}

/// Test-only: forget the boot-log stick.
#[doc(hidden)]
pub fn __reset_log_stick_for_test() {
    LOG_STICK_DEV.store(0, Ordering::Release);
    LOG_STICK_DISK.store(0, Ordering::Release);
}

/// True when `device_name`'s disk was identified as the boot medium.
pub fn is_boot_medium(device_name: &str) -> bool {
    crate::registry::disk_of(device_name).is_some_and(disk_trusted)
}

/// Test-only: forget every identified boot medium.
#[doc(hidden)]
pub fn __reset_trust_for_test() {
    TRUSTED.lock().clear();
}

// ── Root designation (root-ro / root-rw) ────────────────────────────

/// Why [`designate_root`] refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// The active policy is `all` or `boot-only`: there is no root to
    /// designate.
    NotRootPolicy,
    /// The command line has no `root=UUID=<uuid>`, more than one `root=`, or
    /// a malformed UUID.
    NoRootUuidArg,
    /// The UUID passed does not equal the command line's `root=UUID=`.
    UuidMismatch,
    /// No registered device has that name.
    NoSuchDevice,
    /// The device is a whole disk (or a LUKS view), not a scanned partition.
    NotAPartition,
    /// The UUID read back from the device itself does not match.
    IdentityMismatch,
    /// More than one registered device carries the UUID (cloned disk,
    /// multi-device btrfs).
    Ambiguous,
    /// The root candidate is an ESP or vfat filesystem. An ESP can only be
    /// authorized separately, after a root has been designated.
    EfiOrVfat,
    /// `root-rw` requires a filesystem whose writer has a write-safety gate:
    /// btrfs (`rw_gate`) or ext4 (`sb_state`).
    UnsupportedRootFs,
    /// A root was already designated this boot.
    AlreadyDesignated,
    /// An earlier designation was revoked; nothing is designated again.
    Revoked,
    /// [`designate_esp`]: the active policy is not `boot-only` or `root-ro`,
    /// or the command line has no single well-formed
    /// `narf.esp_rw=PARTUUID=<uuid>`.
    NoEspArg,
    /// [`designate_esp`]: the device is not an unstacked GPT EFI System
    /// Partition holding FAT.
    NotAnEsp,
}

#[derive(Clone, Debug)]
struct Designation {
    name: &'static str,
    dev: DevId,
    disk: DiskId,
    /// Hardware identity of the root's disk (PCI path, serial, namespace),
    /// when its transport reports one.
    identity: Option<Arc<crate::registry::DiskIdentity>>,
    uuid: [u8; 16],
}

static DESIGNATED: IrqSafeSpinLock<Option<Designation>> = IrqSafeSpinLock::new(None);
/// [`Designation::dev`] for the lock-free guard check; 0 = none.
static DESIGNATED_DEV: AtomicU64 = AtomicU64::new(0);
/// Set once a designation is revoked; never cleared outside tests.
static REVOKED: AtomicBool = AtomicBool::new(false);
/// Test-only override of the command line's `root=` value.
static ROOT_ARG_OVERRIDE: IrqSafeSpinLock<Option<Option<ArenaString>>> = IrqSafeSpinLock::new(None);

/// The single `root=` value on the command line (`None` when absent or
/// repeated).
fn root_arg_text() -> Option<String> {
    let over = ROOT_ARG_OVERRIDE.lock().clone();
    if let Some(over) = over {
        return over.map(|s| String::from(s.as_str()));
    }
    let mut values = narf_boot::args().values("root");
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    Some(String::from(first))
}

/// The filesystem UUID `root=UUID=` names, if the command line has exactly
/// one `root=` and it is a well-formed `UUID=`.
pub fn root_uuid_arg() -> Option<[u8; 16]> {
    let text = root_arg_text()?;
    let uuid = text
        .strip_prefix("UUID=")
        .or_else(|| text.strip_prefix("uuid="))?;
    parse_uuid(uuid)
}

/// Test-only override of the command line's `narf.esp_rw=` value.
static ESP_RW_ARG_OVERRIDE: IrqSafeSpinLock<Option<Option<ArenaString>>> =
    IrqSafeSpinLock::new(None);

/// The single `narf.esp_rw=` value on the command line (`None` when absent
/// or repeated).
fn esp_rw_arg_text() -> Option<String> {
    let over = ESP_RW_ARG_OVERRIDE.lock().clone();
    if let Some(over) = over {
        return over.map(|s| String::from(s.as_str()));
    }
    let mut values = narf_boot::args().values(ESP_RW_ARG);
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    Some(String::from(first))
}

/// `PARTUUID=<uuid>` (prefix in either case) with a nonzero UUID.
fn parse_esp_rw(text: &str) -> Option<[u8; 16]> {
    let uuid = text
        .strip_prefix("PARTUUID=")
        .or_else(|| text.strip_prefix("partuuid="))?;
    parse_uuid(uuid).filter(|id| *id != [0; 16])
}

/// The GPT unique partition GUID `narf.esp_rw=PARTUUID=` names, when the
/// command line has exactly one well-formed, nonzero one and the active
/// policy honours it (`boot-only` or `root-ro`).
pub fn esp_rw_partuuid_arg() -> Option<[u8; 16]> {
    if !matches!(policy(), DiskPolicy::BootOnly | DiskPolicy::RootRo) {
        return None;
    }
    parse_esp_rw(&esp_rw_arg_text()?)
}

/// Test-only: replace the command line's `narf.esp_rw=` value (`Some(None)`
/// = absent; `None` = use the real command line).
#[doc(hidden)]
pub fn __set_esp_rw_arg_for_test(value: Option<Option<&str>>) {
    *ESP_RW_ARG_OVERRIDE.lock() = value.map(|v| v.map(ArenaString::copy_from_str));
}

/// Designate the GPT EFI System Partition `device_name` as writable under
/// `narf.esp_rw=PARTUUID=<uuid>` (`boot-only` / `root-ro` only).
///
/// ESP mounting calls this for the partition whose GPT unique GUID matched,
/// before the FAT volume is constructed, so the mount sees a writable
/// device. The partition must carry the ESP type GUID, not be a stacked
/// view, hold FAT, and be the only registered device with that PARTUUID.
/// Only its never-reused [`DevId`] becomes writable: not its disk, not its
/// sibling partitions, not a view stacked on it. Removal, replacement, or a
/// second device with the PARTUUID revokes it for the rest of the boot.
/// Succeeds at most once per boot; calling it again for the designated
/// partition is `Ok`.
pub fn designate_esp(device_name: &str) -> Result<(), PolicyError> {
    esp::designate_explicit(device_name)
}

/// Test-only: replace the command line's `root=` value (`Some(None)` = no
/// `root=`; `None` = use the real command line).
#[doc(hidden)]
pub fn __set_root_arg_for_test(value: Option<Option<&str>>) {
    *ROOT_ARG_OVERRIDE.lock() = value.map(|v| v.map(ArenaString::copy_from_str));
}

/// Test-only: forget the designation and any revocation.
#[doc(hidden)]
pub fn __reset_root_for_test() {
    esp::reset_for_test();
    *DESIGNATED.lock() = None;
    DESIGNATED_DEV.store(0, Ordering::Release);
    DESIGNATED_DISK.store(0, Ordering::Release);
    REVOKED.store(false, Ordering::Release);
}

/// The filesystem UUID of a registry entry, from its partition metadata (the
/// scanner read it from the device) or, for an entry without metadata, read
/// from the device now.
fn entry_uuid(entry: &RegisteredBlockDevice) -> Option<[u8; 16]> {
    match &entry.partition {
        Some(meta) if !meta.fs_uuid.is_empty() => parse_uuid(&meta.fs_uuid),
        _ => crate::partition::discover_volume_uuid(entry.dev.as_ref())
            .and_then(|text| parse_uuid(&text)),
    }
}

fn entry_is_vfat(entry: &RegisteredBlockDevice) -> bool {
    matches!(
        crate::fs_detect::detect_filesystem(&entry.dev),
        Ok(Some(crate::fs_detect::FsType::Fat))
    )
}

fn revoke(reason: &str) {
    if REVOKED.swap(true, Ordering::AcqRel) {
        return;
    }
    DESIGNATED_DEV.store(0, Ordering::Release);
    framed(&alloc::format!(
        "disks: ROOT DESIGNATION REVOKED ({reason}): every disk (but an identified boot-log stick) is read-only for the rest of this boot"
    ));
}

/// Designate the partition `device_name`, whose filesystem UUID matched the
/// command line's `root=UUID=`, as the root under `root-ro` / `root-rw`.
///
/// Called by root mounting after its `root=UUID=` match and *before* the
/// filesystem is constructed, so a `root-rw` mount sees a writable device.
/// The UUID is re-verified against the command line, the registry's
/// identity metadata, and the device itself; see [`PolicyError`] for every
/// refusal. Succeeds at most once per boot.
pub fn designate_root(device_name: &str, fs_uuid: [u8; 16]) -> Result<(), PolicyError> {
    designate_root_inner(device_name, fs_uuid, None)
}

/// Designate a LUKS container by its outer UUID. The read-write policy also
/// verifies that its authenticated decrypted view contains btrfs or ext4,
/// while the original partition identity and uniqueness checks remain in
/// force.
pub fn designate_encrypted_root(
    device_name: &str,
    container_uuid: [u8; 16],
    view: &crate::encrypted::EncryptedBlockDevice,
) -> Result<(), PolicyError> {
    designate_root_inner(device_name, container_uuid, Some(view))
}

fn designate_root_inner(
    device_name: &str,
    fs_uuid: [u8; 16],
    view: Option<&crate::encrypted::EncryptedBlockDevice>,
) -> Result<(), PolicyError> {
    let policy = policy();
    if !policy.is_root_policy() {
        return Err(PolicyError::NotRootPolicy);
    }
    if REVOKED.load(Ordering::Acquire) {
        return Err(PolicyError::Revoked);
    }
    if DESIGNATED.lock().is_some() {
        return Err(PolicyError::AlreadyDesignated);
    }
    let arg = root_uuid_arg().ok_or(PolicyError::NoRootUuidArg)?;
    if arg != fs_uuid {
        return Err(PolicyError::UuidMismatch);
    }
    let devices = crate::registry::block_devices();
    let entry = devices
        .iter()
        .find(|e| e.name == device_name)
        .ok_or(PolicyError::NoSuchDevice)?;
    let meta = entry.partition.as_ref().ok_or(PolicyError::NotAPartition)?;
    if view.is_some_and(|view| !view.wraps(&entry.dev)) {
        return Err(PolicyError::IdentityMismatch);
    }
    if parse_uuid(&meta.fs_uuid) != Some(fs_uuid) {
        return Err(PolicyError::IdentityMismatch);
    }
    // Re-read the identity from the medium itself, not only the scanner's
    // record of it.
    let on_disk = crate::partition::discover_volume_uuid(entry.dev.as_ref())
        .and_then(|text| parse_uuid(&text));
    if on_disk != Some(fs_uuid) {
        return Err(PolicyError::IdentityMismatch);
    }
    if meta.is_efi_system_partition() || entry_is_vfat(entry) {
        return Err(PolicyError::EfiOrVfat);
    }
    let root_fs = if let Some(view) = view {
        crate::fs_detect::detect_filesystem_sync(view)
    } else {
        crate::fs_detect::detect_filesystem(&entry.dev)
    };
    if policy == DiskPolicy::RootRw
        && !matches!(
            root_fs,
            Ok(Some(
                crate::fs_detect::FsType::Btrfs | crate::fs_detect::FsType::Ext
            ))
        )
    {
        return Err(PolicyError::UnsupportedRootFs);
    }
    // Unique by the registry's identity index (a duplicated partition UUID
    // yields no match) and by every whole-disk entry's own superblock.
    let unique = crate::registry::find_by_fs_uuid(&format_uuid_bytes(&fs_uuid))
        .is_some_and(|found| found.dev_id == entry.dev_id);
    if !unique
        || devices
            .iter()
            .any(|other| other.dev_id != entry.dev_id && entry_uuid(other) == Some(fs_uuid))
    {
        return Err(PolicyError::Ambiguous);
    }
    {
        let mut slot = DESIGNATED.lock();
        if slot.is_some() {
            return Err(PolicyError::AlreadyDesignated);
        }
        *slot = Some(Designation {
            name: entry.name,
            dev: entry.dev_id,
            disk: entry.disk,
            identity: entry.identity.clone(),
            uuid: fs_uuid,
        });
    }
    DESIGNATED_DISK.store(entry.disk, Ordering::Release);
    DESIGNATED_DEV.store(entry.dev_id, Ordering::Release);
    // A device registered between the snapshot above and the store was not
    // checked by `note_registered` against this designation: check again.
    let after = crate::registry::block_devices();
    let still_there = after.iter().any(|e| e.dev_id == entry.dev_id);
    let duplicate = after
        .iter()
        .any(|other| other.dev_id != entry.dev_id && entry_uuid(other) == Some(fs_uuid));
    if !still_there || duplicate {
        revoke("the registry changed while the root was being designated");
        return Err(PolicyError::Ambiguous);
    }
    let uuid = format_uuid_bytes(&fs_uuid);
    let identity_kind = match (view.is_some(), &root_fs) {
        (true, _) => "LUKS container",
        (false, Ok(Some(crate::fs_detect::FsType::Ext))) => "ext4",
        (false, _) => "btrfs",
    };
    framed(&match policy {
        DiskPolicy::RootRw => alloc::format!(
            "disks: WRITABLE ROOT: {} ({identity_kind} UUID {uuid}, narf.disks=root-rw); \
             its EFI partition is verified separately; other partitions remain protected",
            entry.name
        ),
        _ => alloc::format!(
            "disks: root {} (UUID {uuid}) designated READ-ONLY (narf.disks=root-ro); \
             NOTHING is writable",
            entry.name
        ),
    });
    esp::designate(entry);
    Ok(())
}

/// Registry hook: `entry` was just registered (`replaced`: the id of the
/// entry it replaced under the same name). Revokes the designation when the
/// designated device was replaced or another device carries its UUID.
pub(crate) fn note_registered(entry: &RegisteredBlockDevice, replaced: Option<DevId>) {
    note_replaced(entry, replaced);
    note_content(entry);
}

/// The part of [`note_registered`] that does not read the device.
pub(crate) fn note_replaced(entry: &RegisteredBlockDevice, replaced: Option<DevId>) {
    esp::note_registered(entry, replaced);
    let Some(old) = replaced else {
        return;
    };
    forget_log_stick(old);
    if DESIGNATED.lock().as_ref().is_some_and(|d| d.dev == old) {
        revoke("the designated root device was re-registered");
    }
}

/// The part of [`note_registered`] that may read the device.
pub(crate) fn note_content(entry: &RegisteredBlockDevice) {
    let Some(designated) = DESIGNATED.lock().clone() else {
        return;
    };
    if !REVOKED.load(Ordering::Acquire)
        && entry.dev_id != designated.dev
        && entry_uuid(entry) == Some(designated.uuid)
    {
        revoke("a second device carries the root filesystem UUID");
    }
}

/// Registry hook: the device `dev` was unregistered.
pub(crate) fn note_unregistered(dev: DevId) {
    esp::note_unregistered(dev);
    forget_log_stick(dev);
    if dev != 0 && DESIGNATED_DEV.load(Ordering::Acquire) == dev {
        revoke("the designated root device was removed");
    }
}

fn forget_log_stick(dev: DevId) {
    if dev != 0
        && LOG_STICK_DEV
            .compare_exchange(dev, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        let _ = writeln!(
            narf_console::Writer,
            "disks: the boot-log stick was removed; it is read-only if it returns"
        );
    }
}

/// True when `root-rw` is active and a root is designated (and not
/// revoked). Its verified ESP may also be writable.
pub fn root_writable() -> bool {
    policy() == DiskPolicy::RootRw
        && !REVOKED.load(Ordering::Acquire)
        && DESIGNATED_DEV.load(Ordering::Acquire) != 0
}

/// The designated root's registry name, if any (and not revoked).
pub fn designated_root() -> Option<&'static str> {
    if REVOKED.load(Ordering::Acquire) {
        return None;
    }
    DESIGNATED.lock().as_ref().map(|d| d.name)
}

fn entry_named(name: &str) -> Option<RegisteredBlockDevice> {
    crate::registry::block_devices()
        .into_iter()
        .find(|e| e.name == name)
}

/// Whether boot-time code may automatically mount (or otherwise open)
/// `device_name`. Always true under [`DiskPolicy::All`].
///
/// Under the root policies: before designation only a partition whose
/// filesystem UUID equals `root=UUID=` (the candidate root mounting will
/// designate); afterwards the designated root, plus vfat partitions on the
/// same physical disk (including its ESP). Only the verified ESP may be
/// written, and only under `root-rw`.
pub fn automount_allowed(device_name: &str) -> bool {
    match policy() {
        DiskPolicy::All => true,
        DiskPolicy::BootOnly => is_boot_medium(device_name),
        DiskPolicy::RootRo | DiskPolicy::RootRw => {
            let Some(entry) = entry_named(device_name) else {
                return false;
            };
            let designated = DESIGNATED.lock().clone();
            match designated {
                None => {
                    let want = root_uuid_arg();
                    !REVOKED.load(Ordering::Acquire)
                        && want.is_some()
                        && entry
                            .partition
                            .as_ref()
                            .is_some_and(|meta| parse_uuid(&meta.fs_uuid) == want)
                }
                Some(d) if d.dev == entry.dev_id || entry.write_parent == Some(d.dev) => true,
                // Same physical disk: the registry's disk id (a partition
                // inherits its parent's) and, when the transport reports one,
                // the same hardware identity (PCI path, serial, namespace).
                Some(d) => {
                    entry.disk == d.disk
                        && entry.identity.as_deref() == d.identity.as_deref()
                        && entry.partition.is_some()
                        && entry_is_vfat(&entry)
                }
            }
        }
    }
}

/// Whether a write to `device_name` would currently pass its guard.
pub fn write_allowed(device_name: &str) -> bool {
    if entry_named(device_name).is_some_and(|entry| entry.dev.is_ram_backed()) {
        return true;
    }
    match policy() {
        DiskPolicy::All => true,
        DiskPolicy::BootOnly => {
            is_boot_medium(device_name)
                || entry_named(device_name).is_some_and(|e| esp::writable(e.dev_id))
        }
        DiskPolicy::RootRo => entry_named(device_name)
            .is_some_and(|e| log_stick_writable(e.dev_id) || esp::writable(e.dev_id)),
        DiskPolicy::RootRw => entry_named(device_name).is_some_and(|e| {
            dev_writable(e.dev_id)
                || esp::writable(e.dev_id)
                || e.write_parent.is_some_and(dev_writable)
                || log_stick_writable(e.dev_id)
        }),
    }
}

fn dev_writable(dev: DevId) -> bool {
    dev != 0 && !REVOKED.load(Ordering::Acquire) && DESIGNATED_DEV.load(Ordering::Acquire) == dev
}

/// Test-only: designate `dev` without the checks of [`designate_root`].
#[doc(hidden)]
pub fn __designate_for_test(dev: DevId) {
    DESIGNATED_DEV.store(dev, Ordering::Release);
}

/// Whether the active policy lets `dev` be written for being that very
/// registration, and not for the medium it is on. What it covers must not
/// grow then.
pub(crate) fn singled_out(dev: DevId) -> bool {
    match policy() {
        DiskPolicy::All => false,
        DiskPolicy::BootOnly => esp::writable(dev),
        DiskPolicy::RootRo | DiskPolicy::RootRw => {
            dev_writable(dev) || esp::writable(dev) || log_stick_writable(dev)
        }
    }
}

// ── The guard ───────────────────────────────────────────────────────

/// Number of writes refused by the policy since boot (all devices).
static REFUSED: AtomicU64 = AtomicU64::new(0);

/// Writes refused by the policy since boot.
pub fn refused_writes() -> u64 {
    REFUSED.load(Ordering::Relaxed)
}

/// Registry-side wrapper enforcing [`policy`] on one device.
///
/// It is also where a caller's domain ends: every user of a registered device
/// comes through here, and what a driver allocates while it serves one, for
/// the request or for itself, is used by the next, by the block workers and by
/// its interrupt handler. So the driver runs with the caller's rights but
/// allocates shared memory ([`SharedAllocScope`]).
pub struct PolicyGuard {
    name: &'static str,
    disk: DiskId,
    dev: DevId,
    inner: TcbArc<dyn BlockDeviceSync>,
    warned: AtomicBool,
    pub(crate) write_parent: Option<DevId>,
    pub(crate) accounting: Accounting,
    /// The disk's request-queue knobs ([`crate::knobs`]); a partition
    /// shares its disk's.
    pub(crate) knobs: Option<Arc<crate::knobs::QueueKnobs>>,
    /// This guard applies the knobs to its requests: a whole disk, or a
    /// window straight on the raw driver. A window on the guarded disk
    /// leaves that to the disk's guard (enforcing twice would take two
    /// tags per request).
    pub(crate) staged: bool,
    /// First 512-byte sector of this registration on its disk, read once
    /// (`u64::MAX` until then).
    start_sector: AtomicU64,
    /// The disk this guard's requests are charged to in the cgroup `io`
    /// controller ([`crate::cgroup`]): its own name, its disk's for a
    /// window on the raw driver, none for a window on the guarded disk.
    #[cfg(feature = "cgroup")]
    pub(crate) cgroup_unit: Option<&'static str>,
}

impl core::fmt::Debug for PolicyGuard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PolicyGuard")
            .field("name", &self.name)
            .field("disk", &self.disk)
            .field("dev", &self.dev)
            .finish_non_exhaustive()
    }
}

impl PolicyGuard {
    /// Wrap `inner`; the guard gets a fresh, never-reused [`DevId`].
    pub fn new(name: &'static str, disk: DiskId, inner: TcbArc<dyn BlockDeviceSync>) -> Self {
        Self {
            name,
            disk,
            dev: new_dev_id(),
            accounting: Accounting::new(!inner.accounts_process_io()),
            inner,
            warned: AtomicBool::new(false),
            write_parent: None,
            knobs: None,
            staged: false,
            start_sector: AtomicU64::new(u64::MAX),
            #[cfg(feature = "cgroup")]
            cgroup_unit: None,
        }
    }

    /// The knobs this guard enforces, once their defaults are taken.
    fn enforcing(&self) -> Option<&Arc<crate::knobs::QueueKnobs>> {
        let knobs = self.knobs.as_ref().filter(|_| self.staged)?;
        knobs.ensure(self);
        knobs.ready().then_some(knobs)
    }

    /// The knobs, ready, whether or not this guard enforces them.
    fn ready_knobs(&self) -> Option<&Arc<crate::knobs::QueueKnobs>> {
        let knobs = self.knobs.as_ref()?;
        knobs.ensure(self);
        knobs.ready().then_some(knobs)
    }

    fn start_sector(&self) -> u64 {
        match self.start_sector.load(Ordering::Relaxed) {
            u64::MAX => {
                let start = self.inner.topology().start_sector;
                self.start_sector.store(start, Ordering::Relaxed);
                start
            }
            start => start,
        }
    }

    /// The lengths, in blocks, of the requests a read or write of
    /// `n_blocks` at `lba` becomes under `max_sectors_kb`
    /// (`bio_split_rw`).
    fn rw_chunks(&self, k: &crate::knobs::QueueKnobs, lba: u64, n_blocks: u64) -> Vec<u64> {
        let lbs = u64::from(k.logical_block_sectors());
        let lengths = crate::knobs::split_rw(
            self.start_sector() + lba * lbs,
            n_blocks * lbs,
            k.max_sectors(),
            k.physical_block_sectors(),
            k.logical_block_sectors(),
        );
        if lengths.len() <= 1 || lengths.iter().any(|n| n % lbs != 0) {
            return alloc::vec![n_blocks];
        }
        lengths.into_iter().map(|n| n / lbs).collect()
    }

    /// Run a read or write of `n_blocks` at `lba` as the requests
    /// [`Self::rw_chunks`] cuts it into: `io(lba, blocks, byte offset)`
    /// for each, accounted and fed to the entropy pool one by one.
    fn split_io(
        &self,
        k: &crate::knobs::QueueKnobs,
        op: Operation,
        lba: u64,
        n_blocks: u16,
        mut io: impl FnMut(u64, u16, usize) -> Result<(), BlockIoError>,
    ) -> Result<(), BlockIoError> {
        let lbs = self.lba_size() as usize;
        let mut at = lba;
        let mut offset = 0usize;
        for n in self.rw_chunks(k, lba, n_blocks.into()) {
            let result = self.transfer(op, n).finish(io(at, n as u16, offset));
            k.note_completion();
            result?;
            at += n;
            offset += n as usize * lbs;
        }
        Ok(())
    }

    /// The queued path's view of this guard's enforcement. Its queue
    /// checks per request that the knobs are ready.
    fn queue_stage(&self) -> (Option<Arc<crate::knobs::QueueKnobs>>, bool, u64) {
        let staged = self.staged && self.knobs.is_some();
        if staged {
            // Take the defaults now, not on the first request.
            let _ = self.enforcing();
        }
        let start = if staged { self.start_sector() } else { 0 };
        (self.knobs.clone(), staged, start)
    }

    /// The disk this guard belongs to.
    pub fn disk(&self) -> DiskId {
        self.disk
    }

    /// This guard's registry-entry identity.
    pub fn dev_id(&self) -> DevId {
        self.dev
    }

    fn permits_write(&self) -> bool {
        self.inner.is_ram_backed() || permits_write(self.disk, self.dev, self.write_parent)
    }
}

/// Whether the active policy lets writes reach registry entry `dev` of
/// `disk` (`write_parent`: the whole-disk entry a partition inherits a
/// writable designation from). Evaluated per request: the designation can
/// change after the device was registered.
fn permits_write(disk: DiskId, dev: DevId, write_parent: Option<DevId>) -> bool {
    match policy() {
        DiskPolicy::All => true,
        DiskPolicy::BootOnly => disk_trusted(disk) || esp::writable(dev),
        DiskPolicy::RootRo => log_stick_writable(dev) || esp::writable(dev),
        DiskPolicy::RootRw => {
            dev_writable(dev)
                || esp::writable(dev)
                || write_parent.is_some_and(dev_writable)
                || log_stick_writable(dev)
        }
    }
}

/// Log one refusal per guard (`warned`), count it, and return `ReadOnly`.
fn refuse_write(name: &str, warned: &AtomicBool, lba: u64, n_blocks: u32) {
    REFUSED.fetch_add(1, Ordering::Relaxed);
    if !warned.swap(true, Ordering::Relaxed) {
        let policy = policy();
        let why = match policy {
            DiskPolicy::BootOnly => "it is not the boot medium",
            DiskPolicy::RootRo => "nothing is writable",
            _ => "it is not the designated root partition",
        };
        let _ = writeln!(
            narf_console::Writer,
            "disks: refused write to {name} (lba {lba}, {n_blocks} blocks): \
             {ARG}={} and {why}; further refusals are silent",
            policy.as_str(),
        );
    }
}

/// The policy guard on a device's asynchronous queue: the same per-request
/// write gate as [`PolicyGuard`]'s sync methods, so a filesystem submitting
/// through [`crate::SyncBlock`] cannot write around the policy.
pub struct PolicyQueue {
    name: &'static str,
    disk: DiskId,
    dev: DevId,
    write_parent: Option<DevId>,
    warned: AtomicBool,
    inner: Arc<dyn crate::BlockQueue>,
    bytes_per_block: u64,
    real_flush: bool,
    accounting: Accounting,
    knobs: Option<Arc<crate::knobs::QueueKnobs>>,
    /// Requests go through the knobs' software stage
    /// ([`crate::dispatch`]).
    staged: bool,
    start_sector: u64,
}

impl PolicyQueue {
    fn path(&self) -> Option<crate::dispatch::Path<'_>> {
        let knobs = self.knobs.as_ref().filter(|k| self.staged && k.ready())?;
        Some(crate::dispatch::Path {
            knobs,
            inner: &self.inner,
            accounting: &self.accounting,
            key: self.dev,
            start_sector: self.start_sector,
        })
    }

    /// The user declared the write cache write-through.
    fn cache_disabled(&self) -> bool {
        self.knobs
            .as_ref()
            .is_some_and(|k| k.ready() && k.cache_disabled())
    }

    /// `discard_max_bytes` was set to 0: discards are not supported.
    fn discard_disabled(&self, op: crate::BlockOp) -> bool {
        op == crate::BlockOp::Trim
            && self
                .knobs
                .as_ref()
                .is_some_and(|k| k.ready() && k.discard_disabled())
    }
}

impl core::fmt::Debug for PolicyQueue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PolicyQueue")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl crate::BlockQueue for PolicyQueue {
    fn limits(&self) -> crate::QueueLimits {
        self.inner.limits()
    }
    fn submit(&self, req: crate::BlockRequest) -> crate::BoxedCompletion {
        if crate::queue::op_writes(req.op) && !permits_write(self.disk, self.dev, self.write_parent)
        {
            refuse_write(self.name, &self.warned, req.lba, req.blocks);
            return crate::queue::ready_completion(
                req.user_tag,
                Err(crate::BlockError::PermissionDenied),
            );
        }
        if self.discard_disabled(req.op) {
            return crate::queue::ready_completion(req.user_tag, Err(crate::BlockError::IOError));
        }
        if let Some(path) = self.path() {
            return path.submit(req);
        }
        let io = self
            .accounting
            .start(req.op.into(), u64::from(req.blocks) * self.bytes_per_block);
        io.completion(with_shared_alloc(|| self.inner.submit(req)))
    }
    /// Forwarded even when writes are refused, as the sync `flush` is.
    /// Sequenced behind the dispatch stage (Linux `REQ_PREFLUSH`): the
    /// flush reaches the driver only after every write queued ahead of it
    /// has been dispatched.
    fn flush(&self) -> crate::BoxedResult {
        if self.cache_disabled() {
            // `submit_bio_noacct`: an empty flush on a queue without a
            // write cache completes at once, unaccounted.
            return Box::pin(core::future::ready(Ok(())));
        }
        if !self.real_flush {
            return shared_future(with_shared_alloc(|| self.inner.flush()));
        }
        let io = self.accounting.start(Operation::Flush, 0);
        // A queue that does not stage forwards to the layer that does.
        let barrier = self
            .knobs
            .as_ref()
            .filter(|k| self.staged && k.ready())
            .map(|k| k.stage.flush_barrier(k));
        match barrier {
            Some(barrier) if !barrier.dispatched() => {
                let inner = self.inner.clone();
                shared_future(async move {
                    barrier.await;
                    io.finish(inner.flush().await)
                })
            }
            _ => {
                let future = with_shared_alloc(|| self.inner.flush());
                shared_future(async move { io.finish(future.await) })
            }
        }
    }
    fn cancel(&self, tag: u64) -> crate::BoxedCancel {
        shared_future(with_shared_alloc(|| self.inner.cancel(tag)))
    }
    fn in_flight(&self) -> usize {
        self.inner.in_flight()
    }
    fn submit_sg(&self, req: crate::SgRequest) -> crate::BoxedCompletion {
        if crate::queue::op_writes(req.op) && !permits_write(self.disk, self.dev, self.write_parent)
        {
            refuse_write(self.name, &self.warned, req.lba, req.blocks);
            return crate::queue::ready_completion(
                req.user_tag,
                Err(crate::BlockError::PermissionDenied),
            );
        }
        if self.discard_disabled(req.op) {
            return crate::queue::ready_completion(req.user_tag, Err(crate::BlockError::IOError));
        }
        if let Some(path) = self.path() {
            return path.submit_sg(req);
        }
        let io = self
            .accounting
            .start(req.op.into(), u64::from(req.blocks) * self.bytes_per_block);
        io.completion(with_shared_alloc(|| self.inner.submit_sg(req)))
    }
    fn supports_sg(&self) -> bool {
        self.inner.supports_sg()
    }
    /// The sync [`PolicyGuard`] `trim`, queued: the same write gate, the
    /// same `discard_max_bytes` pieces, each accounted as its own request.
    /// The pieces go out one after another, so one large discard never has
    /// the whole device queue to itself.
    fn discard(&self, range: crate::LbaRange) -> crate::BoxedResult {
        if !permits_write(self.disk, self.dev, self.write_parent) {
            refuse_write(
                self.name,
                &self.warned,
                range.start,
                u32::try_from(range.blocks).unwrap_or(u32::MAX),
            );
            return crate::queue::ready_result(Err(crate::BlockError::PermissionDenied));
        }
        if self.discard_disabled(crate::BlockOp::Trim) {
            return crate::queue::ready_result(Err(crate::BlockError::IOError));
        }
        let knobs = self
            .knobs
            .as_ref()
            .filter(|k| self.staged && k.ready())
            .cloned();
        let pieces = match &knobs {
            Some(k) => discard_pieces(k, self.start_sector, range),
            None => alloc::vec![range.blocks],
        };
        let inner = self.inner.clone();
        let accounting = self.accounting.clone();
        let bytes_per_block = self.bytes_per_block;
        shared_future(async move {
            let mut at = range.start;
            for blocks in pieces {
                let io = accounting.start(Operation::Discard, blocks * bytes_per_block);
                let piece = crate::LbaRange { start: at, blocks };
                let result = io.finish(inner.discard(piece).await);
                if let Some(k) = &knobs {
                    k.note_completion();
                }
                result?;
                at += blocks;
            }
            Ok(())
        })
    }
    fn supports_discard(&self) -> bool {
        self.inner.supports_discard()
    }
}

/// The block counts `range` is discarded in: `discard_max_bytes` pieces cut
/// on discard-granule boundaries (`__bio_split_discard`), or the whole range
/// when a cut would fall inside a logical block. `start_sector` is the
/// submitting window's first 512-byte sector on the disk.
fn discard_pieces(
    k: &crate::knobs::QueueKnobs,
    start_sector: u64,
    range: crate::LbaRange,
) -> Vec<u64> {
    let lbs = u64::from(k.logical_block_sectors());
    let lengths = crate::knobs::split_discard(
        start_sector + range.start * lbs,
        range.blocks * lbs,
        k.max_discard_sectors(),
        k.discard_granularity_sectors(),
        k.logical_block_sectors() * 512,
    );
    if lengths.iter().all(|n| n % lbs == 0) {
        lengths.into_iter().map(|n| n / lbs).collect()
    } else {
        alloc::vec![range.blocks]
    }
}

impl BlockDeviceSync for PolicyGuard {
    fn accounts_process_io(&self) -> bool {
        true
    }

    fn lba_size(&self) -> u32 {
        self.inner.lba_size()
    }
    fn capacity(&self) -> u64 {
        self.inner.capacity()
    }
    fn read(&self, lba: u64, n_blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let _shared = SharedAllocScope::enter();
        #[cfg(feature = "cgroup")]
        self.throttle(crate::cgroup::IoDir::Read, n_blocks.into());
        let Some(k) = self.enforcing() else {
            return self
                .transfer(Operation::Read, n_blocks.into())
                .finish(self.inner.read(lba, n_blocks, out));
        };
        let lbs = self.lba_size() as usize;
        self.split_io(k, Operation::Read, lba, n_blocks, |at, n, offset| {
            let buf = out
                .get_mut(offset..offset + n as usize * lbs)
                .ok_or(BlockIoError::BufferTooSmall)?;
            self.inner.read(at, n, buf)
        })
    }
    fn is_read_only(&self) -> bool {
        !self.permits_write() || self.inner.is_read_only()
    }
    fn open(&self) -> Option<crate::Opener> {
        let _shared = SharedAllocScope::enter();
        self.inner.open()
    }
    /// Forwarded even when writes are refused: a flush carries no data and
    /// changes no media contents, it only drains the device's own cache.
    /// Sequenced behind the dispatch stage as the queued `flush` is, so
    /// it cannot overtake writes still plugged or waiting on tags; a
    /// guard that does not stage forwards to the layer that does.
    fn flush(&self) -> Result<(), BlockIoError> {
        let _shared = SharedAllocScope::enter();
        if self.ready_knobs().is_some_and(|k| k.cache_disabled()) {
            // Declared write-through: the flush completes at once
            // (`submit_bio_noacct`).
            return Ok(());
        }
        if !self.has_real_flush() {
            return self.inner.flush();
        }
        if let Some(k) = self.enforcing().cloned() {
            k.stage.flush_barrier(&k).wait_sync();
        }
        self.accounting
            .start(Operation::Flush, 0)
            .finish(self.inner.flush())
    }
    fn has_real_flush(&self) -> bool {
        self.inner.has_real_flush()
    }
    /// The device's below.
    fn held_back(&self) -> Option<crate::registry::HeldBack> {
        let _shared = SharedAllocScope::enter();
        self.inner.held_back()
    }
    fn is_suspended(&self) -> bool {
        self.inner.is_suspended()
    }
    fn is_ram_backed(&self) -> bool {
        self.inner.is_ram_backed()
    }
    fn swap_blocks_freed(&self, lba: u64, n_blocks: u64) {
        self.inner.swap_blocks_freed(lba, n_blocks);
    }
    fn capabilities(&self) -> crate::registry::BlockCaps {
        self.inner.capabilities()
    }
    /// The device's topology, with the queue's `rotational` and
    /// `add_random` knobs in place of what the driver reported.
    fn topology(&self) -> crate::topology::BlockTopology {
        let mut topology = self.inner.topology();
        if let Some(k) = self.ready_knobs() {
            topology.rotational = k.rotational();
            topology.add_random = k.add_random();
        }
        topology
    }
    fn write_fua(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        let _shared = SharedAllocScope::enter();
        if !self.permits_write() {
            return self.refuse(lba, n_blocks);
        }
        if self.ready_knobs().is_some_and(|k| k.cache_disabled()) {
            // Declared write-through: FUA is dropped (`submit_bio_noacct`).
            return self.write(lba, n_blocks, data);
        }
        #[cfg(feature = "cgroup")]
        self.throttle(crate::cgroup::IoDir::Write, n_blocks.into());
        let Some(k) = self.enforcing() else {
            return self
                .transfer(Operation::Write, n_blocks.into())
                .finish(self.inner.write_fua(lba, n_blocks, data));
        };
        let lbs = self.lba_size() as usize;
        self.split_io(k, Operation::Write, lba, n_blocks, |at, n, offset| {
            let buf = data
                .get(offset..offset + n as usize * lbs)
                .ok_or(BlockIoError::BufferTooSmall)?;
            self.inner.write_fua(at, n, buf)
        })
    }
    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        let _shared = SharedAllocScope::enter();
        if !self.permits_write() {
            return self.refuse(lba, n_blocks);
        }
        #[cfg(feature = "cgroup")]
        self.throttle(crate::cgroup::IoDir::Write, n_blocks.into());
        let Some(k) = self.enforcing() else {
            return self
                .transfer(Operation::Write, n_blocks.into())
                .finish(self.inner.write(lba, n_blocks, data));
        };
        let lbs = self.lba_size() as usize;
        self.split_io(k, Operation::Write, lba, n_blocks, |at, n, offset| {
            let buf = data
                .get(offset..offset + n as usize * lbs)
                .ok_or(BlockIoError::BufferTooSmall)?;
            self.inner.write(at, n, buf)
        })
    }
    /// Discard is advertised only while the policy permits writes:
    /// a trim deallocates media contents, so a read-only guard must
    /// not offer it — the queued path already refuses `BlockOp::Trim`
    /// via `op_writes`, and the sync path must match.
    fn crypto_profile(&self) -> Option<Arc<crate::blk_crypto::CryptoProfile>> {
        self.inner.crypto_profile()
    }
    /// An inline-encrypted write is refused like any write when the
    /// policy denies writes; reads pass.
    fn inline_crypt_io(
        &self,
        write: bool,
        lba: u64,
        n_blocks: u16,
        data: &mut [u8],
        crypt: &crate::blk_crypto::InlineCrypt,
    ) -> Result<(), BlockIoError> {
        let _shared = SharedAllocScope::enter();
        if write && !self.permits_write() {
            return self.refuse(lba, n_blocks);
        }
        self.inner
            .inline_crypt_io(write, lba, n_blocks, data, crypt)
    }
    fn supports_trim(&self) -> bool {
        self.inner.supports_trim() && self.permits_write()
    }
    /// Trim changes media contents (deallocation), so it is refused
    /// exactly like a write when the policy denies writes — unlike
    /// `flush`, which carries no data and is forwarded regardless.
    fn trim(&self, lba: u64, n_blocks: u64) -> Result<(), BlockIoError> {
        let _shared = SharedAllocScope::enter();
        if self.permits_write() {
            #[cfg(feature = "cgroup")]
            self.throttle(crate::cgroup::IoDir::Discard, n_blocks);
            let Some(k) = self.enforcing() else {
                return self
                    .transfer(Operation::Discard, n_blocks)
                    .finish(self.inner.trim(lba, n_blocks));
            };
            if k.discard_disabled() {
                // `discard_max_bytes` = 0: `submit_bio_noacct` refuses.
                return Err(BlockIoError::DriverError);
            }
            let range = crate::LbaRange {
                start: lba,
                blocks: n_blocks,
            };
            let mut at = lba;
            for n in discard_pieces(k, self.start_sector(), range) {
                let result = self
                    .transfer(Operation::Discard, n)
                    .finish(self.inner.trim(at, n));
                k.note_completion();
                result?;
                at += n;
            }
            return Ok(());
        }
        refuse_write(
            self.name,
            &self.warned,
            lba,
            u32::try_from(n_blocks).unwrap_or(u32::MAX),
        );
        Err(BlockIoError::ReadOnly)
    }
    /// The inner device's queue behind the same write gate.
    fn queue(&self) -> Option<Arc<dyn crate::BlockQueue>> {
        let _shared = SharedAllocScope::enter();
        let inner = self.inner.queue()?;
        let (knobs, staged, start_sector) = self.queue_stage();
        let queue = Arc::new(PolicyQueue {
            knobs,
            staged,
            start_sector,
            name: self.name,
            disk: self.disk,
            dev: self.dev,
            write_parent: self.write_parent,
            bytes_per_block: u64::from(self.lba_size()),
            real_flush: self.has_real_flush(),
            accounting: self.accounting.clone(),
            warned: AtomicBool::new(false),
            inner,
        });
        #[cfg(feature = "cgroup")]
        if let Some(unit) = self.cgroup_unit {
            return Some(Arc::new(crate::cgroup::CgroupQueue::new(
                queue,
                unit,
                self.lba_size(),
            )));
        }
        Some(queue)
    }
}

impl PolicyGuard {
    /// Charge a request of `blocks` to the running task's cgroup and hold
    /// it back for as long as `io.max` says ([`crate::cgroup`]).
    #[cfg(feature = "cgroup")]
    fn throttle(&self, dir: crate::cgroup::IoDir, blocks: u64) {
        let bytes = blocks.saturating_mul(u64::from(self.lba_size()));
        crate::cgroup::wait_sync(crate::cgroup::charge(self.cgroup_unit, dir, bytes));
    }

    fn transfer(&self, op: Operation, blocks: u64) -> crate::stats::Transfer {
        self.accounting
            .start(op, blocks.saturating_mul(u64::from(self.lba_size())))
    }

    fn refuse(&self, lba: u64, n_blocks: u16) -> Result<(), BlockIoError> {
        refuse_write(self.name, &self.warned, lba, n_blocks as u32);
        Err(BlockIoError::ReadOnly)
    }
}
