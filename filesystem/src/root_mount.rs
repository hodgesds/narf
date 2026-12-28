// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Root filesystem auto-mount.
//!
//! After the bus walker probes storage controllers and partition
//! scanners register per-partition block devices, this module
//! walks the block registry, detects each device's filesystem
//! type, and attempts to mount the first viable candidate on /.
//!
//! The selection policy is intentionally simple for v1:
//!
//! 1. Walk `narf_block::block_devices()` in registration order
//!    (which mirrors enumeration order — internal NVMe before
//!    USB MSC on most boots).
//! 2. For each device, call `narf_block::fs_detect::detect_filesystem`.
//! 3. If a known FS type matches, look up the registered driver
//!    factory in [`FS_FACTORIES`] and call it.
//! 4. First successful mount wins — subsequent partitions are
//!    left alone.
//!
//! Drivers register their `(FsType, factory_fn)` at boot time via
//! [`register_fs_factory`]. The factory takes a parent block
//! device and returns an `TcbArc<dyn FsInstance>` ready to mount.
//!
//! Per-device root-device selection (commonly `root=/dev/nvme0n1p2`
//! on Linux) is a follow-up — currently we mount the first
//! match, which is fine for the bring-up arc where the disk has
//! one filesystem partition.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use narf_block::fs_detect::{detect_filesystem, FsType};
use narf_block::BlockDeviceSync;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;

use crate::{FsError, FsInstance, TmpFs};

/// Driver-supplied factory: given a parent block device, build
/// the corresponding `FsInstance`. Returns an `FsError` on
/// superblock-validation failure (in which case the walker skips
/// this candidate and tries the next).
pub type FsFactory = fn(TcbArc<dyn BlockDeviceSync>) -> Result<TcbArc<dyn FsInstance>, FsError>;

static FS_FACTORIES: IrqSafeSpinLock<TcbVec<(FsType, FsFactory)>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// Register a driver-side factory for `fs_type`. Idempotent — a
/// later registration for the same type replaces the prior factory.
/// Drivers call this from their `Stage::Subsys` initcall so the
/// root-mount walker (`Stage::Late`) finds them.
pub fn register_fs_factory(fs_type: FsType, factory: FsFactory) {
    let mut g = FS_FACTORIES.lock();
    if let Some(slot) = g.iter_mut().find(|(t, _)| *t == fs_type) {
        slot.1 = factory;
    } else {
        g.push((fs_type, factory));
    }
}

/// Number of registered FS factories.
pub fn factory_count() -> usize {
    FS_FACTORIES.lock().len()
}

/// Look up the registered factory for a given FS type, if any.
pub fn lookup_factory(fs_type: FsType) -> Option<FsFactory> {
    FS_FACTORIES
        .lock()
        .iter()
        .find(|(t, _)| *t == fs_type)
        .map(|(_, f)| *f)
}

/// What `try_mount_root` produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountReport {
    /// Name of the block device the root mount used.
    pub device_name: String,
    /// FS type the device's superblock matched.
    pub fs_type: FsType,
}

/// CachyOS installs the firmware-visible EFI System Partition directly at
/// `/boot`; mounting it under `/boot/efi` leaves the fstab `/boot` unit
/// unsatisfied even though the FAT volume is available.
pub const EFI_SYSTEM_PARTITION_MOUNTPOINT: &str = "/boot";

/// Host-view path corresponding to `/boot` for the distro PID 1 rooted at
/// `/mnt`.  Keeping this separate from the firmware-facing mount makes the
/// same ESP visible before systemd evaluates the installed system's fstab.
pub const INSTALLED_ROOT_EFI_SYSTEM_PARTITION_MOUNTPOINT: &str = "/mnt/boot";

/// Errors specific to root-mount selection.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RootMountError {
    /// No registered block device carried a recognised filesystem.
    NoMountable,
    /// A candidate was found but its driver factory wasn't
    /// registered (e.g. the kernel was built without ext support
    /// and the only candidate is ext4).
    NoFactory(FsType),
    /// The driver factory failed superblock validation. Surfaces
    /// the driver's `FsError` so the boot log can explain why.
    FactoryFailed(FsType, FsError),
    /// `rootfstype=<name>` was given and this candidate is not that
    /// type — or the name is not a built-in root type at all (a
    /// non-root or module filesystem). Linux restricts the root
    /// mount to the named type (`init/do_mounts.c`); NARF never
    /// autoloads an `fs-<name>` module for root and never silently
    /// mounts a different type than the command line named, so the
    /// candidate is refused and the refusal is the boot error.
    RootFstypeRefused(FsType),
    /// `root=<spec>` (or, for the ESP mount, `narf.esp_rw=PARTUUID=`) was
    /// given but no registered block device matched. We refuse to silently
    /// mount a different volume.
    SelectorNoMatch,
    /// A selected LUKS container could not be opened by the installed boot
    /// credential provider or failed authenticated metadata/keyslot checks.
    LuksUnlock(narf_block::encrypted::LuksOpenError),
    /// The decrypted view could not be registered (including a name collision).
    LuksMapping(narf_block::BlockIoError),
    /// The selected root filesystem was found, but construction of its
    /// session-writable tmpfs overlay failed.
    TmpfsOverlay(FsError),
    /// Every otherwise-eligible device was skipped because
    /// `narf.disks=boot-only` restricts automatic mounts to the identified
    /// boot medium (see [`narf_block::disk_policy`]).
    BootOnly,
    /// `narf.disks=root-ro|root-rw` refused to designate the matched volume
    /// as the root (wrong UUID form, identity mismatch, not btrfs, ...), or
    /// `narf.esp_rw=` the matched ESP (not FAT, duplicate PARTUUID, ...).
    Designate(narf_block::disk_policy::PolicyError),
}

/// Set when the selected installed root's `/etc/fstab` mounts a vfat
/// filesystem itself (CachyOS: the ESP at `/boot/efi`). The ESP is then left
/// for systemd's fstab mount unit instead of being pre-mounted at the
/// installed root's `/boot`, which would hide the root's own `/boot`.
static INSTALLED_ROOT_HAS_OWN_ESP_MOUNT: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Whether an fstab text has an entry of type `vfat`/`fat`/`msdos`.
pub fn fstab_mounts_vfat(fstab: &str) -> bool {
    fstab.lines().any(|line| {
        let line = line.trim_start();
        if line.starts_with('#') {
            return false;
        }
        matches!(
            line.split_ascii_whitespace().nth(2),
            Some("vfat" | "fat" | "msdos")
        )
    })
}

/// Read `etc/fstab` from a not-yet-mounted root and test it.
fn installed_fstab_mounts_esp(fs: &dyn FsInstance) -> bool {
    let Ok(file) = crate::resolve(fs.root(), "etc/fstab") else {
        return false;
    };
    let size = (file.stat().size as usize).min(64 * 1024);
    let mut buf = alloc::vec![0u8; size];
    let mut done = 0;
    while done < size {
        match narf_scheduler::block_on(file.read(done as u64, &mut buf[done..])) {
            Ok(0) | Err(_) => break,
            Ok(n) => done += n,
        }
    }
    core::str::from_utf8(&buf[..done]).is_ok_and(fstab_mounts_vfat)
}

/// See [`INSTALLED_ROOT_HAS_OWN_ESP_MOUNT`].
pub fn installed_root_mounts_own_esp() -> bool {
    INSTALLED_ROOT_HAS_OWN_ESP_MOUNT.load(core::sync::atomic::Ordering::Acquire)
}

/// Policy applied after the selected root filesystem has been constructed but
/// before it is attached at `/`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RootMountOptions {
    /// Place a writable tmpfs upper over the selected filesystem. Reads still
    /// resolve from the selected filesystem, while all mutations are copied up
    /// into RAM and vanish at shutdown.
    pub tmpfs_overlay: bool,
    /// Construct the filesystem read-only (a btrfs volume then starts no
    /// commit timer).
    pub read_only: bool,
    /// `rootflags=`: the filesystem data string, e.g. `subvol=/@`. When set,
    /// the root is built through the named `mount -t <type>` constructor so
    /// it honours exactly what `mount(2)` would.
    pub flags: Option<String>,
    /// `rootfstype=`: restrict the root mount to this type name.
    /// `None` detects from the superblock (the default boot path,
    /// unchanged). A name that is not a built-in root type refuses
    /// every candidate — see [`RootMountError::RootFstypeRefused`].
    pub fstype: Option<String>,
    /// Call [`narf_block::disk_policy::designate_root`] for the matched
    /// device before mounting it (`narf.disks=root-ro|root-rw`).
    pub designate: bool,
}

/// How the root selected on the command line is attached, as a function of
/// the disk policy (`narf.disks=`), whether the installed distro init
/// runs as PID 1, and the command line's `ro` / `rw`.
///
/// - `root-ro`: the root is always constructed read-only. A distro PID 1
///   gets the session-writable tmpfs overlay over it, so init sees a
///   writable `/` while not one byte reaches the disk.
/// - `root-rw`: the real root is the writable root, with no overlay. Only an
///   explicit `ro` keeps it read-only; the command line's default (neither
///   `ro` nor `rw`) is treated as `rw`, because NARF cannot later flip a
///   constructed btrfs volume to read-write the way `systemd-remount-fs`
///   expects.
/// - `all` (the default): mount the real root read/write, unless `ro` was
///   requested. An installed init does not implicitly opt into an overlay.
/// - `boot-only` retains the removable-media session overlay.
pub fn plan_root(
    policy: narf_block::disk_policy::DiskPolicy,
    distro_pid1: bool,
    spec: &crate::root_selector::RootSpec,
) -> RootMountOptions {
    use crate::root_selector::RootAccess;
    use narf_block::disk_policy::DiskPolicy;
    let explicit_ro = spec.access == RootAccess::ReadOnly;
    let (read_only, tmpfs_overlay, designate) = match policy {
        DiskPolicy::RootRo => (true, distro_pid1, true),
        DiskPolicy::RootRw => (explicit_ro, false, true),
        DiskPolicy::All => (explicit_ro, false, false),
        DiskPolicy::BootOnly => (explicit_ro, distro_pid1 && spec.selector.is_some(), false),
    };
    RootMountOptions {
        tmpfs_overlay,
        read_only,
        flags: spec.flags.clone(),
        fstype: spec.fstype.clone(),
        designate: designate && spec.selector.is_some(),
    }
}

/// `mount -t` name of the constructor matching a detected filesystem.
pub fn fstype_name(fs_type: FsType) -> Option<&'static str> {
    match fs_type {
        FsType::Btrfs => Some("btrfs"),
        FsType::Ext => Some("ext4"),
        FsType::Fat => Some("vfat"),
        _ => None,
    }
}

/// The detected type a `rootfstype=` name selects, if it is a
/// built-in root type. Aliases follow the registered constructors:
/// the ext driver registers `ext2`/`ext3`/`ext4`, FAT registers
/// `vfat` (with `fat`/`msdos` as the names Linux's `vfat` driver
/// also answers to). Every other name — a non-root built-in
/// (`minix`, `squashfs`, ...), a module type, or an unknown string
/// — selects nothing: root filesystems stay built-in and there is
/// no `fs-<name>` autoload (issue #2952), so such a name can never
/// be satisfied at root-mount time.
pub fn rootfstype_detect(name: &str) -> Option<FsType> {
    match name {
        "btrfs" => Some(FsType::Btrfs),
        "ext2" | "ext3" | "ext4" => Some(FsType::Ext),
        "vfat" | "fat" | "msdos" => Some(FsType::Fat),
        _ => None,
    }
}

/// Whether a candidate detected as `detect` may mount under
/// `rootfstype=` `requested` (`None` = detect, always allowed).
pub fn rootfstype_allows(requested: Option<&str>, detect: FsType) -> bool {
    match requested {
        None => true,
        Some(name) => rootfstype_detect(name) == Some(detect),
    }
}

/// Build the root filesystem on `entry` through the named `mount -t`
/// constructor, so `rootflags=` and read-only construction mean exactly what
/// they mean to `mount(2)`.
fn build_named_root(
    detect: FsType,
    source: &str,
    options: &RootMountOptions,
) -> Result<TcbArc<dyn FsInstance>, RootMountError> {
    let name = fstype_name(detect).ok_or(RootMountError::NoFactory(detect))?;
    let fs_type = crate::lookup_fstype(name).ok_or(RootMountError::NoFactory(detect))?;
    let mut data = String::from(options.flags.as_deref().unwrap_or(""));
    // Under `narf.disks=root-ro` nothing may write to the disk, the replay of
    // a log a crash left included; without this the root would not mount.
    if detect == FsType::Btrfs
        && options.read_only
        && narf_block::disk_policy::policy() == narf_block::disk_policy::DiskPolicy::RootRo
    {
        data.push_str(",rescue=nologreplay");
    }
    fs_type
        .init(&crate::MountRequest {
            fs_type: name,
            source,
            options: &data,
            uid: 0,
            gid: 0,
            umask: 0o022,
            initial_namespace: true,
            read_only: options.read_only,
        })
        .map_err(|error| RootMountError::FactoryFailed(detect, error))
}

/// Name reported by the session-writable root overlay.
pub const ROOT_TMPFS_OVERLAY_NAME: &str = "root-tmpfs-overlay";

/// Build a writable, session-only root view over an immutable filesystem.
///
/// The upper uses Linux-compatible tmpfs defaults, including a capacity limit
/// of half of managed RAM.  Root ownership and mode are copied from the lower
/// root so mounting the overlay cannot weaken the installed system's top-level
/// DAC policy before any copy-up occurs.
pub fn tmpfs_overlay_root(
    lower: TcbArc<dyn FsInstance>,
) -> Result<TcbArc<dyn FsInstance>, FsError> {
    let lower_root = lower.root();
    let (uid, gid) = lower_root.dir_owners();
    let upper = TmpFs::from_options("mode=0755", uid, gid)?;
    let upper_root = upper.root();
    upper_root.set_dir_mode(lower_root.dir_mode());
    upper_root.set_dir_owners(uid, gid);
    Ok(TcbArc::new(
        crate::overlayfs::OverlayFs::new(
            ROOT_TMPFS_OVERLAY_NAME,
            upper_root,
            alloc::vec![lower_root],
        )
        // The lower's directories may hold only a weak reference to their
        // volume (btrfs); the overlay is now the volume's owner.
        .pin_instance(lower),
    ))
}

/// Registered block devices boot-time code may automatically mount, plus the
/// number skipped because `narf.disks=boot-only` restricts automatic mounts
/// to the identified boot medium ([`narf_block::disk_policy`]).
pub fn automount_devices() -> (alloc::vec::Vec<narf_block::RegisteredBlockDevice>, usize) {
    let all = narf_block::block_devices();
    let total = all.len();
    let allowed: alloc::vec::Vec<_> = all
        .into_iter()
        .filter(|entry| narf_block::disk_policy::automount_allowed(entry.name))
        .collect();
    let skipped = total - allowed.len();
    (allowed, skipped)
}

/// Whether `entry` is on a disk made to be taken out: USB mass storage, or an
/// SD card (`sdhci0`, `mmcblk0`, and `sd<N>` from the `sdhci` module). An eMMC
/// (`emmc0`) is soldered in and counts as built in.
fn on_removable_disk(entry: &narf_block::RegisteredBlockDevice) -> bool {
    let disk = entry.parent.unwrap_or(entry.name);
    ["usb-msc", "sdhci", "mmcblk"]
        .iter()
        .any(|prefix| disk.starts_with(*prefix))
        || disk
            .strip_prefix("sd")
            .is_some_and(|number| number.starts_with(|c: char| c.is_ascii_digit()))
}

/// Whether `entry` carries the identity `selector` names, by what the
/// partition scanner recorded or, for a disk without partitions, by its own
/// superblock. A device name is no identity.
fn carries_identity(
    entry: &narf_block::RegisteredBlockDevice,
    selector: &crate::root_selector::RootSelector,
) -> bool {
    use crate::root_selector::RootSelector;
    match (selector, &entry.partition) {
        (RootSelector::ByName(_), _) => false,
        (RootSelector::ByPartLabel(label), Some(meta)) => meta.partlabel == *label,
        (RootSelector::ByPartUuid(uuid), Some(meta)) => meta.partuuid.eq_ignore_ascii_case(uuid),
        (RootSelector::ByFsUuid(uuid), Some(meta)) => meta.fs_uuid.eq_ignore_ascii_case(uuid),
        (RootSelector::ByFsUuid(uuid), None) => {
            narf_block::partition::discover_volume_uuid(entry.dev.as_ref())
                .is_some_and(|found| found.eq_ignore_ascii_case(uuid))
        }
        (_, None) => false,
    }
}

/// The registered block devices in the order an identity (a filesystem UUID,
/// partition UUID or partition label) is looked up in: registration order, with
/// every built-in disk before the removable ones. An identity is meant to be
/// unique, so when both kinds carry it one is a copy, and the buses may be
/// probed in any order.
pub(crate) fn built_in_first() -> Vec<narf_block::RegisteredBlockDevice> {
    let mut devices = narf_block::block_devices();
    devices.sort_by_key(on_removable_disk);
    devices
}

/// The registered block devices in the order the root walk tries them:
/// [`built_in_first`] for an identity (`UUID=`, `PARTUUID=`, `PARTLABEL=`),
/// registration order otherwise.
pub(crate) fn walk_order(
    selector: Option<&crate::root_selector::RootSelector>,
) -> Vec<narf_block::RegisteredBlockDevice> {
    if selector.is_some_and(|selector| !selector.is_name_only()) {
        built_in_first()
    } else {
        narf_block::block_devices()
    }
}

/// The names of the removable disks that carry the identity `selector` names
/// as well, when the root was taken from the built-in disk `root`.
pub(crate) fn passed_over(
    root: &narf_block::RegisteredBlockDevice,
    devices: &[narf_block::RegisteredBlockDevice],
    selector: &crate::root_selector::RootSelector,
) -> Vec<&'static str> {
    if on_removable_disk(root) {
        return Vec::new();
    }
    devices
        .iter()
        .filter(|other| {
            on_removable_disk(other)
                && narf_block::disk_policy::automount_allowed(other.name)
                && carries_identity(other, selector)
        })
        .map(|other| other.name)
        .collect()
}

/// Say which removable disks a mounted root was preferred to, and how to
/// select one of them.
#[inline(never)]
fn report_passed_over(
    root: &narf_block::RegisteredBlockDevice,
    devices: &[narf_block::RegisteredBlockDevice],
    selector: &crate::root_selector::RootSelector,
) {
    use core::fmt::Write as _;
    for name in passed_over(root, devices, selector) {
        let _ = writeln!(
            narf_console::Writer,
            "  root-mount: {name} matches root= as well; built-in {} is used, root=/dev/{name} selects the other",
            root.name
        );
    }
}

/// Walk the block registry and mount the first viable filesystem on /.
/// Returns the report so the boot log knows what got mounted.
///
/// Selection policy:
/// - If `narf_boot::cmdline()` carries `root=<spec>`, only consider
///   devices that match the spec; no-match → return
///   `RootMountError::SelectorNoMatch`. When a removable disk and a
///   built-in one carry the same identity, the built-in one is tried first.
/// - Otherwise, fall back to "first detected FS wins" in
///   registration order — the existing behaviour.
pub fn try_mount_root(
    authority: &narf_capabilities::Cap<crate::MountPoint, narf_capabilities::Grant>,
) -> Result<MountReport, RootMountError> {
    let spec = crate::root_selector::RootSpec::from_cmdline(narf_boot::cmdline());
    // Installed Linux userspace persists state on the real root by default.
    // Explicit read-only and overlay policies are resolved by `plan_root`;
    // the selector-free installed-root fallback at `/mnt` uses the same plan.
    let options = plan_root(
        narf_block::disk_policy::policy(),
        narf_boot::args().has_distro_init(),
        &spec,
    );
    let result = try_mount_root_with_options(authority, spec.selector.as_ref(), options);
    if (narf_boot::args().value("rd.luks.key").is_some()
        || narf_boot::args().value("rd.luks.prompt").is_some())
        && result.is_err()
    {
        let (blocks, bus, storage, bound, failed) =
            report_root_failure(spec.selector.as_ref(), &result);
        panic!(
            "encrypted root required; refusing initramfs fallback: {:?}\n\
             root inventory: block={blocks} bus={bus} storage={storage} \
             storage_bound={bound} failed_probes={failed}",
            result
        );
    }
    result
}

/// Failure-only inventory: root selection can fail before a filesystem exists
/// to persist a boot log. Use cached registry metadata, without more disk I/O.
fn report_root_failure(
    selector: Option<&crate::root_selector::RootSelector>,
    result: &Result<MountReport, RootMountError>,
) -> (usize, usize, usize, usize, usize) {
    use core::fmt::Write as _;
    let devices = narf_block::block_devices();
    let _ = writeln!(
        narf_console::Writer,
        "root-mount: {selector:?}: {result:?}; {} registered block device(s)",
        devices.len()
    );
    for entry in devices.iter().take(32) {
        let uuid = entry.partition.as_ref().map(|meta| meta.fs_uuid.as_str());
        let _ = writeln!(
            narf_console::Writer,
            "root-mount: device={} volume_uuid={uuid:?} eligible={}",
            entry.name,
            narf_block::disk_policy::automount_allowed(entry.name)
        );
    }
    if devices.len() > 32 {
        let _ = writeln!(narf_console::Writer, "root-mount: further devices omitted");
    }
    let bus_devices = narf_bus::devices();
    let bound = narf_bus::driver_match::bound_devices();
    let failed = narf_bus::driver_match::failed_count();
    let _ = writeln!(
        narf_console::Writer,
        "root-mount: bus devices={} bound={} failed probes={}",
        bus_devices.len(),
        bound.len(),
        failed
    );
    for device in bus_devices
        .iter()
        .filter(|device| device.id.class >> 16 == 0x01)
        .take(16)
    {
        let driver = bound
            .iter()
            .find(|(candidate, _)| candidate.addr == device.addr)
            .map(|(_, name)| *name);
        let _ = writeln!(
            narf_console::Writer,
            "root-mount: storage {:?} {:04x}:{:04x} class={:06x} driver={driver:?}",
            device.addr,
            device.id.vendor,
            device.id.device,
            device.id.class
        );
    }
    (
        devices.len(),
        bus_devices.len(),
        bus_devices
            .iter()
            .filter(|device| device.id.class >> 16 == 0x01)
            .count(),
        bound
            .iter()
            .filter(|(device, _)| device.id.class >> 16 == 0x01)
            .count(),
        failed,
    )
}

/// Identify the container before filesystem signatures: encrypted keyslot
/// bytes may themselves happen to contain a filesystem magic value.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RootVolumeKind {
    Luks,
    Filesystem(FsType),
}

pub(crate) fn root_volume_kind(
    dev: &TcbArc<dyn BlockDeviceSync>,
) -> Result<Option<RootVolumeKind>, RootMountError> {
    match narf_block::encrypted::probe_luks_volume(dev.as_ref()) {
        Ok(Some(_)) => Ok(Some(RootVolumeKind::Luks)),
        Ok(None) => Ok(detect_filesystem(dev)
            .ok()
            .flatten()
            .map(RootVolumeKind::Filesystem)),
        Err(error) => Err(RootMountError::LuksUnlock(error)),
    }
}

/// The boot-root mapping published for this candidate, withdrawn unless the
/// root mounted from it.
struct PendingRootMapping(Option<&'static str>);

impl Drop for PendingRootMapping {
    fn drop(&mut self) {
        if let Some(registry_name) = self.0.take() {
            crate::device_mapper::release_boot_root(registry_name);
        }
    }
}

/// The device-mapper name the initrd's `systemd-cryptsetup-generator` gives
/// the LUKS container whose header UUID is `header_uuid`: the name of the
/// last `rd.luks.name=<uuid>=<name>` / `luks.name=<uuid>=<name>` naming it
/// (the initrd strips the `rd.` prefix, so both count, in command-line
/// order), else `luks-<uuid>`, the UUID spelt as `rd.luks.uuid=` gave it
/// (without a `luks-` prefix) or, without one, as the header records it.
///
/// This is the name the installed system's `/etc/crypttab` uses for the
/// root (`luks-<uuid>` from the installer), so its `systemd-cryptsetup`
/// finds the volume already active instead of opening it a second time.
pub fn luks_mapping_name(args: &narf_boot::KernelCmdline<'_>, header_uuid: &str) -> String {
    let named = args
        .tokens()
        .filter_map(|token| {
            let (key, value) = token.split_once('=')?;
            matches!(key, "rd.luks.name" | "luks.name").then_some(value)
        })
        .filter_map(|value| {
            // `sscanf(value, "%m[0-9a-fA-F-]=%ms")`
            let (uuid, name) = value.split_once('=')?;
            let valid_uuid =
                !uuid.is_empty() && uuid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
            (valid_uuid && !name.is_empty() && uuid.eq_ignore_ascii_case(header_uuid))
                .then_some(name)
        })
        .last();
    if let Some(name) = named {
        return String::from(name);
    }
    let selected = args
        .value("rd.luks.uuid")
        .map(|uuid| uuid.strip_prefix("luks-").unwrap_or(uuid))
        .filter(|uuid| uuid.eq_ignore_ascii_case(header_uuid));
    match selected {
        Some(uuid) => alloc::format!("luks-{uuid}"),
        None => alloc::format!("luks-{}", header_uuid.to_ascii_lowercase()),
    }
}

/// Like [`try_mount_root`] but with the selector resolved already.
/// Boot path uses the wrapper above; tests call this with their own
/// selector so they don't need to munge the global cmdline.
pub fn try_mount_root_with(
    authority: &narf_capabilities::Cap<crate::MountPoint, narf_capabilities::Grant>,
    selector: Option<&crate::root_selector::RootSelector>,
) -> Result<MountReport, RootMountError> {
    try_mount_root_with_options(authority, selector, RootMountOptions::default())
}

/// Like [`try_mount_root_with`] with an explicit root-view policy.
///
/// Tests and non-systemd launchers normally use [`RootMountOptions::default`]
/// and mount the selected filesystem directly.  An installed distro launcher
/// sets [`RootMountOptions::tmpfs_overlay`] to preserve the immutable disk
/// image while giving the session a writable root.
pub fn try_mount_root_with_options(
    authority: &narf_capabilities::Cap<crate::MountPoint, narf_capabilities::Grant>,
    selector: Option<&crate::root_selector::RootSelector>,
    options: RootMountOptions,
) -> Result<MountReport, RootMountError> {
    let devices = walk_order(selector);
    let mut last_error: Option<RootMountError> = None;
    let mut saw_candidate = false;
    let mut skipped_by_policy = false;
    for entry in &devices {
        // `narf.disks=boot-only`: never mount (or even LUKS-probe) a disk
        // other than the identified boot medium, explicit root= included.
        if !narf_block::disk_policy::automount_allowed(entry.name) {
            skipped_by_policy = true;
            continue;
        }
        let outer_uuid_matches = selector.is_some_and(|selector| match selector {
            crate::root_selector::RootSelector::ByFsUuid(target) => entry
                .partition
                .as_ref()
                .is_some_and(|metadata| metadata.fs_uuid.eq_ignore_ascii_case(target)),
            _ => false,
        });
        // Selector filter: skip devices the cmdline doesn't ask
        // for. ByName matches the registry-string; ByPartLabel /
        // ByPartUuid match the GPT metadata the partition scanner
        // attached at register_block_device_with_meta time
        // (None = whole-disk parent, which never matches a
        // PARTLABEL/PARTUUID selector; an MBR partition has no
        // label).
        if let Some(sel) = selector {
            use crate::root_selector::RootSelector;
            match sel {
                RootSelector::ByName(_) => {
                    if !sel.matches_name(entry.name) {
                        continue;
                    }
                }
                RootSelector::ByPartLabel(target) => match &entry.partition {
                    Some(m) if &m.partlabel == target => {}
                    _ => continue,
                },
                RootSelector::ByPartUuid(target) => match &entry.partition {
                    Some(m) if m.partuuid.eq_ignore_ascii_case(target) => {}
                    _ => continue,
                },
                // Resolve this after an optional LUKS open so UUID= may name
                // either the outer container or the filesystem inside it.
                RootSelector::ByFsUuid(_) => {}
            }
        }
        if !matches!(
            selector,
            Some(crate::root_selector::RootSelector::ByFsUuid(_))
        ) {
            saw_candidate = true;
        }
        let mut dev = entry.dev.clone();
        let mut unlocked_luks = None;
        let detect = match root_volume_kind(&dev) {
            Ok(Some(RootVolumeKind::Filesystem(t))) => t,
            Ok(Some(RootVolumeKind::Luks)) => {
                match narf_block::encrypted::open_luks_with_provider(dev.clone()) {
                    Ok(unlocked) => {
                        let detected = narf_block::fs_detect::detect_filesystem_sync(&unlocked);
                        unlocked_luks = Some(unlocked);
                        match detected {
                            Ok(Some(t)) => t,
                            Ok(None) | Err(_) => continue,
                        }
                    }
                    Err(narf_block::encrypted::LuksOpenError::NotLuks) => continue,
                    Err(error) => {
                        last_error = Some(RootMountError::LuksUnlock(error));
                        continue;
                    }
                }
            }
            Ok(None) => continue,
            Err(error) => {
                last_error = Some(error);
                continue;
            }
        };
        if unlocked_luks.is_none()
            && (narf_boot::args().value("rd.luks.key").is_some()
                || narf_boot::args().value("rd.luks.prompt").is_some())
        {
            continue;
        }
        // `rootfstype=` restricts the mount to the named built-in
        // root type. A mismatch (or a non-root/module name, which
        // selects nothing) refuses this candidate instead of
        // silently mounting whatever detection found.
        if !rootfstype_allows(options.fstype.as_deref(), detect) {
            last_error = Some(RootMountError::RootFstypeRefused(detect));
            continue;
        }
        if let Some(crate::root_selector::RootSelector::ByFsUuid(target)) = selector {
            let volume: &dyn BlockDeviceSync = unlocked_luks.as_ref().map_or(dev.as_ref(), |v| v);
            let inner_uuid_matches = narf_block::partition::discover_volume_uuid(volume)
                .is_some_and(|uuid| uuid.eq_ignore_ascii_case(target));
            if !outer_uuid_matches && !inner_uuid_matches {
                continue;
            }
            saw_candidate = true;
        }
        // `narf.disks=root-ro|root-rw`: hand the matched volume to the disk
        // policy, which re-verifies its identity and from then on decides
        // what may be written. A refusal is final: never mount a root the
        // policy did not accept.
        // A retry of the same root (the boot path falls back to a second
        // walk after a failed mount) finds it designated already.
        let already = narf_block::disk_policy::designated_root() == Some(entry.name);
        if options.designate && !already {
            let designated = selector
                .and_then(|sel| match sel {
                    crate::root_selector::RootSelector::ByFsUuid(uuid) => {
                        crate::root_selector::parse_uuid_bytes(uuid)
                    }
                    _ => None,
                })
                .ok_or(narf_block::disk_policy::PolicyError::NoRootUuidArg)
                .and_then(|uuid| match unlocked_luks.as_ref() {
                    Some(view) => {
                        narf_block::disk_policy::designate_encrypted_root(entry.name, uuid, view)
                    }
                    None => narf_block::disk_policy::designate_root(entry.name, uuid),
                });
            if let Err(error) = designated {
                return Err(RootMountError::Designate(error));
            }
        }
        // An unlocked root becomes the device-mapper mapping the initrd's
        // cryptsetup would have made (`dm-<minor>`, `/dev/mapper/<name>`),
        // keeping exactly the container's write authority.
        let mut mapping = PendingRootMapping(None);
        let (device_name, source) = if let Some(unlocked) = unlocked_luks {
            let volume = narf_block::encrypted::probe_luks_volume(dev.as_ref())
                .ok()
                .flatten()
                .ok_or(RootMountError::LuksMapping(
                    narf_block::BlockIoError::DeviceRemoved,
                ))?;
            let name = luks_mapping_name(&narf_boot::args(), &volume.uuid);
            let uuid = crate::device_mapper::luks_dm_uuid(volume.version, &volume.uuid, &name);
            let registry_name =
                crate::device_mapper::activate_boot_root(&name, &uuid, entry.name, unlocked)
                    .map_err(RootMountError::LuksMapping)?;
            mapping.0 = Some(registry_name);
            dev = narf_block::find_block_device(registry_name).ok_or(
                RootMountError::LuksMapping(narf_block::BlockIoError::DeviceRemoved),
            )?;
            (registry_name, alloc::format!("/dev/mapper/{name}"))
        } else {
            (entry.name, alloc::format!("/dev/{}", entry.name))
        };
        let fs = if options.flags.is_some()
            || options.read_only
            || options.designate
            || (selector.is_some() && matches!(detect, FsType::Btrfs | FsType::Ext))
        {
            match build_named_root(detect, &source, &options) {
                Ok(fs) => fs,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            }
        } else {
            let factory = match lookup_factory(detect) {
                Some(f) => f,
                None => {
                    last_error = Some(RootMountError::NoFactory(detect));
                    continue;
                }
            };
            match factory(dev.clone()) {
                Ok(f) => f,
                Err(e) => {
                    last_error = Some(RootMountError::FactoryFailed(detect, e));
                    continue;
                }
            }
        };
        if selector.is_some() || options.tmpfs_overlay || options.designate {
            INSTALLED_ROOT_HAS_OWN_ESP_MOUNT.store(
                installed_fstab_mounts_esp(fs.as_ref()),
                core::sync::atomic::Ordering::Release,
            );
        }
        // Mount on /. mount_arc returns the per-mount handle; we
        // discard it — root unmount on shutdown will use a separate
        // boot-time-stashed handle (follow-up).
        let fs = if options.tmpfs_overlay {
            tmpfs_overlay_root(fs).map_err(RootMountError::TmpfsOverlay)?
        } else {
            fs
        };
        // The kernel mounts the root from its device, as `mount_root_generic`
        // does from `/dev/root`; the device node is what `/proc/mounts`
        // names (`mnt_devname`, for a filesystem without `show_devname`).
        // An unlocked root is named as the initrd mounted it: its mapper link.
        let _handle = crate::registry()
            .mount_arc_with_source(
                authority,
                "/",
                fs.clone(),
                crate::mnt_flags::RELATIME,
                Some(&source),
            )
            .map_err(|e| RootMountError::FactoryFailed(detect, e))?;
        mapping.0 = None;
        if !options.read_only
            && !options.tmpfs_overlay
            && !fs.always_read_only()
            && !dev.is_read_only()
            && matches!(detect, FsType::Btrfs | FsType::Ext)
            && crate::root_bootlog::enabled(narf_boot::cmdline())
        {
            crate::root_bootlog::start(fs.as_ref());
        }
        if let Some(selector) = selector {
            report_passed_over(entry, &devices, selector);
        }
        return Ok(MountReport {
            device_name: String::from(device_name),
            fs_type: detect,
        });
    }
    // Every explicit selector is strict. Silent fallback to a wrong device is
    // worse than refusing, including for UUID now that the block scanner and
    // decrypted adapter both expose immutable volume identifiers.
    if selector.is_some() && !saw_candidate {
        if let Some(error @ RootMountError::LuksUnlock(_)) = last_error {
            return Err(error);
        }
        if skipped_by_policy {
            return Err(RootMountError::BootOnly);
        }
        return Err(RootMountError::SelectorNoMatch);
    }
    Err(
        last_error.unwrap_or(if skipped_by_policy && !saw_candidate {
            RootMountError::BootOnly
        } else {
            RootMountError::NoMountable
        }),
    )
}

/// Mount the GPT EFI System Partition at NARF's `/boot` and the installed
/// system's `/mnt/boot` (visible as `/boot` to its rooted PID 1).
///
/// Selection is deliberately semantic: only a partition whose GPT *type*
/// GUID is the UEFI ESP GUID is eligible.  The implementation never depends
/// on names such as `vblk0p1`, labels such as `EFI`, or this test VM's FAT
/// volume UUID.  An ESP must also prove to be FAT before its registered
/// factory is invoked.
///
/// Under `narf.disks=boot-only|root-ro`, `narf.esp_rw=PARTUUID=<uuid>` names
/// the one ESP to mount (a self-update boot staging on the machine's own
/// ESP): only the partition with that GPT unique GUID is considered, and
/// [`narf_block::disk_policy::designate_esp`] makes exactly it writable
/// before the FAT volume is built. No other ESP is mounted then; when none
/// matches, [`RootMountError::SelectorNoMatch`].
pub fn try_mount_efi_system_partition(
    authority: &narf_capabilities::Cap<crate::MountPoint, narf_capabilities::Grant>,
) -> Result<MountReport, RootMountError> {
    let named = narf_block::disk_policy::esp_rw_partuuid_arg();
    let mut last_error = named.map(|_| RootMountError::SelectorNoMatch);
    for entry in narf_block::block_devices() {
        if !entry
            .partition
            .as_ref()
            .is_some_and(narf_block::registry::PartitionMetadata::is_efi_system_partition)
        {
            continue;
        }
        if let Some(want) = named {
            // `narf.esp_rw=PARTUUID=`: the named ESP only, made writable
            // (and nothing else) before it is mounted.
            let partuuid = entry
                .partition
                .as_ref()
                .and_then(|meta| narf_block::partition::parse_uuid(&meta.partuuid));
            if partuuid != Some(want) {
                continue;
            }
            if let Err(error) = narf_block::disk_policy::designate_esp(entry.name) {
                last_error = Some(RootMountError::Designate(error));
                continue;
            }
        } else if !narf_block::disk_policy::automount_allowed(entry.name) {
            // `narf.disks=boot-only`: the machine's own ESP (e.g. the
            // installed OS's) is never mounted; only the identified boot
            // medium's is.
            last_error = Some(RootMountError::BootOnly);
            continue;
        }
        let dev = entry.dev.clone();
        let detect = match detect_filesystem(&dev) {
            Ok(Some(FsType::Fat)) => FsType::Fat,
            Ok(Some(_)) | Ok(None) | Err(_) => continue,
        };
        let factory = match lookup_factory(detect) {
            Some(factory) => factory,
            None => {
                last_error = Some(RootMountError::NoFactory(detect));
                continue;
            }
        };
        let fs = match factory(dev) {
            Ok(fs) => fs,
            Err(error) => {
                last_error = Some(RootMountError::FactoryFailed(detect, error));
                continue;
            }
        };
        let devname = alloc::format!("/dev/{}", entry.name);
        let boot_handle = crate::registry()
            .mount_arc_with_source(
                authority,
                EFI_SYSTEM_PARTITION_MOUNTPOINT,
                fs.clone(),
                crate::mnt_flags::RELATIME,
                Some(&devname),
            )
            .map_err(|error| RootMountError::FactoryFailed(detect, error))?;
        if installed_root_mounts_own_esp() {
            // The installed root's fstab mounts the ESP itself (CachyOS:
            // `/boot/efi`); systemd's mount unit does that. Pre-mounting it at
            // the installed root's `/boot` would hide the kernels there.
            return Ok(MountReport {
                device_name: String::from(entry.name),
                fs_type: detect,
            });
        }
        if let Err(error) = crate::registry().mount_arc_with_source(
            authority,
            INSTALLED_ROOT_EFI_SYSTEM_PARTITION_MOUNTPOINT,
            fs,
            crate::mnt_flags::RELATIME,
            Some(&devname),
        ) {
            // Do not report a half-mounted ESP.  The handle was minted by the
            // first attach and remains live here, so rollback is best-effort
            // only in the face of an internal registry inconsistency.
            let _ = crate::registry().unmount(&boot_handle, EFI_SYSTEM_PARTITION_MOUNTPOINT);
            return Err(RootMountError::FactoryFailed(detect, error));
        }
        return Ok(MountReport {
            device_name: String::from(entry.name),
            fs_type: detect,
        });
    }
    Err(last_error.unwrap_or(RootMountError::NoMountable))
}

#[doc(hidden)]
pub fn __reset_for_test() {
    FS_FACTORIES.lock().clear();
}
