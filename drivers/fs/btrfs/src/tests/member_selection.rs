// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which of the scanned disks a mount assembles (Linux `device_list_add`,
//! `btrfs_free_extra_devids`): the named disk keeps its devid unless a newer
//! commit shows that it was replaced, other disks are members only when the
//! filesystem lists them, and a mounted filesystem is never handed out for
//! another disk with its fsid.

use super::*;
use narf_block::{BlockDeviceSync, DiskIdentity, SyncBlock};
use narf_filesystem::FsInstance;
use narf_lib::tcb_arena::TcbArc;

/// `generation`, `num_devices`, `nodesize`, `dev_item.devid` and
/// `dev_item.uuid` in the superblock.
const GENERATION: usize = 72;
const NUM_DEVICES: usize = 136;
const NODESIZE: usize = 148;
const DEVID: usize = format::SUPERBLOCK_DEV_ITEM_OFFSET;
const DEV_UUID: usize = format::SUPERBLOCK_DEV_ITEM_OFFSET + format::DEV_ITEM_UUID;

/// LBAs of a superblock copy on a [`WritableSparseDevice`].
const SUPER_BLOCKS: u16 = (format::SUPERBLOCK_SIZE / 512) as u16;

type Disk = TcbArc<WritableSparseDevice>;
type Volume = TcbArc<BtrfsVolume<SyncBlock>>;

fn read_super(disk: &Disk, offset: u64) -> Result<Vec<u8>, &'static str> {
    let mut raw = alloc::vec![0u8; format::SUPERBLOCK_SIZE];
    disk.read(offset / 512, SUPER_BLOCKS, &mut raw)
        .map_err(|_| "superblock read failed")?;
    Ok(raw)
}

fn write_super(disk: &Disk, offset: u64, raw: &[u8]) -> Result<(), &'static str> {
    disk.write(offset / 512, SUPER_BLOCKS, raw)
        .map_err(|_| "superblock write failed")
}

/// A copy of `disk` whose primary superblock was changed by `edit` and
/// checksummed again.
fn copy_with(disk: &Disk, edit: impl FnOnce(&mut [u8])) -> Result<Disk, &'static str> {
    let copy = disk.clone_image();
    let mut raw = read_super(&copy, format::SUPERBLOCK_OFFSET)?;
    edit(&mut raw);
    let kind = format::Superblock::checksum_type(&raw).map_err(|_| "checksum type")?;
    checksum::stamp_block(kind, &mut raw).map_err(|_| "superblock checksum")?;
    write_super(&copy, format::SUPERBLOCK_OFFSET, &raw)?;
    Ok(copy)
}

fn put(raw: &mut [u8], at: usize, value: u64) {
    raw[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn as_source(disk: &Disk) -> TcbArc<dyn BlockDeviceSync> {
    disk.clone()
}

/// Whether `vol` runs on exactly `disks`, in devid order.
fn runs_on(vol: &Volume, disks: &[&Disk]) -> bool {
    let members = vol.member_devices();
    members.len() == disks.len()
        && members
            .iter()
            .zip(disks)
            .all(|(member, disk)| TcbArc::ptr_eq(&member.0, &as_source(disk)))
}

fn mount(disks: &[&Disk]) -> Result<Volume, &'static str> {
    let disks: Vec<Disk> = disks.iter().map(|disk| (*disk).clone()).collect();
    mount_writable_devices(&disks).map_err(|_| "the set did not mount")
}

fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// The disk a mount names keeps its place against every other disk with the
/// filesystem's UUID, whatever that one's generation, devid, device UUID or
/// geometry, and the mount succeeds as if the other were not there.
fn named_disk_keeps_its_devid() -> Result<(), &'static str> {
    let disk = writable_sparse(FIXTURE_FST_SPARSE);
    let raw = read_super(&disk, format::SUPERBLOCK_OFFSET)?;
    let sb = format::Superblock::decode(&raw).map_err(|_| "fixture superblock")?;
    let newer = sb.generation + 100;

    let same_device = copy_with(&disk, |raw| put(raw, GENERATION, newer))?;
    let same_devid = copy_with(&disk, |raw| {
        put(raw, GENERATION, newer);
        raw[DEV_UUID] ^= 0xff;
    })?;
    let next_devid = copy_with(&disk, |raw| {
        put(raw, GENERATION, newer);
        put(raw, NUM_DEVICES, 2);
        put(raw, DEVID, sb.devid + 1);
        raw[DEV_UUID] ^= 0xff;
    })?;
    let same_generation = copy_with(&disk, |raw| {
        put(raw, DEVID, sb.devid + 1);
        raw[DEV_UUID] ^= 0xff;
    })?;
    let geometry = copy_with(&disk, |raw| {
        put(raw, GENERATION, newer);
        raw[NODESIZE..NODESIZE + 4].copy_from_slice(&format::MAX_NODESIZE.to_le_bytes());
    })?;
    let others = [
        &same_device,
        &same_devid,
        &next_devid,
        &same_generation,
        &geometry,
    ];
    let judge = |vol: Volume| {
        if !runs_on(&vol, &[&disk]) {
            return Err("another disk was assembled into a single-device filesystem");
        }
        let live = vol.superblock();
        if (live.generation, live.root, live.num_devices) != (sb.generation, sb.root, 1) {
            return Err("another disk's superblock was mounted");
        }
        if !vol.supports_writes() {
            return Err("another disk made the filesystem read-only");
        }
        Ok(())
    };
    for other in others {
        judge(mount(&[&disk, other])?)?;
    }
    let mut all = alloc::vec![&disk];
    all.extend(others);
    judge(mount(&all)?)
}

fn smoke_btrfs_named_disk_keeps_its_devid() -> TestResult {
    verdict(named_disk_keeps_its_devid())
}
kernel_test_in!(
    "drivers/fs/btrfs/members",
    smoke_btrfs_named_disk_keeps_its_devid
);

/// The other members of a multi-device filesystem are the disks its chunk
/// tree lists, in whatever order they are scanned and whichever is named; a
/// disk it does not list neither displaces one nor stands in for a missing
/// one.
fn listed_disks_are_the_members() -> Result<(), &'static str> {
    let disks = writable_sparse_devices(FIXTURE_RAID1);
    let (one, two) = (&disks[0], &disks[1]);
    let raw = read_super(two, format::SUPERBLOCK_OFFSET)?;
    let sb = format::Superblock::decode(&raw).map_err(|_| "fixture superblock")?;
    let newer = sb.generation + 100;
    let unlisted = copy_with(two, |raw| {
        put(raw, GENERATION, newer);
        raw[DEV_UUID] ^= 0xff;
    })?;
    let copy = copy_with(two, |raw| put(raw, GENERATION, newer))?;

    for set in [
        &[one, two][..],
        &[two, one],
        &[one, &unlisted, two],
        &[one, two, &unlisted],
        &[one, &copy, two],
    ] {
        let vol = mount(set)?;
        if !runs_on(&vol, &[one, two]) {
            return Err("the listed disks are not the members");
        }
        if vol.superblock().generation != sb.generation || !vol.supports_writes() {
            return Err("a complete filesystem did not mount as it was committed");
        }
    }
    let vol = mount(&[one, &unlisted])?;
    if !runs_on(&vol, &[one]) || vol.superblock().generation != sb.generation {
        return Err("an unlisted disk stood in for the missing member");
    }
    if vol.supports_writes() {
        return Err("a filesystem with a member missing mounted writable");
    }
    Ok(())
}

fn smoke_btrfs_listed_disks_are_the_members() -> TestResult {
    verdict(listed_disks_are_the_members())
}
kernel_test_in!(
    "drivers/fs/btrfs/members",
    smoke_btrfs_listed_disks_are_the_members
);

/// A named member whose superblock missed the last commit still brings up the
/// filesystem as of that commit, from the member that has it.
fn member_behind_a_commit_follows_the_newer_one() -> Result<(), &'static str> {
    let disks = writable_sparse_devices(FIXTURE_RAID1);
    let (one, two) = (&disks[0], &disks[1]);
    let mut behind = Vec::new();
    for offset in format::SUPERBLOCK_MIRROR_OFFSETS {
        if offset + format::SUPERBLOCK_SIZE as u64 <= one.total {
            behind.push((offset, read_super(one, offset)?));
        }
    }
    let vol = mount(&[one, two])?;
    let before = vol.superblock().generation;
    if !matches!(poll_once(vol.root().create("committed")), Some(Ok(_)))
        || !matches!(poll_once(vol.sync_to_disk()), Some(Ok(_)))
    {
        return Err("the commit failed");
    }
    drop(vol);
    for (offset, raw) in &behind {
        write_super(one, *offset, raw)?;
    }
    let unlisted = copy_with(two, |raw| {
        put(raw, GENERATION, before + 1000);
        raw[DEV_UUID] ^= 0xff;
    })?;
    let vol = mount(&[one, &unlisted, two])?;
    let generation = vol.superblock().generation;
    if generation <= before || generation >= before + 1000 {
        return Err("the newest member's commit was not mounted");
    }
    if !runs_on(&vol, &[one, two]) || !vol.supports_writes() {
        return Err("a member behind by its superblock alone must stay writable");
    }
    if !matches!(poll_once(vol.root().lookup_async("committed")), Some(Ok(_))) {
        return Err("the last commit's file is missing");
    }
    Ok(())
}

fn smoke_btrfs_member_behind_a_commit_follows_the_newer_one() -> TestResult {
    verdict(member_behind_a_commit_follows_the_newer_one())
}
kernel_test_in!(
    "drivers/fs/btrfs/members",
    smoke_btrfs_member_behind_a_commit_follows_the_newer_one
);

/// A disk on a bus that a user plugs disks into.
#[derive(Debug)]
struct Plugged(Disk);

impl BlockDeviceSync for Plugged {
    fn lba_size(&self) -> u32 {
        self.0.lba_size()
    }
    fn capacity(&self) -> u64 {
        self.0.capacity()
    }
    fn read(&self, lba: u64, n: u16, out: &mut [u8]) -> Result<(), narf_block::BlockIoError> {
        self.0.read(lba, n, out)
    }
    fn write(&self, lba: u64, n: u16, data: &[u8]) -> Result<(), narf_block::BlockIoError> {
        self.0.write(lba, n, data)
    }
    fn topology(&self) -> narf_block::BlockTopology {
        narf_block::BlockTopology {
            external: true,
            ..Default::default()
        }
    }
}

/// An external disk is a member of a filesystem on an internal one at the
/// commit the internal disk has, and does not bring a newer one. A mount that
/// names the external disk goes by it.
fn external_disk_follows_the_named_one() -> Result<(), &'static str> {
    // `old` is `two` as it was before the last commit.
    let ([one, two, old], newest) = replaced_set()?;
    let external: TcbArc<dyn BlockDeviceSync> = TcbArc::new(Plugged(one));
    let (two, old) = (as_source(&two), as_source(&old));
    let mount = |set: [&TcbArc<dyn BlockDeviceSync>; 2]| {
        let devices = set.iter().map(|&disk| SyncBlock::new(disk.clone()));
        match poll_once(BtrfsVolume::mount_devices(
            devices.collect(),
            DomainId::DRIVER_0,
        )) {
            Some(Ok(vol)) => Ok(vol),
            _ => Err("the set did not mount"),
        }
    };
    let on = |vol: &Volume, disks: &[&TcbArc<dyn BlockDeviceSync>]| {
        let members = vol.member_devices();
        members.len() == disks.len()
            && members
                .iter()
                .zip(disks)
                .all(|(member, &disk)| TcbArc::ptr_eq(&member.0, disk))
    };

    let vol = mount([&old, &external])?;
    if !on(&vol, &[&old]) || vol.superblock().generation >= newest {
        return Err("an external disk decided which commit is mounted");
    }
    if vol.supports_writes() {
        return Err("a filesystem with a member left out mounted writable");
    }
    drop(vol);
    let vol = mount([&two, &external])?;
    if !on(&vol, &[&external, &two]) || !vol.supports_writes() {
        return Err("an external member at the same commit was left out");
    }
    drop(vol);
    let vol = mount([&external, &old])?;
    if !on(&vol, &[&external, &old]) || vol.superblock().generation != newest {
        return Err("the named external disk's commit was not mounted");
    }
    Ok(())
}

fn smoke_btrfs_external_disk_follows_the_named_one() -> TestResult {
    verdict(external_disk_follows_the_named_one())
}
kernel_test_in!(
    "drivers/fs/btrfs/members",
    smoke_btrfs_external_disk_follows_the_named_one
);

/// The two members of a filesystem, the disk that the second replaced, and the
/// generation of the commit that disk has missed.
fn replaced_set() -> Result<([Disk; 3], u64), &'static str> {
    let disks = writable_sparse_devices(FIXTURE_RAID1);
    let (one, two) = (&disks[0], &disks[1]);
    let old = two.clone_image();
    let vol = mount(&[one, two])?;
    let before = vol.superblock().generation;
    if !matches!(poll_once(vol.root().create("committed")), Some(Ok(_)))
        || !matches!(poll_once(vol.sync_to_disk()), Some(Ok(_)))
    {
        return Err("the commit failed");
    }
    drop(vol);
    let raw = read_super(one, format::SUPERBLOCK_OFFSET)?;
    let newest = format::Superblock::decode(&raw).map_err(|_| "committed superblock")?;
    if newest.generation <= before {
        return Err("the commit did not reach the disks");
    }
    Ok(([one.clone(), two.clone(), old], newest.generation))
}

/// A disk that was replaced and has come back does not take its place again,
/// although the mount names it: the members it lists are at a newer commit,
/// and so is the disk that now has its devid and device UUID.
fn replaced_disk_stays_replaced() -> Result<(), &'static str> {
    let ([one, two, old], newest) = replaced_set()?;
    let (one, two) = (&one, &two);
    for set in [&[&old, one, two][..], &[&old, two, one], &[one, &old, two]] {
        let vol = mount(set)?;
        if !runs_on(&vol, &[one, two]) {
            return Err("a replaced disk took the place of its replacement");
        }
        if vol.superblock().generation != newest || !vol.supports_writes() {
            return Err("the newest commit did not mount writable");
        }
        if !matches!(poll_once(vol.root().lookup_async("committed")), Some(Ok(_))) {
            return Err("the last commit's file is missing");
        }
    }
    Ok(())
}

fn smoke_btrfs_replaced_disk_stays_replaced() -> TestResult {
    verdict(replaced_disk_stays_replaced())
}
kernel_test_in!(
    "drivers/fs/btrfs/members",
    smoke_btrfs_replaced_disk_stays_replaced
);

/// Let filesystems that earlier tests unmounted lazily shut down: these tests
/// mount other copies of the same fixture.
fn settle_unmounts() -> Result<(), &'static str> {
    if narf_filesystem::__test_flush_deactivations() {
        Ok(())
    } else {
        Err("an earlier test's unmount did not settle")
    }
}

/// Mount `source` alone, read-only, through the shared-instance registry.
fn mount_shared(source: &TcbArc<dyn BlockDeviceSync>) -> Result<Volume, FsError> {
    mount_shared_with(source, &[])
}

/// Mount `source`, read-only, through the shared-instance registry, with
/// `others` as the other candidate members.
fn mount_shared_with(
    source: &TcbArc<dyn BlockDeviceSync>,
    others: &[&Disk],
) -> Result<Volume, FsError> {
    let mut devices = alloc::vec![SyncBlock::new(source.clone())];
    devices.extend(others.iter().map(|disk| SyncBlock::new(as_source(disk))));
    poll_once(crate::registry::mount(source, devices, None, true)).ok_or(FsError::Busy)?
}

/// While a filesystem is mounted, its own disk gives further views of it and
/// any other disk with its fsid is refused; once it is unmounted, the same
/// contents mount from another disk (a disk moved to another port).
fn mounted_filesystem_is_its_own_disks() -> Result<(), &'static str> {
    settle_unmounts()?;
    let disk = writable_sparse(FIXTURE_FST_SPARSE);
    let (source, copy) = (as_source(&disk), as_source(&disk.clone_image()));
    let other = copy_with(&disk, |raw| raw[DEV_UUID] ^= 0xff)?;
    let other = as_source(&other);

    let first = mount_shared(&source).map_err(|_| "the filesystem did not mount")?;
    let again = mount_shared(&source).map_err(|_| "a second mount of the disk failed")?;
    if !Arc::ptr_eq(first.core(), again.core()) {
        return Err("two mounts of one disk are two instances");
    }
    if !matches!(mount_shared(&copy), Err(FsError::AlreadyExists)) {
        return Err("a duplicate of a mounted disk was not refused as one");
    }
    if !matches!(mount_shared(&other), Err(FsError::Busy)) {
        return Err("another disk with a mounted fsid was not refused");
    }
    drop((first, again));
    match mount_shared(&copy) {
        Ok(vol) if TcbArc::ptr_eq(&vol.member_devices()[0].0, &copy) => Ok(()),
        _ => Err("an unmounted filesystem did not mount from its new place"),
    }
}

fn smoke_btrfs_mounted_filesystem_is_its_own_disks() -> TestResult {
    verdict(mounted_filesystem_is_its_own_disks())
}
kernel_test_in!(
    "drivers/fs/btrfs/members",
    smoke_btrfs_mounted_filesystem_is_its_own_disks
);

/// A mount that names a replaced disk brings the filesystem up on its members,
/// and naming the same disk again gives a further view of it, as naming a
/// member does. Another disk with the same contents is refused, and so is the
/// replaced disk once its superblocks are gone.
fn named_replaced_disk_gives_views() -> Result<(), &'static str> {
    settle_unmounts()?;
    let ([one, two, old], newest) = replaced_set()?;
    let source = as_source(&old);
    let copy = as_source(&old.clone_image());
    let set = [&one, &two];

    let first = mount_shared_with(&source, &set).map_err(|_| "the filesystem did not mount")?;
    if !runs_on(&first, &set) || first.superblock().generation != newest {
        return Err("the filesystem did not come up on its members");
    }
    let again =
        mount_shared_with(&source, &set).map_err(|_| "a second mount of the disk failed")?;
    let member = mount_shared(&as_source(&one)).map_err(|_| "a mount of a member failed")?;
    if !Arc::ptr_eq(first.core(), again.core()) || !Arc::ptr_eq(first.core(), member.core()) {
        return Err("mounts of one filesystem are two instances");
    }
    if !matches!(mount_shared(&copy), Err(FsError::AlreadyExists)) {
        return Err("a copy of the named disk was not refused as a duplicate");
    }
    for offset in format::SUPERBLOCK_MIRROR_OFFSETS {
        if offset + format::SUPERBLOCK_SIZE as u64 <= old.total {
            let mut raw = read_super(&old, offset)?;
            raw.fill(0);
            write_super(&old, offset, &raw)?;
        }
    }
    if mount_shared(&source).is_ok() {
        return Err("a disk without a superblock was mounted");
    }
    Ok(())
}

fn smoke_btrfs_named_replaced_disk_gives_views() -> TestResult {
    verdict(named_replaced_disk_gives_views())
}
kernel_test_in!(
    "drivers/fs/btrfs/members",
    smoke_btrfs_named_replaced_disk_gives_views
);

/// A driver that registers its disk again under a mounted filesystem (a
/// controller reset) leaves it mountable: the disk's hardware identity says
/// it is the same one. A different disk in its place is refused.
fn registered_again_is_the_same_disk() -> Result<(), &'static str> {
    const NAME: &str = "btrfs-members0";
    settle_unmounts()?;
    let disk = writable_sparse(FIXTURE_FST_SPARSE);
    let register = |serial: &str| {
        narf_block::register_block_device_with_identity(
            NAME,
            as_source(&disk),
            DiskIdentity {
                transport: "test",
                bus_path: "0000:ff:1f.7".into(),
                serial: serial.into(),
                ..Default::default()
            },
        );
        narf_block::find_block_device(NAME).ok_or("the test disk is not registered")
    };
    let first = mount_shared(&register("A")?).map_err(|_| "the filesystem did not mount")?;
    let again = mount_shared(&register("A")?).map_err(|_| "the disk registered again failed")?;
    if !Arc::ptr_eq(first.core(), again.core()) {
        return Err("a disk registered again got an instance of its own");
    }
    if !matches!(mount_shared(&register("B")?), Err(FsError::AlreadyExists)) {
        return Err("a different disk under the same name was taken for the mounted one");
    }
    Ok(())
}

fn smoke_btrfs_registered_again_is_the_same_disk() -> TestResult {
    let result = registered_again_is_the_same_disk();
    narf_block::unregister_block_device("btrfs-members0");
    verdict(result)
}
kernel_test_in!(
    "drivers/fs/btrfs/members",
    smoke_btrfs_registered_again_is_the_same_disk
);

/// A disk that `btrfs device remove` took out of a mounted filesystem is no
/// member any more: its superblocks are gone, and a mount that names it fails
/// although it sits where the member sat.
fn removed_disk_is_no_member() -> Result<(), &'static str> {
    settle_unmounts()?;
    let disks = writable_sparse_devices(FIXTURE_RAID1);
    let third = blank_writable(disks[0].total);
    {
        let vol = mount_writable_devices(&disks).map_err(|_| "the filesystem did not mount")?;
        if !matches!(
            poll_once(vol.add_device(SyncBlock::new(as_source(&third)))),
            Some(Ok(3))
        ) || !matches!(poll_once(vol.sync_to_disk()), Some(Ok(())))
        {
            return Err("a third disk was not added");
        }
    }
    let register = || {
        narf_block::register_block_device_with_identity(
            REMOVED,
            as_source(&third),
            DiskIdentity {
                transport: "test",
                bus_path: "0000:ff:1f.6".into(),
                serial: "C".into(),
                ..Default::default()
            },
        );
        narf_block::find_block_device(REMOVED).ok_or("the test disk is not registered")
    };
    let named = register()?;
    let source = as_source(&disks[0]);
    let devices = [&source, &as_source(&disks[1]), &named]
        .map(|disk| SyncBlock::new(disk.clone()))
        .to_vec();
    let vol = poll_once(crate::registry::mount(&source, devices, None, false))
        .and_then(Result::ok)
        .ok_or("the three disks did not mount")?;
    let member = mount_shared(&named).map_err(|_| "a member gave no view")?;
    if !Arc::ptr_eq(vol.core(), member.core()) {
        return Err("a member got an instance of its own");
    }
    drop(member);
    if !matches!(poll_once(vol.remove_device(3)), Some(Ok(()))) {
        return Err("the third disk was not removed");
    }
    if mount_shared(&register()?).is_ok() {
        return Err("a removed disk mounted as the filesystem it left");
    }
    Ok(())
}

const REMOVED: &str = "btrfs-removed0";

fn smoke_btrfs_removed_disk_is_no_member() -> TestResult {
    let result = removed_disk_is_no_member();
    narf_block::unregister_block_device(REMOVED);
    verdict(result)
}
kernel_test_in!(
    "drivers/fs/btrfs/members",
    smoke_btrfs_removed_disk_is_no_member
);

/// One NVMe namespace registered once per path is one disk: a mount through
/// the second path is a view of the first. A drive that only reports the same
/// namespace identifiers is another disk, and so is another namespace of the
/// same drive.
fn namespace_on_two_paths_is_one_disk() -> Result<(), &'static str> {
    settle_unmounts()?;
    let disk = writable_sparse(FIXTURE_FST_SPARSE);
    let register = |name: &'static str, bus_path: &str, serial: &str, nsid: u32| {
        narf_block::register_block_device_with_identity(
            name,
            as_source(&disk),
            DiskIdentity {
                transport: "nvme",
                bus_path: bus_path.into(),
                serial: serial.into(),
                nsid,
                nguid: Some([0x5a; 16]),
                ..Default::default()
            },
        );
        narf_block::find_block_device(name).ok_or("the test disk is not registered")
    };
    let first = mount_shared(&register(PATHS[0], "0000:fe:00.0", "A", 1)?)
        .map_err(|_| "the filesystem did not mount")?;
    let other_path = mount_shared(&register(PATHS[1], "0000:ff:00.0", "A", 1)?)
        .map_err(|_| "the namespace's second path failed")?;
    if !Arc::ptr_eq(first.core(), other_path.core()) {
        return Err("two paths of one namespace are two instances");
    }
    for (name, bus_path, serial, nsid) in [
        (PATHS[2], "0000:fd:00.0", "B", 1),
        (PATHS[3], "0000:fe:00.0", "A", 2),
        (PATHS[4], "0000:ff:00.0", "A", 2),
    ] {
        let other_disk = register(name, bus_path, serial, nsid)?;
        if !matches!(mount_shared(&other_disk), Err(FsError::AlreadyExists)) {
            return Err("another drive or namespace was taken for the mounted one");
        }
    }
    Ok(())
}

const PATHS: [&str; 5] = [
    "btrfs-path0",
    "btrfs-path1",
    "btrfs-path2",
    "btrfs-path3",
    "btrfs-path4",
];

fn smoke_btrfs_namespace_on_two_paths_is_one_disk() -> TestResult {
    let result = namespace_on_two_paths_is_one_disk();
    for name in PATHS {
        narf_block::unregister_block_device(name);
    }
    verdict(result)
}
kernel_test_in!(
    "drivers/fs/btrfs/members",
    smoke_btrfs_namespace_on_two_paths_is_one_disk
);
