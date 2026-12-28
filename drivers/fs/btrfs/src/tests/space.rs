// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Space accounting and its reclamation: `statfs`, the space infos
//! (`BTRFS_IOC_SPACE_INFO`, `/sys/fs/btrfs/<fsid>/allocation`) and the
//! information ioctls `btrfs filesystem df` and `usage` issue, and how an
//! unlinked file's extents come back (Linux `btrfs_statfs`,
//! `btrfs_ioctl_space_info`, `btrfs_evict_inode`).

use super::*;
use alloc::format;
use narf_filesystem::{FsInstance, FsStat};

use crate::space_info::{self, SpaceReport};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

type Vol = TcbArc<BtrfsVolume<narf_block::SyncBlock>>;
type Dir = TcbArc<dyn narf_filesystem::DirOps>;

const KIB: usize = 1024;

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// A writable copy of the host-shaped fixture (non-mixed, block-group
/// tree, free-space tree).
fn fresh() -> Result<Vol, &'static str> {
    mount_writable(writable_sparse(FIXTURE_BGT_SPARSE)).map_err(|_| "fixture did not mount")
}

fn sync(vol: &Vol) -> Result<(), &'static str> {
    match poll_once(vol.sync_to_disk()) {
        Some(Ok(())) => Ok(()),
        _ => Err("sync failed"),
    }
}

fn statfs(vol: &Vol) -> Result<FsStat, &'static str> {
    poll_once(FsInstance::statfs(&**vol))
        .and_then(|r| r.ok())
        .ok_or("statfs failed")
}

fn report(vol: &Vol) -> Result<SpaceReport, &'static str> {
    poll_once(space_info::report(&**vol))
        .and_then(|r| r.ok())
        .ok_or("the space report failed")
}

/// The `bytes_used` of the DATA space info.
fn data_used(vol: &Vol) -> Result<u64, &'static str> {
    Ok(report(vol)?
        .infos
        .iter()
        .find(|info| info.flags == format::BLOCK_GROUP_DATA)
        .map_or(0, |info| info.bytes_used))
}

/// Create `name` holding `body`.
fn put(dir: &Dir, name: &str, body: &[u8]) -> Result<(), &'static str> {
    let file = poll_once(dir.create(name))
        .and_then(|r| r.ok())
        .ok_or("create failed")?;
    match poll_once(file.write(0, body)) {
        Some(Ok(n)) if n == body.len() => Ok(()),
        _ => Err("write failed"),
    }
}

fn unlink(dir: &Dir, name: &str) -> Result<(), &'static str> {
    match poll_once(dir.unlink(name)) {
        Some(Ok(())) => Ok(()),
        _ => Err("unlink failed"),
    }
}

/// Bytes no generator pattern compresses: an xorshift stream.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// The table the commits advanced is the one the block-group items hold,
/// and the live superblock's `bytes_used` is their sum.
fn table_matches_disk(vol: &Vol) -> Result<(), &'static str> {
    let advanced = poll_once(space_info::groups(vol))
        .and_then(|r| r.ok())
        .ok_or("reading the block groups failed")?;
    *vol.space_groups().lock() = None;
    let read = poll_once(space_info::groups(vol))
        .and_then(|r| r.ok())
        .ok_or("reading the block groups failed")?;
    if advanced != read {
        return Err("the space table drifted from the block-group items");
    }
    let used: u64 = read.groups.values().map(|group| group.used).sum();
    if vol.superblock().bytes_used != used {
        return Err("the live superblock's bytes_used is not the block groups' sum");
    }
    Ok(())
}

/// Unlinking files with data frees their extents in the commit that
/// follows: the DATA space info's used bytes go back to what they were, and
/// `statfs` shows the space free again, with no remount.
fn unlink_frees_extents() -> Result<(), &'static str> {
    const FILES: usize = 8;
    const SIZE: usize = 256 * KIB;
    let vol = fresh()?;
    let root = vol.root();
    sync(&vol)?;
    let base_used = data_used(&vol)?;
    let base = statfs(&vol)?;
    for i in 0..FILES {
        put(&root, &format!("data{i}"), &noise(i as u64 + 1, SIZE))?;
    }
    sync(&vol)?;
    let full_used = data_used(&vol)?;
    let full = statfs(&vol)?;
    let bs = u64::from(full.block_size);
    let data_blocks = (FILES * SIZE) as u64 / bs;
    // The trees' own blocks move by a few nodes with the files' items.
    let slack = 16 * vol.nodesize() as u64 / bs;
    if full_used < base_used + (FILES * SIZE) as u64 {
        return Err("the files' extents are not counted as used");
    }
    if base.blocks_free.saturating_sub(full.blocks_free) < data_blocks {
        return Err("statfs did not count the written files");
    }
    table_matches_disk(&vol)?;
    for i in 0..FILES {
        unlink(&root, &format!("data{i}"))?;
    }
    if vol.orphan_stats().pending != 0 {
        return Err("unlinked files nothing held were not evicted at the unlink");
    }
    sync(&vol)?;
    if data_used(&vol)? != base_used {
        return Err("the unlinked files' extents are still counted as used");
    }
    let freed = statfs(&vol)?;
    if freed.blocks_free.saturating_sub(full.blocks_free) + slack < data_blocks {
        return Err("statfs did not show the unlinked files' space free");
    }
    if freed.blocks_available + 1 < full.blocks_available + data_blocks {
        return Err("statfs did not show the unlinked files' space available");
    }
    table_matches_disk(&vol)
}

fn smoke_btrfs_space_unlink_frees_extents_and_statfs_shows_it() -> TestResult {
    result(unlink_frees_extents())
}
kernel_test_in!(
    "drivers/fs/btrfs/space",
    smoke_btrfs_space_unlink_frees_extents_and_statfs_shows_it
);

/// A compressed (zstd) file's extents are freed whole: the disk length of
/// each compressed extent comes back, not its file length. The file is the
/// fixture's (12 000 bytes, `mkfs.btrfs --compress zstd`): the driver itself
/// writes no zstd.
fn compressed_extents_freed() -> Result<(), &'static str> {
    let vol = mount_writable(writable_sparse(FIXTURE_LAPTOP_SPARSE))
        .map_err(|_| "fixture did not mount")?;
    let root = vol.root();
    let file = poll_once(root.lookup_async("big.dat"))
        .and_then(|r| r.ok())
        .ok_or("lookup failed")?;
    let mut stored = 0;
    for (_, body) in poll_once(btree::collect_for(
        &*vol,
        vol.fs_tree_root().0,
        file.ino(),
        format::EXTENT_DATA_KEY,
    ))
    .and_then(|r| r.ok())
    .ok_or("extents did not read")?
    {
        if body[16] != format::COMPRESS_ZSTD || body[20] != format::FILE_EXTENT_REG {
            return Err("the fixture's file is not stored compressed");
        }
        stored += format::le64(&body, 29).map_err(|_| "bad file extent")?;
    }
    if stored == 0 || stored >= file.stat().size {
        return Err("the fixture's file does not take less space than its size");
    }
    drop(file);
    let base_used = data_used(&vol)?;
    unlink(&root, "big.dat")?;
    sync(&vol)?;
    if data_used(&vol)? != base_used - stored {
        return Err("the compressed extents did not come back at their disk length");
    }
    table_matches_disk(&vol)
}

fn smoke_btrfs_space_compressed_extents_are_freed() -> TestResult {
    result(compressed_extents_freed())
}
kernel_test_in!(
    "drivers/fs/btrfs/space",
    smoke_btrfs_space_compressed_extents_are_freed
);

/// A mass delete cannot grow the backlog of orphans nothing holds without
/// bound: with more than `ORPHAN_BACKLOG` of them waiting (files deleted
/// while open, closed since, and the reaper not run), every unlink evicts
/// others' besides its own, until the backlog is back at the bound. The
/// reaper never runs in kernel-test builds, so this is the unlinks alone.
fn mass_unlink_bounded() -> Result<(), &'static str> {
    const HELD: usize = crate::orphans::ORPHAN_BACKLOG + 44;
    const MORE: usize = 40;
    let vol = fresh()?;
    let root = vol.root();
    let mut held = Vec::with_capacity(HELD);
    for i in 0..HELD {
        let file = poll_once(root.create(&format!("held{i}")))
            .and_then(|r| r.ok())
            .ok_or("create failed")?;
        held.push(file);
    }
    for i in 0..HELD {
        unlink(&root, &format!("held{i}"))?;
    }
    if vol.orphan_stats().pending != HELD as u64 {
        return Err("an open, unlinked file was evicted while still open");
    }
    // The last handles go; nothing runs the delayed iputs.
    drop(held);
    for i in 0..MORE {
        put(&root, &format!("more{i}"), b"x")?;
        unlink(&root, &format!("more{i}"))?;
    }
    let stats = vol.orphan_stats();
    if stats.pending > crate::orphans::ORPHAN_BACKLOG as u64 {
        return Err("the unlinks let the orphan backlog stay past its bound");
    }
    if stats.failed != 0 {
        return Err("an eviction failed");
    }
    // The delayed iputs take the rest.
    poll_once(vol.run_delayed_iputs()).ok_or("the delayed iputs did not finish")?;
    if vol.orphan_stats().pending != 0 {
        return Err("the delayed iputs left closed, unlinked files unevicted");
    }
    sync(&vol)?;
    let orphans = poll_once(btree::collect_for(
        &*vol,
        vol.fs_tree_root().0,
        crate::orphans::ORPHAN_OBJECTID,
        crate::orphans::ORPHAN_ITEM_KEY,
    ))
    .and_then(|r| r.ok())
    .ok_or("reading orphan items failed")?;
    if !orphans.is_empty() {
        return Err("orphan items were left behind");
    }
    Ok(())
}

fn smoke_btrfs_space_mass_unlink_keeps_the_orphan_backlog_bounded() -> TestResult {
    result(mass_unlink_bounded())
}
kernel_test_in!(
    "drivers/fs/btrfs/space",
    smoke_btrfs_space_mass_unlink_keeps_the_orphan_backlog_bounded
);

fn ioctl(dir: &Dir, cmd: u32, input: &[u8], out_size: usize) -> Result<Vec<u8>, FsError> {
    match poll_once(dir.ioctl_async(cmd, 0, input, out_size)) {
        Some(Ok(reply)) => Ok(reply.output),
        Some(Err(error)) => Err(error),
        None => Err(FsError::InvalidData),
    }
}

fn ne64(buf: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes(buf[off..off + 8].try_into().unwrap_or([0; 8]))
}

/// `BTRFS_IOC_SPACE_INFO`, `BTRFS_IOC_FS_INFO`, `BTRFS_IOC_DEV_INFO` and
/// `BTRFS_IOC_TREE_SEARCH` answer as Linux's do, and `statfs` follows
/// `btrfs_statfs` on a single-copy filesystem.
fn info_ioctls() -> Result<(), &'static str> {
    use crate::info_ioctl::{
        BTRFS_IOC_DEV_INFO, BTRFS_IOC_FS_INFO, BTRFS_IOC_SPACE_INFO, BTRFS_IOC_TREE_SEARCH,
    };
    let vol = fresh()?;
    let root = vol.root();
    put(&root, "data", &noise(7, 64 * KIB))?;
    sync(&vol)?;
    let report = report(&vol)?;

    // Asking for no slots counts them: one per type and profile, and the
    // global reserve.
    let failed = |_: FsError| "an information ioctl failed";
    let count = ioctl(&root, BTRFS_IOC_SPACE_INFO, &[0; 16], 16).map_err(failed)?;
    let profiles: usize = report
        .infos
        .iter()
        .map(|info| info.raid.iter().flatten().count())
        .sum();
    if ne64(&count, 8) != profiles as u64 + 1 {
        return Err("SPACE_INFO counted the wrong number of spaces");
    }
    let mut ask = [0u8; 16];
    ask[0..8].copy_from_slice(&(profiles as u64 + 1).to_ne_bytes());
    let spaces = ioctl(&root, BTRFS_IOC_SPACE_INFO, &ask, 16).map_err(failed)?;
    if spaces.len() != 16 + 24 * (profiles + 1) || ne64(&spaces, 8) != profiles as u64 + 1 {
        return Err("SPACE_INFO returned the wrong number of entries");
    }
    let data = report
        .infos
        .iter()
        .find(|info| info.flags == format::BLOCK_GROUP_DATA)
        .ok_or("no DATA space info")?;
    // DATA comes first, its profiles in index order.
    let (flags, total, used) = (ne64(&spaces, 16), ne64(&spaces, 24), ne64(&spaces, 32));
    let data_space = (data.total_bytes, data.bytes_used);
    if flags & format::BLOCK_GROUP_DATA == 0 || (total, used) != data_space {
        return Err("the first SPACE_INFO entry is not the DATA space");
    }
    let last = 16 + 24 * profiles;
    if ne64(&spaces, last) != 1 << 49 || ne64(&spaces, last + 8) != report.global_rsv_size {
        return Err("the last SPACE_INFO entry is not the global reserve");
    }

    // FS_INFO: geometry always, the generation when asked for.
    let mut fs_in = [0u8; 1024];
    fs_in[48..56].copy_from_slice(&2u64.to_ne_bytes());
    let fs = ioctl(&root, BTRFS_IOC_FS_INFO, &fs_in, 1024).map_err(failed)?;
    let nodesize = u32::from_ne_bytes(fs[32..36].try_into().unwrap_or([0; 4]));
    let sectorsize = u32::from_ne_bytes(fs[36..40].try_into().unwrap_or([0; 4]));
    if fs[16..32] != vol.fsid() {
        return Err("FS_INFO reported the wrong fsid");
    }
    if (nodesize, sectorsize) != (vol.nodesize() as u32, vol.sectorsize()) {
        return Err("FS_INFO reported the wrong geometry");
    }
    if ne64(&fs, 48) != 2 || ne64(&fs, 56) != vol.newest_generation() {
        return Err("FS_INFO did not report the generation it was asked for");
    }

    // DEV_INFO: the member's size and allocation; ENODEV past it.
    let max_id = ne64(&fs, 0);
    let mut dev_in = alloc::vec![0u8; 4096];
    dev_in[0..8].copy_from_slice(&max_id.to_ne_bytes());
    let dev = ioctl(&root, BTRFS_IOC_DEV_INFO, &dev_in, 4096).map_err(failed)?;
    let (_, item) = vol
        .member_dev_items()
        .into_iter()
        .find(|(devid, _)| *devid == max_id)
        .ok_or("no member with the highest devid")?;
    let dev_total = format::le64(&item, 8).map_err(|_| "bad dev item")?;
    let dev_used = format::le64(&item, 16).map_err(|_| "bad dev item")?;
    if ne64(&dev, 24) != dev_used || ne64(&dev, 32) != dev_total {
        return Err("DEV_INFO reported the wrong sizes");
    }
    dev_in[0..8].copy_from_slice(&(max_id + 1).to_ne_bytes());
    if !matches!(
        ioctl(&root, BTRFS_IOC_DEV_INFO, &dev_in, 4096),
        Err(FsError::NoDevice)
    ) {
        return Err("DEV_INFO for a devid with no device did not fail with ENODEV");
    }

    // TREE_SEARCH of the chunk tree finds every chunk item.
    let mut search = alloc::vec![0u8; 4096];
    search[0..8].copy_from_slice(&format::CHUNK_TREE_OBJECTID.to_ne_bytes());
    search[8..16].copy_from_slice(&format::FIRST_CHUNK_TREE_OBJECTID.to_ne_bytes());
    search[16..24].copy_from_slice(&format::FIRST_CHUNK_TREE_OBJECTID.to_ne_bytes());
    search[32..40].copy_from_slice(&u64::MAX.to_ne_bytes());
    search[48..56].copy_from_slice(&u64::MAX.to_ne_bytes());
    search[56..60].copy_from_slice(&u32::from(format::CHUNK_ITEM_KEY).to_ne_bytes());
    search[60..64].copy_from_slice(&u32::from(format::CHUNK_ITEM_KEY).to_ne_bytes());
    search[64..68].copy_from_slice(&4096u32.to_ne_bytes());
    let found = ioctl(&root, BTRFS_IOC_TREE_SEARCH, &search, 4096).map_err(failed)?;
    let items = u32::from_ne_bytes(found[64..68].try_into().unwrap_or([0; 4])) as usize;
    // A chunk item per block group.
    let groups = poll_once(space_info::groups(&*vol))
        .and_then(|r| r.ok())
        .ok_or("reading the block groups failed")?;
    if items != groups.groups.len() {
        return Err("TREE_SEARCH did not find every chunk item");
    }
    let mut at = 104;
    for _ in 0..items {
        let item_type = u32::from_ne_bytes(found[at + 24..at + 28].try_into().unwrap_or([0; 4]));
        let len = u32::from_ne_bytes(found[at + 28..at + 32].try_into().unwrap_or([0; 4]));
        if item_type != u32::from(format::CHUNK_ITEM_KEY) || len < 80 {
            return Err("TREE_SEARCH returned something other than a chunk item");
        }
        at += 32 + len as usize;
    }

    // statfs follows the space infos.
    let stat = statfs(&vol)?;
    let bits = stat.block_size.trailing_zeros();
    let (blocks, bfree, bavail) = space_info::statfs_blocks(&report, bits);
    if (stat.blocks, stat.blocks_free, stat.blocks_available) != (blocks, bfree, bavail) {
        return Err("statfs does not follow btrfs_statfs");
    }
    if stat.blocks > vol.total_bytes() >> bits {
        return Err("statfs reports more space than the device has");
    }
    if stat.files != 0 || stat.files_free != 0 {
        return Err("statfs counted inodes btrfs does not have");
    }
    Ok(())
}

fn smoke_btrfs_space_info_ioctls_and_statfs() -> TestResult {
    result(info_ioctls())
}
kernel_test_in!(
    "drivers/fs/btrfs/space",
    smoke_btrfs_space_info_ioctls_and_statfs
);

/// `/sys/fs/btrfs/<fsid>/` has Linux's layout: the geometry, the features
/// the filesystem has, an `allocation` directory per space info with one
/// per profile in use, and `devinfo/<devid>`.
fn sysfs_layout() -> Result<(), &'static str> {
    let vol = fresh()?;
    let root = narf_filesystem::sysfs::sysfs_root();
    let dir = root
        .get_child("fs")
        .and_then(|fs| fs.get_child("btrfs"))
        .and_then(|btrfs| btrfs.get_child(&crate::sysfs::uuid_string(&vol.fsid())))
        .ok_or("no /sys/fs/btrfs/<fsid>")?;
    if dir.attr_show("nodesize") != Some(format!("{}\n", vol.nodesize()))
        || dir.attr_show("sectorsize") != Some(format!("{}\n", vol.sectorsize()))
        || dir.attr_show("clone_alignment") != Some(format!("{}\n", vol.sectorsize()))
    {
        return Err("nodesize, sectorsize or clone_alignment is wrong");
    }
    let features = dir.get_child("features").ok_or("no features/")?;
    let names = features.attr_names();
    let sb = vol.superblock();
    if (sb.compat_ro_flags & format::COMPAT_RO_BLOCK_GROUP_TREE != 0)
        != names.contains(&"block_group_tree")
        || (sb.incompat_flags & format::INCOMPAT_NO_HOLES != 0) != names.contains(&"no_holes")
    {
        return Err("features/ does not list the filesystem's features");
    }
    let allocation = dir.get_child("allocation").ok_or("no allocation/")?;
    for kind in ["data", "metadata", "system"] {
        let type_dir = allocation.get_child(kind).ok_or("no allocation/<type>/")?;
        for attr in [
            "flags",
            "total_bytes",
            "bytes_used",
            "disk_total",
            "disk_used",
        ] {
            if !type_dir.has_attr(attr) {
                return Err("a space info attribute is missing");
            }
        }
    }
    for flags in vol.block_group_kinds() {
        let kind = match flags & space_info::TYPE_MASK {
            format::BLOCK_GROUP_DATA => "data",
            format::BLOCK_GROUP_METADATA => "metadata",
            format::BLOCK_GROUP_SYSTEM => "system",
            _ => continue,
        };
        let profile = space_info::RAID_ATTRS[space_info::raid_index(flags)].name;
        let raid = allocation
            .get_child(kind)
            .and_then(|type_dir| type_dir.get_child(profile))
            .ok_or("no allocation/<type>/<profile>/ for a profile in use")?;
        if !raid.has_attr("total_bytes") || !raid.has_attr("used_bytes") {
            return Err("a profile directory lacks total_bytes or used_bytes");
        }
    }
    let devinfo = dir.get_child("devinfo").ok_or("no devinfo/")?;
    for (devid, _) in vol.member_dev_items() {
        let dev = devinfo
            .get_child(&format!("{devid}"))
            .ok_or("no devinfo/<devid>")?;
        if dev.attr_show("missing").as_deref() != Some("0\n") {
            return Err("a present member reads as missing");
        }
    }
    if !dir
        .get_child("debug")
        .is_some_and(|debug| debug.has_attr("orphans"))
    {
        return Err("no debug/orphans");
    }
    Ok(())
}

fn smoke_btrfs_space_sysfs_layout() -> TestResult {
    result(sysfs_layout())
}
kernel_test_in!("drivers/fs/btrfs/space", smoke_btrfs_space_sysfs_layout);

/// Write `data` at `at` without growing the filesystem; `split`: in pieces
/// when no free run holds an extent whole.
fn write_as_is(
    vol: &Vol,
    file: &TcbArc<dyn narf_filesystem::FileOps>,
    at: u64,
    data: &[u8],
    split: bool,
) -> Option<Result<usize, FsError>> {
    poll_once(async {
        let _op = vol.begin_data_op().await?;
        let inode = vol.load_inode(file.ino()).await?;
        crate::write::cow_write_file(vol, file.ino(), &inode, at, data, split).await
    })
}

fn create(vol: &Vol, name: &str) -> Result<TcbArc<dyn narf_filesystem::FileOps>, &'static str> {
    poll_once(vol.root().create(name))
        .and_then(|r| r.ok())
        .ok_or("create failed")
}

/// Fill the filesystem, without growing it, with two files written a sector
/// at a time, turn about, and delete one while it is open: a hole of a sector
/// lies between every two of the other's, free as soon as somebody evicts the
/// deleted inode, which nobody has yet.
fn fragment(vol: &Vol) -> Result<(), &'static str> {
    const PAGE: usize = 4096;
    let files = [create(vol, "keep")?, create(vol, "drop")?];
    let page = noise(7, PAGE);
    'fill: for i in 0u64.. {
        for file in &files {
            match write_as_is(vol, file, i * PAGE as u64, &page, false) {
                Some(Ok(PAGE)) => {}
                Some(Err(FsError::NoSpace)) => break 'fill,
                _ => return Err("filling the disk failed other than with ENOSPC"),
            }
        }
    }
    unlink(&vol.root(), "drop")?;
    sync(vol)
}

/// How many extents hold `file`, whose bytes must be `body`.
fn extents_of(
    vol: &Vol,
    file: &TcbArc<dyn narf_filesystem::FileOps>,
    body: &[u8],
) -> Result<usize, &'static str> {
    sync(vol)?;
    if read_all(file, body.len() + 4096).as_deref() != Some(body) {
        return Err("a write into fragmented space reads back wrong");
    }
    poll_once(btree::collect_for(
        &**vol,
        vol.fs_tree_root().0,
        file.ino(),
        format::EXTENT_DATA_KEY,
    ))
    .and_then(|r| r.ok())
    .map(|extents| extents.len())
    .ok_or("extents did not read")
}

/// A write larger than any free run can be laid out in the runs there are
/// (`btrfs_reserve_extent` halves the size it asks for down to a sector), but
/// is not cut to pieces while the device has room for another chunk
/// (`find_free_extent` allocates one before it answers -ENOSPC).
fn fragmented_write() -> Result<(), &'static str> {
    const EXTENT: usize = 128 * KIB;
    let body = noise(8, 2 * EXTENT);
    let vol = fresh()?;
    fragment(&vol)?;
    if !matches!(poll_once(vol.reap_orphans()), Some(Ok(()))) {
        return Err("evicting the deleted file failed");
    }
    sync(&vol)?;
    let pieces = create(&vol, "pieces")?;
    if !matches!(
        write_as_is(&vol, &pieces, 0, &body, false),
        Some(Err(FsError::NoSpace))
    ) {
        return Err("the free space was not fragmented, so nothing was tested");
    }
    if !matches!(write_as_is(&vol, &pieces, 0, &body, true), Some(Ok(n)) if n == body.len()) {
        return Err("a write did not fit into free space that is in pieces");
    }
    if extents_of(&vol, &pieces, &body)? <= 2 {
        return Err("a write into single free sectors has long extents");
    }
    put(&vol.root(), "whole", &body)?;
    let whole = poll_once(vol.root().lookup_async("whole"))
        .and_then(|r| r.ok())
        .ok_or("lookup failed")?;
    if extents_of(&vol, &whole, &body)? != 2 {
        return Err("a write was cut to pieces although the device has room for a chunk");
    }
    table_matches_disk(&vol)
}

fn smoke_btrfs_space_write_into_fragmented_space() -> TestResult {
    result(fragmented_write())
}

kernel_test_in!(
    "drivers/fs/btrfs/space",
    smoke_btrfs_space_write_into_fragmented_space
);

/// On a full device the space of an unlinked file nobody has evicted yet is
/// there for the next write: the filesystem cannot grow, which is no reason
/// to answer -ENOSPC before the evictions have run (`flush_space` runs the
/// delayed iputs). The fixture's data and metadata share their block groups,
/// which this driver never grows.
fn full_device_write() -> Result<(), &'static str> {
    let vol =
        mount_writable(writable_sparse(FIXTURE_FST_SPARSE)).map_err(|_| "fixture did not mount")?;
    fragment(&vol)?;
    let body = noise(9, 256 * KIB);
    let probe = create(&vol, "probe")?;
    if vol.orphan_stats().pending == 0
        || !matches!(
            write_as_is(&vol, &probe, 0, &body, true),
            Some(Err(FsError::NoSpace))
        )
    {
        return Err("the write fits without an eviction, so nothing was tested");
    }
    put(&vol.root(), "large", &body)?;
    let large = poll_once(vol.root().lookup_async("large"))
        .and_then(|r| r.ok())
        .ok_or("lookup failed")?;
    extents_of(&vol, &large, &body)?;
    table_matches_disk(&vol)
}

fn smoke_btrfs_space_full_device_write_evicts() -> TestResult {
    result(full_device_write())
}
kernel_test_in!(
    "drivers/fs/btrfs/space",
    smoke_btrfs_space_full_device_write_evicts
);
