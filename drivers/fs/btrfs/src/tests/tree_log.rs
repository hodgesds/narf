// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `fsync` through the tree-log (`write::tree_log`) and its replay at mount
//! (`write::log_replay`): an `fsync` writes a log and commits nothing, a
//! crash after it gives the file back as it was fsynced, the commit that
//! follows drops the log, and the cases the log does not carry commit.

use super::commit_handover::{crash_image, poll_n, HoldWriteOut};
use super::*;
use narf_filesystem::{DirOps, FileOps, FsInstance};

type Vol = Arc<BtrfsVolume<narf_block::SyncBlock>>;

/// `(transactions committed, log syncs)`.
fn counters(vol: &Vol) -> (u64, u64) {
    use core::sync::atomic::Ordering::Relaxed;
    let stats = vol.commit_stats();
    (stats.commits.load(Relaxed), stats.log_syncs.load(Relaxed))
}

/// The primary superblock's `log_root` on the device.
fn log_root(device: &WritableSparseDevice) -> u64 {
    format::le64(
        &read_super_at(device, format::SUPERBLOCK_OFFSET),
        format::OFF_LOG_ROOT,
    )
    .unwrap_or(u64::MAX)
}

/// The primary superblock's generation on the device.
fn disk_generation(device: &WritableSparseDevice) -> u64 {
    format::super_generation(&read_super_at(device, format::SUPERBLOCK_OFFSET)).unwrap_or(0)
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ (i >> 8) as u8 ^ seed)
        .collect()
}

fn mount(device: &Arc<WritableSparseDevice>) -> Result<Vol, &'static str> {
    mount_writable(device.clone()).map_err(|_| "the image did not mount")
}

fn create(dir: &Arc<dyn DirOps>, name: &str) -> Result<Arc<dyn FileOps>, &'static str> {
    poll_once(dir.create(name))
        .and_then(|r| r.ok())
        .ok_or("create failed")
}

fn lookup(vol: &Vol, name: &str) -> Result<Arc<dyn FileOps>, &'static str> {
    poll_once(vol.root().lookup_async(name))
        .and_then(|r| r.ok())
        .ok_or("lookup failed")
}

fn put(file: &Arc<dyn FileOps>, offset: u64, data: &[u8]) -> Result<(), &'static str> {
    match poll_once(file.write(offset, data)) {
        Some(Ok(n)) if n == data.len() => Ok(()),
        _ => Err("write failed"),
    }
}

fn fsync(file: &Arc<dyn FileOps>) -> Result<(), &'static str> {
    match poll_once(file.fsync(false)) {
        Some(Ok(())) => Ok(()),
        Some(Err(_)) => Err("fsync failed"),
        None => Err("fsync did not finish"),
    }
}

fn sync(vol: &Vol) -> Result<(), &'static str> {
    match poll_once(vol.sync_to_disk()) {
        Some(Ok(())) => Ok(()),
        _ => Err("sync failed"),
    }
}

/// The file holds exactly `want`, and every sector of it matches its
/// checksum in the committed checksum tree.
fn holds(vol: &Vol, file: &Arc<dyn FileOps>, want: &[u8]) -> Result<(), &'static str> {
    if file.stat().size != want.len() as u64 {
        return Err("the file has the wrong size");
    }
    if read_all(file, want.len() + 4096).as_deref() != Some(want) {
        return Err("the file has the wrong content");
    }
    let csum_root = poll_once(crate::roots::find_root(
        &**vol,
        vol.root_tree_root().0,
        format::CSUM_TREE_OBJECTID,
    ))
    .and_then(|r| r.ok())
    .ok_or("checksum root missing")?
    .0;
    match poll_once(crate::csum::verify_file_data_csums(
        &**vol,
        vol.fs_tree_root().0,
        csum_root,
        file.ino(),
    )) {
        Some(Ok(true)) => Ok(()),
        _ => Err("the file's data does not match its committed checksums"),
    }
}

/// One field of inode `ino`'s item in the mounted tree.
fn inode_field(vol: &Vol, ino: u64, at: usize) -> Result<u64, &'static str> {
    let key = BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0);
    let body = poll_once(btree::find_item(&**vol, vol.fs_tree_root().0, &key))
        .and_then(|r| r.ok())
        .flatten()
        .ok_or("inode item missing")?;
    format::le64(&body, at).map_err(|_| "inode item short")
}

const INODE_SIZE: usize = 16;
const INODE_NBYTES: usize = 24;
const INODE_NLINK: usize = 40;

/// Mount `image`, a device as a crash left it with a log named: the mount
/// replays the log and commits, and its superblock no longer names one.
fn replay(
    image: Arc<WritableSparseDevice>,
) -> Result<(Arc<WritableSparseDevice>, Vol), &'static str> {
    if log_root(&image) == 0 {
        return Err("no log on the device to replay");
    }
    let before = disk_generation(&image);
    let vol = mount(&image)?;
    if log_root(&image) != 0 || vol.superblock().log_root != 0 {
        return Err("the replaying mount left the log pointer set");
    }
    if disk_generation(&image) <= before {
        return Err("log replay committed nothing");
    }
    Ok((image, vol))
}

/// [`replay`] of the device as a crash now would leave it.
fn crash_and_mount(
    device: &Arc<WritableSparseDevice>,
) -> Result<(Arc<WritableSparseDevice>, Vol), &'static str> {
    replay(crash_image(device))
}

fn after_crash(device: &Arc<WritableSparseDevice>) -> Result<Vol, &'static str> {
    crash_and_mount(device).map(|(_, vol)| vol)
}

fn test(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// Small writes each followed by an `fsync` commit no transaction: each
/// `fsync` writes a log and rewrites the committed superblock to name it.
/// The commit that follows drops the log.
fn logs_without_committing() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let file = create(&vol.root(), "logged.dat")?;
    let mut model = pattern(12_000, 1);
    put(&file, 0, &model)?;
    sync(&vol)?;
    if log_root(&device) != 0 {
        return Err("a commit left a log pointer");
    }
    let generation = disk_generation(&device);
    let (commits, syncs) = counters(&vol);

    const ROUNDS: u64 = 32;
    for round in 0..ROUNDS {
        let data = [round as u8 | 0x80; 700];
        let at = (round * 331) as usize;
        model[at..at + data.len()].copy_from_slice(&data);
        put(&file, at as u64, &data)?;
        fsync(&file)?;
        if log_root(&device) == 0 {
            return Err("fsync returned with no log on the device");
        }
    }
    if counters(&vol) != (commits, syncs + ROUNDS) {
        return Err("fsync committed, or did not sync the log once per change");
    }
    if disk_generation(&device) != generation || vol.superblock().generation != generation {
        return Err("fsync advanced the committed generation");
    }
    // Nothing new to make durable: nothing is written.
    fsync(&file)?;
    if counters(&vol) != (commits, syncs + ROUNDS) {
        return Err("fsync of an unchanged file wrote again");
    }
    // What the last fsync left is the file as it stands.
    let crashed = after_crash(&device)?;
    holds(&crashed, &lookup(&crashed, "logged.dat")?, &model)?;
    drop(crashed);

    // The commit replaces the log: its superblock names none.
    sync(&vol)?;
    if counters(&vol).0 != commits + 1 {
        return Err("the sync after the fsyncs was not one commit");
    }
    if log_root(&device) != 0 || disk_generation(&device) != generation + 1 {
        return Err("the commit's superblock still names the log");
    }
    holds(&vol, &file, &model)?;
    let again = mount(&crash_image(&device))?;
    holds(&again, &lookup(&again, "logged.dat")?, &model)
}

fn smoke_btrfs_fsync_logs_without_committing() -> TestResult {
    test(logs_without_committing())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_logs_without_committing
);

/// A crash after `fsync` gives the file back as it was fsynced — an
/// overwrite in the middle, an append, a new size — and nothing of the
/// operations that were not fsynced. The replayed state is committed: a
/// second mount finds no log and the same file.
fn replays_an_existing_file() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    let file = create(&root, "data.bin")?;
    let other = create(&root, "other.bin")?;
    let mut model = pattern(3 * 4096, 2);
    put(&file, 0, &model)?;
    put(&other, 0, b"committed")?;
    sync(&vol)?;
    let (commits, _) = counters(&vol);

    // In the transaction: an overwrite across a sector boundary, an append
    // past the old end, and a change to another file that is not fsynced.
    let patch = pattern(5000, 3);
    model[3000..8000].copy_from_slice(&patch);
    put(&file, 3000, &patch)?;
    let tail = pattern(6000, 4);
    put(&file, model.len() as u64, &tail)?;
    model.extend_from_slice(&tail);
    put(&other, 0, b"unsynced!")?;
    let never = create(&root, "never-synced")?;
    put(&never, 0, b"lost")?;
    fsync(&file)?;
    if counters(&vol).0 != commits {
        return Err("fsync committed the transaction");
    }
    let nbytes = inode_field(&vol, file.ino(), INODE_NBYTES)?;

    let crashed = after_crash(&device)?;
    let replayed = lookup(&crashed, "data.bin")?;
    holds(&crashed, &replayed, &model)?;
    if inode_field(&crashed, replayed.ino(), INODE_NBYTES)? != nbytes {
        return Err("replay left the file's byte count wrong");
    }
    let other = lookup(&crashed, "other.bin")?;
    if read_all(&other, 64).as_deref() != Some(b"committed".as_slice()) {
        return Err("a change that was not fsynced survived the crash");
    }
    if poll_once(crashed.root().lookup_async("never-synced")).is_some_and(|r| r.is_ok()) {
        return Err("a file that was not fsynced survived the crash");
    }
    // The replayed file takes writes and commits like any other.
    put(&replayed, 0, b"after replay")?;
    model[..12].copy_from_slice(b"after replay");
    sync(&crashed)?;
    holds(&crashed, &replayed, &model)
}

fn smoke_btrfs_fsync_log_replays_an_existing_file() -> TestResult {
    test(replays_an_existing_file())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_log_replays_an_existing_file
);

/// A file created and fsynced in one transaction is in the log with its
/// name: replay gives it its directory entry, and the directory the size
/// the entry adds.
fn replays_a_new_file() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    sync(&vol)?;
    let (commits, syncs) = counters(&vol);
    let file = create(&root, "fresh.dat")?;
    let model = pattern(9000, 5);
    put(&file, 0, &model)?;
    fsync(&file)?;
    if counters(&vol) != (commits, syncs + 1) {
        return Err("fsync of a new file committed instead of logging it");
    }
    let dir_size = inode_field(&vol, root.ino(), INODE_SIZE)?;

    let (image, crashed) = crash_and_mount(&device)?;
    let replayed = lookup(&crashed, "fresh.dat")?;
    holds(&crashed, &replayed, &model)?;
    if replayed.ino() != file.ino() {
        return Err("replay gave the name to another inode");
    }
    if inode_field(&crashed, replayed.ino(), INODE_NLINK)? & 0xffff_ffff != 1 {
        return Err("the replayed file has the wrong link count");
    }
    if inode_field(&crashed, crashed.root().ino(), INODE_SIZE)? != dir_size {
        return Err("replay left the directory's size wrong");
    }
    // The directory takes a new entry after the replayed one.
    let next = create(&crashed.root(), "after-replay")?;
    put(&next, 0, b"x")?;
    sync(&crashed)?;
    let again = mount(&crash_image(&image))?;
    holds(&again, &lookup(&again, "fresh.dat")?, &model)?;
    lookup(&again, "after-replay").map(|_| ())
}

fn smoke_btrfs_fsync_log_replays_a_new_file() -> TestResult {
    test(replays_a_new_file())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_log_replays_a_new_file
);

/// Write a temporary file, `fsync` it, rename it over the old one, `fsync`
/// again: both are logged, and a crash after the second gives the name the
/// new file.
fn replays_a_rename_over() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    let old = create(&root, "config")?;
    put(&old, 0, b"old contents")?;
    sync(&vol)?;
    let (commits, syncs) = counters(&vol);

    let tmp = create(&root, "config.tmp")?;
    let model = pattern(5000, 6);
    put(&tmp, 0, &model)?;
    fsync(&tmp)?;
    // A crash here: both names, each with its own file.
    let crashed = after_crash(&device)?;
    holds(&crashed, &lookup(&crashed, "config.tmp")?, &model)?;
    if read_all(&lookup(&crashed, "config")?, 64).as_deref() != Some(b"old contents".as_slice()) {
        return Err("the old file changed before the rename");
    }
    drop(crashed);

    if !matches!(poll_once(root.rename("config.tmp", "config")), Some(Ok(()))) {
        return Err("rename failed");
    }
    fsync(&tmp)?;
    if counters(&vol) != (commits, syncs + 2) {
        return Err("fsync around a rename-over committed instead of logging");
    }
    let dir_size = inode_field(&vol, root.ino(), INODE_SIZE)?;
    let crashed = after_crash(&device)?;
    let replayed = lookup(&crashed, "config")?;
    if replayed.ino() != tmp.ino() {
        return Err("the name still belongs to the old file after replay");
    }
    holds(&crashed, &replayed, &model)?;
    if poll_once(crashed.root().lookup_async("config.tmp")).is_some_and(|r| r.is_ok()) {
        return Err("the temporary name survived the rename");
    }
    if inode_field(&crashed, crashed.root().ino(), INODE_SIZE)? != dir_size {
        return Err("replay left the directory's size wrong");
    }
    Ok(())
}

fn smoke_btrfs_fsync_log_replays_a_rename_over() -> TestResult {
    test(replays_a_rename_over())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_log_replays_a_rename_over
);

/// A shrink, a punched hole and xattr changes are in the log: replay drops
/// the extents past the new end, empties the hole and leaves exactly the
/// xattrs the file had at `fsync`.
fn replays_truncate_hole_and_xattrs() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let file = create(&vol.root(), "shaped.bin")?;
    let mut model = pattern(5 * 4096, 7);
    put(&file, 0, &model)?;
    for (name, value) in [("user.gone", b"1".as_slice()), ("user.kept", b"2")] {
        if !matches!(poll_once(file.set_xattr(name, value, 0)), Some(Ok(()))) {
            return Err("xattr setup failed");
        }
    }
    sync(&vol)?;
    let (commits, _) = counters(&vol);

    let punch = crate::write::FALLOC_FL_PUNCH_HOLE | crate::write::FALLOC_FL_KEEP_SIZE;
    if !matches!(poll_once(file.fallocate(punch, 4096, 4096)), Some(Ok(()))) {
        return Err("punch failed");
    }
    model[4096..8192].fill(0);
    if !matches!(poll_once(file.truncate(14_000)), Some(Ok(()))) {
        return Err("truncate failed");
    }
    model.truncate(14_000);
    if !matches!(poll_once(file.remove_xattr("user.gone")), Some(Ok(())))
        || !matches!(poll_once(file.set_xattr("user.new", b"3", 0)), Some(Ok(())))
    {
        return Err("xattr change failed");
    }
    fsync(&file)?;
    if counters(&vol).0 != commits {
        return Err("fsync committed the transaction");
    }
    let nbytes = inode_field(&vol, file.ino(), INODE_NBYTES)?;

    let crashed = after_crash(&device)?;
    let replayed = lookup(&crashed, "shaped.bin")?;
    holds(&crashed, &replayed, &model)?;
    if inode_field(&crashed, replayed.ino(), INODE_NBYTES)? != nbytes {
        return Err("replay left the file's byte count wrong");
    }
    if !matches!(
        poll_once(replayed.get_xattr("user.gone")),
        Some(Err(FsError::NotFound | FsError::NoData))
    ) {
        return Err("a removed xattr came back with the replay");
    }
    for (name, value) in [("user.kept", b"2".as_slice()), ("user.new", b"3")] {
        if poll_once(replayed.get_xattr(name))
            .and_then(|r| r.ok())
            .as_deref()
            != Some(value)
        {
            return Err("an xattr is wrong after the replay");
        }
    }
    Ok(())
}

fn smoke_btrfs_fsync_log_replays_truncate_hole_and_xattrs() -> TestResult {
    test(replays_truncate_hole_and_xattrs())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_log_replays_truncate_hole_and_xattrs
);

/// A file logged earlier and changed since is logged again with whatever is
/// fsynced next, so every log on the device holds each of its files as some
/// operation left it.
fn relogs_what_changed() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    let first = create(&root, "first.bin")?;
    let second = create(&root, "second.bin")?;
    put(&first, 0, &pattern(8192, 8))?;
    put(&second, 0, &pattern(8192, 9))?;
    sync(&vol)?;
    let (commits, syncs) = counters(&vol);

    put(&first, 0, &pattern(8192, 10))?;
    fsync(&first)?;
    let newest = pattern(8192, 11);
    put(&first, 0, &newest)?;
    let grown = pattern(64 * 1024, 12);
    put(&second, 0, &grown)?;
    fsync(&second)?;
    if counters(&vol) != (commits, syncs + 2) {
        return Err("fsync committed the transaction");
    }
    let crashed = after_crash(&device)?;
    holds(&crashed, &lookup(&crashed, "second.bin")?, &grown)?;
    holds(&crashed, &lookup(&crashed, "first.bin")?, &newest)?;
    drop(crashed);

    // The transaction still commits as a whole afterwards.
    sync(&vol)?;
    holds(&vol, &first, &newest)?;
    holds(&vol, &second, &grown)
}

fn smoke_btrfs_fsync_log_relogs_what_changed() -> TestResult {
    test(relogs_what_changed())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_log_relogs_what_changed
);

/// A file fsynced and then unlinked stays in the log as it was fsynced. A
/// later `fsync` of another file does not take it out: after a crash the
/// file is back with what its `fsync` made durable, not with what the last
/// commit had.
fn keeps_a_file_unlinked_since() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    let journal = create(&root, "journal")?;
    put(&journal, 0, &pattern(8192, 20))?;
    let db = create(&root, "db")?;
    put(&db, 0, &pattern(4096, 21))?;
    sync(&vol)?;
    let (commits, syncs) = counters(&vol);

    let fsynced = pattern(12_000, 22);
    put(&journal, 0, &fsynced)?;
    fsync(&journal)?;
    drop(journal);
    if !matches!(poll_once(root.unlink("journal")), Some(Ok(()))) {
        return Err("unlink failed");
    }
    let grown = pattern(20_000, 23);
    put(&db, 0, &grown)?;
    fsync(&db)?;
    if counters(&vol) != (commits, syncs + 2) {
        return Err("an fsync after an unlink committed instead of logging");
    }
    // The transaction goes on allocating: not what the log names.
    for round in 0..8u8 {
        let filler = create(&root, &alloc::format!("after-{round}"))?;
        put(&filler, 0, &pattern(8192, round))?;
    }
    let crashed = after_crash(&device)?;
    holds(&crashed, &lookup(&crashed, "db")?, &grown)?;
    holds(&crashed, &lookup(&crashed, "journal")?, &fsynced)?;
    drop(crashed);

    // The commit makes the unlink durable.
    sync(&vol)?;
    let again = mount(&crash_image(&device))?;
    if poll_once(again.root().lookup_async("journal")).is_some_and(|r| r.is_ok()) {
        return Err("the unlinked file is there after the commit");
    }
    holds(&again, &lookup(&again, "db")?, &grown)
}

fn smoke_btrfs_fsync_log_keeps_a_file_unlinked_since() -> TestResult {
    test(keeps_a_file_unlinked_since())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_log_keeps_a_file_unlinked_since
);

/// Create `filler-<n>` for each `n` of `rounds`, one or two sectors each:
/// none may be given a byte of the extent `named`.
fn fill_around(
    vol: &Vol,
    named: (u64, u64),
    rounds: core::ops::Range<u8>,
) -> Result<(), &'static str> {
    let root = vol.root();
    for round in rounds {
        let filler = create(&root, &alloc::format!("filler-{round}"))?;
        put(
            &filler,
            0,
            &pattern(4096 * (1 + usize::from(round % 2)), round),
        )?;
        let got = file_data_extent(vol, filler.ino()).ok_or("filler has no extent")?;
        if got.0 < named.0 + named.1 && named.0 < got.0 + got.1 {
            return Err("an extent the log on the device names was handed out again");
        }
    }
    Ok(())
}

/// An extent a log names and the transaction then drops stays unallocated
/// until the commit that replaces the log is on the device: the rest of
/// the transaction allocates elsewhere, and so does the next one while that
/// commit is still being written out. A crash at either point replays the
/// log onto intact data.
fn logged_extents_stay_unallocated() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let file = create(&vol.root(), "named.bin")?;
    put(&file, 0, &pattern(8192, 16))?;
    sync(&vol)?;

    let logged = pattern(8192, 17);
    put(&file, 0, &logged)?;
    fsync(&file)?;
    let named = file_data_extent(&vol, file.ino()).ok_or("the file has no extent")?;
    // The transaction drops the extent the log names, and goes on
    // allocating.
    let newest = pattern(8192, 18);
    put(&file, 0, &newest)?;
    fill_around(&vol, named, 0..12)?;
    let crashed = after_crash(&device)?;
    holds(&crashed, &lookup(&crashed, "named.bin")?, &logged)?;
    drop(crashed);

    // Its commit publishes; with the write-out held, the superblock on the
    // device is still the one naming the log.
    let hold = HoldWriteOut::new();
    let mut commit = alloc::boxed::Box::pin(crate::write::flush_batch(&vol));
    if poll_n(commit.as_mut(), 64).is_some() || !HoldWriteOut::held() {
        return Err("the commit did not reach its write-out, or finished with it held");
    }
    if log_root(&device) == 0 {
        return Err("the log pointer was dropped before the commit was durable");
    }
    // The next transaction allocates. A crash now leaves the log, to be
    // replayed over the transaction before the one being written out.
    fill_around(&vol, named, 12..24)?;
    let image = crash_image(&device);

    drop(hold);
    match poll_n(commit.as_mut(), 1 << 22) {
        Some(Ok(())) => {}
        _ => return Err("the released commit did not finish"),
    }
    drop(commit);
    if log_root(&device) != 0 {
        return Err("the commit's superblock still names the log");
    }
    let (_, crashed) = replay(image)?;
    holds(&crashed, &lookup(&crashed, "named.bin")?, &logged)?;
    drop(crashed);
    sync(&vol)?;
    holds(&vol, &file, &newest)
}

fn smoke_btrfs_fsync_logged_extents_stay_unallocated() -> TestResult {
    test(logged_extents_stay_unallocated())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_logged_extents_stay_unallocated
);

/// A log survives the crash of the commit that would have replaced it: the
/// commit's blocks are on the device, its superblock is not, and the mount
/// replays the log over the previous transaction.
fn log_survives_a_crashed_commit() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    let file = create(&root, "durable.bin")?;
    put(&file, 0, &pattern(4096, 13))?;
    sync(&vol)?;
    let model = pattern(40_000, 14);
    put(&file, 0, &model)?;
    fsync(&file)?;

    vol.arm_crash_before_super();
    let lost = create(&root, "lost.bin")?;
    put(&lost, 0, &pattern(30_000, 15))?;
    let _ = poll_once(vol.sync_to_disk());
    let crashed = after_crash(&device)?;
    holds(&crashed, &lookup(&crashed, "durable.bin")?, &model)?;
    if poll_once(crashed.root().lookup_async("lost.bin")).is_some_and(|r| r.is_ok()) {
        return Err("the crashed commit's file is there");
    }
    Ok(())
}

fn smoke_btrfs_fsync_log_survives_a_crashed_commit() -> TestResult {
    test(log_survives_a_crashed_commit())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_log_survives_a_crashed_commit
);

/// Compressed extents are logged with the checksums of their compressed
/// bytes and replayed whole.
fn replays_compressed_data() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    vol.set_mount_options(
        crate::mount_opts::parse("compress=zstd:1").map_err(|_| "options did not parse")?,
    );
    let file = create(&vol.root(), "text.log")?;
    sync(&vol)?;
    let (commits, _) = counters(&vol);
    let model: Vec<u8> = (0..200_000usize)
        .map(|i| b"the quick brown fox jumps over the lazy dog\n"[i % 44])
        .collect();
    put(&file, 0, &model)?;
    fsync(&file)?;
    if counters(&vol).0 != commits {
        return Err("fsync committed the transaction");
    }
    let crashed = after_crash(&device)?;
    holds(&crashed, &lookup(&crashed, "text.log")?, &model)
}

fn smoke_btrfs_fsync_log_replays_compressed_data() -> TestResult {
    test(replays_compressed_data())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_log_replays_compressed_data
);

/// The cases the log does not carry commit the transaction instead, and a
/// file with no link left needs neither.
fn falls_back_to_a_commit() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    let file = create(&root, "plain.bin")?;
    let moved = create(&root, "moved.bin")?;
    let doomed = create(&root, "doomed.bin")?;
    put(&file, 0, b"committed")?;
    sync(&vol)?;

    // A directory: its entries are not logged.
    let (commits, syncs) = counters(&vol);
    create(&root, "entry")?;
    if !matches!(poll_once(root.fsync(false)), Some(Ok(()))) {
        return Err("directory fsync failed");
    }
    if counters(&vol) != (commits + 1, syncs) || log_root(&device) != 0 {
        return Err("a directory fsync did not commit");
    }

    // A file that was on disk and has been renamed in this transaction.
    let (commits, syncs) = counters(&vol);
    if !matches!(
        poll_once(root.rename("moved.bin", "moved-on.bin")),
        Some(Ok(()))
    ) {
        return Err("rename failed");
    }
    fsync(&moved)?;
    if counters(&vol) != (commits + 1, syncs) || log_root(&device) != 0 {
        return Err("fsync of a renamed file did not commit");
    }
    let crashed = mount(&crash_image(&device))?;
    lookup(&crashed, "moved-on.bin")?;
    drop(crashed);

    // A new file in a directory that is itself new.
    let (commits, syncs) = counters(&vol);
    let dir = poll_once(root.mkdir("newdir"))
        .and_then(|r| r.ok())
        .ok_or("mkdir failed")?;
    let inner = create(&dir, "inner.bin")?;
    put(&inner, 0, b"inner")?;
    fsync(&inner)?;
    if counters(&vol) != (commits + 1, syncs) || log_root(&device) != 0 {
        return Err("fsync beneath a new directory did not commit");
    }

    // A file with no link left: nothing to make durable.
    let (commits, syncs) = counters(&vol);
    put(&doomed, 0, b"going away")?;
    if !matches!(poll_once(root.unlink("doomed.bin")), Some(Ok(()))) {
        return Err("unlink failed");
    }
    fsync(&doomed)?;
    if counters(&vol) != (commits, syncs) {
        return Err("fsync of an unlinked file wrote a log or committed");
    }

    // `notreelog`: every fsync commits; `treelog` turns the log back on.
    sync(&vol)?;
    vol.set_mount_options(crate::mount_opts::parse("notreelog").map_err(|_| "parse failed")?);
    let (commits, syncs) = counters(&vol);
    put(&file, 0, b"notreelog")?;
    fsync(&file)?;
    if counters(&vol) != (commits + 1, syncs) || log_root(&device) != 0 {
        return Err("fsync under notreelog did not commit");
    }
    vol.set_mount_options(crate::mount_opts::parse("treelog").map_err(|_| "parse failed")?);
    let (commits, syncs) = counters(&vol);
    put(&file, 0, b"with a log")?;
    fsync(&file)?;
    if counters(&vol) != (commits, syncs + 1) || log_root(&device) == 0 {
        return Err("fsync after treelog did not log");
    }
    Ok(())
}

fn smoke_btrfs_fsync_falls_back_to_a_commit() -> TestResult {
    test(falls_back_to_a_commit())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_falls_back_to_a_commit
);

/// A log this driver wrote passes the read-write gate (it is replayed in
/// full); one holding a directory's entries, which only Linux writes, keeps
/// the mount read-only with the log in place.
fn gate_admits_replayable_logs_only() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    let file = create(&root, "gated.bin")?;
    put(&file, 0, b"committed")?;
    sync(&vol)?;
    put(&file, 0, b"fsynced!!")?;
    fsync(&file)?;
    let image = crash_image(&device);
    let probe = mount_through_boot_only_guard(&image).map_err(|_| "read-only mount failed")?;
    if !matches!(
        poll_once(crate::write::log_replay::replayable(&probe)),
        Some(true)
    ) {
        return Err("a log written by fsync is not judged replayable");
    }
    drop(probe);

    // The same file's log with a directory index beside it.
    let (fs_root, _) = vol.fs_tree_root();
    let index = poll_once(btree::collect_for(
        &*vol,
        fs_root,
        root.ino(),
        format::DIR_INDEX_KEY,
    ))
    .and_then(|r| r.ok())
    .and_then(|items| items.into_iter().next())
    .ok_or("the directory has no index item")?;
    let key = BtrfsKey::new(file.ino(), format::INODE_ITEM_KEY, 0);
    let inode = poll_once(btree::find_item(&*vol, fs_root, &key))
        .and_then(|r| r.ok())
        .flatten()
        .ok_or("inode item missing")?;
    if !matches!(
        poll_once(crate::write::write_log(&vol, &[(key, inode), index])),
        Some(Ok(()))
    ) {
        return Err("write_log failed");
    }
    let image = crash_image(&device);
    let probe = mount_through_boot_only_guard(&image).map_err(|_| "read-only mount failed")?;
    if !matches!(
        poll_once(crate::write::log_replay::replayable(&probe)),
        Some(false)
    ) {
        return Err("a log with directory items is judged replayable in full");
    }
    Ok(())
}

fn smoke_btrfs_rw_gate_admits_replayable_logs_only() -> TestResult {
    test(gate_admits_replayable_logs_only())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_rw_gate_admits_replayable_logs_only
);
