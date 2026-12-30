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
use narf_lib::tcb_arena::TcbArc;

type Vol = TcbArc<BtrfsVolume<narf_block::SyncBlock>>;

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

/// The primary superblock's `log_root_transid` on the device: the
/// transaction the log belongs to (Linux `btrfs_set_super_log_root_transid`,
/// the running transaction's transid).
fn log_root_transid(device: &WritableSparseDevice) -> u64 {
    format::le64(
        &read_super_at(device, format::SUPERBLOCK_OFFSET),
        format::OFF_LOG_ROOT_TRANSID,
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

fn mount(device: &TcbArc<WritableSparseDevice>) -> Result<Vol, &'static str> {
    mount_writable(device.clone()).map_err(|_| "the image did not mount")
}

fn create(dir: &TcbArc<dyn DirOps>, name: &str) -> Result<TcbArc<dyn FileOps>, &'static str> {
    poll_once(dir.create(name))
        .and_then(|r| r.ok())
        .ok_or("create failed")
}

fn lookup(vol: &Vol, name: &str) -> Result<TcbArc<dyn FileOps>, &'static str> {
    poll_once(vol.root().lookup_async(name))
        .and_then(|r| r.ok())
        .ok_or("lookup failed")
}

fn put(file: &TcbArc<dyn FileOps>, offset: u64, data: &[u8]) -> Result<(), &'static str> {
    match poll_once(file.write(offset, data)) {
        Some(Ok(n)) if n == data.len() => Ok(()),
        _ => Err("write failed"),
    }
}

fn fsync(file: &TcbArc<dyn FileOps>) -> Result<(), &'static str> {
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
fn holds(vol: &Vol, file: &TcbArc<dyn FileOps>, want: &[u8]) -> Result<(), &'static str> {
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
        _ => Err(poll_once(csum_fault(vol, csum_root, file.ino()))
            .and_then(|fault| fault.ok())
            .unwrap_or("the file's checksums could not be read")),
    }
}

/// What is wrong with the first sector of inode `ino`'s extents that fails its
/// checksum, and whether the file still has that sector.
async fn csum_fault(vol: &Vol, csum_root: u64, ino: u64) -> Result<&'static str, FsError> {
    let vol = &**vol;
    let sector = u64::from(vol.sectorsize());
    let (fs_root, _) = vol.fs_tree_root();
    for (_, body) in btree::collect_for(vol, fs_root, ino, format::EXTENT_DATA_KEY).await? {
        if body.len() < 53 || body[20] != format::FILE_EXTENT_REG {
            continue;
        }
        let (start, len) = (format::le64(&body, 21)?, format::le64(&body, 29)?);
        let (skip, has) = (format::le64(&body, 37)?, format::le64(&body, 45)?);
        if start == 0 {
            continue;
        }
        for off in (0..len).step_by(sector as usize) {
            let kept = off >= skip && off - skip < has;
            let at = start + off;
            let Some(stored) = crate::csum::find_csum(vol, csum_root, at, sector).await? else {
                return Ok(match kept {
                    true => "a sector of the file has no checksum",
                    false => "a sector cut out of the file has no checksum",
                });
            };
            let read = vol.read_logical_checked(at, sector as usize, &stored, None);
            if read.await.is_err() {
                return Ok(match kept {
                    true => "a sector of the file does not match its checksum",
                    false => "a sector cut out of the file does not match its checksum",
                });
            }
        }
    }
    Ok("the checksums match when they are read again")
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
    image: TcbArc<WritableSparseDevice>,
) -> Result<(TcbArc<WritableSparseDevice>, Vol), &'static str> {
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
    device: &TcbArc<WritableSparseDevice>,
) -> Result<(TcbArc<WritableSparseDevice>, Vol), &'static str> {
    replay(crash_image(device))
}

fn after_crash(device: &TcbArc<WritableSparseDevice>) -> Result<Vol, &'static str> {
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

/// The superblock a tree-log `fsync` rewrites names the log's generation
/// in `log_root_transid`: the running transaction's transid (the committed
/// generation plus one), which Linux recovery reads the log-root tree with
/// (`open_ctree`). It is not left zero, and the commit that drops the log
/// clears it with the pointer.
fn log_names_its_generation() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let file = create(&vol.root(), "logged.dat")?;
    let model = pattern(9000, 31);
    put(&file, 0, &model)?;
    sync(&vol)?;
    if log_root_transid(&device) != 0 {
        return Err("a commit left a log transid set");
    }
    let generation = disk_generation(&device);

    put(&file, 0, b"fsynced!")?;
    fsync(&file)?;
    if log_root(&device) == 0 {
        return Err("fsync returned with no log on the device");
    }
    if log_root_transid(&device) != generation + 1 {
        return Err("the synced log names the wrong transaction");
    }
    let crashed = after_crash(&device)?;
    let mut model = model;
    model[..8].copy_from_slice(b"fsynced!");
    holds(&crashed, &lookup(&crashed, "logged.dat")?, &model)?;
    drop(crashed);

    // The commit drops the pointer and the transid together.
    sync(&vol)?;
    if log_root(&device) != 0 || log_root_transid(&device) != 0 {
        return Err("the commit's superblock still names the log");
    }
    if disk_generation(&device) != generation + 1 {
        return Err("the commit did not advance the generation");
    }
    holds(&vol, &file, &model)
}

fn smoke_btrfs_fsync_log_names_its_generation() -> TestResult {
    test(log_names_its_generation())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_log_names_its_generation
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

/// The log out of metadata space: filling the fixture until an `fsync`
/// commits instead of logging. The fallback is the `log_inode` keep-back
/// check (`free_bytes(METADATA)` below what the batch's own commit needs,
/// over the global reserve, after the log's blocks are carved), so the
/// window it fires in is three nodes wide — and the fill ratchets the
/// free space down in smaller steps than that, so the probe cannot step
/// over it.
///
/// The ratchet: one 4 KiB file per iteration, each committed on its own
/// (`sync`), which spends one data sector plus a fraction of a metadata
/// leaf — under three nodes a step, and never more, because leaf splits
/// cost one node and never coincide across the trees in one file. The
/// probe `fsync` runs in a fresh batch each round (the cleanup commit
/// after a logged `fsync` empties it), so its keep-back need is one
/// operation's, and the fill's own staging need is smaller still: the
/// probe's window sits above where the fill could be refused, so the
/// fallback fires before any operation fails for space. The fixture
/// holds about 3.2 MiB of free metadata space (two mixed block groups,
/// `dump-tree` of `fixture-fst.img.sparse`) against a keep-back need of
/// about 1.3 MiB, so the loop runs a few hundred rounds; the bound is
/// headroom, not a guess at the count. The file the fallback commit
/// makes durable survives a crash after it.
fn falls_back_when_the_log_runs_out_of_metadata_space() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    let probe = create(&root, "probe.bin")?;
    let mut model = pattern(8192, 41);
    put(&probe, 0, &model)?;
    sync(&vol)?;
    if log_root(&device) != 0 {
        return Err("a commit left a log pointer");
    }

    let mut fell_back = false;
    for round in 0..2048usize {
        let patch = [(round & 0xff) as u8; 8];
        model[..8].copy_from_slice(&patch);
        put(&probe, 0, &patch)?;
        let (commits, syncs) = counters(&vol);
        fsync(&probe)?;
        let after = counters(&vol);
        if after == (commits + 1, syncs) && log_root(&device) == 0 {
            fell_back = true;
            break;
        }
        if after != (commits, syncs + 1) {
            return Err("an fsync neither logged nor committed");
        }
        // The logged state is committed away, so the next fill stages
        // into a fresh batch and the probe keeps a one-operation need.
        sync(&vol)?;
        let filler = create(&root, &alloc::format!("fill-{round}"))?;
        put(&filler, 0, &pattern(4096, (round & 0xff) as u8))
            .map_err(|_| "the fill ran out of space before the fallback window")?;
        sync(&vol).map_err(|_| "the fill ran out of space before the fallback window")?;
    }
    if !fell_back {
        return Err("the log-out-of-metadata-space fallback did not fire");
    }
    holds(&vol, &probe, &model)?;
    let crashed = mount(&crash_image(&device))?;
    holds(&crashed, &lookup(&crashed, "probe.bin")?, &model)
}

fn smoke_btrfs_fsync_falls_back_when_the_log_runs_out_of_metadata_space() -> TestResult {
    test(falls_back_when_the_log_runs_out_of_metadata_space())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_falls_back_when_the_log_runs_out_of_metadata_space
);

/// Log `file` with an index item of its directory `root` beside it, as Linux
/// logs a directory.
fn log_a_directory_index(
    vol: &Vol,
    root: &TcbArc<dyn DirOps>,
    file: &TcbArc<dyn FileOps>,
) -> Result<(), &'static str> {
    let (fs_root, _) = vol.fs_tree_root();
    let index = poll_once(btree::collect_for(
        &**vol,
        fs_root,
        root.ino(),
        format::DIR_INDEX_KEY,
    ))
    .and_then(|r| r.ok())
    .and_then(|items| items.into_iter().next())
    .ok_or("the directory has no index item")?;
    let key = BtrfsKey::new(file.ino(), format::INODE_ITEM_KEY, 0);
    let inode = poll_once(btree::find_item(&**vol, fs_root, &key))
        .and_then(|r| r.ok())
        .flatten()
        .ok_or("inode item missing")?;
    match poll_once(crate::write::write_log(vol, &[(key, inode), index])) {
        Some(Ok(())) => Ok(()),
        _ => Err("write_log failed"),
    }
}

/// The read-write gate lets a filesystem with a log be written whether this
/// driver wrote the log or it holds a directory's entries, which only Linux
/// logs.
fn gate_admits_logs_of_files_and_directories() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    let file = create(&root, "gated.bin")?;
    put(&file, 0, b"committed")?;
    sync(&vol)?;
    put(&file, 0, b"fsynced!!")?;
    fsync(&file)?;
    if !gate_admits(&device)? {
        return Err("a log written by fsync is not judged replayable");
    }
    log_a_directory_index(&vol, &root, &file)?;
    if !gate_admits(&device)? {
        return Err("a log with directory items is not judged replayable");
    }
    Ok(())
}

fn smoke_btrfs_rw_gate_admits_logs_of_files_and_directories() -> TestResult {
    test(gate_admits_logs_of_files_and_directories())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_rw_gate_admits_logs_of_files_and_directories
);

/// Two subvolumes fsync in one transaction, and one crash replays both
/// logs. The laptop fixture has the free-space tree the log needs and two
/// subvolumes (`root`, the default, and `home`); both views are mounted
/// before any write, because switching subvolumes commits and would drop
/// the first log. The log-root tree names every subvolume's log
/// (`sync_log`), so the second fsync must not clobber the first.
fn replays_logs_in_two_subvolumes() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_LAPTOP_SPARSE);
    let vol = mount(&device)?;
    // Both views over the one core, as production mounts of one filesystem
    // are (the registry hands out views; a second `BtrfsVolume::mount` of
    // the same device would be a second writer with its own batch, log
    // state and allocator, and its log sync would clobber the first's).
    let home = match poll_once(BtrfsVolume::mount_view(
        vol.core(),
        Some(crate::volume::Subvol::Name("home".into())),
        false,
    )) {
        Some(Ok(v)) => v,
        _ => return Err("home subvolume did not mount"),
    };
    let a = create(&vol.root(), "in-root.bin")?;
    let b = create(&home.root(), "in-home.bin")?;
    let model_a = pattern(9000, 21);
    let model_b = pattern(9000, 22);
    put(&a, 0, &model_a)?;
    put(&b, 0, &model_b)?;
    // The commit stats are the core's, so both views count into one set:
    // summing the two views would count every commit and log sync twice.
    if !core::ptr::eq(vol.commit_stats(), home.commit_stats()) {
        return Err("the two views do not share their core's commit stats");
    }
    let (commits, syncs) = counters(&vol);
    fsync(&a)?;
    fsync(&b)?;
    let (commits_after, syncs_after) = counters(&vol);
    if commits_after != commits {
        return Err("fsync in one subvolume committed instead of logging");
    }
    if syncs_after != syncs + 2 || log_root(&device) == 0 {
        return Err("fsync in one subvolume dropped the other's log");
    }
    let crashed = after_crash(&device)?;
    holds(&crashed, &lookup(&crashed, "in-root.bin")?, &model_a)?;
    let home_again = match poll_once(BtrfsVolume::mount_view(
        crashed.core(),
        Some(crate::volume::Subvol::Name("home".into())),
        false,
    )) {
        Some(Ok(v)) => v,
        _ => return Err("home subvolume did not remount after replay"),
    };
    holds(&home_again, &lookup(&home_again, "in-home.bin")?, &model_b)
}

fn smoke_btrfs_fsync_log_replays_in_two_subvolumes() -> TestResult {
    test(replays_logs_in_two_subvolumes())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_log_replays_in_two_subvolumes
);

/// An extent shared across subvolumes — a snapshot's file — and named by
/// two logs is introduced once, with a refcount, not allocated twice.
/// The file is written, snapshotted, and then only its xattrs change on
/// either side, so the extent stays shared while both inodes are staged
/// for the log; both fsyncs log, and the crash replays both logs over the
/// one extent.
///
/// The uncommitted-extent interleaving itself — both logs naming an extent
/// no commit has published — is not reachable through this driver's fsync:
/// a snapshot commits, which publishes the extent too, and a subvolume
/// created in this transaction makes its fsync commit instead of logging.
/// It is reachable from a Linux-written log (a snapshot there does not
/// commit), so the hoist in `replay_log` is defensive for that case, and
/// this test covers the live-ops shape around it: two logs, one shared
/// extent, both replayed.
fn replays_a_log_naming_a_snapshot_shared_extent() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    let file = create(&root, "shared.bin")?;
    let model = pattern(9000, 23);
    put(&file, 0, &model)?;
    if !matches!(
        poll_once(root.snapshot_async(root.clone(), "snap", false)),
        Some(Ok(()))
    ) {
        return Err("snapshot failed");
    }
    // A view over the same core rooted at the snapshot: a directory node
    // reached by descending into a nested subvolume is read-only in this
    // driver (only a mounted subvolume is writable), so the snapshot's
    // file is written through its mount, as production does.
    let snap = match poll_once(BtrfsVolume::mount_view(
        vol.core(),
        Some(crate::volume::Subvol::Name("snap".into())),
        false,
    )) {
        Some(Ok(v)) => v,
        _ => return Err("snapshot subvolume did not mount"),
    };
    let snap_file = lookup(&snap, "shared.bin")?;
    if !matches!(
        poll_once(file.set_xattr("user.origin", b"root", 0)),
        Some(Ok(()))
    ) {
        return Err("origin setxattr failed");
    }
    if !matches!(
        poll_once(snap_file.set_xattr("user.snap", b"copy", 0)),
        Some(Ok(()))
    ) {
        return Err("snapshot setxattr failed");
    }
    let (commits, syncs) = counters(&vol);
    fsync(&file)?;
    fsync(&snap_file)?;
    if counters(&vol) != (commits, syncs + 2) || log_root(&device) == 0 {
        return Err("fsync of a snapshot-shared file committed instead of logging");
    }
    let crashed = after_crash(&device)?;
    holds(&crashed, &lookup(&crashed, "shared.bin")?, &model)?;
    let snap_again = match poll_once(BtrfsVolume::mount_view(
        crashed.core(),
        Some(crate::volume::Subvol::Name("snap".into())),
        false,
    )) {
        Some(Ok(v)) => v,
        _ => return Err("snapshot subvolume did not remount after replay"),
    };
    holds(&snap_again, &lookup(&snap_again, "shared.bin")?, &model)
}

fn smoke_btrfs_fsync_log_replays_a_snapshot_shared_extent() -> TestResult {
    test(replays_a_log_naming_a_snapshot_shared_extent())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_log_replays_a_snapshot_shared_extent
);

/// The cases the log does not carry, each committing the transaction
/// instead — now one smoke per case, so a regression names the case.
///
/// A generation-zero inode: `mkfs` leaves every fixture inode with
/// generation 0, and the log cannot carry one in full (`derive`). The
/// free-space-tree fixture isolates it: the log's allocator is available,
/// so only the generation forces the commit.
fn falls_back_for_a_generation_zero_inode() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let file = lookup(&vol, "hello.txt")?;
    if inode_field(&vol, file.ino(), 0)? != 0 {
        return Err("the fixture inode has a nonzero generation");
    }
    put(&file, 0, b"hello?")?;
    let (commits, syncs) = counters(&vol);
    fsync(&file)?;
    if counters(&vol) != (commits + 1, syncs) || log_root(&device) != 0 {
        return Err("fsync of a generation-zero inode did not commit");
    }
    Ok(())
}

fn smoke_btrfs_fsync_falls_back_for_a_generation_zero_inode() -> TestResult {
    test(falls_back_for_a_generation_zero_inode())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_falls_back_for_a_generation_zero_inode
);

/// No free-space tree, so the log has no allocator to place its blocks in
/// (`log_base` is `None`) and the fsync commits. The primary fixture has
/// none; the file is new, so its generation is the transaction's and only
/// the missing allocator forces the commit.
fn falls_back_without_a_free_space_tree() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_SPARSE);
    let vol = mount(&device)?;
    let file = create(&vol.root(), "nofst.bin")?;
    if inode_field(&vol, file.ino(), 0)? == 0 {
        return Err("the new inode has generation zero");
    }
    put(&file, 0, b"no free-space tree")?;
    let (commits, syncs) = counters(&vol);
    fsync(&file)?;
    if counters(&vol) != (commits + 1, syncs) || log_root(&device) != 0 {
        return Err("fsync without a free-space tree did not commit");
    }
    Ok(())
}

fn smoke_btrfs_fsync_falls_back_without_a_free_space_tree() -> TestResult {
    test(falls_back_without_a_free_space_tree())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_falls_back_without_a_free_space_tree
);

/// A subvolume created in this transaction: the committed root tree has
/// no root item for it yet, so there is no committed tree for a log to
/// replay over (`log_inode`). Creation commits (`create_subvolume` ends in
/// `commit_txn`), so sequential live ops cannot reach the fallback — the
/// window is a concurrent fsync racing the creation — and what this smoke
/// pins is the reachable side of it: once creation returns, the new
/// subvolume is committed and a file inside it fsyncs through the log.
/// The fallback itself is guarded by the same check and stays untriggered
/// by any sequential test.
fn falls_back_for_a_subvolume_created_in_this_transaction() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    if !matches!(
        poll_once(crate::write::create_subvolume(
            &vol,
            format::FIRST_FREE_OBJECTID,
            "child",
            false,
        )),
        Some(Ok(_))
    ) {
        return Err("subvolume creation failed");
    }
    // Through a mounted view of the child, as production writes it: a
    // directory node reached by descending into a nested subvolume is
    // read-only in this driver.
    let child = match poll_once(BtrfsVolume::mount_view(
        vol.core(),
        Some(crate::volume::Subvol::Name("child".into())),
        false,
    )) {
        Some(Ok(v)) => v,
        _ => return Err("new subvolume did not mount"),
    };
    let file = create(&child.root(), "inner.bin")?;
    put(&file, 0, b"born in this transaction")?;
    let (commits, syncs) = counters(&vol);
    fsync(&file)?;
    if counters(&vol) != (commits, syncs + 1) || log_root(&device) == 0 {
        return Err("fsync inside a just-created subvolume did not log");
    }
    Ok(())
}

fn smoke_btrfs_fsync_falls_back_for_a_subvolume_created_in_this_transaction() -> TestResult {
    test(falls_back_for_a_subvolume_created_in_this_transaction())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_falls_back_for_a_subvolume_created_in_this_transaction
);

/// A name displaced by a rename in this transaction: the file's new name
/// reuses a name the log cannot replay (`new_names_replayable`), so the
/// fsync commits. The rename's file and the new file both survive the
/// crash that follows.
fn falls_back_when_a_name_is_displaced() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    let first = create(&root, "x")?;
    put(&first, 0, b"first")?;
    sync(&vol)?;
    if !matches!(poll_once(root.rename("x", "y")), Some(Ok(()))) {
        return Err("rename failed");
    }
    let second = create(&root, "x")?;
    let model = b"second";
    put(&second, 0, model)?;
    let (commits, syncs) = counters(&vol);
    fsync(&second)?;
    if counters(&vol) != (commits + 1, syncs) || log_root(&device) != 0 {
        return Err("fsync of a file under a displaced name did not commit");
    }
    // The fallback committed, so there is no log to replay: the crash
    // image mounts on the committed trees alone.
    let crashed = mount(&crash_image(&device))?;
    holds(&crashed, &lookup(&crashed, "x")?, model)?;
    holds(&crashed, &lookup(&crashed, "y")?, b"first")
}

fn smoke_btrfs_fsync_falls_back_when_a_name_is_displaced() -> TestResult {
    test(falls_back_when_a_name_is_displaced())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_falls_back_when_a_name_is_displaced
);

/// While every flush fails, the log sync cannot publish its superblock,
/// so the fsync fails and arms `log_full_commit` for the generation: no
/// later fsync may trust the half-written log. The failed fsync also
/// aborts the filesystem (a failed superblock write is `BTRFS_FS_ERROR`),
/// so the crash after it gives the file back as it was committed, not as
/// it was fsynced. The flag is process-wide and reset on every exit.
struct FailFlushesGuard;

impl Drop for FailFlushesGuard {
    fn drop(&mut self) {
        FAIL_FLUSHES.store(false, core::sync::atomic::Ordering::SeqCst);
    }
}

fn falls_back_when_the_log_sync_fails() -> Result<(), &'static str> {
    use core::sync::atomic::Ordering::SeqCst;
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let file = create(&vol.root(), "fragile.bin")?;
    put(&file, 0, b"committed")?;
    sync(&vol)?;
    put(&file, 0, b"fsynced!!")?;
    let gen = vol
        .dirty_generation(vol.fs_tree_id(), file.ino())
        .ok_or("the file is not dirty")?;
    FAIL_FLUSHES.store(true, SeqCst);
    let _guard = FailFlushesGuard;
    match poll_once(file.fsync(false)) {
        Some(Err(_)) => {}
        _ => return Err("fsync under failing flushes did not fail"),
    }
    if !vol.log_full_commit(gen) {
        return Err("a failed log sync did not arm log_full_commit");
    }
    if vol.supports_writes() {
        return Err("a failed superblock write did not abort the filesystem");
    }
    drop(_guard);
    let crashed = mount(&crash_image(&device))?;
    holds(&crashed, &lookup(&crashed, "fragile.bin")?, b"committed")
}

fn smoke_btrfs_fsync_falls_back_when_the_log_sync_fails() -> TestResult {
    test(falls_back_when_the_log_sync_fails())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_falls_back_when_the_log_sync_fails
);

/// Whether the read-write gate would replay the log `device` names, asked
/// of the device as a crash now would leave it.
fn gate_admits(device: &TcbArc<WritableSparseDevice>) -> Result<bool, &'static str> {
    let image = crash_image(device);
    let probe = mount_writable_ro(image).map_err(|_| "read-only mount failed")?;
    let verdict = poll_once(crate::write::log_replay::replayable(&probe));
    Ok(verdict.ok_or("the gate did not finish")?.is_ok())
}

/// The read-write gate refuses a log naming a data extent that cannot be
/// one: longer than its chunk, or in none. The size of the extent does not
/// decide how long that takes. One that is not of whole sectors is not even
/// written.
fn gate_refuses_a_log_with_an_impossible_extent() -> Result<(), &'static str> {
    // `disk_bytenr` and `disk_num_bytes` of a `btrfs_file_extent_item`.
    const DISK_BYTENR: usize = 21;
    const DISK_NUM_BYTES: usize = 29;

    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let file = create(&vol.root(), "extents.bin")?;
    put(&file, 0, &pattern(8192, 3))?;
    sync(&vol)?;
    let (fs_root, _) = vol.fs_tree_root();
    let key = BtrfsKey::new(file.ino(), format::INODE_ITEM_KEY, 0);
    let inode = poll_once(btree::find_item(&*vol, fs_root, &key))
        .and_then(|r| r.ok())
        .flatten()
        .ok_or("inode item missing")?;
    let (extent_key, extent) = poll_once(btree::collect_for(
        &*vol,
        fs_root,
        file.ino(),
        format::EXTENT_DATA_KEY,
    ))
    .and_then(|r| r.ok())
    .and_then(|items| items.into_iter().next())
    .ok_or("the file has no extent item")?;
    let bytenr = format::le64(&extent, DISK_BYTENR).map_err(|_| "extent item short")?;
    let len = format::le64(&extent, DISK_NUM_BYTES).map_err(|_| "extent item short")?;

    for (bytenr, len, admitted) in [
        (bytenr, len, Some(true)),
        (bytenr, 1 << 62, Some(false)),
        (bytenr, u64::MAX, None),
        (bytenr + 1, len, None),
        (u64::MAX - 4095, 4096, Some(false)),
    ] {
        let mut body = extent.clone();
        body[DISK_BYTENR..DISK_BYTENR + 8].copy_from_slice(&bytenr.to_le_bytes());
        body[DISK_NUM_BYTES..DISK_NUM_BYTES + 8].copy_from_slice(&len.to_le_bytes());
        let written = poll_once(crate::write::write_log(
            &vol,
            &[(key, inode.clone()), (extent_key, body)],
        ));
        let Some(admitted) = admitted else {
            if written != Some(Err(FsError::InvalidData)) {
                return Err("a log with part of a sector was written");
            }
            continue;
        };
        if written != Some(Ok(())) {
            return Err("write_log failed");
        }
        if gate_admits(&device)? != admitted {
            return Err("the gate misjudged a logged data extent");
        }
    }
    Ok(())
}

fn smoke_btrfs_rw_gate_refuses_a_log_with_an_impossible_extent() -> TestResult {
    test(gate_refuses_a_log_with_an_impossible_extent())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_rw_gate_refuses_a_log_with_an_impossible_extent
);

/// Make the log tree `device` names loop: the log-root tree's leaf becomes a
/// node at level 1 whose one pointer, under the leaf's first key, names the
/// node itself.
fn make_the_log_loop(vol: &Vol, device: &WritableSparseDevice) -> Result<(), &'static str> {
    let addr = log_root(device);
    let mut node = poll_once(vol.read_node(addr))
        .and_then(|r| r.ok())
        .ok_or("the log root did not read")?;
    let gen = format::le64(&node, 80).map_err(|_| "node header short")?;
    node[96..100].copy_from_slice(&1u32.to_le_bytes()); // nritems
    node[100] = 1; // level
    let pointer = btree::HEADER_SIZE + 17; // past the key
    node[pointer..pointer + 8].copy_from_slice(&addr.to_le_bytes());
    node[pointer + 8..pointer + 16].copy_from_slice(&gen.to_le_bytes());
    crate::write::stamp_node(&mut node, addr, gen, vol.csum_type())
        .map_err(|_| "the node was not stamped")?;
    if !matches!(poll_once(vol.write_node(addr, &node)), Some(Ok(()))) {
        return Err("the node was not written");
    }
    // The superblock names a root of that level.
    use narf_block::BlockDeviceSync;
    let mut sb = read_super_at(device, format::SUPERBLOCK_OFFSET);
    sb[format::OFF_LOG_ROOT_LEVEL] = 1;
    checksum::stamp_block(vol.csum_type(), &mut sb).map_err(|_| "the superblock has no sum")?;
    let sector = device.lba_size();
    device
        .write(
            format::SUPERBLOCK_OFFSET / u64::from(sector),
            (format::SUPERBLOCK_SIZE / sector as usize) as u16,
            &sb,
        )
        .map_err(|_| "the superblock was not written")
}

/// The read-write gate refuses a log tree with a block that is its own
/// child, and finishes.
fn gate_refuses_a_log_tree_with_a_loop() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let file = create(&vol.root(), "looped.bin")?;
    put(&file, 0, b"committed")?;
    sync(&vol)?;
    put(&file, 0, b"fsynced!!")?;
    fsync(&file)?;
    if !gate_admits(&device)? {
        return Err("a log written by fsync is not judged replayable");
    }

    make_the_log_loop(&vol, &device)?;
    if gate_admits(&device)? {
        return Err("a log tree with a loop is judged replayable");
    }
    Ok(())
}

fn smoke_btrfs_rw_gate_refuses_a_log_tree_with_a_loop() -> TestResult {
    test(gate_refuses_a_log_tree_with_a_loop())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_rw_gate_refuses_a_log_tree_with_a_loop
);

/// `mount(2)` of `device`, under `narf.disks=root-rw` or without a policy.
fn mount_as(
    device: &TcbArc<WritableSparseDevice>,
    root_rw: bool,
    read_only: bool,
) -> Result<Vol, FsError> {
    mount_with(device, root_rw, read_only, false)
}

/// [`mount_as`] with `ro,rescue=nologreplay`.
fn mount_without_the_log(
    device: &TcbArc<WritableSparseDevice>,
    root_rw: bool,
) -> Result<Vol, FsError> {
    mount_with(device, root_rw, true, true)
}

fn mount_with(
    device: &TcbArc<WritableSparseDevice>,
    root_rw: bool,
    read_only: bool,
    nologreplay: bool,
) -> Result<Vol, FsError> {
    use narf_block::disk_policy::{DiskPolicy, __set_policy_for_test};
    let source = device.clone() as TcbArc<dyn narf_block::BlockDeviceSync>;
    let members = alloc::vec![narf_block::SyncBlock::new(source.clone())];
    __set_policy_for_test(root_rw.then_some(DiskPolicy::RootRw));
    let mounted = poll_once(crate::registry::mount_with(
        &source,
        members,
        None,
        read_only,
        nologreplay,
    ));
    __set_policy_for_test(None);
    mounted.unwrap_or(Err(FsError::Busy))
}

/// A mount, read-write or read-only, whose log cannot be replayed fails with
/// the reason, as on Linux (`btrfs_replay_log`), and not with EROFS, after
/// which `mount(8)` would mount the filesystem read-only without its last
/// `fsync`s. It writes nothing, and the log stays.
fn mount_fails_for_a_log_it_cannot_replay() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_LAPTOP_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    let file = create(&root, "logged.bin")?;
    put(&file, 0, b"committed")?;
    sync(&vol)?;
    put(&file, 0, b"fsynced!!")?;
    fsync(&file)?;

    // The log fsync wrote is replayed under either policy.
    for root_rw in [false, true] {
        let image = crash_image(&device);
        let vol = mount_as(&image, root_rw, false).map_err(|_| "a good log failed the mount")?;
        if vol.is_read_only() || log_root(&image) != 0 {
            return Err("a good log was not replayed");
        }
        holds(&vol, &lookup(&vol, "logged.bin")?, b"fsynced!!")?;
    }

    // A log tree that loops.
    make_the_log_loop(&vol, &device)?;
    let image = &crash_image(&device);
    for (root_rw, read_only) in [(false, false), (true, false), (false, true)] {
        let named = log_root(image);
        let before = image.overlay.lock().clone();
        match mount_as(image, root_rw, read_only) {
            Err(FsError::InvalidData) => {}
            Err(_) => return Err("the mount failed with the wrong error"),
            Ok(_) => return Err("a log that cannot be replayed did not fail the mount"),
        }
        if *image.overlay.lock() != before || named == 0 || log_root(image) != named {
            return Err("the failed mount wrote to the device");
        }
        let reason = alloc::format!("fsync log tree at {named:#x}; it was not replayed");
        if !crate::rw_gate::last_refusal().is_some_and(|line| line.contains(&reason)) {
            return Err("the reason was not logged");
        }
        // Without the log, the last commit is still within reach.
        let vol =
            mount_without_the_log(image, root_rw).map_err(|_| "the read-only mount failed")?;
        holds(&vol, &lookup(&vol, "logged.bin")?, b"committed")?;
        drop(vol);
        if *image.overlay.lock() != before {
            return Err("the read-only mount wrote to the device");
        }
    }
    Ok(())
}

fn smoke_btrfs_mount_fails_for_a_log_it_cannot_replay() -> TestResult {
    test(mount_fails_for_a_log_it_cannot_replay())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_mount_fails_for_a_log_it_cannot_replay
);

/// A filesystem with a member missing is never written, so a read-write
/// mount that finds a log on it fails; read-only it shows the last commit.
fn degraded_mount_fails_for_a_pending_log() -> Result<(), &'static str> {
    let devices = writable_sparse_devices(FIXTURE_RAID1);
    let vol = mount_writable_devices(&devices).map_err(|_| "the image did not mount")?;
    let file = lookup(&vol, "payload.bin")?;
    let key = BtrfsKey::new(file.ino(), format::INODE_ITEM_KEY, 0);
    let inode = poll_once(btree::find_item(&*vol, vol.fs_tree_root().0, &key))
        .and_then(|r| r.ok())
        .flatten()
        .ok_or("inode item missing")?;
    if !matches!(
        poll_once(crate::write::write_log(&vol, &[(key, inode)])),
        Some(Ok(()))
    ) {
        return Err("write_log failed");
    }
    for device in &devices {
        let image = crash_image(device);
        let before = image.overlay.lock().clone();
        if log_root(&image) == 0 {
            return Err("a member does not name the log");
        }
        if !matches!(mount_writable(image.clone()), Err(FsError::Unsupported)) {
            return Err("the degraded mount did not fail with Unsupported");
        }
        let vol = mount_writable_ro(image.clone()).map_err(|_| "the read-only mount failed")?;
        if read_all(&lookup(&vol, "payload.bin")?, FIXTURE_SPARSE.len() + 1).as_deref()
            != Some(FIXTURE_SPARSE)
        {
            return Err("the committed file does not read back");
        }
        drop(vol);
        if *image.overlay.lock() != before {
            return Err("a degraded mount wrote to the device");
        }
    }
    // With both members there the log is replayed.
    let images: Vec<_> = devices.iter().map(|device| crash_image(device)).collect();
    mount_writable_devices(&images).map_err(|_| "the complete filesystem did not mount")?;
    if images.iter().any(|image| log_root(image) != 0) {
        return Err("the log was not replayed");
    }
    Ok(())
}

fn smoke_btrfs_degraded_mount_fails_for_a_pending_log() -> TestResult {
    test(degraded_mount_fails_for_a_pending_log())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_degraded_mount_fails_for_a_pending_log
);

/// A filesystem mounted without its pending log does not become
/// writable, by a remount or by another mount: only a new mount replays the
/// log. Both fail with EINVAL, as `btrfs_remount_rw` does. On a device that
/// takes no writes the answer is EROFS, log or not.
fn pending_log_keeps_a_read_only_filesystem_read_only() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_LAPTOP_SPARSE);
    let vol = mount(&device)?;
    let file = create(&vol.root(), "pending.bin")?;
    put(&file, 0, b"committed")?;
    sync(&vol)?;
    put(&file, 0, b"fsynced!!")?;
    fsync(&file)?;
    let image = crash_image(&device);

    for root_rw in [false, true] {
        let before = image.overlay.lock().clone();
        let vol =
            mount_without_the_log(&image, root_rw).map_err(|_| "the read-only mount failed")?;
        if !matches!(
            poll_once(vol.remount_read_write()),
            Some(Err(FsError::InvalidData))
        ) {
            return Err("the remount did not fail with InvalidData");
        }
        if !matches!(mount_as(&image, root_rw, false), Err(FsError::InvalidData)) {
            return Err("the second mount did not fail with InvalidData");
        }
        if !vol.is_read_only() || *image.overlay.lock() != before {
            return Err("the filesystem did not stay read-only");
        }
    }

    // On a device that takes no writes the log keeps the filesystem from
    // being mounted at all, but without it.
    let before = image.overlay.lock().clone();
    if !matches!(
        mount_through_boot_only_guard(&image),
        Err(FsError::ReadOnly)
    ) {
        return Err("a read-only device did not answer ReadOnly");
    }
    if *image.overlay.lock() != before {
        return Err("the failed mount wrote to the device");
    }

    // With no mount left, a read-write one replays the log.
    let vol = mount_as(&image, true, false).map_err(|_| "the read-write mount failed")?;
    holds(&vol, &lookup(&vol, "pending.bin")?, b"fsynced!!")
}

fn smoke_btrfs_pending_log_keeps_a_read_only_filesystem_read_only() -> TestResult {
    test(pending_log_keeps_a_read_only_filesystem_read_only())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_pending_log_keeps_a_read_only_filesystem_read_only
);

/// A read-only mount replays a pending log, as Linux's does, and is read-only
/// all the same; it can be remounted read-write afterwards.
fn a_read_only_mount_replays_the_log() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_LAPTOP_SPARSE);
    let vol = mount(&device)?;
    let file = create(&vol.root(), "pending.bin")?;
    put(&file, 0, b"committed")?;
    sync(&vol)?;
    put(&file, 0, b"fsynced!!")?;
    fsync(&file)?;
    let image = crash_image(&device);
    let vol = mount_as(&image, false, true).map_err(|_| "the read-only mount failed")?;
    if log_root(&image) != 0 {
        return Err("the log was not replayed");
    }
    holds(&vol, &lookup(&vol, "pending.bin")?, b"fsynced!!")?;
    if !vol.is_read_only()
        || !vol.is_core_read_only()
        || !matches!(
            poll_once(vol.root().create("new")),
            Some(Err(FsError::ReadOnly))
        )
    {
        return Err("the read-only mount takes writes");
    }
    if poll_once(vol.remount_read_write()) != Some(Ok(())) {
        return Err("the filesystem did not become writable");
    }
    create(&vol.root(), "new").map(|_| ())
}

fn smoke_btrfs_read_only_mount_replays_the_log() -> TestResult {
    test(a_read_only_mount_replays_the_log())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_read_only_mount_replays_the_log
);

/// `commit=N` sets the interval the commit timer reads each tick, from
/// the 30-second default.
fn commit_option_sets_the_interval() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    if vol.commit_interval_secs() != crate::write::DEFAULT_COMMIT_INTERVAL_SECS {
        return Err("the default commit interval is not 30 seconds");
    }
    vol.set_mount_options(
        crate::mount_opts::parse("commit=7").map_err(|_| "options did not parse")?,
    );
    if vol.commit_interval_secs() != 7 {
        return Err("commit=7 did not set the interval");
    }
    vol.set_mount_options(
        crate::mount_opts::parse("commit=120").map_err(|_| "options did not parse")?,
    );
    if vol.commit_interval_secs() != 120 {
        return Err("commit=120 did not set the interval");
    }
    Ok(())
}

fn smoke_btrfs_commit_option_sets_the_interval() -> TestResult {
    test(commit_option_sets_the_interval())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_commit_option_sets_the_interval
);

/// `replace_device` commits before it reads the superblock: a log synced
/// while the transaction was still open must not be dropped with its
/// pointer. The fsynced file survives on the replacement, through the
/// commit, not the log.
fn replace_device_keeps_a_synced_log() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let file = create(&vol.root(), "kept.bin")?;
    let model = pattern(9000, 24);
    put(&file, 0, &model)?;
    let (commits, _) = counters(&vol);
    fsync(&file)?;
    if counters(&vol).0 != commits || log_root(&device) == 0 {
        return Err("fsync committed instead of logging");
    }
    let replacement = blank_writable(device.total);
    let replacement_async =
        narf_block::SyncBlock::new(replacement.clone() as TcbArc<dyn narf_block::BlockDeviceSync>);
    if !matches!(
        poll_once(vol.replace_device(1, replacement_async)),
        Some(Ok(()))
    ) {
        return Err("device replace failed");
    }
    if log_root(&replacement) != 0 {
        return Err("replace left a log pointer on the replacement");
    }
    let crashed = mount(&crash_image(&replacement))?;
    holds(&crashed, &lookup(&crashed, "kept.bin")?, &model)
}

fn smoke_btrfs_replace_device_keeps_a_synced_log() -> TestResult {
    test(replace_device_keeps_a_synced_log())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_replace_device_keeps_a_synced_log
);

/// A log sync flushes the device and writes the primary superblock, with FUA,
/// and nothing else of the superblock (Linux `write_all_supers` from
/// `btrfs_sync_log`). The mirror keeps the commit's image, which names no log,
/// and a mount still finds the log.
fn log_sync_leaves_the_mirrors() -> Result<(), &'static str> {
    const MIRROR: u64 = 64 << 20;
    let device = recording(FIXTURE_MIRROR_SPARSE);
    let vol = mount_recording(&device).map_err(|_| "the image did not mount")?;
    let file = create(&vol.root(), "logged.bin")?;
    let model = pattern(9000, 25);
    put(&file, 0, &model)?;
    let mirror = read_super_at(&device.inner, MIRROR);
    let before = counters(&vol);
    device.log.lock().clear();
    fsync(&file)?;
    let ops = device.log.lock().clone();
    if counters(&vol) != (before.0, before.1 + 1) {
        return Err("fsync committed instead of logging");
    }
    let touches = |op: &DevOp, at: u64| {
        let (start, end) = super_lbas(at);
        matches!(*op, DevOp::Write { lba, .. } | DevOp::WriteFua { lba, .. }
            if (start..end).contains(&lba))
    };
    if ops.iter().any(|op| touches(op, MIRROR)) || read_super_at(&device.inner, MIRROR) != mirror {
        return Err("a log sync wrote a mirror superblock");
    }
    let (start, _) = super_lbas(format::SUPERBLOCK_OFFSET);
    let supers: Vec<&DevOp> = ops
        .iter()
        .filter(|op| touches(op, format::SUPERBLOCK_OFFSET))
        .collect();
    if supers != [&DevOp::WriteFua { lba: start, n: 8 }] {
        return Err("a log sync did not write the primary superblock once, with FUA");
    }
    let flush = ops.iter().position(|op| *op == DevOp::Flush);
    let primary = ops
        .iter()
        .position(|op| touches(op, format::SUPERBLOCK_OFFSET));
    if flush.is_none() || flush > primary {
        return Err("a log sync wrote the superblock before it flushed the device");
    }
    if log_root(&device.inner) == 0 {
        return Err("the primary superblock names no log");
    }
    let crashed = mount(&crash_image(&device.inner))?;
    holds(&crashed, &lookup(&crashed, "logged.bin")?, &model)?;

    // The next commit brings the copies together again.
    sync(&vol)?;
    let field = |at: u64, off: usize| format::le64(&read_super_at(&device.inner, at), off);
    for off in [format::OFF_LOG_ROOT, 72, 80] {
        if field(MIRROR, off) != field(format::SUPERBLOCK_OFFSET, off) {
            return Err("the commit left the mirror behind the primary");
        }
    }
    Ok(())
}

fn smoke_btrfs_log_sync_leaves_the_mirrors() -> TestResult {
    test(log_sync_leaves_the_mirrors())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_log_sync_leaves_the_mirrors
);

/// No write starts while `replace_device` copies: one behind the copy would be
/// missing from the replacement. It waits and goes to the replacement.
fn replace_device_keeps_writers_out() -> Result<(), &'static str> {
    use core::sync::atomic::Ordering;
    struct Yielding;
    impl Drop for Yielding {
        fn drop(&mut self) {
            STALL_YIELD.store(false, Ordering::Release);
        }
    }
    const POLLS: u32 = 1_000_000;
    let image = decode_sparse(FIXTURE_SPARSE);
    let blank = alloc::vec![0u8; image.len()];
    let disk = |image| {
        Arc::new(StallDevice {
            inner: narf_block::ram::RamBlockDevice::from_image(512, image),
        })
    };
    let (source, target) = (disk(image), disk(blank));
    let vol = poll_once(BtrfsVolume::mount(source, DomainId::DRIVER_0))
        .and_then(|r| r.ok())
        .ok_or("the image did not mount")?;
    let file = create(&vol.root(), "replaced.bin")?;
    let old = pattern(96 * 1024, 26);
    put(&file, 0, &old)?;

    // Every device request now takes a poll, so the copy can be stopped once
    // the first of it is on the replacement.
    STALL_YIELD.store(true, Ordering::Release);
    let _yielding = Yielding;
    let mut replace = alloc::boxed::Box::pin(vol.replace_device(1, target.clone()));
    // A few polls at a time: looking at the replacement copies all of it, and
    // the copy takes many more.
    let mut rounds = 0;
    while target.inner.snapshot().iter().all(|&byte| byte == 0) {
        rounds += 1;
        if rounds > 1_000 || poll_n(replace.as_mut(), 8).is_some() {
            return Err("the replace did not stop in its copy");
        }
    }
    let new = pattern(96 * 1024, 27);
    let mut write = file.write(0, &new);
    if poll_n(write.as_mut(), 1_000).is_some() {
        return Err("a write finished while the device was being copied");
    }
    if !matches!(poll_n(replace.as_mut(), POLLS), Some(Ok(()))) {
        return Err("device replace failed");
    }
    if !matches!(poll_n(write.as_mut(), POLLS), Some(Ok(n)) if n == new.len()) {
        return Err("the write did not finish after the replace");
    }
    if !matches!(poll_n(vol.sync_to_disk().as_mut(), POLLS), Some(Ok(()))) {
        return Err("sync failed");
    }
    STALL_YIELD.store(false, Ordering::Release);
    let copy = disk(target.inner.snapshot());
    let again = poll_once(BtrfsVolume::mount(copy, DomainId::DRIVER_0))
        .and_then(|r| r.ok())
        .ok_or("the replacement did not mount")?;
    let file = poll_once(again.root().lookup_async("replaced.bin"))
        .and_then(|r| r.ok())
        .ok_or("the file is missing from the replacement")?;
    if read_all(&file, new.len() + 4096).as_deref() != Some(&new[..]) {
        return Err("the replacement lost the write");
    }
    Ok(())
}

fn smoke_btrfs_replace_device_keeps_writers_out() -> TestResult {
    test(replace_device_keeps_writers_out())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_replace_device_keeps_writers_out
);

/// An `fsync` of a file reached through a nested subvolume's directory, as a
/// path walk from the mount root reaches it, makes that file durable: its
/// changes are in the nested tree, not in the mounted one. (It used to look
/// for them in the mounted tree, find none, and return.)
fn fsync_in_a_nested_subvolume_is_durable() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    if !matches!(
        poll_once(crate::write::create_subvolume(
            &vol,
            format::FIRST_FREE_OBJECTID,
            "child",
            false,
        )),
        Some(Ok(_))
    ) {
        return Err("subvolume creation failed");
    }
    sync(&vol)?;
    let child = |vol: &Vol| match poll_once(vol.root().lookup_dir_async("child")) {
        Some(Ok(dir)) => Ok(dir),
        _ => Err("the nested subvolume did not resolve"),
    };
    let file = create(&child(&vol)?, "inner.bin")?;
    let model = pattern(9000, 41);
    put(&file, 0, &model)?;
    fsync(&file)?;
    let crashed = mount(&crash_image(&device))?;
    let found = match poll_once(child(&crashed)?.lookup_async("inner.bin")) {
        Some(Ok(file)) => file,
        _ => return Err("a file fsynced in a nested subvolume is gone after a crash"),
    };
    if read_all(&found, model.len() + 4096).as_deref() != Some(&model[..]) {
        return Err("a file fsynced in a nested subvolume lost its content in a crash");
    }
    Ok(())
}

fn smoke_btrfs_fsync_in_a_nested_subvolume_is_durable() -> TestResult {
    test(fsync_in_a_nested_subvolume_is_durable())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_in_a_nested_subvolume_is_durable
);

/// Two files fsynced under one name, one after the other, the first deleted
/// in between — an editor saving over a file whose inode number is above its
/// replacement's. Replay goes by inode number, so with both in the log the
/// deleted one would get the name last. The second fsync has to give the
/// name to the file it was called on.
fn fsync_of_a_replacement_keeps_the_name() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    // The lower number, under another name, and committed as such.
    let replacement = create(&root, "draft")?;
    let model = pattern(5000, 51);
    put(&replacement, 0, &model)?;
    let old = create(&root, "saved")?;
    sync(&vol)?;
    if old.ino() <= replacement.ino() {
        return Err("the replaced file does not have the higher inode number");
    }
    put(&old, 0, &pattern(5000, 52))?;
    fsync(&old)?;
    if log_root(&device) == 0 {
        return Err("the first fsync did not log");
    }
    if !matches!(poll_once(root.rename("draft", "saved")), Some(Ok(()))) {
        return Err("rename over the logged file failed");
    }
    fsync(&replacement)?;
    let crashed = mount(&crash_image(&device))?;
    let file = lookup(&crashed, "saved")?;
    if file.ino() != replacement.ino() {
        return Err("log replay gave the name back to the replaced file");
    }
    holds(&crashed, &file, &model)
}

fn smoke_btrfs_fsync_of_a_replacement_keeps_the_name() -> TestResult {
    test(fsync_of_a_replacement_keeps_the_name())
}
kernel_test_in!(
    "drivers/fs/btrfs/treelog",
    smoke_btrfs_fsync_of_a_replacement_keeps_the_name
);
