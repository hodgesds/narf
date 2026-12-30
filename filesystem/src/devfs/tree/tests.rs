// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What programs do to the nodes of the kernel in devtmpfs, which there are
//! nodes of a tmpfs (`shmem_rename2`, `shmem_unlink`), and what the kernel does
//! to them after that (`drivers/base/devtmpfs.c`).

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_scheduler::block_on;

type Outcome = Result<(), &'static str>;

/// A node of [`Cards`].
struct Card(u32);

impl FileOps for Card {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Ok(0) })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let len = buf.len();
        Box::pin(async move { Ok(len) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o660,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        linux_makedev(226, self.0)
    }

    fn ino(&self) -> u64 {
        char_device_inode(self.rdev())
    }
}

/// A driver's directory, as the GPU and the sound drivers install one: it looks
/// up and lists the nodes that it has at the moment.
struct Cards(IrqSafeSpinLock<Vec<(&'static str, u32)>>);

impl DirOps for Cards {
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        let cards = self.0.lock().clone();
        let (_, minor) = cards.into_iter().find(|(have, _)| *have == name)?;
        Some(TcbArc::new(Card(minor)))
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        let cards = self.0.lock().clone();
        Box::new(cards.into_iter().map(|(name, _)| DirEntry {
            name: alloc::borrow::Cow::Borrowed(name),
            file_type: FileType::Special,
        }))
    }
}

/// Run `test` with `cards` in the place of the real driver behind `slot`.
fn with_cards(
    slot: &IrqSafeSpinLock<Option<TcbArc<dyn DirOps>>>,
    cards: &[(&'static str, u32)],
    test: impl FnOnce(&Cards) -> Outcome,
) -> TestResult {
    let previous = slot.lock().clone();
    let cards = TcbArc::new(Cards(IrqSafeSpinLock::new(cards.to_vec())));
    __reset_mknod_for_test();
    *slot.lock() = Some(cards.clone());
    let result = test(&cards);
    __reset_mknod_for_test();
    *slot.lock() = previous;
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn dir_in(
    dir: &TcbArc<DynamicDirectory>,
    name: &str,
) -> Result<TcbArc<DynamicDirectory>, &'static str> {
    dir.directory(name).ok_or("a directory is missing")
}

/// How often `dir` lists `name`.
fn times_listed(dir: &TcbArc<DynamicDirectory>, name: &str) -> usize {
    let all = dir.enumerate(0, usize::MAX);
    all.iter().filter(|(have, _)| have == name).count()
}

/// Whether `name` of `dir` is, once, the device `rdev`, with its driver.
fn is_device(dir: &TcbArc<DynamicDirectory>, name: &str, rdev: u64) -> bool {
    times_listed(dir, name) == 1
        && (dir.lookup(name))
            .is_some_and(|node| node.rdev() == rdev && node.open_instance_checked(false).is_ok())
}

fn is_free(dir: &TcbArc<DynamicDirectory>, name: &str) -> bool {
    times_listed(dir, name) == 0 && dir.lookup(name).is_none() && dir.lookup_dir(name).is_none()
}

fn link_is(dir: &TcbArc<DynamicDirectory>, name: &str, want: &str) -> bool {
    let link = dir
        .lookup(name)
        .and_then(|node| block_on(read_link(&*node)));
    link.is_some_and(|target| *target == *want) && times_listed(dir, name) == 1
}

fn rename(
    old: (&DynamicDirectory, &str),
    new: (&DynamicDirectory, &str),
    flags: u32,
) -> Result<(), FsError> {
    block_on(old.0.rename_to(old.1, new.0, new.1, flags))
}

const NULL: u64 = linux_makedev(1, 3);
const ZERO: u64 = linux_makedev(1, 5);

fn devices() -> Outcome {
    let root = root();
    let Ok(sub) = root.make_dir("narf-sub", 0o755) else {
        return Err("mkdir failed");
    };
    let inode = root.lookup("null").map(|node| node.ino());
    // To another name, and to another directory.
    if rename((&root, "null"), (&root, "nothing"), 0) != Ok(())
        || rename((&root, "nothing"), (&sub, "null"), RENAME_NOREPLACE) != Ok(())
    {
        return Err("a node of the kernel did not get another name");
    }
    if !is_free(&root, "null") || !is_free(&root, "nothing") || !is_device(&sub, "null", NULL) {
        return Err("a node of the kernel is not where the renames put it");
    }
    if sub.lookup("null").map(|node| node.ino()) != inode {
        return Err("a node got another inode with its name");
    }
    // Its old name is as good as any other.
    let device = block_on(root.mknod("null", FileType::Special, NULL));
    if device.is_err() || !is_device(&root, "null", NULL) {
        return Err("mknod did not take the name that a device had");
    }
    if rename((&sub, "null"), (&root, "null"), RENAME_NOREPLACE) != Err(FsError::AlreadyExists)
        || rename((&sub, "null"), (&root, "null"), 0) != Ok(())
        || !is_device(&root, "null", NULL)
        || !is_free(&sub, "null")
    {
        return Err("a node did not get its own name back");
    }
    // Two of them, and one with a program's.
    if rename((&root, "null"), (&root, "zero"), RENAME_EXCHANGE) != Ok(())
        || !is_device(&root, "null", ZERO)
        || !is_device(&root, "zero", NULL)
        || rename((&root, "null"), (&root, "zero"), RENAME_EXCHANGE) != Ok(())
        || !is_device(&root, "null", NULL)
        || !is_device(&root, "zero", ZERO)
    {
        return Err("two nodes of the kernel did not change places");
    }
    if sub.make_symlink("link", "target").is_err()
        || rename((&sub, "link"), (&root, "null"), RENAME_EXCHANGE) != Ok(())
        || !link_is(&root, "null", "target")
        || !is_device(&sub, "link", NULL)
    {
        return Err("a node of the kernel and a symlink did not change places");
    }
    // Over a node, and with a whiteout in its place.
    let whiteout = block_on(sub.rename_whiteout("link", &*root, "zero", false, (7, 8)));
    let left = sub.lookup("link").map(|node| (node.rdev(), node.owners()));
    if whiteout != Ok(()) || !is_device(&root, "zero", NULL) || left != Some((0, (7, 8))) {
        return Err("RENAME_WHITEOUT of a node of the kernel failed");
    }
    // A name that is gone stays gone, until the device is added again.
    if block_on(root.unlink("null")) != Ok(())
        || block_on(root.unlink("zero")) != Ok(())
        || block_on(root.unlink("full")) != Ok(())
        || block_on(root.unlink("full")) != Err(FsError::NotFound)
        || ["null", "zero", "full"]
            .iter()
            .any(|name| !is_free(&root, name))
    {
        return Err("a removed node of the kernel is still there");
    }
    node_added("null", FileType::Special, NULL);
    if !is_device(&root, "null", NULL) || !is_free(&root, "zero") {
        return Err("a device that was added has no node");
    }
    // The symlinks that the kernel has here are ordinary ones.
    if rename((&root, "stdin"), (&sub, "in"), 0) != Ok(())
        || !link_is(&sub, "in", "/proc/self/fd/0")
        || !is_free(&root, "stdin")
    {
        return Err("a symlink did not get another name");
    }
    Ok(())
}

fn smoke_dev_kernel_nodes_are_renamed() -> TestResult {
    with_cards(&DRI_DIR, &[], |_| devices())
}
kernel_test_in!("filesystem/devfs", smoke_dev_kernel_nodes_are_renamed);

fn directories(cards: &Cards) -> Outcome {
    let card = |minor: u32| linux_makedev(226, minor);
    let root = root();
    let dri = dir_in(&root, "dri")?;
    let Ok(by_path) = dri.make_dir("by-path", 0o755) else {
        return Err("mkdir in a directory of the kernel failed");
    };
    if by_path.make_symlink("pci-0", "../card0").is_err()
        || rename((&root, "dri"), (&by_path, "loop"), 0) != Err(FsError::InvalidPath)
        || rename((&by_path, "pci-0"), (&root, "dri"), 0) != Err(FsError::Busy)
        || block_on(root.rmdir("dri")) != Err(FsError::Busy)
        || !is_device(&dri, "card0", card(0))
    {
        return Err("a rename or an rmdir that cannot be was not refused");
    }
    // It takes along what is in it, whoever made it, and stays what a
    // descriptor open on it has.
    if rename((&root, "dri"), (&root, "gpu"), 0) != Ok(()) {
        return Err("a directory of the kernel did not get another name");
    }
    let gpu = dir_in(&root, "gpu")?;
    if !TcbArc::ptr_eq(&gpu, &dri)
        || !is_free(&root, "dri")
        || !is_device(&gpu, "card0", card(0))
        || !link_is(&dir_in(&gpu, "by-path")?, "pci-0", "../card0")
    {
        return Err("a directory lost what was in it with its name");
    }
    // A device that comes now gets its node below the old name.
    cards.0.lock().push(("card1", 1));
    if !is_free(&gpu, "card1") || !is_free(&root, "dri") {
        return Err("a renamed directory shows a new device");
    }
    node_added("dri/card1", FileType::Special, card(1));
    let dri = dir_in(&root, "dri")?;
    if dri.ino() == gpu.ino()
        || !is_device(&dri, "card1", card(1))
        || !is_free(&dri, "card0")
        || !is_free(&gpu, "card1")
    {
        return Err("the kernel did not make the directory of a new device again");
    }
    // One that goes leaves a node under another name behind, without a driver.
    cards.0.lock().retain(|(name, _)| *name != "card0");
    node_removed("dri/card0");
    let left = gpu
        .lookup("card0")
        .ok_or("a renamed node went with its device")?;
    if left.rdev() != card(0)
        || !matches!(
            left.open_instance_checked(false),
            Err(FsError::NoDeviceAddress)
        )
    {
        return Err("the node of a device that went is not one of no driver");
    }
    // A program's directory in the place gets the nodes too.
    if rename((&root, "dri"), (&gpu, "old"), 0) != Ok(()) || root.make_dir("dri", 0o755).is_err() {
        return Err("a directory did not move into another");
    }
    cards.0.lock().push(("card2", 2));
    node_added("dri/card2", FileType::Special, card(2));
    let dri = dir_in(&root, "dri")?;
    if !is_device(&dri, "card2", card(2)) || times_listed(&dri, "card1") != 0 {
        return Err("a device has no node in a directory that a program made");
    }
    node_removed("dri/card2");
    if !is_free(&dri, "card2") || !is_device(&dir_in(&gpu, "old")?, "card1", card(1)) {
        return Err("a device that went left its node behind");
    }
    // Any directory takes a directory.
    let by_uuid = dir_in(&dir_in(&root, "disk")?, "by-uuid")?;
    if rename((&root, "gpu"), (&by_uuid, "gpu"), 0) != Ok(())
        || !is_device(&dir_in(&dir_in(&by_uuid, "gpu")?, "old")?, "card1", card(1))
        || rename((&root, "disk"), (&by_uuid, "loop"), 0) != Err(FsError::InvalidPath)
        || rename((&root, "disk"), (&root, "input"), RENAME_EXCHANGE) != Ok(())
        || dir_in(&dir_in(&root, "input")?, "by-uuid")?.ino() != by_uuid.ino()
        || dir_in(&root, "disk")?.directory("by-id").is_none()
    {
        return Err("a directory of aliases did not take a directory");
    }
    Ok(())
}

fn smoke_dev_kernel_directories_are_renamed() -> TestResult {
    with_cards(&DRI_DIR, &[("card0", 0)], directories)
}
kernel_test_in!("filesystem/devfs", smoke_dev_kernel_directories_are_renamed);

/// udev makes `by-path` in the directory of a driver, and puts each alias there
/// as a symlink of another name that it renames.
fn alias_publication(directory: &str, node: &'static str) -> Outcome {
    // Each time from `/dev` on, as an open does.
    let dir = || dir_in(&root(), directory);
    if block_on(dir()?.mkdir("by-path")).is_err() {
        return Err("mkdir by-path refused");
    }
    if !matches!(block_on(dir()?.mkdir("by-path")), Err(FsError::Busy)) {
        return Err("second mkdir by-path did not report it exists");
    }
    let by_path = || dir_in(&dir()?, "by-path");
    let alias = "pci-0000:03:00.0-node";
    if block_on(by_path()?.symlink(alias, "../old")).is_err() {
        return Err("initial alias create failed");
    }
    let stage = block_on(by_path()?.symlink(".#stage", "../new"));
    let inode = stage.map_err(|_| "staged alias create failed")?.ino();
    if block_on(by_path()?.rename(".#stage", alias)) != Ok(())
        || !is_free(&by_path()?, ".#stage")
        || !link_is(&by_path()?, alias, "../new")
        || by_path()?.lookup(alias).map(|node| node.ino()) != Some(inode)
    {
        return Err("alias publication by rename failed");
    }
    let dir = dir()?;
    if times_listed(&dir, node) != 1 || times_listed(&dir, "by-path") != 1 {
        return Err("listing does not show the driver node and by-path once each");
    }
    if block_on(dir.mkdir(node)).is_ok() || block_on(dir.symlink(node, "elsewhere")).is_ok() {
        return Err("a name that the driver has was given again");
    }
    Ok(())
}

fn smoke_dri_alias_atomic_udev_publication() -> TestResult {
    with_cards(&DRI_DIR, &[("card0", 0)], |_| {
        alias_publication("dri", "card0")
    })
}
kernel_test_in!(
    "filesystem/devfs_alias",
    smoke_dri_alias_atomic_udev_publication
);

fn smoke_snd_alias_atomic_udev_publication() -> TestResult {
    with_cards(&SND_DIR, &[("controlC0", 0)], |_| {
        alias_publication("snd", "controlC0")
    })
}
kernel_test_in!(
    "filesystem/devfs_alias",
    smoke_snd_alias_atomic_udev_publication
);
