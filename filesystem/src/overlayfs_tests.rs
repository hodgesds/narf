// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Overlayfs directory renames: redirects, exchanges, and the opaque marks
//! that keep a deleted lower directory deleted (Linux `fs/overlayfs/dir.c`
//! `ovl_rename`, `fs/overlayfs/namei.c` `ovl_lookup`).

#![cfg(any(test, feature = "kernel-test"))]

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::overlayfs::{OverlayOpts, OverlayRequest, WHITEOUT_PREFIX};
use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, FsInstance, MemFs, OverlayFs};
use narf_lib::tcb_arena::TcbArc;

const REDIRECT: &str = "trusted.overlay.redirect";
const METACOPY: &str = "trusted.overlay.metacopy";
const RENAME_EXCHANGE: u32 = 2;

/// Every operation on memfs layers completes at the first poll.
pub(crate) fn now<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("an overlay over memfs did not complete at once"),
    }
}

pub(crate) fn layer(name: &'static str) -> TcbArc<dyn DirOps> {
    let fs: TcbArc<dyn FsInstance> = TcbArc::new(MemFs::new(name));
    fs.root()
}

/// Create `paths` below `root`: a trailing `/` makes a directory, anything
/// else a file holding its own path.
pub(crate) fn seed(root: &TcbArc<dyn DirOps>, paths: &[&str]) {
    for path in paths {
        let (parents, leaf) = match path.trim_end_matches('/').rsplit_once('/') {
            Some((parents, leaf)) => (parents, leaf),
            None => ("", path.trim_end_matches('/')),
        };
        let dir = dir_at(root, parents).expect("seed parent");
        if path.ends_with('/') {
            now(dir.mkdir(leaf)).expect("seed directory");
        } else {
            let file = now(dir.create(leaf)).expect("seed file");
            now(file.write(0, path.as_bytes())).expect("seed contents");
        }
    }
}

pub(crate) fn dir_at(root: &TcbArc<dyn DirOps>, path: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
    let mut dir = TcbArc::clone(root);
    for name in path.split('/').filter(|name| !name.is_empty()) {
        dir = now(dir.lookup_dir_async(name))?;
    }
    Ok(dir)
}

/// The names in the directory at `path`, joined with commas.
pub(crate) fn listing(root: &TcbArc<dyn DirOps>, path: &str) -> Result<String, FsError> {
    let entries = now(dir_at(root, path)?.enumerate_async(0, usize::MAX))?;
    let names: Vec<String> = entries.into_iter().map(|(name, _)| name).collect();
    Ok(names.join(","))
}

pub(crate) fn contents(root: &TcbArc<dyn DirOps>, path: &str) -> Result<String, FsError> {
    let (parents, leaf) = path.rsplit_once('/').unwrap_or(("", path));
    let file = now(dir_at(root, parents)?.lookup_async(leaf))?;
    let mut bytes = [0u8; 64];
    let read = now(file.read(0, &mut bytes))?;
    String::from_utf8(bytes[..read].to_vec()).map_err(|_| FsError::InvalidData)
}

fn redirect_on(dir: &TcbArc<dyn DirOps>, path: &str) -> Option<String> {
    let value = now(dir_at(dir, path).ok()?.get_xattr(REDIRECT)).ok()?;
    String::from_utf8(value).ok()
}

fn options(text: &str) -> OverlayOpts {
    let mut request = OverlayRequest::default();
    for option in text.split(',').filter(|option| !option.is_empty()) {
        request.parse(option).expect("overlay option");
    }
    request.resolve(true, true).expect("overlay options")
}

fn overlay(
    upper: &TcbArc<dyn DirOps>,
    lowers: &[TcbArc<dyn DirOps>],
    text: &str,
) -> TcbArc<dyn DirOps> {
    OverlayFs::new("ov-rename", TcbArc::clone(upper), lowers.to_vec())
        .with_options(options(text))
        .root()
}

macro_rules! check {
    ($condition:expr, $message:literal) => {
        if !$condition {
            return TestResult::Fail($message);
        }
    };
}

/// A lower directory renamed in place keeps its contents under the new name,
/// in this mount and in a later one, and a handle to it from before the
/// rename still creates in the renamed directory.
fn smoke_overlay_rename_lower_dir_same_parent() -> TestResult {
    let (lower, upper) = (layer("ovr-lower"), layer("ovr-upper"));
    seed(&lower, &["old/", "old/a", "old/sub/", "old/sub/b"]);
    let root = overlay(&upper, core::slice::from_ref(&lower), "redirect_dir=on");

    let before = dir_at(&root, "old").expect("lower directory");
    let sub = dir_at(&root, "old/sub").expect("lower subdirectory");
    check!(
        now(root.rename("old", "new")).is_ok(),
        "renaming a lower directory failed"
    );
    check!(
        redirect_on(&upper, "new").as_deref() == Some("old"),
        "the renamed directory does not name its lower part"
    );
    check!(
        dir_at(&root, "old").is_err() && listing(&root, "").as_deref() == Ok("new"),
        "the old name is still there"
    );
    check!(
        listing(&root, "new").as_deref() == Ok("a,sub")
            && contents(&root, "new/sub/b").as_deref() == Ok("old/sub/b"),
        "the renamed directory lost its lower contents"
    );
    check!(
        now(before.create("c")).is_ok() && now(sub.create("d")).is_ok(),
        "a handle from before the rename stopped working"
    );
    check!(
        dir_at(&root, "old").is_err()
            && listing(&root, "new").as_deref() == Ok("a,c,sub")
            && listing(&root, "new/sub").as_deref() == Ok("b,d"),
        "a handle from before the rename writes to the old name"
    );

    // Renaming on keeps the redirect, and renaming back finds it all again.
    check!(
        now(root.rename("new", "newer")).is_ok()
            && redirect_on(&upper, "newer").as_deref() == Some("old")
            && now(root.rename("newer", "old")).is_ok(),
        "a second rename failed"
    );
    let remounted = overlay(&upper, core::slice::from_ref(&lower), "");
    check!(
        listing(&remounted, "").as_deref() == Ok("old")
            && listing(&remounted, "old").as_deref() == Ok("a,c,sub")
            && listing(&remounted, "old/sub").as_deref() == Ok("b,d"),
        "a later mount shows other contents"
    );
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_rename_lower_dir_same_parent);

/// Moving a lower directory to another parent records its path from the
/// layer root, with the names of renamed ancestors as the lower layer has
/// them.
fn smoke_overlay_rename_lower_dir_across_parents() -> TestResult {
    let (lower, upper) = (layer("ovx-lower"), layer("ovx-upper"));
    seed(
        &lower,
        &["from/", "from/dir/", "from/dir/a", "from/dir/deep/", "to/"],
    );
    seed(&lower, &["from/dir/deep/b"]);
    let root = overlay(&upper, core::slice::from_ref(&lower), "redirect_dir=on");
    seed(&root, &["fresh/"]);

    let (from, to) = (dir_at(&root, "from"), dir_at(&root, "to"));
    let (Ok(from), Ok(to)) = (from, to) else {
        return TestResult::Fail("lower directories missing");
    };
    check!(
        now(from.rename_to("dir", to.as_ref(), "moved", 0)).is_ok(),
        "moving a lower directory failed"
    );
    check!(
        redirect_on(&upper, "to/moved").as_deref() == Some("/from/dir"),
        "the moved directory does not name its lower path"
    );
    check!(
        listing(&root, "from").as_deref() == Ok("")
            && listing(&root, "to/moved").as_deref() == Ok("a,deep")
            && contents(&root, "to/moved/deep/b").as_deref() == Ok("from/dir/deep/b"),
        "the moved directory lost its lower contents"
    );

    // A child of the moved directory, into one with no lower part at all.
    let moved = dir_at(&root, "to/moved").expect("moved directory");
    let fresh = dir_at(&root, "fresh").expect("upper-only directory");
    check!(
        now(moved.rename_to("deep", fresh.as_ref(), "d", 0)).is_ok()
            && redirect_on(&upper, "fresh/d").as_deref() == Some("/from/dir/deep")
            && listing(&root, "fresh/d").as_deref() == Ok("b")
            && listing(&root, "to/moved").as_deref() == Ok("a"),
        "a directory moved out of a moved one lost its lower path"
    );

    // Into itself.
    check!(
        now(to.rename_to("moved", moved.as_ref(), "x", 0)) == Err(FsError::InvalidPath),
        "a directory was moved into itself"
    );
    let remounted = overlay(&upper, core::slice::from_ref(&lower), "");
    check!(
        listing(&remounted, "to/moved").as_deref() == Ok("a")
            && listing(&remounted, "fresh/d").as_deref() == Ok("b"),
        "a later mount shows other contents"
    );
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_rename_lower_dir_across_parents);

/// `RENAME_EXCHANGE` between lower entries: a file and a directory in
/// different parents, then two directories in one.
fn smoke_overlay_exchange_lower_entries() -> TestResult {
    let (lower, upper) = (layer("ove-lower"), layer("ove-upper"));
    seed(
        &lower,
        &["x/", "x/dir/", "x/dir/in", "y/", "y/file", "one/", "two/"],
    );
    seed(&lower, &["one/1", "two/2"]);
    let root = overlay(&upper, core::slice::from_ref(&lower), "redirect_dir=on");
    let x = dir_at(&root, "x").expect("x");
    let y = dir_at(&root, "y").expect("y");
    check!(
        now(x.rename_to("dir", y.as_ref(), "file", RENAME_EXCHANGE)).is_ok(),
        "exchanging a lower directory and a lower file failed"
    );
    check!(
        contents(&root, "x/dir").as_deref() == Ok("y/file")
            && listing(&root, "y/file").as_deref() == Ok("in")
            && dir_at(&root, "x/dir").is_err(),
        "the exchange did not swap the entries"
    );
    check!(
        now(root.rename_to("one", root.as_ref(), "two", RENAME_EXCHANGE)).is_ok()
            && listing(&root, "one").as_deref() == Ok("2")
            && listing(&root, "two").as_deref() == Ok("1"),
        "exchanging two lower directories did not swap their contents"
    );
    let remounted = overlay(&upper, core::slice::from_ref(&lower), "");
    check!(
        listing(&remounted, "one").as_deref() == Ok("2")
            && listing(&remounted, "two").as_deref() == Ok("1")
            && listing(&remounted, "y/file").as_deref() == Ok("in"),
        "a later mount undoes the exchange"
    );
    check!(
        now(root.rename_to("one", root.as_ref(), "absent", RENAME_EXCHANGE))
            == Err(FsError::NotFound),
        "an exchange with a missing name succeeded"
    );
    let plain = overlay(&layer("ove-upper2"), core::slice::from_ref(&lower), "");
    check!(
        now(plain.rename_to("one", plain.as_ref(), "two", RENAME_EXCHANGE))
            == Err(FsError::CrossDevice),
        "exchanging lower directories needs redirect_dir=on"
    );
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_exchange_lower_entries);

/// A directory made, or moved, to where a lower one was deleted is empty of
/// the lower one's contents.
fn smoke_overlay_new_dir_over_deleted_lower_is_opaque() -> TestResult {
    let (lower, upper) = (layer("ovq-lower"), layer("ovq-upper"));
    seed(&lower, &["a/", "a/secret", "b/", "b/secret"]);
    let root = overlay(&upper, core::slice::from_ref(&lower), "");
    for name in ["a", "b"] {
        let dir = dir_at(&root, name).expect("lower directory");
        check!(
            now(dir.unlink("secret")).is_ok() && now(root.rmdir(name)).is_ok(),
            "could not delete a lower directory"
        );
    }
    check!(now(root.mkdir("a")).is_ok(), "mkdir over a whiteout failed");
    seed(&root, &["fresh/", "fresh/mine"]);
    check!(
        now(root.rename("fresh", "b")).is_ok(),
        "renaming onto a deleted name failed"
    );
    check!(
        listing(&root, "a").as_deref() == Ok("") && listing(&root, "b").as_deref() == Ok("mine"),
        "a deleted lower directory's contents came back"
    );

    // Replacing an emptied merged directory is the same case.
    let (lower, upper) = (layer("ovq-lower2"), layer("ovq-upper2"));
    seed(&lower, &["c/", "c/secret"]);
    let root = overlay(&upper, core::slice::from_ref(&lower), "");
    seed(&root, &["fresh/", "fresh/mine"]);
    check!(
        now(root.rename("fresh", "c")) == Err(FsError::Busy),
        "a non-empty merged directory was replaced"
    );
    let c = dir_at(&root, "c").expect("merged directory");
    check!(
        now(c.unlink("secret")).is_ok()
            && now(root.rename("fresh", "c")).is_ok()
            && listing(&root, "").as_deref() == Ok("c")
            && listing(&root, "c").as_deref() == Ok("mine"),
        "replacing an emptied merged directory brought its contents back"
    );
    check!(
        now(c.create("late")).err() == Some(FsError::NotFound)
            && now(c.mkdir("late")).err() == Some(FsError::NotFound),
        "a replaced directory could still be created in"
    );
    check!(
        listing(&root, "c").as_deref() == Ok("mine"),
        "a handle to the replaced directory reached the new one"
    );
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_overlay_new_dir_over_deleted_lower_is_opaque
);

/// Redirects in a lower layer, as when an upper becomes the lower of the
/// next mount: each applies to the layers below the one it is in.
fn smoke_overlay_redirect_in_lower_layers() -> TestResult {
    let (bottom, middle, upper) = (layer("ovl-bottom"), layer("ovl-middle"), layer("ovl-upper"));
    seed(&bottom, &["p/", "p/dir/", "p/dir/base", "q/", "q/other"]);
    let first = overlay(&middle, core::slice::from_ref(&bottom), "redirect_dir=on");
    let p = dir_at(&first, "p").expect("p");
    check!(
        now(p.rename_to("dir", first.as_ref(), "one", 0)).is_ok()
            && now(first.rename("q", "r")).is_ok(),
        "renaming in the first overlay failed"
    );
    seed(&first, &["one/mid"]);

    let second = overlay(&upper, &[middle.clone(), bottom.clone()], "redirect_dir=on");
    check!(
        listing(&second, "").as_deref() == Ok("one,p,r")
            && listing(&second, "one").as_deref() == Ok("base,mid")
            && listing(&second, "r").as_deref() == Ok("other"),
        "a lower layer's redirects were not followed"
    );
    // The upper names the middle's path; the middle redirects from there.
    let r = dir_at(&second, "r").expect("r");
    check!(
        now(second.rename_to("one", r.as_ref(), "two", 0)).is_ok()
            && redirect_on(&upper, "r/two").as_deref() == Some("/one")
            && listing(&second, "r/two").as_deref() == Ok("base,mid")
            && contents(&second, "r/two/base").as_deref() == Ok("p/dir/base"),
        "a redirect through another layer's redirect lost a layer"
    );
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_redirect_in_lower_layers);

/// What is refused: a lower directory without `redirect_dir=on` and one
/// whose path is too long to record are `EXDEV`, for the caller to copy; a
/// redirect the mount does not follow is `EPERM`, and an invalid one
/// `EINVAL`.
fn smoke_overlay_redirect_refusals() -> TestResult {
    let (lower, upper) = (layer("ovf-lower"), layer("ovf-upper"));
    seed(&lower, &["dir/", "dir/a", "to/"]);
    for text in ["", "redirect_dir=off", "redirect_dir=nofollow"] {
        let root = overlay(&upper, core::slice::from_ref(&lower), text);
        check!(
            now(root.rename("dir", "new")) == Err(FsError::CrossDevice)
                && listing(&root, "dir").as_deref() == Ok("a"),
            "a lower directory was renamed without redirect_dir=on"
        );
    }

    let long = "n".repeat(130);
    let mut path = String::new();
    for _ in 0..2 {
        path.push_str(&long);
        path.push('/');
        seed(&lower, &[path.as_str()]);
    }
    let root = overlay(&upper, core::slice::from_ref(&lower), "redirect_dir=on");
    let parent = dir_at(&root, &long).expect("long directory");
    let to = dir_at(&root, "to").expect("to");
    check!(
        now(parent.rename_to(&long, to.as_ref(), "short", 0)) == Err(FsError::CrossDevice)
            && dir_at(&root, &path).is_ok(),
        "a redirect longer than Linux's limit was recorded"
    );
    check!(
        now(parent.rename(&long, "short")).is_ok()
            && dir_at(&root, &alloc::format!("{long}/short")).is_ok(),
        "a rename in place needs only the name"
    );

    check!(
        now(root.rename("dir", "new")).is_ok(),
        "renaming a lower directory failed"
    );
    let nofollow = overlay(
        &upper,
        core::slice::from_ref(&lower),
        "redirect_dir=nofollow",
    );
    check!(
        dir_at(&nofollow, "new").err() == Some(FsError::OperationNotPermitted)
            && nofollow.try_lookup_dir("new").err() == Some(FsError::OperationNotPermitted),
        "a redirect was followed, or ignored, by a mount that must refuse it"
    );
    let raw = dir_at(&upper, "new").expect("upper directory");
    for bad in [&b""[..], b"a/b", b"/a//b"] {
        check!(
            now(raw.set_xattr(REDIRECT, bad, 0)).is_ok()
                && dir_at(&overlay(&upper, core::slice::from_ref(&lower), ""), "new").err()
                    == Some(FsError::InvalidData),
            "an invalid redirect was accepted"
        );
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_redirect_refusals);

/// Handles opened before a rename write to the file they opened, wherever
/// that one is now, and all of them see one copy.
fn smoke_overlay_open_file_follows_rename() -> TestResult {
    let (lower, upper) = (layer("ovo-lower"), layer("ovo-upper"));
    seed(&lower, &["one", "two", "gone"]);
    let root = overlay(&upper, core::slice::from_ref(&lower), "");
    let held = |name: &str| now(root.lookup_async(name));
    let (Ok(one), Ok(again), Ok(two), Ok(gone)) =
        (held("one"), held("one"), held("two"), held("gone"))
    else {
        return TestResult::Fail("a lower file is missing");
    };

    check!(
        now(root.rename_to("one", root.as_ref(), "two", RENAME_EXCHANGE)).is_ok(),
        "exchanging two lower files failed"
    );
    check!(
        now(one.write(0, b"ONE")).is_ok() && now(two.write(0, b"TWO")).is_ok(),
        "writing through handles from before the exchange failed"
    );
    check!(
        contents(&root, "two").as_deref() == Ok("ONE")
            && contents(&root, "one").as_deref() == Ok("TWO"),
        "a handle wrote to the file that took its name"
    );
    let mut bytes = [0u8; 3];
    check!(
        now(again.read(0, &mut bytes)) == Ok(3) && &bytes == b"ONE",
        "two handles to one file see different copies"
    );

    // A plain rename, then one that replaces the target of an open handle.
    check!(
        now(root.rename("two", "moved")).is_ok()
            && now(one.write(0, b"one")).is_ok()
            && listing(&root, "").as_deref() == Ok("gone,moved,one")
            && contents(&root, "moved").as_deref() == Ok("one"),
        "a handle brought back the name its file was renamed from"
    );
    check!(
        now(root.rename("moved", "gone")).is_ok()
            && now(gone.write(0, b"old")).is_ok()
            && contents(&root, "gone").as_deref() == Ok("one"),
        "a handle to a replaced file wrote to the one in its place"
    );
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_open_file_follows_rename);

/// A shared mapping that may write is of the copy, made before the mapping
/// takes the file.
fn smoke_overlay_shared_writable_mapping_is_of_the_copy() -> TestResult {
    let (lower, upper) = (layer("ovw-lower"), layer("ovw-upper"));
    seed(&lower, &["file"]);
    let root = overlay(&upper, core::slice::from_ref(&lower), "");
    let (Ok(file), Ok(below)) = (
        now(root.lookup_async("file")),
        now(lower.lookup_async("file")),
    ) else {
        return TestResult::Fail("a lower file is missing");
    };
    check!(
        TcbArc::ptr_eq(&file.mmap_pinned_file(TcbArc::clone(&file)), &below)
            && listing(&upper, "").as_deref() == Ok(""),
        "a file that nobody writes to is not the lower one"
    );
    check!(
        file.prepare_shared_writable_mmap()
            .is_some_and(|prepared| now(prepared).is_ok()),
        "preparing a shared mapping that may write failed"
    );
    let Ok(copy) = now(upper.lookup_async("file")) else {
        return TestResult::Fail("a shared mapping that may write did not copy the file up");
    };
    check!(
        TcbArc::ptr_eq(&file.mmap_pinned_file(TcbArc::clone(&file)), &copy)
            && contents(&upper, "file").as_deref() == Ok("file"),
        "the mapping is not of the copy"
    );

    let read_only = OverlayFs::new_read_only("ovw", alloc::vec![TcbArc::clone(&lower)]).root();
    let Ok(file) = now(read_only.lookup_async("file")) else {
        return TestResult::Fail("a lower file is missing without an upper layer");
    };
    check!(
        file.prepare_shared_writable_mmap()
            .is_some_and(|prepared| now(prepared) == Err(FsError::ReadOnly)),
        "a shared mapping may write without an upper layer"
    );
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_overlay_shared_writable_mapping_is_of_the_copy
);

/// An upper file with metadata alone, as Linux makes with `metacopy=on`: it has
/// the size of the lower one, which holds its own name, and no data.
fn seed_metacopy(upper: &TcbArc<dyn DirOps>, name: &str, perms: u16) -> TcbArc<dyn FileOps> {
    let file = now(upper.create(name)).expect("seed metacopy");
    now(file.truncate(name.len() as u64)).expect("seed metacopy size");
    now(file.set_perms(perms)).expect("seed metacopy mode");
    now(file.set_xattr(METACOPY, b"", 0)).expect("seed metacopy mark");
    file
}

/// An upper file with metadata alone shows that metadata with the lower data,
/// and gets the data before anything changes it: the lower file never does.
fn smoke_overlay_metacopy_changes_stay_in_the_upper_layer() -> TestResult {
    let (lower, upper) = (layer("ovm-lower"), layer("ovm-upper"));
    seed(&lower, &["data", "mode", "mapped", "name"]);
    let stubs = ["data", "mode", "mapped", "name"].map(|name| seed_metacopy(&upper, name, 0o600));
    let root = overlay(&upper, core::slice::from_ref(&lower), "metacopy=on");
    let below = |name: &str| now(lower.lookup_async(name)).expect("lower file");
    let lower_perms = below("mode").stat().mode.perms;

    let (Ok(data), Some(again)) = (now(root.lookup_async("data")), root.lookup("data")) else {
        return TestResult::Fail("a metadata-only file is missing");
    };
    let stat = data.stat();
    check!(
        stat.mode.perms == 0o600 && stat.size == 4 && data.ino() == stubs[0].ino(),
        "a metadata-only file does not have its own metadata and the lower size"
    );
    check!(
        contents(&root, "data").as_deref() == Ok("data")
            && now(data.list_xattr()).is_ok_and(|names| names.is_empty())
            && now(data.get_xattr(METACOPY)).is_err(),
        "a metadata-only file does not read as the lower data"
    );
    // What a lock on the file goes by.
    let inode = |file: &TcbArc<dyn FileOps>| (file.inode_attrs().dev, file.ino());
    let before = inode(&data);

    check!(
        now(data.write(0, b"DA")).is_ok(),
        "writing to a metadata-only file failed"
    );
    let mut bytes = [0u8; 4];
    check!(
        contents(&root, "data").as_deref() == Ok("DAta")
            && now(again.read(0, &mut bytes)) == Ok(4)
            && &bytes == b"DAta",
        "a write to a metadata-only file does not show"
    );
    check!(
        contents(&lower, "data").as_deref() == Ok("data")
            && contents(&upper, "data").as_deref() == Ok("DAta"),
        "a write to a metadata-only file is not in the upper layer alone"
    );
    check!(
        now(root.lookup_async("data")).is_ok_and(|file| inode(&file) == before)
            && inode(&data) == before,
        "the file is another one once it has its data"
    );
    check!(
        stubs[0].stat().mode.perms == 0o600 && now(stubs[0].get_xattr(METACOPY)).is_err(),
        "the file with its data lost its mode, or is still marked"
    );

    let Ok(mode) = now(root.lookup_async("mode")) else {
        return TestResult::Fail("a metadata-only file is missing");
    };
    check!(
        now(mode.set_perms(0o640)).is_ok()
            && mode.stat().mode.perms == 0o640
            && stubs[1].stat().mode.perms == 0o640
            && below("mode").stat().mode.perms == lower_perms
            && contents(&root, "mode").as_deref() == Ok("mode"),
        "a new mode is not the upper file's alone"
    );

    let Ok(mapped) = now(root.lookup_async("mapped")) else {
        return TestResult::Fail("a metadata-only file is missing");
    };
    check!(
        mapped
            .prepare_shared_writable_mmap()
            .is_some_and(|prepared| now(prepared).is_ok())
            && mapped.mmap_pinned_file(TcbArc::clone(&mapped)).ino() == stubs[2].ino()
            && contents(&upper, "mapped").as_deref() == Ok("mapped"),
        "a shared mapping that may write is not of the upper file"
    );

    check!(
        now(root.rename("name", "moved")).is_ok()
            && contents(&root, "moved").as_deref() == Ok("name")
            && contents(&upper, "moved").as_deref() == Ok("name")
            && now(root.lookup_async("name")).is_err()
            && contents(&lower, "name").as_deref() == Ok("name"),
        "a renamed metadata-only file did not take its data along"
    );
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_overlay_metacopy_changes_stay_in_the_upper_layer
);

/// Where the data of an upper file with metadata alone may be somewhere else,
/// nothing is copied to it, and nothing is written below it.
fn smoke_overlay_metacopy_of_unknown_data_is_refused() -> TestResult {
    let (lower, upper) = (layer("ovn-lower"), layer("ovn-upper"));
    seed(&lower, &["redirected", "nested", "below"]);
    let redirected = seed_metacopy(&upper, "redirected", 0o600);
    now(redirected.set_xattr(REDIRECT, b"/elsewhere", 0)).expect("seed redirect");
    seed_metacopy(&upper, "nested", 0o600);
    for name in ["nested", "below"] {
        let file = now(lower.lookup_async(name)).expect("lower file");
        now(file.set_xattr(METACOPY, b"", 0)).expect("seed lower mark");
    }
    seed_metacopy(&upper, "alone", 0o600);
    let root = overlay(&upper, core::slice::from_ref(&lower), "metacopy=on");

    for name in ["redirected", "nested"] {
        let Ok(file) = now(root.lookup_async(name)) else {
            return TestResult::Fail("a metadata-only file is missing");
        };
        check!(
            now(file.write(0, b"X")) == Err(FsError::OperationNotSupported)
                && now(file.set_perms(0o777)) == Err(FsError::OperationNotSupported),
            "a file whose data is unknown was changed"
        );
        check!(
            now(root.rename(name, "moved")) == Err(FsError::CrossDevice)
                && now(root.link(name, "linked")) == Err(FsError::CrossDevice),
            "a file whose data is unknown was moved"
        );
        check!(
            contents(&lower, name).as_deref() == Ok(name)
                && contents(&upper, name) == Ok("\0".repeat(name.len())),
            "a refused change reached a layer"
        );
    }
    check!(
        now(root.lookup_async("below"))
            .is_ok_and(|file| now(file.write(0, b"X")) == Err(FsError::OperationNotSupported))
            && now(upper.lookup_async("below")).is_err(),
        "a lower file without its data was copied up"
    );
    check!(
        matches!(now(root.lookup_async("alone")), Err(FsError::Io(_))),
        "a metadata-only file without a lower one was found"
    );
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_overlay_metacopy_of_unknown_data_is_refused
);

/// A deleted lower file stays writable through a handle, and stays deleted.
fn smoke_overlay_open_file_survives_unlink() -> TestResult {
    let (lower, upper) = (layer("ovu-lower"), layer("ovu-upper"));
    seed(&lower, &["file", "dir/", "dir/in"]);
    let root = overlay(&upper, core::slice::from_ref(&lower), "");
    let dir = dir_at(&root, "dir").expect("lower directory");
    let (Ok(file), Ok(inner)) = (now(root.lookup_async("file")), now(dir.lookup_async("in")))
    else {
        return TestResult::Fail("a lower file is missing");
    };
    check!(
        now(root.unlink("file")).is_ok()
            && now(dir.unlink("in")).is_ok()
            && now(root.rmdir("dir")).is_ok(),
        "deleting lower entries failed"
    );
    let mut bytes = [0u8; 8];
    check!(
        now(file.write(0, b"FI")).is_ok()
            && now(inner.write(0, b"DI")).is_ok()
            && now(file.read(0, &mut bytes)) == Ok(4)
            && &bytes[..4] == b"FIle",
        "a deleted file could not be written through its handle"
    );
    check!(
        listing(&root, "").as_deref() == Ok("")
            && now(root.lookup_async("file")).is_err()
            && listing(&dir, "").as_deref() == Ok(""),
        "a write through a handle brought a deleted name back"
    );
    let names = now(upper.enumerate_async(0, usize::MAX)).unwrap_or_default();
    check!(
        names.iter().all(|(name, _)| !name.contains(".copy.")),
        "the copy of a deleted file kept a name"
    );
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_open_file_survives_unlink);

/// An upper-only directory exchanged into a place where a lower one is does
/// not show the lower one's contents, and a name whose redirect is refused is
/// not free.
fn smoke_overlay_exchange_upper_dir_and_refused_name() -> TestResult {
    let (lower, upper) = (layer("ovz-lower"), layer("ovz-upper"));
    seed(&lower, &["low/", "low/a", "low/b"]);
    let root = overlay(&upper, core::slice::from_ref(&lower), "redirect_dir=on");
    seed(&root, &["mine/", "mine/m"]);
    check!(
        now(root.rename_to("mine", root.as_ref(), "low", RENAME_EXCHANGE)).is_ok()
            && listing(&root, "low").as_deref() == Ok("m")
            && listing(&root, "mine").as_deref() == Ok("a,b"),
        "the exchange mixed the two directories' contents"
    );
    let remounted = overlay(&upper, core::slice::from_ref(&lower), "");
    check!(
        listing(&remounted, "low").as_deref() == Ok("m")
            && listing(&remounted, "mine").as_deref() == Ok("a,b"),
        "a later mount mixes the two directories' contents"
    );

    let nofollow = overlay(
        &upper,
        core::slice::from_ref(&lower),
        "redirect_dir=nofollow",
    );
    check!(
        now(nofollow.mkdir("mine")).err() == Some(FsError::OperationNotPermitted)
            && now(nofollow.create("mine")).err() == Some(FsError::OperationNotPermitted)
            && now(nofollow.rmdir("mine")).err() == Some(FsError::OperationNotPermitted),
        "a directory whose redirect is refused was taken for a free name"
    );
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_overlay_exchange_upper_dir_and_refused_name
);

/// An in-memory layer whose directory can be told to fail.
struct Faulty {
    inner: TcbArc<dyn DirOps>,
    /// Creating a visible name is `NoSpace`.
    full: AtomicBool,
    /// Every lookup fails as one of a FUSE mount whose daemon has died.
    broken: AtomicBool,
    /// An asynchronous lookup has to be polled twice.
    slow: AtomicBool,
    /// Only asynchronous lookups answer, as on FUSE.
    async_only: AtomicBool,
    created: AtomicUsize,
}

impl Faulty {
    fn new(inner: TcbArc<dyn DirOps>) -> TcbArc<Self> {
        TcbArc::new(Self {
            inner,
            full: AtomicBool::new(false),
            broken: AtomicBool::new(false),
            slow: AtomicBool::new(false),
            async_only: AtomicBool::new(false),
            created: AtomicUsize::new(0),
        })
    }

    fn check(&self) -> Result<(), FsError> {
        if self.broken.load(Ordering::Relaxed) {
            return Err(FsError::NotConnected);
        }
        Ok(())
    }

    fn check_sync(&self) -> Result<(), FsError> {
        if self.async_only.load(Ordering::Relaxed) {
            return Err(FsError::Unsupported);
        }
        self.check()
    }

    async fn wait(&self) {
        let mut waited = !self.slow.load(Ordering::Relaxed);
        core::future::poll_fn(|_| {
            if core::mem::replace(&mut waited, true) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

impl DirOps for Faulty {
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        self.try_lookup(name).ok()
    }

    fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        self.check_sync()?;
        self.inner.try_lookup(name)
    }

    fn try_lookup_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        self.check_sync()?;
        self.inner.try_lookup_dir(name)
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            self.wait().await;
            self.check()?;
            self.inner.try_lookup(name)
        })
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            self.wait().await;
            self.check()?;
            self.inner.try_lookup_dir(name)
        })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        self.inner.enumerate_async(cursor, max)
    }

    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            if self.full.load(Ordering::Relaxed) && !name.starts_with(WHITEOUT_PREFIX) {
                return Err(FsError::NoSpace);
            }
            self.created.fetch_add(1, Ordering::Relaxed);
            self.inner.create(name).await
        })
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        self.inner.unlink(name)
    }
}

/// What was deleted stays deleted when the operation after it fails, or when a
/// lower layer cannot be asked whether it has the name.
fn smoke_overlay_deleted_names_stay_deleted_on_error() -> TestResult {
    let (lower_dir, upper_dir) = (layer("ovw-lower"), layer("ovw-upper"));
    seed(&lower_dir, &["f", "g"]);
    let (lower, upper) = (Faulty::new(lower_dir), Faulty::new(upper_dir));
    let (lower_layer, upper_layer): (TcbArc<dyn DirOps>, TcbArc<dyn DirOps>) =
        (lower.clone(), upper.clone());
    let root = overlay(&upper_layer, core::slice::from_ref(&lower_layer), "");
    check!(
        now(root.unlink("f")).is_ok() && listing(&root, "").as_deref() == Ok("g"),
        "deleting a lower file failed"
    );
    upper.full.store(true, Ordering::Relaxed);
    check!(
        now(root.create("f")).err() == Some(FsError::NoSpace)
            && listing(&root, "").as_deref() == Ok("g")
            && now(root.lookup_async("f")).err() == Some(FsError::NotFound),
        "a failed create brought the deleted file back"
    );
    upper.full.store(false, Ordering::Relaxed);
    check!(
        now(root.create("f")).is_ok() && contents(&root, "f").as_deref() == Ok(""),
        "a create over a whiteout failed"
    );

    // Both layers have "f" now. The lower one cannot be asked about it.
    lower.broken.store(true, Ordering::Relaxed);
    let removed = now(root.unlink("f"));
    lower.broken.store(false, Ordering::Relaxed);
    check!(
        removed.is_err() || now(root.lookup_async("f")).err() == Some(FsError::NotFound),
        "deleting over an unreadable lower layer uncovered the lower file"
    );

    // A synchronous lookup, as binding a file or directory makes, waits for a
    // layer that has only an asynchronous answer.
    lower.async_only.store(true, Ordering::Relaxed);
    let (there, missing) = (root.try_lookup("g"), root.try_lookup("nope"));
    lower.async_only.store(false, Ordering::Relaxed);
    check!(
        there.is_ok() && missing.err() == Some(FsError::NotFound),
        "a synchronous lookup did not ask the layer asynchronously"
    );
    drop(there);

    // This upper cannot exchange, and is asked before anything is copied.
    let before = upper.created.load(Ordering::Relaxed);
    seed(&root, &["h"]);
    check!(
        now(root.rename_to("g", root.as_ref(), "h", RENAME_EXCHANGE)) == Err(FsError::Unsupported)
            && upper.created.load(Ordering::Relaxed) == before + 1,
        "an exchange the upper refuses copied a file up"
    );
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_overlay_deleted_names_stay_deleted_on_error
);

/// A directory made over a deleted lower one, cut short before it was marked
/// opaque: the whiteout is still beside it, and nothing lower shows.
fn smoke_overlay_whiteout_beside_dir_is_opaque() -> TestResult {
    let (lower, upper) = (layer("ovb-lower"), layer("ovb-upper"));
    seed(&lower, &["d/", "d/secret"]);
    seed(&upper, &["d/", ".wh.d"]);
    let root = overlay(&upper, core::slice::from_ref(&lower), "");
    check!(
        listing(&root, "").as_deref() == Ok("d") && listing(&root, "d").as_deref() == Ok(""),
        "a half-made directory shows what was deleted"
    );
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_whiteout_beside_dir_is_opaque);

/// A lookup that a copy-up overtakes finds the copy, and leaves nothing behind
/// that would show the old data to later ones.
fn smoke_overlay_lookup_overtaken_by_copy_up() -> TestResult {
    let (lower_dir, upper) = (layer("ovl-lower"), layer("ovl-upper"));
    seed(&lower_dir, &["f"]);
    let lower = Faulty::new(lower_dir);
    let lower_layer: TcbArc<dyn DirOps> = lower.clone();
    let root = overlay(&upper, core::slice::from_ref(&lower_layer), "");

    lower.slow.store(true, Ordering::Relaxed);
    let mut lookup = root.lookup_async("f");
    let first = lookup
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()));
    check!(
        first.is_pending(),
        "the lookup did not reach the lower layer"
    );
    lower.slow.store(false, Ordering::Relaxed);
    check!(
        now(root.lookup_async("f")).is_ok_and(|file| now(file.write(0, b"new")).is_ok()),
        "writing to a lower file failed"
    );

    let mut bytes = [0u8; 8];
    let held = now(lookup);
    check!(
        held.as_ref()
            .is_ok_and(|file| now(file.read(0, &mut bytes)) == Ok(3) && &bytes[..3] == b"new"),
        "a lookup that began before the copy-up shows the old data"
    );
    check!(
        contents(&root, "f").as_deref() == Ok("new"),
        "a later lookup shows the old data"
    );
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_lookup_overtaken_by_copy_up);

/// A file that is held while it is copied up is one inode with what later
/// lookups find, by its old name, a new one and a second one, and another than a
/// new file at its name.
fn smoke_overlay_copy_up_keeps_the_inode() -> TestResult {
    let (lower, upper) = (layer("ovk-lower"), layer("ovk-upper"));
    seed(&lower, &["f"]);
    let root = overlay(&upper, core::slice::from_ref(&lower), "");
    let key_at = |name| now(root.lookup_async(name)).map(|file| file.inode_key());

    let Ok(held) = now(root.lookup_async("f")) else {
        return TestResult::Fail("fixture: no lower file");
    };
    let key = held.inode_key();
    check!(
        now(held.set_perms(0o755)).is_ok() && held.inode_key() == key,
        "a chmod of a lower file failed or made it another inode"
    );
    check!(
        key_at("f") == Ok(key),
        "a lookup after the copy-up found another inode"
    );
    check!(
        now(root.link("f", "linked")).is_ok() && key_at("linked") == Ok(key),
        "a link to the copy is another inode"
    );
    check!(
        now(root.rename("f", "moved")).is_ok() && key_at("moved") == Ok(key),
        "the renamed copy is another inode"
    );
    check!(
        now(root.create("f")).is_ok() && key_at("f").is_ok_and(|other| other != key),
        "a new file at the old name is the old inode"
    );
    drop(held);
    check!(
        key_at("moved").is_ok() && key_at("moved") == key_at("linked"),
        "the copy is two inodes once nobody holds the file"
    );
    check!(
        contents(&root, "moved").as_deref() == Ok("f"),
        "the copy lost its data"
    );
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_copy_up_keeps_the_inode);

/// `ovl_hash_bylower`: the names of a hard-linked lower file are inodes of their
/// own, the same ones for every lookup.
fn smoke_overlay_lower_hard_links_are_apart() -> TestResult {
    let (lower, upper) = (layer("ovh-lower"), layer("ovh-upper"));
    seed(&lower, &["a"]);
    check!(now(lower.link("a", "b")).is_ok(), "fixture: no hard link");
    let root = overlay(&upper, core::slice::from_ref(&lower), "");
    let key_at = |name| now(root.lookup_async(name)).map(|file| file.inode_key());

    let (a, b) = (key_at("a"), key_at("b"));
    check!(
        a.is_ok() && b.is_ok() && a != b,
        "two names of a lower file are one inode"
    );
    check!(
        key_at("a") == a && key_at("b") == b,
        "a lower file is another inode at every lookup"
    );
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_lower_hard_links_are_apart);

/// A file whose name was removed gets none by the copy that its holder writes to.
fn smoke_overlay_removed_file_is_not_linked() -> TestResult {
    let (lower, upper) = (layer("ovu-lower"), layer("ovu-upper"));
    seed(&lower, &["f", "g"]);
    let root = overlay(&upper, core::slice::from_ref(&lower), "");
    let (Ok(written), Ok(idle)) = (now(root.lookup_async("f")), now(root.lookup_async("g"))) else {
        return TestResult::Fail("fixture: no lower files");
    };
    check!(
        now(root.unlink("f")).is_ok()
            && now(root.unlink("g")).is_ok()
            && now(written.write(0, b"new")).is_ok(),
        "fixture: could not remove and write"
    );
    check!(
        now(root.link_node("back", written)) == Err(FsError::NotFound)
            && now(root.link_node("back", idle)) == Err(FsError::NotFound),
        "a removed file got a name again"
    );
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_removed_file_is_not_linked);

/// Nothing can be moved to, linked or made in a directory that was removed.
fn smoke_overlay_removed_dir_takes_nothing() -> TestResult {
    let (lower, upper) = (layer("ovr-lower"), layer("ovr-upper"));
    seed(&lower, &["f", "d/"]);
    seed(&upper, &["e/"]);
    let root = overlay(&upper, core::slice::from_ref(&lower), "");
    for name in ["d", "e"] {
        let dir = dir_at(&root, name).expect("directory");
        check!(now(root.rmdir(name)).is_ok(), "rmdir failed");
        check!(
            now(root.rename_to("f", dir.as_ref(), "f", 0)) == Err(FsError::NotFound)
                && now(root.link_to("f", dir.as_ref(), "f")) == Err(FsError::NotFound)
                && now(dir.create("f")).err() == Some(FsError::NotFound),
            "a removed directory took a file"
        );
        check!(
            contents(&root, "f").as_deref() == Ok("f"),
            "the file was lost"
        );
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_removed_dir_takes_nothing);

/// The extended attributes of a merged directory are those of the directory
/// that is uppermost, and are changed in the upper layer alone. The overlay's
/// own are neither shown nor taken.
fn smoke_overlay_dir_xattrs_are_in_its_layers() -> TestResult {
    let (lower, upper) = (layer("ovr-lower"), layer("ovr-upper"));
    seed(&lower, &["low/", "both/"]);
    seed(&upper, &["both/"]);
    let get = |root: &TcbArc<dyn DirOps>, path: &str, name: &str| {
        now(dir_at(root, path)?.get_xattr(name))
    };
    let set = |root: &TcbArc<dyn DirOps>, path: &str, name: &str, value: &[u8]| {
        now(dir_at(root, path)?.set_xattr(name, value, 0))
    };
    let root = overlay(&upper, core::slice::from_ref(&lower), "");
    check!(
        set(&lower, "low", "user.k", b"low").is_ok()
            && set(&upper, "both", "trusted.overlay.k", b"own").is_ok(),
        "the layers take no attributes"
    );
    check!(
        get(&root, "low", "user.k").as_deref() == Ok(b"low".as_slice()),
        "a lower directory does not show its attribute"
    );
    check!(
        set(&root, "both", "user.k", b"new").is_ok()
            && set(&root, "low", "user.other", b"new").is_ok(),
        "a merged directory takes no attribute"
    );
    check!(
        get(&root, "both", "user.k").as_deref() == Ok(b"new".as_slice())
            && get(&upper, "both", "user.k").as_deref() == Ok(b"new".as_slice())
            && get(&upper, "low", "user.other").as_deref() == Ok(b"new".as_slice())
            && get(&lower, "low", "user.other").is_err(),
        "the attribute did not go to the upper layer"
    );
    let both = dir_at(&root, "both").expect("merged directory");
    check!(
        now(both.list_xattr()).as_deref() == Ok(b"user.k\0".as_slice())
            && now(both.get_xattr("trusted.overlay.k")) == Err(FsError::Unsupported)
            && now(both.set_xattr("trusted.overlay.k", b"", 0)) == Err(FsError::Unsupported),
        "the overlay's own attributes are not its own"
    );
    check!(
        now(both.remove_xattr("user.k")).is_ok() && get(&upper, "both", "user.k").is_err(),
        "a removed attribute is still in the upper layer"
    );
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_dir_xattrs_are_in_its_layers);

/// A directory far down is held by itself, and goes with all that is above it:
/// 20 000 levels, over a tmpfs as deep.
fn smoke_overlay_drop_of_a_deep_directory() -> TestResult {
    const DEPTH: usize = 20_000;
    let lower = layer("ov-deep-lower");
    let mut dir = TcbArc::clone(&lower);
    for _ in 0..DEPTH {
        dir = match now(dir.mkdir("d")) {
            Ok(dir) => dir,
            Err(_) => return TestResult::Fail("could not make a deep lower layer"),
        };
    }
    drop(dir);
    let mut dir = overlay(&layer("ov-deep-upper"), &[lower], "");
    for _ in 0..DEPTH {
        dir = match now(dir.lookup_dir_async("d")) {
            Ok(dir) => dir,
            Err(_) => return TestResult::Fail("a lower directory is not in the overlay"),
        };
    }
    drop(dir);
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/overlayfs",
    smoke_overlay_drop_of_a_deep_directory
);
