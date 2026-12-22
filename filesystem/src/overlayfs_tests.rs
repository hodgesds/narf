// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Overlayfs directory renames: redirects, exchanges, and the opaque marks
//! that keep a deleted lower directory deleted (Linux `fs/overlayfs/dir.c`
//! `ovl_rename`, `fs/overlayfs/namei.c` `ovl_lookup`).

#![cfg(any(test, feature = "kernel-test"))]

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::task::{Context, Poll, Waker};

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::overlayfs::{OverlayOpts, OverlayRequest};
use crate::{DirOps, FsError, FsInstance, MemFs, OverlayFs};

const REDIRECT: &str = "trusted.overlay.redirect";
const RENAME_EXCHANGE: u32 = 2;

/// Every operation on memfs layers completes at the first poll.
fn now<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("an overlay over memfs did not complete at once"),
    }
}

fn layer(name: &'static str) -> Arc<dyn DirOps> {
    let fs: Arc<dyn FsInstance> = Arc::new(MemFs::new(name));
    fs.root()
}

/// Create `paths` below `root`: a trailing `/` makes a directory, anything
/// else a file holding its own path.
fn seed(root: &Arc<dyn DirOps>, paths: &[&str]) {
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

fn dir_at(root: &Arc<dyn DirOps>, path: &str) -> Result<Arc<dyn DirOps>, FsError> {
    let mut dir = Arc::clone(root);
    for name in path.split('/').filter(|name| !name.is_empty()) {
        dir = now(dir.lookup_dir_async(name))?;
    }
    Ok(dir)
}

/// The names in the directory at `path`, joined with commas.
fn listing(root: &Arc<dyn DirOps>, path: &str) -> Result<String, FsError> {
    let entries = now(dir_at(root, path)?.enumerate_async(0, usize::MAX))?;
    let names: Vec<String> = entries.into_iter().map(|(name, _)| name).collect();
    Ok(names.join(","))
}

fn contents(root: &Arc<dyn DirOps>, path: &str) -> Result<String, FsError> {
    let (parents, leaf) = path.rsplit_once('/').unwrap_or(("", path));
    let file = now(dir_at(root, parents)?.lookup_async(leaf))?;
    let mut bytes = [0u8; 64];
    let read = now(file.read(0, &mut bytes))?;
    String::from_utf8(bytes[..read].to_vec()).map_err(|_| FsError::InvalidData)
}

fn redirect_on(dir: &Arc<dyn DirOps>, path: &str) -> Option<String> {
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

fn overlay(upper: &Arc<dyn DirOps>, lowers: &[Arc<dyn DirOps>], text: &str) -> Arc<dyn DirOps> {
    OverlayFs::new("ov-rename", Arc::clone(upper), lowers.to_vec())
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
    let _ = now(c.create("late"));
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
