// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What an overlay does in its layers is done with the credentials it was
//! mounted with (Linux `ovl_override_creds`).

#![cfg(any(test, feature = "kernel-test"))]

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::idmap::{caps_root, caps_with_root, caps_without_root};
use crate::overlay_access::{OverlayMounter, CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_SETFCAP};
use crate::overlayfs_tests::{contents, dir_at, layer, listing, now, seed};
use crate::{
    Accessor, DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, FsInstance, OverlayFs,
    FS_IMMUTABLE_FL,
};

const OWNER: u32 = 1000;
const CAPS: &str = "security.capability";

/// The owner of a user namespace that maps the ids 1000 to 1009.
#[derive(Debug)]
struct NamespaceOwner;

impl OverlayMounter for NamespaceOwner {
    fn ids(&self) -> (u32, u32) {
        (OWNER, OWNER)
    }

    fn accessor(&self, owners: (u32, u32)) -> Accessor {
        Accessor {
            uid: OWNER,
            gid: OWNER,
            groups: Vec::new(),
            dac_override: self.maps(owners),
            dac_read_search: self.maps(owners),
        }
    }

    fn maps(&self, owners: (u32, u32)) -> bool {
        let mapped = OWNER..OWNER + 10;
        mapped.contains(&owners.0) && mapped.contains(&owners.1)
    }

    fn capable_over(&self, owners: (u32, u32), cap: u32) -> bool {
        matches!(cap, CAP_CHOWN | CAP_DAC_OVERRIDE | CAP_FOWNER | CAP_SETFCAP) && self.maps(owners)
    }

    fn capable(&self, _cap: u32) -> bool {
        false
    }

    fn copied_file_caps(&self, value: &[u8]) -> Result<Option<Vec<u8>>, FsError> {
        Ok(caps_root(value).map(|_| caps_with_root(value, OWNER)))
    }
}

fn overlay(upper: &TcbArc<dyn DirOps>, lowers: &[TcbArc<dyn DirOps>]) -> TcbArc<dyn DirOps> {
    OverlayFs::new("ov-access", TcbArc::clone(upper), lowers.to_vec())
        .mounted_by(Some(Arc::new(NamespaceOwner)))
        .root()
}

/// Give the directory at `path` an owner and a mode.
fn own_dir(root: &TcbArc<dyn DirOps>, path: &str, owner: u32, mode: u16) {
    let dir = dir_at(root, path).expect("directory");
    now(dir.set_dir_owners_async(owner, owner)).expect("directory owner");
    now(dir.set_dir_mode_async(mode)).expect("directory mode");
}

fn file_at(root: &TcbArc<dyn DirOps>, path: &str) -> TcbArc<dyn FileOps> {
    let (parents, leaf) = path.rsplit_once('/').unwrap_or(("", path));
    let dir = dir_at(root, parents).expect("parent directory");
    now(dir.lookup_async(leaf)).expect("file")
}

fn own_file(root: &TcbArc<dyn DirOps>, path: &str, owner: u32, mode: u16) {
    let file = file_at(root, path);
    now(file.set_owners(owner, owner)).expect("file owner");
    now(file.set_perms(mode)).expect("file mode");
}

/// A lower layer that takes its time: at the last of `left` lookups in it
/// someone else becomes the upper directory's owner.
struct Late {
    inner: TcbArc<dyn DirOps>,
    upper: TcbArc<dyn DirOps>,
    left: AtomicUsize,
}

impl Late {
    fn asked(&self) {
        if self.left.fetch_sub(1, Ordering::Relaxed) == 1 {
            own_dir(&self.upper, "", 0, 0o755);
        }
    }
}

impl DirOps for Late {
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        self.inner.lookup(name)
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.asked();
        self.inner.lookup_async(name)
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        self.asked();
        self.inner.lookup_dir_async(name)
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        self.inner.iter()
    }

    fn dir_mode(&self) -> u16 {
        self.inner.dir_mode()
    }
}

macro_rules! check {
    ($condition:expr, $message:literal) => {
        if !$condition {
            return TestResult::Fail($message);
        }
    };
}

const DENIED: Result<(), FsError> = Err(FsError::PermissionDenied);

/// An upper directory that the mounter may not write to stays as it is,
/// whoever owns what the lower layer has there.
fn smoke_overlay_mounter_may_not_write_upper() -> TestResult {
    let (lower, upper) = (layer("ova-lower"), layer("ova-upper"));
    seed(&lower, &["f", "d/", "d/g", "sub/", "sub/h"]);
    seed(&upper, &["sub/", "sub/theirs"]);
    for path in ["d", "sub"] {
        own_dir(&lower, path, OWNER, 0o755);
    }
    for path in ["", "sub"] {
        own_dir(&upper, path, 0, 0o755);
    }
    for path in ["f", "d/g", "sub/h"] {
        own_file(&lower, path, OWNER, 0o644);
    }
    let root = overlay(&upper, core::slice::from_ref(&lower));
    for path in ["f", "d/g", "sub/h"] {
        check!(
            now(file_at(&root, path).write(0, b"x")).err() == Some(FsError::PermissionDenied),
            "a file was copied to a directory that the mounter may not write to"
        );
    }
    check!(
        now(root.create("new")).err() == Some(FsError::PermissionDenied)
            && now(root.symlink("new", "f")).err() == Some(FsError::PermissionDenied)
            && now(root.mkdir("new")).err() == Some(FsError::PermissionDenied)
            && now(root.mknod("new", FileType::Fifo, 0)).err() == Some(FsError::PermissionDenied),
        "a name was made in a directory that the mounter may not write to"
    );
    check!(
        now(root.unlink("f")) == DENIED
            && now(root.rename("f", "e")) == DENIED
            && now(root.link("f", "e")) == DENIED,
        "a name was changed in a directory that the mounter may not write to"
    );
    check!(
        listing(&upper, "").as_deref() == Ok("sub")
            && listing(&upper, "sub").as_deref() == Ok("theirs"),
        "the upper directory changed"
    );
    // Its own root, and a directory of someone else's in there.
    own_dir(&upper, "", OWNER, 0o755);
    check!(
        now(file_at(&root, "sub/h").write(0, b"x")).err() == Some(FsError::PermissionDenied)
            && listing(&upper, "sub").as_deref() == Ok("theirs"),
        "a file was copied to someone else's directory in the upper layer"
    );
    check!(
        now(file_at(&root, "d/g").write(0, b"x")).is_ok()
            && contents(&upper, "d/g").as_deref() == Ok("x/g")
            && file_at(&upper, "d/g").owners() == (OWNER, OWNER)
            && dir_at(&upper, "d").map(|dir| dir.dir_owners()) == Ok((OWNER, OWNER)),
        "a file was not copied to the mounter's own directory"
    );
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/overlay",
    smoke_overlay_mounter_may_not_write_upper
);

/// What the mounter could not have made is not made for it: owners without a
/// mapping, devices, and the xattrs that say more than it may.
fn smoke_overlay_mounter_copies_what_it_may() -> TestResult {
    let (lower, upper) = (layer("ova-lower"), layer("ova-upper"));
    own_dir(&upper, "", OWNER, 0o755);
    seed(&lower, &["mapped", "other", "labelled"]);
    own_file(&lower, "mapped", OWNER + 1, 0o4755);
    own_file(&lower, "labelled", OWNER, 0o644);
    // Revision 2: whose they are it does not say.
    let mut caps = [0u8; 20];
    caps[3] = 2;
    let mapped = file_at(&lower, "mapped");
    for (name, value) in [
        (CAPS, &caps[..]),
        ("trusted.other", b"y"),
        ("trusted.overlay.opaque", b"y"),
        ("user.kept", b"y"),
    ] {
        check!(
            now(mapped.set_xattr(name, value, 0)).is_ok(),
            "setting an xattr on the lower file failed"
        );
    }
    let labelled = file_at(&lower, "labelled");
    check!(
        now(labelled.set_xattr("security.other", b"y", 0)).is_ok(),
        "setting a security xattr on the lower file failed"
    );
    let disk = now(lower.mknod("disk", FileType::Block, 0x800)).expect("lower device");
    now(disk.set_owners(OWNER, OWNER)).expect("device owner");

    let root = overlay(&upper, core::slice::from_ref(&lower));
    check!(
        now(file_at(&root, "mapped").write(0, b"x")).is_ok(),
        "a file with mapped owners was not copied"
    );
    let copy = file_at(&upper, "mapped");
    check!(
        copy.owners() == (OWNER + 1, OWNER + 1) && now(copy.get_xattr("user.kept")).is_ok(),
        "the copy lost its owners or an xattr"
    );
    check!(
        now(copy.get_xattr(CAPS)).is_ok_and(|value| {
            caps_root(&value) == Some(OWNER) && caps_without_root(&value) == caps
        }),
        "the copy's file capabilities are not the mounter's"
    );
    check!(
        now(copy.get_xattr("trusted.other")).is_err()
            && now(copy.get_xattr("trusted.overlay.opaque")).is_err(),
        "the copy has an xattr the mounter may not set"
    );
    check!(
        now(file_at(&root, "other").write(0, b"x")).err() == Some(FsError::Overflow),
        "a file with unmapped owners was copied"
    );
    check!(
        now(file_at(&root, "labelled").write(0, b"x")).err()
            == Some(FsError::OperationNotPermitted),
        "a file with a security xattr was copied"
    );
    check!(
        now(file_at(&root, "disk").set_perms(0o666)) == Err(FsError::OperationNotPermitted)
            && now(root.mknod("null", FileType::Special, 0x103)).err()
                == Some(FsError::OperationNotPermitted),
        "a device was made in the upper layer"
    );
    // Capabilities in no form that grants any are not worth a refusal.
    seed(&lower, &["odd"]);
    own_file(&lower, "odd", OWNER, 0o755);
    let odd = file_at(&lower, "odd");
    if now(odd.set_xattr(CAPS, b"odd", 0)).is_ok() {
        check!(
            now(file_at(&root, "odd").write(0, b"x")).is_ok()
                && now(file_at(&upper, "odd").get_xattr(CAPS)).is_err(),
            "file capabilities that mean nothing were copied"
        );
        check!(
            now(root.unlink("odd")).is_ok(),
            "removing a copied file failed"
        );
        now(upper.unlink(".wh.odd")).expect("whiteout");
    }
    check!(
        listing(&upper, "").as_deref() == Ok("mapped"),
        "a refused copy left something behind"
    );
    check!(
        !root.can_own(0, 0) && root.can_own(OWNER, OWNER + 9) && !root.can_own(OWNER, 0),
        "the owners an inode of the overlay can have are not those with a mapping"
    );
    // A directory made here can be given to anyone who has one.
    let made = now(root.mkdir("made")).expect("directory in the overlay");
    check!(
        now(made.set_dir_owners_async(OWNER + 2, OWNER + 2)).is_ok()
            && now(made.set_dir_mode_async(0o700)).is_ok()
            && now(made.set_dir_owners_async(0, 0)) == Err(FsError::Overflow),
        "a new directory's owners are not the mounter's to set"
    );
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/overlay",
    smoke_overlay_mounter_copies_what_it_may
);

/// A directory of a layer is searched and read as the mounter, whatever the
/// layer above it says.
fn smoke_overlay_mounter_searches_layers() -> TestResult {
    let (top, bottom, upper) = (layer("ova-top"), layer("ova-bottom"), layer("ova-upper"));
    own_dir(&upper, "", OWNER, 0o755);
    seed(&top, &["secret/"]);
    own_dir(&top, "secret", OWNER, 0o755);
    seed(&bottom, &["secret/", "secret/key", "secret/deep/"]);
    own_dir(&bottom, "secret", 0, 0o700);
    let root = overlay(&upper, &[TcbArc::clone(&top), TcbArc::clone(&bottom)]);
    let secret = dir_at(&root, "secret").expect("merged directory");
    check!(
        now(secret.lookup_async("key")).err() == Some(FsError::PermissionDenied)
            && secret.lookup("key").is_none()
            && now(secret.lookup_dir_async("deep")).err() == Some(FsError::PermissionDenied),
        "a name was found in a directory that the mounter may not search"
    );
    check!(
        now(secret.enumerate_async(0, usize::MAX)).err() == Some(FsError::PermissionDenied)
            && secret.enumerate(0, usize::MAX).is_empty(),
        "a directory that the mounter may not read was listed"
    );
    own_dir(&bottom, "secret", 0, 0o711);
    check!(
        now(secret.lookup_async("key")).is_ok()
            && now(secret.enumerate_async(0, usize::MAX)).is_err(),
        "searching and reading a directory are not told apart"
    );
    TestResult::Pass
}
kernel_test_in!("filesystem/overlay", smoke_overlay_mounter_searches_layers);

/// Something made in the upper layer itself, where a handle from before still
/// shows the lower entry, is not taken over, and a sticky directory keeps what
/// is not the mounter's.
fn smoke_overlay_mounter_leaves_others_entries() -> TestResult {
    let (lower, upper) = (layer("ova-lower"), layer("ova-upper"));
    own_dir(&upper, "", 0, 0o1777);
    seed(&lower, &["f", "d/"]);
    own_file(&lower, "f", OWNER, 0o644);
    own_dir(&lower, "d", OWNER, 0o755);
    let root = overlay(&upper, core::slice::from_ref(&lower));
    let file = file_at(&root, "f");
    let dir = dir_at(&root, "d").expect("lower directory");

    seed(&upper, &["f", "d/", "theirs"]);
    own_dir(&upper, "d", 0, 0o755);
    check!(
        now(file.write(0, b"x")).err() == Some(FsError::OperationNotPermitted)
            && now(file.set_owners(OWNER, OWNER)) == Err(FsError::OperationNotPermitted)
            && contents(&upper, "f").as_deref() == Ok("f"),
        "a write went to someone else's file in the upper layer"
    );
    // One of its own that it could not replace either.
    own_file(&upper, "f", OWNER, 0o644);
    let mine = file_at(&upper, "f");
    check!(
        mine.set_inode_flags(FS_IMMUTABLE_FL).is_ok()
            && now(file.write(0, b"x")).err() == Some(FsError::OperationNotPermitted)
            && mine.set_inode_flags(0).is_ok()
            && now(file.write(0, b"x")).is_ok()
            && contents(&upper, "f").as_deref() == Ok("x"),
        "a write went to an immutable file in the upper layer"
    );
    check!(
        now(dir.create("x")).err() == Some(FsError::PermissionDenied)
            && now(dir.set_dir_mode_async(0o777)) == Err(FsError::OperationNotPermitted)
            && dir_at(&upper, "d").map(|dir| dir.dir_owners()) == Ok((0, 0)),
        "someone else's directory in the upper layer was taken over"
    );
    check!(
        now(root.unlink("theirs")) == Err(FsError::OperationNotPermitted)
            && now(root.rename("theirs", "mine")) == Err(FsError::OperationNotPermitted),
        "a sticky directory did not keep someone else's file"
    );
    seed(&upper, &["mine"]);
    own_file(&upper, "mine", OWNER, 0o644);
    check!(
        now(root.rename("mine", "theirs")) == Err(FsError::OperationNotPermitted)
            && contents(&upper, "theirs").as_deref() == Ok("theirs")
            && now(root.unlink("mine")).is_ok(),
        "a sticky directory is not the mounter's to change"
    );
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/overlay",
    smoke_overlay_mounter_leaves_others_entries
);

/// What the mounter may do is asked when nothing slow is left before the
/// change: whoever has the upper directory by then keeps it as it is.
fn smoke_overlay_mounter_is_asked_last() -> TestResult {
    let many = usize::MAX;
    let mut lookups = many;
    // First count the lookups, then let the directory go at the last one.
    for left in [many, 0] {
        let (lower, upper) = (layer("ova-lower"), layer("ova-upper"));
        own_dir(&upper, "", OWNER, 0o755);
        seed(&lower, &["f"]);
        own_file(&lower, "f", OWNER, 0o644);
        let late = TcbArc::new(Late {
            inner: lower,
            upper: TcbArc::clone(&upper),
            left: AtomicUsize::new(many),
        });
        let late_layer: TcbArc<dyn DirOps> = TcbArc::clone(&late) as TcbArc<dyn DirOps>;
        let root = overlay(&upper, core::slice::from_ref(&late_layer));
        // The copy is made before, so that only the move is left.
        check!(
            now(file_at(&root, "f").write(0, b"x")).is_ok(),
            "copying a file up failed"
        );
        let names = listing(&upper, "");
        late.left
            .store(if left == many { many } else { lookups }, Ordering::Relaxed);
        let moved = now(root.rename("f", "e"));
        if left == many {
            check!(moved.is_ok(), "a rename in the mounter's directory failed");
            lookups = many - late.left.load(Ordering::Relaxed);
            check!(lookups > 0, "the lower layer was not asked");
        } else {
            check!(
                moved == DENIED && listing(&upper, "") == names,
                "a name was moved in a directory that is no longer the mounter's"
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/overlay", smoke_overlay_mounter_is_asked_last);
