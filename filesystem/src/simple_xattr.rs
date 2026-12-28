// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references: fs/xattr.c (`simple_xattr_set_limited`), fs/kernfs/inode.c
// (`kernfs_xattr_handlers`).

//! Extended attributes that a filesystem keeps in memory, for each inode as
//! long as it lives (Linux `struct simple_xattrs`).
//!
//! `user.*` is limited, as anyone who may write the file sets those
//! (`simple_xattr_set_limited`). The others need a capability.

use crate::tcb_map::{ArenaString, TcbMap};
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbVec;

use crate::FsError;

/// `SIMPLE_XATTR_MAX_NR`: `user.*` attributes of one inode.
pub const MAX_USER_XATTRS: usize = 128;
/// `SIMPLE_XATTR_MAX_SIZE`: the bytes in all their values.
pub const MAX_USER_XATTR_BYTES: usize = 128 << 10;

const XATTR_CREATE: u32 = 1;
const XATTR_REPLACE: u32 = 2;

/// The attributes of one inode, by name.
pub type Attrs = TcbMap<ArenaString, TcbVec<u8>>;

/// `simple_xattr_limits_inc`: whether there is room for a `user.*` attribute
/// with a value of `size` bytes. One that it replaces still counts.
fn user_room(attrs: &Attrs, size: usize) -> Result<(), FsError> {
    let (mut count, mut bytes) = (1, size);
    for (name, value) in attrs {
        if name.starts_with("user.") {
            count += 1;
            bytes += value.len();
        }
    }
    if count > MAX_USER_XATTRS || bytes > MAX_USER_XATTR_BYTES {
        return Err(FsError::NoSpace);
    }
    Ok(())
}

/// Set `name`, and return the value it had. For the namespaces that kernfs has
/// handlers for (`kernfs_xattr_handlers`); any other is `Unsupported`.
pub fn set(
    attrs: &mut Attrs,
    name: &str,
    value: Vec<u8>,
    flags: u32,
) -> Result<Option<TcbVec<u8>>, FsError> {
    if flags & !(XATTR_CREATE | XATTR_REPLACE) != 0 {
        return Err(FsError::InvalidData);
    }
    if name.starts_with("user.") {
        user_room(attrs, value.len())?;
    } else if !name.starts_with("trusted.") && !name.starts_with("security.") {
        return Err(FsError::Unsupported);
    }
    if attrs.contains_key(name) {
        if flags & XATTR_CREATE != 0 {
            return Err(FsError::Busy);
        }
    } else if flags & XATTR_REPLACE != 0 {
        return Err(FsError::NotFound);
    }
    Ok(attrs.insert(
        ArenaString::copy_from_str(name),
        value.into_iter().collect(),
    ))
}

/// `simple_xattr_list`: the names, each with a NUL after it. The syscall layer
/// leaves `trusted.*` out for a caller without CAP_SYS_ADMIN.
pub fn names(attrs: &Attrs) -> Vec<u8> {
    let mut names = Vec::new();
    for name in attrs.keys() {
        names.extend_from_slice(name.as_bytes());
        names.push(0);
    }
    names
}

use narf_kernel_test::{kernel_test_in, TestResult};

/// One inode holds 128 `user.*` attributes with 128 KiB of values, and one that
/// does not fit changes nothing. What needs a capability is not counted.
fn smoke_simple_xattr_user_limits() -> TestResult {
    let mut attrs = Attrs::new();
    for index in 0..MAX_USER_XATTRS {
        let name = alloc::format!("user.{index}");
        if set(&mut attrs, &name, alloc::vec![0; 1], 0) != Ok(None) {
            return TestResult::Fail("an attribute within the limit was refused");
        }
    }
    if set(&mut attrs, "user.more", Vec::new(), 0) != Err(FsError::NoSpace) {
        return TestResult::Fail("one inode takes more than 128 user attributes");
    }
    if set(&mut attrs, "trusted.more", alloc::vec![0; 9], 0) != Ok(None) {
        return TestResult::Fail("an attribute that needs a capability was counted");
    }
    attrs.clear();
    let half = || alloc::vec![7; MAX_USER_XATTR_BYTES / 2];
    if set(&mut attrs, "user.a", half(), 0) != Ok(None)
        || set(&mut attrs, "user.b", half(), 0) != Ok(None)
        || set(&mut attrs, "user.c", alloc::vec![0; 1], 0) != Err(FsError::NoSpace)
    {
        return TestResult::Fail("one inode does not take 128 KiB of values, or takes more");
    }
    if attrs.len() != 2 || attrs.get("user.a").map(|v| v.as_slice()) != Some(half().as_slice()) {
        return TestResult::Fail("a refused attribute changed the others");
    }
    attrs.remove("user.b");
    if set(&mut attrs, "user.a", Vec::new(), XATTR_CREATE) != Err(FsError::Busy)
        || set(&mut attrs, "user.c", Vec::new(), XATTR_REPLACE) != Err(FsError::NotFound)
        || set(&mut attrs, "user.a", alloc::vec![1], XATTR_REPLACE) != Ok(Some(half().into()))
        || set(&mut attrs, "system.a", Vec::new(), 0) != Err(FsError::Unsupported)
    {
        return TestResult::Fail("the flags or the namespace of an attribute were ignored");
    }
    if names(&attrs) != b"user.a\0" {
        return TestResult::Fail("the list of names is wrong");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_simple_xattr_user_limits);
