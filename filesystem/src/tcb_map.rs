// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The strings that key the registries of this crate, beside the tables
//! themselves ([`TcbMap`], [`TcbSet`]), in the TCB arena (#5565 FS slice).
//!
//! `TcbString` carries no `Ord`/`Eq`, so it cannot key a map. A plain `String`
//! behind a cross-domain registry is allocated in whichever protection domain
//! happened to register, faulting FRAME / reclaim / neighbouring-domain readers
//! once scopes narrow. [`ArenaString`] is `TcbString` plus the
//! `Ord`/`Eq`/`Borrow<str>` surface a map key needs, over the same arena bytes.

use alloc::vec::Vec;
use core::borrow::Borrow;
use core::cmp::Ordering;
use core::fmt;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;
pub use narf_lib::tcb_map::{TcbMap, TcbSet};

use crate::FsError;

/// Arena-backed string with the ordering/borrow surface of
/// `String`, for registry names and map keys.
#[derive(Clone, Default)]
pub struct ArenaString {
    bytes: TcbVec<u8>,
}

impl ArenaString {
    pub const fn new() -> Self {
        Self {
            bytes: TcbVec::new(),
        }
    }

    pub fn copy_from_str(s: &str) -> Self {
        let mut out = Self::new();
        out.bytes.extend_from_slice(s.as_bytes());
        out
    }

    pub fn as_str(&self) -> &str {
        // SAFETY: only ever built from `&str` / `char` pushes.
        unsafe { core::str::from_utf8_unchecked(self.bytes.as_slice()) }
    }

    pub fn push_str(&mut self, s: &str) {
        self.bytes.extend_from_slice(s.as_bytes());
    }

    pub fn push(&mut self, c: char) {
        let mut buf = [0u8; 4];
        self.push_str(c.encode_utf8(&mut buf));
    }

    pub fn clear(&mut self) {
        self.bytes.clear();
    }

    pub fn truncate(&mut self, len: usize) {
        self.bytes.truncate(len);
    }

    pub fn is_arena_backed(&self) -> bool {
        self.bytes.is_arena_backed()
    }
}

impl From<&str> for ArenaString {
    fn from(s: &str) -> Self {
        Self::copy_from_str(s)
    }
}

impl From<alloc::string::String> for ArenaString {
    fn from(s: alloc::string::String) -> Self {
        Self::copy_from_str(&s)
    }
}

impl From<&alloc::string::String> for ArenaString {
    fn from(s: &alloc::string::String) -> Self {
        Self::copy_from_str(s)
    }
}

impl core::ops::Deref for ArenaString {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for ArenaString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for ArenaString {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Debug for ArenaString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl fmt::Display for ArenaString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq for ArenaString {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}
impl Eq for ArenaString {}
impl PartialOrd for ArenaString {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for ArenaString {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}
impl PartialEq<str> for ArenaString {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}
impl PartialEq<&str> for ArenaString {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}
impl PartialEq<alloc::string::String> for ArenaString {
    fn eq(&self, other: &alloc::string::String) -> bool {
        self.as_str() == other.as_str()
    }
}
impl PartialEq<ArenaString> for alloc::string::String {
    fn eq(&self, other: &ArenaString) -> bool {
        self.as_str() == other.as_str()
    }
}
impl PartialEq<ArenaString> for str {
    fn eq(&self, other: &ArenaString) -> bool {
        self == other.as_str()
    }
}
impl From<ArenaString> for alloc::string::String {
    fn from(s: ArenaString) -> Self {
        alloc::string::String::from(s.as_str())
    }
}
impl From<&ArenaString> for alloc::string::String {
    fn from(s: &ArenaString) -> Self {
        alloc::string::String::from(s.as_str())
    }
}
impl core::hash::Hash for ArenaString {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

/// List what `lock` guards. The buffer, whose size a program decides with how
/// many names it makes, is allocated without the lock: under it an allocation
/// may not wait for memory, and one of many pages often fails. `most` says how
/// many items `fill` adds at the most.
pub(crate) fn list_locked<M, T>(
    lock: &IrqSafeSpinLock<M>,
    most: impl Fn(&M) -> usize,
    fill: impl Fn(&M, &mut Vec<T>),
) -> Result<Vec<T>, FsError> {
    let mut room = 0;
    loop {
        let mut out = Vec::new();
        out.try_reserve_exact(room)
            .map_err(|_| FsError::OutOfMemory)?;
        let guard = lock.lock();
        let listed: &M = &guard;
        let most = most(listed);
        if most <= out.capacity() {
            fill(listed, &mut out);
            drop(guard);
            return Ok(out);
        }
        room = most;
    }
}
