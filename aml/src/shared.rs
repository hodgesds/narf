// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared-allocation containers for AML objects that escape the
//! ACPI domain (#4011 S4).
//!
//! AML evaluation runs in `DomainId::ACPI`. A namespace `Name`
//! value, a method result package, a `_CRS` resource string and
//! the runtime registries (live values, mutexes, events, notify
//! handlers, region/field tables) are all read afterwards by
//! callers in every other domain and in syscall context, so
//! allocating them through the global allocator inside the ACPI
//! scope would tag them ACPI: foreign consumers would fault on
//! them and the ACPI quota would charge for objects it does not
//! own. These containers allocate through
//! `narf_memory::SharedAlloc` (the `alloc_shared` seam) instead:
//! FRAME-keyed, reachable from every admitted scope, no domain
//! quota, whichever domain constructs or grows them. Method
//! locals and other evaluation-private scratch stay ordinary
//! allocations in the ACPI scope; only escaping objects use
//! these types.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use narf_memory::SharedAlloc;

/// A `Vec` on the shared seam. Construct with
/// `SharedVec::new_in(SharedAlloc)`, `collect()`, or
/// [`shared_vec`]; growth stays shared.
pub type SharedVec<T> = Vec<T, SharedAlloc>;

/// An empty shared vec.
pub const fn shared_vec<T>() -> SharedVec<T> {
    Vec::new_in(SharedAlloc)
}

/// A shared vec holding `items` (the `vec![...]` replacement for
/// escaping AML objects: the macro builds a global-allocator
/// vec, which inside the ACPI scope would be ACPI-tagged).
pub fn shared_vec_of<T>(items: impl IntoIterator<Item = T>) -> SharedVec<T> {
    let mut out = shared_vec();
    out.extend(items);
    out
}

/// [`shared_vec_of`] for fallible items (the
/// `collect::<Result<SharedVec<_>, _>>()` shape, which the
/// allocator-parameterised `Vec` does not implement).
pub fn try_shared_vec_of<T, E>(
    items: impl IntoIterator<Item = Result<T, E>>,
) -> Result<SharedVec<T>, E> {
    let mut out = shared_vec();
    for item in items {
        out.push(item?);
    }
    Ok(out)
}

/// A shared vec copy of a byte slice.
pub fn shared_bytes(bytes: &[u8]) -> SharedVec<u8> {
    let mut out = shared_vec();
    out.extend_from_slice(bytes);
    out
}

/// A string on the shared seam: `String` has no allocator
/// parameter, so this is the escaping-string counterpart of
/// [`SharedVec`]. Derefs to `str`; comparisons against `str`,
/// `&str` and `String` work as they do for `String`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SharedString(SharedVec<u8>);

impl SharedString {
    pub fn new() -> Self {
        Self(shared_vec())
    }

    /// Lossy UTF-8 conversion on the shared seam (the
    /// `String::from_utf8_lossy(..).into_owned()` replacement).
    pub fn from_utf8_lossy(bytes: &[u8]) -> Self {
        match String::from_utf8_lossy(bytes) {
            Cow::Borrowed(s) => Self::from(s),
            Cow::Owned(s) => Self::from(s),
        }
    }

    pub fn as_str(&self) -> &str {
        // SAFETY: every constructor validates UTF-8 (from &str /
        // String, or the lossy conversion above), and mutation
        // goes through &str pushes only.
        unsafe { core::str::from_utf8_unchecked(&self.0) }
    }

    pub fn push_str(&mut self, s: &str) {
        self.0.extend_from_slice(s.as_bytes());
    }

    pub fn push(&mut self, c: char) {
        let mut buf = [0u8; 4];
        self.push_str(c.encode_utf8(&mut buf));
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// The bytes, still on the shared seam.
    pub fn into_bytes(self) -> SharedVec<u8> {
        self.0
    }

    /// An ordinary `String` copy, for a caller that owns the
    /// result in its own domain. Allocates in the caller's
    /// domain; the shared original is untouched.
    // Inherent on purpose: callers in every domain convert without
    // importing `ToString` (or paying Display formatting) in no_std.
    #[allow(clippy::inherent_to_string_shadow_display)]
    pub fn to_string(&self) -> String {
        String::from(self.as_str())
    }
}

impl Default for SharedString {
    fn default() -> Self {
        Self::new()
    }
}

impl core::ops::Deref for SharedString {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Debug for SharedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for SharedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<&str> for SharedString {
    fn from(s: &str) -> Self {
        Self(shared_bytes(s.as_bytes()))
    }
}

impl From<String> for SharedString {
    fn from(s: String) -> Self {
        Self::from(s.as_str())
    }
}

impl From<&String> for SharedString {
    fn from(s: &String) -> Self {
        Self::from(s.as_str())
    }
}

impl From<SharedString> for String {
    fn from(s: SharedString) -> Self {
        s.to_string()
    }
}

impl AsRef<str> for SharedString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for SharedString {
    fn as_ref(&self) -> &[u8] {
        self.as_str().as_bytes()
    }
}

impl core::borrow::Borrow<str> for SharedString {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<str> for SharedString {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for SharedString {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for SharedString {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<SharedString> for String {
    fn eq(&self, other: &SharedString) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<SharedString> for &str {
    fn eq(&self, other: &SharedString) -> bool {
        *self == other.as_str()
    }
}

impl fmt::Write for SharedString {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

impl FromIterator<char> for SharedString {
    fn from_iter<T: IntoIterator<Item = char>>(iter: T) -> Self {
        let mut out = Self::new();
        out.extend(iter);
        out
    }
}

impl Extend<char> for SharedString {
    fn extend<T: IntoIterator<Item = char>>(&mut self, iter: T) {
        for c in iter {
            self.push(c);
        }
    }
}

impl<'a> Extend<&'a str> for SharedString {
    fn extend<T: IntoIterator<Item = &'a str>>(&mut self, iter: T) {
        for s in iter {
            self.push_str(s);
        }
    }
}
