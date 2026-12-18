// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Overlayfs redirect/metacopy xattr values (#4118 remainder).
//!
//! With `redirect_dir=on`, Linux `fs/overlayfs` records a
//! cross-directory rename as a `trusted.overlay.redirect` xattr on
//! the upper dentry holding the old path relative to the layer
//! root; lookup follows it into the lower layers. A layer created
//! that way and mounted with the option off (or by a kernel that
//! ignores the xattr) leaks the old name and loses the new one.
//! This module is the value layer: parse and validate a redirect
//! target (it is attacker-controlled layer content, so absolute
//! paths, `..` escapes, empty components and NULs refuse), decide
//! whether lookup may follow it under the mount options, and
//! classify the metacopy/origin xattrs. Following the redirect in
//! lookup and the semantic mount options remain the remainder.

use alloc::string::String;
use alloc::vec::Vec;

/// Longest redirect target accepted (a layer-relative path).
pub const MAX_REDIRECT_LEN: usize = 4096;

/// Why a redirect xattr value was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectError {
    /// Empty value.
    Empty,
    /// Longer than [`MAX_REDIRECT_LEN`].
    TooLong,
    /// Absolute path: targets are layer-relative.
    Absolute,
    /// A `..` component would escape the layer root.
    EscapesLayer,
    /// Empty component (`a//b` or a trailing slash).
    EmptyComponent,
    /// NUL or non-UTF-8 byte in the value.
    BadByte,
}

/// A validated redirect target: layer-relative components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redirect {
    components: Vec<String>,
}

impl Redirect {
    /// Path components, root-first.
    pub fn components(&self) -> &[String] {
        &self.components
    }

    /// The target as a `/`-joined relative path.
    pub fn path(&self) -> String {
        self.components.join("/")
    }
}

/// Parse a `trusted.overlay.redirect` / `user.overlay.redirect`
/// xattr value. Linux stores the old path without a leading slash;
/// a single `.` component is normalised away, everything else
/// suspicious refuses the whole value.
pub fn parse_redirect(value: &[u8]) -> Result<Redirect, RedirectError> {
    if value.is_empty() {
        return Err(RedirectError::Empty);
    }
    if value.len() > MAX_REDIRECT_LEN {
        return Err(RedirectError::TooLong);
    }
    if value.contains(&0) {
        return Err(RedirectError::BadByte);
    }
    let text = core::str::from_utf8(value).map_err(|_| RedirectError::BadByte)?;
    if text.starts_with('/') {
        return Err(RedirectError::Absolute);
    }
    let mut components = Vec::new();
    for part in text.split('/') {
        match part {
            "" => return Err(RedirectError::EmptyComponent),
            ".." => return Err(RedirectError::EscapesLayer),
            "." => {}
            name => components.push(String::from(name)),
        }
    }
    if components.is_empty() {
        return Err(RedirectError::Empty);
    }
    Ok(Redirect { components })
}

/// Mount-option state relevant to following a redirect.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectPolicy {
    /// `redirect_dir=on|follow` was given (or the layer is
    /// trusted and the feature defaults on).
    pub redirect_dir: bool,
    /// The xattr is in the `user.overlay.*` namespace, which
    /// Linux honours only with `userxattr`.
    pub userxattr: bool,
}

/// May lookup follow this redirect? `from_user_ns` says the xattr
/// came from `user.overlay.redirect` rather than `trusted.*`.
pub fn may_follow(policy: RedirectPolicy, from_user_ns: bool) -> bool {
    policy.redirect_dir && (!from_user_ns || policy.userxattr)
}

/// Classification of the other overlay metadata xattrs a layer
/// may carry, so lookup can refuse honestly instead of treating
/// the dentry as an ordinary file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaXattr {
    /// `trusted.overlay.metacopy`: metadata-only upper; data
    /// lives in the lower file named by the origin xattr.
    Metacopy,
    /// `trusted.overlay.origin`: file handle of the lower origin.
    Origin,
    /// `trusted.overlay.opaque`: directory hides lower entries.
    Opaque,
    /// Not an overlay metadata xattr.
    Other,
}

/// Classify an xattr name (either namespace).
pub fn classify_xattr(name: &str) -> MetaXattr {
    let leaf = name
        .strip_prefix("trusted.overlay.")
        .or_else(|| name.strip_prefix("user.overlay."));
    match leaf {
        Some("metacopy") => MetaXattr::Metacopy,
        Some("origin") => MetaXattr::Origin,
        Some("opaque") => MetaXattr::Opaque,
        _ => MetaXattr::Other,
    }
}

/// A metacopy upper is only usable when its origin handle is
/// present and the mount enabled `metacopy=on`; otherwise lookup
/// must refuse rather than serve an empty metadata-only file.
pub fn metacopy_usable(metacopy_on: bool, has_origin: bool) -> bool {
    metacopy_on && has_origin
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_redirects() {
        let r = parse_redirect(b"old/dir/file.txt").expect("valid");
        assert_eq!(r.components().len(), 3);
        assert_eq!(r.path(), "old/dir/file.txt");
        let r = parse_redirect(b"./a/./b").expect("dots normalised");
        assert_eq!(r.path(), "a/b");
    }

    #[test]
    fn hostile_redirects_refused() {
        assert_eq!(parse_redirect(b""), Err(RedirectError::Empty));
        assert_eq!(parse_redirect(b"/etc/passwd"), Err(RedirectError::Absolute));
        assert_eq!(
            parse_redirect(b"a/../../etc"),
            Err(RedirectError::EscapesLayer)
        );
        assert_eq!(parse_redirect(b"a//b"), Err(RedirectError::EmptyComponent));
        assert_eq!(parse_redirect(b"a/b/"), Err(RedirectError::EmptyComponent));
        assert_eq!(parse_redirect(b"a\0b"), Err(RedirectError::BadByte));
    }

    #[test]
    fn follow_policy() {
        let on = RedirectPolicy {
            redirect_dir: true,
            userxattr: false,
        };
        assert!(may_follow(on, false));
        assert!(!may_follow(on, true), "user ns needs userxattr");
        assert!(!may_follow(RedirectPolicy::default(), false));
    }

    #[test]
    fn xattr_classification() {
        assert_eq!(
            classify_xattr("trusted.overlay.metacopy"),
            MetaXattr::Metacopy
        );
        assert_eq!(classify_xattr("user.overlay.origin"), MetaXattr::Origin);
        assert_eq!(classify_xattr("trusted.overlay.redirect"), MetaXattr::Other);
        assert!(metacopy_usable(true, true));
        assert!(!metacopy_usable(true, false));
        assert!(!metacopy_usable(false, true));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_overlay_redirect() -> TestResult {
        if parse_redirect(b"a/b").map(|r| r.path()) != Ok(String::from("a/b")) {
            return TestResult::Fail("valid redirect refused");
        }
        if parse_redirect(b"../escape").is_ok() {
            return TestResult::Fail("escaping redirect admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/overlay", smoke_overlay_redirect);
}
