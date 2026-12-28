// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Overlayfs directory redirects: the xattr value and the mount options
//! that govern it.
//!
//! A directory that exists in a lower layer cannot be renamed by moving its
//! upper part alone: the lower part would stay behind under the old name.
//! With `redirect_dir=on` Linux records where the lower part is in the
//! `trusted.overlay.redirect` xattr of the renamed upper directory
//! (`fs/overlayfs/dir.c::ovl_set_redirect`) and lookup follows it
//! (`fs/overlayfs/namei.c::ovl_check_redirect`). The value takes two forms:
//!
//! - a single name, for a rename inside one directory: the name to look up
//!   in the lower directories of the same parent;
//! - a path starting with `/`, for a rename across directories: the path to
//!   look up from the root of each lower layer.
//!
//! The value is layer content, so [`parse_redirect`] validates it before
//! lookup uses it, as `fs/overlayfs/util.c::ovl_get_redirect_xattr` does.

use crate::tcb_map::ArenaString;
use alloc::string::String;
use narf_lib::tcb_arena::TcbVec;

use crate::FsError;

/// Longest redirect a rename writes (Linux `ovl_redirect_max`, default 256).
/// A longer path makes the rename return `EXDEV`, and the caller copies.
pub const REDIRECT_MAX: usize = 256;

const TRUSTED_REDIRECT_XATTR: &str = "trusted.overlay.redirect";
const USER_REDIRECT_XATTR: &str = "user.overlay.redirect";

/// A validated redirect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Redirect {
    /// A name in the lower directories of the same parent.
    Sibling(ArenaString),
    /// A path from the root of each lower layer, as its components.
    FromRoot(TcbVec<ArenaString>),
}

impl Redirect {
    /// The xattr value: `name` or `/a/b/name`.
    pub fn to_value(&self) -> String {
        match self {
            Redirect::Sibling(name) => String::from(name.as_str()),
            Redirect::FromRoot(components) => {
                let mut value = String::new();
                for component in components {
                    value.push('/');
                    value.push_str(component);
                }
                value
            }
        }
    }
}

/// Parse a redirect xattr value. `None` is an invalid one, for which lookup
/// fails with `EINVAL` (`ovl_get_redirect_xattr`): an empty value, a relative
/// value with a `/` in it, or a path with an empty component. `.` and `..`
/// are refused too; Linux takes them here, and its lookup of the component
/// then fails with `EACCES` (`lookup_one_common`).
pub fn parse_redirect(value: &[u8]) -> Option<Redirect> {
    let text = core::str::from_utf8(value).ok()?;
    if text.contains('\0') {
        return None;
    }
    let is_name = |name: &str| !name.is_empty() && name != "." && name != "..";
    match text.strip_prefix('/') {
        Some(path) => path
            .split('/')
            .map(|name| is_name(name).then(|| ArenaString::copy_from_str(name)))
            .collect::<Option<TcbVec<_>>>()
            .map(Redirect::FromRoot),
        None => (is_name(text) && !text.contains('/'))
            .then(|| Redirect::Sibling(ArenaString::copy_from_str(text))),
    }
}

/// The `redirect_dir=` modes (`fs/overlayfs/params.c`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum RedirectMode {
    /// Follow redirects and create them on rename.
    On,
    /// Follow redirects; renaming a lower or merged directory is `EXDEV`.
    /// The default, and what `redirect_dir=off` selects: Linux builds with
    /// `CONFIG_OVERLAY_FS_REDIRECT_ALWAYS_FOLLOW` by default.
    #[default]
    Follow,
    /// Neither: a directory whose redirect would be needed fails to look up
    /// with `EPERM`.
    NoFollow,
}

impl RedirectMode {
    /// Parse the option's value.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "on" => Some(Self::On),
            "off" | "follow" => Some(Self::Follow),
            "nofollow" => Some(Self::NoFollow),
            _ => None,
        }
    }

    /// Whether lookup follows a redirect (`ovl_redirect_follow`).
    pub fn follows(self) -> bool {
        self != Self::NoFollow
    }

    /// Whether rename may create one (`ovl_redirect_dir`).
    pub fn creates(self) -> bool {
        self == Self::On
    }
}

/// Overlay mount options with on-disk semantics, resolved.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OverlayOpts {
    /// Directory redirects.
    pub redirect: RedirectMode,
    /// The xattr a redirect is in. `None` when the mounter may not read
    /// `trusted.*` xattrs: Linux reads them with the mounter's credentials,
    /// so to that mount no directory has one.
    pub redirect_xattr: Option<&'static str>,
    /// Read file data from the lower a metadata-only upper file names.
    pub metacopy: bool,
    /// Overlay xattrs are in the `user.overlay.*` namespace.
    pub userxattr: bool,
}

impl Default for OverlayOpts {
    fn default() -> Self {
        Self {
            redirect: RedirectMode::default(),
            redirect_xattr: Some(TRUSTED_REDIRECT_XATTR),
            metacopy: false,
            userxattr: false,
        }
    }
}

/// The same options as the mount gave them; `None` is an absent option.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct OverlayRequest {
    pub redirect: Option<RedirectMode>,
    pub metacopy: Option<bool>,
    pub userxattr: bool,
}

impl OverlayRequest {
    /// Take one `key=value` option. `None` means it is not one of these
    /// options, or its value is outside the option's domain.
    pub fn parse(&mut self, option: &str) -> Option<()> {
        if option == "userxattr" {
            self.userxattr = true;
            return Some(());
        }
        match option.split_once('=')? {
            ("redirect_dir", value) => self.redirect = Some(RedirectMode::parse(value)?),
            ("metacopy", "on") => self.metacopy = Some(true),
            ("metacopy", "off") => self.metacopy = Some(false),
            _ => return None,
        }
        Some(())
    }

    /// Settle the options against each other (`ovl_fs_params_verify`).
    /// `has_upper` is whether the mount names an `upperdir`; `trusted` is
    /// whether the mounter may use `trusted.*` xattrs (`CAP_SYS_ADMIN` in
    /// the initial user namespace).
    pub fn resolve(self, has_upper: bool, trusted: bool) -> Result<OverlayOpts, FsError> {
        let mut redirect = self.redirect.unwrap_or_default();
        let mut metacopy = self.metacopy.unwrap_or(false);
        // "redirect_dir=on is only used for upper", so without one `follow`
        // satisfies metacopy just as well.
        if !has_upper && redirect == RedirectMode::Follow {
            redirect = RedirectMode::On;
        }
        if metacopy && redirect != RedirectMode::On {
            // Metacopy needs redirects: asking for one without the other is
            // a conflict, asking for metacopy alone turns them on.
            if self.redirect.is_some() {
                return Err(FsError::InvalidData);
            }
            redirect = RedirectMode::On;
        }
        let wants_redirect = self
            .redirect
            .is_some_and(|mode| mode != RedirectMode::NoFollow);
        if self.userxattr {
            if wants_redirect || metacopy {
                return Err(FsError::InvalidData);
            }
            redirect = RedirectMode::NoFollow;
            metacopy = false;
        } else if !trusted && (wants_redirect || metacopy) {
            return Err(FsError::OperationNotPermitted);
        }
        Ok(OverlayOpts {
            redirect,
            redirect_xattr: if self.userxattr {
                Some(USER_REDIRECT_XATTR)
            } else {
                trusted.then_some(TRUSTED_REDIRECT_XATTR)
            },
            metacopy,
            userxattr: self.userxattr,
        })
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `ovl_get_redirect_xattr`: one name, or an absolute path.
    fn smoke_overlay_redirect_value_forms() -> TestResult {
        let name = Redirect::Sibling(ArenaString::copy_from_str("old"));
        let path = Redirect::FromRoot(
            [
                ArenaString::copy_from_str("a"),
                ArenaString::copy_from_str("b"),
            ]
            .into_iter()
            .collect(),
        );
        if parse_redirect(b"old").as_ref() != Some(&name)
            || parse_redirect(b"/a/b").as_ref() != Some(&path)
        {
            return TestResult::Fail("a valid redirect was refused");
        }
        if name.to_value() != "old" || path.to_value() != "/a/b" {
            return TestResult::Fail("a redirect does not round-trip");
        }
        for bad in [
            &b""[..],
            b"a/b",
            b"/",
            b"/a//b",
            b"/a/",
            b"..",
            b"/a/../b",
            b"a\0b",
            b"\xff",
        ] {
            if parse_redirect(bad).is_some() {
                return TestResult::Fail("an invalid redirect was accepted");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/overlay", smoke_overlay_redirect_value_forms);

    /// The option combinations `ovl_fs_params_verify` settles or refuses.
    fn smoke_overlay_redirect_option_matrix() -> TestResult {
        let resolve = |options: &str, has_upper: bool, trusted: bool| {
            let mut request = OverlayRequest::default();
            for option in options.split(',').filter(|option| !option.is_empty()) {
                request.parse(option).ok_or(FsError::InvalidPath)?;
            }
            request
                .resolve(has_upper, trusted)
                .map(|opts| (opts.redirect, opts.metacopy))
        };
        use RedirectMode::{Follow, NoFollow, On};
        for (options, has_upper, trusted, expected) in [
            ("", true, true, Ok((Follow, false))),
            ("", true, false, Ok((Follow, false))),
            ("redirect_dir=on", true, true, Ok((On, false))),
            ("redirect_dir=off", true, true, Ok((Follow, false))),
            ("redirect_dir=nofollow", true, true, Ok((NoFollow, false))),
            ("redirect_dir=yes", true, true, Err(FsError::InvalidPath)),
            ("metacopy=on", true, true, Ok((On, true))),
            ("metacopy=on,redirect_dir=on", true, true, Ok((On, true))),
            (
                "metacopy=on,redirect_dir=follow",
                true,
                true,
                Err(FsError::InvalidData),
            ),
            (
                "metacopy=on,redirect_dir=follow",
                false,
                true,
                Ok((On, true)),
            ),
            (
                "metacopy=on,redirect_dir=nofollow",
                false,
                true,
                Err(FsError::InvalidData),
            ),
            ("userxattr", true, false, Ok((NoFollow, false))),
            (
                "userxattr,redirect_dir=on",
                true,
                true,
                Err(FsError::InvalidData),
            ),
            (
                "userxattr,metacopy=on",
                true,
                true,
                Err(FsError::InvalidData),
            ),
            (
                "redirect_dir=on",
                true,
                false,
                Err(FsError::OperationNotPermitted),
            ),
            ("redirect_dir=nofollow", true, false, Ok((NoFollow, false))),
        ] {
            if resolve(options, has_upper, trusted) != expected {
                return TestResult::Fail("overlay option combination differs from Linux");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/overlay", smoke_overlay_redirect_option_matrix);
}
