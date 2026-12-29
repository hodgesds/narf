// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! How the shipped allocator backends say that they are the shipped ones.
//!
//! An address does not say it. The backends have no fields, and statics of
//! size zero may lie at one address: a link that put `SLAB_BACKEND` where
//! `BUMP_BACKEND` was had the promotion to the slab install the bootstrap
//! heap again. A `name()` does not say it either, since anyone can choose it.

/// The argument of a trait method that only this crate can override: the type
/// is out of reach outside it, so no other implementation can write the
/// method's signature.
#[derive(Copy, Clone, Debug)]
pub struct Seal;
