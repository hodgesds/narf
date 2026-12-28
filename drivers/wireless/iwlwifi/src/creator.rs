// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! This crate's mint authority (#1538): a creator capability
//! claimed exactly once for this crate's sealed scope
//! (`creator_scopes::DriversWirelessIwlwifi`) and held crate-private for the
//! life of the kernel. Every cap this crate mints goes
//! through `Cap::bootstrap_with(&creator())`; code outside
//! this crate cannot obtain the creator, and it is never
//! installed into a task table.

static CREATOR: narf_capabilities::CreatorCell<
    narf_capabilities::creator_scopes::DriversWirelessIwlwifi,
> = narf_capabilities::CreatorCell::new();

pub(crate) fn creator(
) -> narf_capabilities::Cap<narf_capabilities::Creator, narf_capabilities::Create> {
    CREATOR.creator()
}
