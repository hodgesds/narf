// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Linux kernel credits: see LICENSES.md.

use narf_capabilities::{CapKind, CapType};

#[derive(Debug)]
pub struct WirelessIface;

impl CapType for WirelessIface {
    const KIND: CapKind = CapKind::NetIface; // Wireless is a specialized NetIface
}
