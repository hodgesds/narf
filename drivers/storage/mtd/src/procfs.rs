// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright © 1999-2010 David Woodhouse <dwmw2@infradead.org>
// Linux sources for portions of this file:
// - drivers/mtd/mtdcore.c (GPL-2.0-or-later): mtd_proc_show().
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/mtdcore.c
//   Original authors: David Woodhouse
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `/proc/mtd`: one line per registered device, in index order.
//!
//! ```text
//! dev:    size   erasesize  name
//! mtd0: 00040000 00010000 "u-boot"
//! ```

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::procfs::{register_proc, ProcFile};

use crate::MtdInfo;

/// `mtd_proc_show()` over `devices`.
pub fn render(devices: &[Arc<MtdInfo>]) -> String {
    let mut out = String::from("dev:    size   erasesize  name\n");
    for d in devices {
        out.push_str(&format!(
            "mtd{}: {:08x} {:08x} \"{}\"\n",
            d.index(),
            d.size(),
            d.erasesize(),
            d.name()
        ));
    }
    out
}

#[derive(Debug)]
struct ProcMtd;

impl ProcFile for ProcMtd {
    fn read(&self) -> Vec<u8> {
        render(&crate::registry::list()).into_bytes()
    }
}

/// Create `/proc/mtd` (`proc_create_single("mtd", ...)`).
pub(crate) fn register() {
    register_proc("mtd", Arc::new(ProcMtd));
}
