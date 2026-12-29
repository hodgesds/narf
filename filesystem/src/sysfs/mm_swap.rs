// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/mm/swap/` (`mm/swap_state.c` `swap_attrs`) over
//! `narf_memory::swap_cache`.

use alloc::string::String;
use narf_lib::tcb_arena::TcbArc;
use alloc::sync::Arc;

use narf_memory::swap_cache;

use super::{get_or_create_child, kobject_add_writable_attr, kstrtobool, Kobject};
use crate::FsError;

fn show_vma_readahead() -> String {
    if swap_cache::vma_readahead() {
        "true\n".into()
    } else {
        "false\n".into()
    }
}

fn store_vma_readahead(buf: &[u8]) -> Result<(), FsError> {
    swap_cache::set_vma_readahead(kstrtobool(buf)?);
    Ok(())
}

pub(super) fn populate(mm: &TcbArc<Kobject>) {
    let dir = get_or_create_child(mm, "swap");
    kobject_add_writable_attr(
        &dir,
        "vma_ra_enabled",
        show_vma_readahead,
        store_vma_readahead,
    );
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `vma_ra_enabled` shows and sets by what is read ahead, and refuses what is no
    /// boolean.
    fn smoke_sysfs_swap_vma_ra_enabled() -> TestResult {
        let kernel = get_or_create_child(&super::super::get_root(), "kernel");
        let mm = get_or_create_child(&kernel, "mm");
        populate(&mm);
        let Some(dir) = mm.get_child("swap") else {
            return TestResult::Fail("/sys/kernel/mm/swap is missing");
        };
        let name = "vma_ra_enabled";
        let saved = swap_cache::vma_readahead();
        let off = dir.attr_store(name, b"0\n") == Some(Ok(()))
            && !swap_cache::vma_readahead()
            && dir.attr_show(name).as_deref() == Some("false\n");
        let on = dir.attr_store(name, b"true") == Some(Ok(()))
            && swap_cache::vma_readahead()
            && dir.attr_show(name).as_deref() == Some("true\n");
        let refused = dir.attr_store(name, b"x") == Some(Err(FsError::InvalidData));
        swap_cache::set_vma_readahead(saved);
        if !off || !on {
            return TestResult::Fail("vma_ra_enabled does not set what it shows");
        }
        if !refused {
            return TestResult::Fail("vma_ra_enabled takes what is no boolean");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/sysfs/swap", smoke_sysfs_swap_vma_ra_enabled);
}
