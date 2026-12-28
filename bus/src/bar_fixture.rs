// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RAM standing in for device BARs in kernel tests.
//!
//! [`super::map_bar`] refuses a BAR that decodes over System RAM, as Linux
//! `ioremap` does, so a fixture whose fake device lives in RAM names its
//! windows here. A RAM cell also answers the sizing write verbatim, which
//! reads as the smallest BAR there is; the window's own length stands in
//! for the size too. Built only with the `test-ram-bars` feature, which
//! only narf-drivers-storage's `kernel-test` enables.

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

use super::{Bar, MmioRegion};

#[derive(Copy, Clone, Debug)]
struct Window {
    phys: u64,
    virt: u64,
    len: u64,
}

static WINDOWS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Window>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Scoped registration of fixture BARs; dropping it restores the previous
/// set.
#[derive(Debug)]
pub struct TestRamBars(narf_lib::tcb_arena::TcbVec<Window>);

impl Drop for TestRamBars {
    fn drop(&mut self) {
        let previous = core::mem::take(&mut self.0);
        drop(core::mem::replace(&mut *WINDOWS.lock(), previous));
    }
}

/// Map BARs that start inside one of `windows` (physical base, pointer,
/// length) to that window's own memory while the guard lives.
///
/// # Safety
/// Every pointer must cover its length until the returned guard and every
/// region mapped under it are gone.
pub unsafe fn __test_ram_bars(windows: &[(PhysAddr, *mut u8, u64)]) -> TestRamBars {
    let windows: narf_lib::tcb_arena::TcbVec<Window> = windows
        .iter()
        .map(|&(phys, ptr, len)| Window {
            phys: phys.raw(),
            virt: ptr as u64,
            len,
        })
        .collect();
    TestRamBars(core::mem::replace(&mut *WINDOWS.lock(), windows))
}

/// The fixture window `bar` starts in, from there to its end.
pub(super) fn region(bar: &Bar) -> Option<MmioRegion> {
    let phys = bar.phys.raw();
    WINDOWS.lock().iter().find_map(|window| {
        let offset = phys.checked_sub(window.phys)?;
        (offset < window.len).then(|| MmioRegion {
            phys: bar.phys,
            virt: window.virt + offset,
            len: window.len - offset,
            kind: bar.kind,
        })
    })
}
