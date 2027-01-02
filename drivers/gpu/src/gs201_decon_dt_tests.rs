// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture tests for the GS201 DECON DT binding: the
//! panther-shaped DECON0/DSIM0/panel set binds admitted
//! and unlit, an incomplete or ambiguous set refuses,
//! and a tree without the nodes does not bind.

use alloc::vec::Vec;

use narf_bus::of_cpu::FdtBuilder;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

fn reg_cells(windows: &[DtWindow]) -> Vec<u32> {
    let mut cells = Vec::new();
    for window in windows {
        cells.push((window.base >> 32) as u32);
        cells.push(window.base as u32);
        cells.push(window.size as u32);
    }
    cells
}

fn decon_node(b: &mut FdtBuilder, id: u32) {
    b.begin("decon@1c240000")
        .string("compatible", DECON_COMPATIBLE)
        .cells("reg", &reg_cells(&crate::gs201_decon::DECON0_WINDOWS))
        .prop("reg-names", b"main\0win\0sub\0wincon\0dqe\0cgc-dma\0")
        .cells("decon,id", &[id])
        .cells("max_win", &[6])
        .cells("power-domains", &[0x21])
        .end();
}

fn dsim_node(b: &mut FdtBuilder) {
    b.begin("dsim@1c2c0000")
        .string("compatible", DSIM_COMPATIBLE)
        .cells("reg", &reg_cells(&crate::gs201_decon::DSIM0_WINDOWS))
        .prop("reg-names", b"dsi\0dphy\0dphy-extra\0")
        .cells("dsim,id", &[0])
        .end();
}

fn panel_node(b: &mut FdtBuilder) {
    b.begin("panel@0")
        .string("compatible", PANEL_COMPATIBLE)
        .cells("channel", &[0])
        .cells("vci-supply", &[0x77])
        .cells("vddi-supply", &[0x78])
        .end();
}

/// Panther-shaped tree: evidenced windows/ids/supplies
/// at fixture phandles. `panels` and `decon_id` vary
/// the refusal cases.
fn blob(decon_id: u32, panels: usize) -> &'static [u8] {
    let mut b = FdtBuilder::new();
    decon_node(&mut b, decon_id);
    dsim_node(&mut b);
    for _ in 0..panels {
        panel_node(&mut b);
    }
    Vec::leak(b.finish())
}

fn isolated(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    __reset_for_test();
    let r = result(f());
    __reset_for_test();
    r
}

/// The full set binds admitted, held unlit: state
/// Disabled, windows read from the tree.
fn smoke_gs201_decon_dt_bind() -> TestResult {
    isolated(|| {
        dt_probe(blob(0, 1), "/decon@1c240000").map_err(|_| "probe binds")?;
        check(is_bound(), "set bound")?;
        check(bound_state() == Some(KmsState::Disabled), "held unlit")?;
        let kms = bound_kms().ok_or("model held")?;
        check(
            kms.decon_main().base == 0x1c24_0000,
            "main window from tree",
        )?;
        check(kms.dsim_dsi().base == 0x1c2c_0000, "dsi window from tree")?;
        Ok(())
    })
}
kernel_test_in!("drivers/gpu/gs201_decon", smoke_gs201_decon_dt_bind);

/// A missing panel, a duplicated panel and a DECON1
/// node all refuse rather than half-binding the set.
fn smoke_gs201_decon_dt_bind_refuses() -> TestResult {
    isolated(|| {
        check(
            dt_probe(blob(0, 0), "/decon@1c240000") == Err(ProbeError::BadDevice),
            "missing panel refuses",
        )?;
        check(!is_bound(), "nothing bound after refusal")?;
        check(
            dt_probe(blob(0, 2), "/decon@1c240000") == Err(ProbeError::BadDevice),
            "duplicate panel refuses",
        )?;
        check(
            dt_probe(blob(1, 1), "/decon@1c240000") == Err(ProbeError::BadDevice),
            "decon id 1 is not DECON0",
        )?;
        check(!is_bound(), "still nothing bound")?;
        Ok(())
    })
}
kernel_test_in!("drivers/gpu/gs201_decon", smoke_gs201_decon_dt_bind_refuses);
