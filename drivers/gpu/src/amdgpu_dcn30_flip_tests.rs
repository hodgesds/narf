// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

/// A HUBPREQ/OTG register file with the flip latch: writing the low address
/// arms a flip (FLIP_PENDING) that latches into EARLIEST_INUSE after
/// `latch_after` reads of FLIP_CONTROL (None: never, a stuck pipe).
struct Fake {
    values: Vec<u32>,
    writes: Vec<(u64, u32)>,
    armed: Option<u64>,
    latch_after: Option<u32>,
    gone: bool,
    /// Frame count advances on every read of it, to model a racing vsync.
    racing: u32,
}
impl Fake {
    fn new() -> Self {
        Self {
            values: vec![0; LAST_REG as usize + 1],
            writes: Vec::new(),
            armed: None,
            latch_after: Some(2),
            gone: false,
            racing: 0,
        }
    }
}
impl Io for Fake {
    fn read(&mut self, reg: u64) -> u32 {
        if self.gone {
            return u32::MAX;
        }
        if reg % HUBP_STRIDE == FLIP_CONTROL % HUBP_STRIDE && reg < OTG_V_BLANK_START_END {
            if let (Some(address), Some(n)) = (self.armed, self.latch_after.as_mut()) {
                if *n == 0 {
                    let pipe = (reg - FLIP_CONTROL) / HUBP_STRIDE;
                    self.values[(EARLIEST_INUSE + pipe * HUBP_STRIDE) as usize] = address as u32;
                    self.values[(EARLIEST_INUSE_HIGH + pipe * HUBP_STRIDE) as usize] =
                        (address >> 32) as u32;
                    self.values[reg as usize] &= !FLIP_PENDING;
                    self.armed = None;
                } else {
                    *n -= 1;
                }
            }
        }
        if reg >= OTG_STATUS_FRAME_COUNT
            && (reg - OTG_STATUS_FRAME_COUNT) % OTG_STRIDE == 0
            && self.racing > 0
        {
            self.racing -= 1;
            self.values[reg as usize] += 1;
        }
        self.values[reg as usize]
    }
    fn write(&mut self, reg: u64, value: u32) {
        self.writes.push((reg, value));
        self.values[reg as usize] = value;
        if reg % HUBP_STRIDE == PRIMARY_SURFACE_ADDRESS % HUBP_STRIDE && reg < OTG_V_BLANK_START_END
        {
            let pipe = (reg - PRIMARY_SURFACE_ADDRESS) / HUBP_STRIDE;
            let high = self.values[(PRIMARY_SURFACE_ADDRESS_HIGH + pipe * HUBP_STRIDE) as usize];
            self.armed = Some(u64::from(high) << 32 | u64::from(value));
            self.values[(FLIP_CONTROL + pipe * HUBP_STRIDE) as usize] |= FLIP_PENDING;
        }
    }
}
fn engine(pipe: u8) -> Engine<Fake> {
    Engine {
        io: Fake::new(),
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        pipe,
        odm: None,
        overlay: None,
        requested: None,
        overlay_requested: None,
    }
}
fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}
/// Counts wakes instead of sleeping.
struct Count(u32);
impl Wake for Count {
    async fn wait(&mut self, _: u64) {
        self.0 += 1;
    }
}

fn dcn30_flip_programs_vsync_flip_with_low_address_last() -> TestResult {
    let mut e = engine(2);
    let base = 2 * HUBP_STRIDE;
    // Stale immediate-flip, stereo and TMZ state from a previous owner.
    e.io.values[(base + FLIP_CONTROL) as usize] = FLIP_TYPE | STEREO;
    e.io.values[(base + SURFACE_CONTROL) as usize] = TMZ | 0x2;
    e.io.values[(base + VMID_SETTINGS_0) as usize] = 0x5;
    let address = 0x0001_2345_6700;
    if e.program_flip(address).is_err() {
        return TestResult::Fail("flip refused");
    }
    let writes = &e.io.writes;
    let low = writes
        .iter()
        .position(|&(r, _)| r == base + PRIMARY_SURFACE_ADDRESS);
    let high = writes
        .iter()
        .position(|&(r, _)| r == base + PRIMARY_SURFACE_ADDRESS_HIGH);
    if low != Some(writes.len() - 1) || high != Some(writes.len() - 2) {
        return TestResult::Fail("address halves out of order");
    }
    let v = &e.io.values;
    if v[(base + FLIP_CONTROL) as usize] & (FLIP_TYPE | STEREO) != 0
        || v[(base + SURFACE_CONTROL) as usize] != 0x2
        || v[(base + VMID_SETTINGS_0) as usize] != 0
        || v[(base + PRIMARY_SURFACE_ADDRESS_HIGH) as usize] != 0x1
        || v[(base + PRIMARY_SURFACE_ADDRESS) as usize] != 0x2345_6700
    {
        return TestResult::Fail("flip fields");
    }
    for bad in [0, 0x100_0000_0000_0000, 0x1_0000_0080] {
        if e.program_flip(bad) != Err(Error::Invalid) {
            return TestResult::Fail("invalid address accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    dcn30_flip_programs_vsync_flip_with_low_address_last
);

/// An async commit's flip (amdgpu_dm's flip_immediate):
/// hubp3_program_surface_flip_and_addr's immediate SURFACE_FLIP_TYPE with
/// the fast update's SURFACE_GSL_ENABLE, VMID left alone, the low address
/// still last; the next VSYNC flip puts both back. A VSYNC flip on a HUBP
/// with GSL already off never writes FLIP_CONTROL2.
fn dcn30_flip_immediate_programs_flip_type_and_gsl() -> TestResult {
    let mut e = engine(1);
    let base = HUBP_STRIDE;
    e.io.values[(base + VMID_SETTINGS_0) as usize] = 0x5;
    if e.program_flip(0x0001_0000_0000).is_err()
        || e.io.writes.iter().any(|&(r, _)| r == base + FLIP_CONTROL2)
    {
        return TestResult::Fail("VSYNC flip touched FLIP_CONTROL2");
    }
    e.io.values[(base + VMID_SETTINGS_0) as usize] = 0x5;
    e.io.writes.clear();
    // `Flip::program_immediate`'s engine call.
    if e.program_flip_as(0x0001_2345_6700, true).is_err() {
        return TestResult::Fail("immediate flip refused");
    }
    let writes = &e.io.writes;
    let at = |reg: u64| writes.iter().position(|&(r, _)| r == reg);
    let (Some(gsl), Some(kind), Some(low)) = (
        at(base + FLIP_CONTROL2),
        at(base + FLIP_CONTROL),
        at(base + PRIMARY_SURFACE_ADDRESS),
    ) else {
        return TestResult::Fail("immediate flip registers not written");
    };
    if !(gsl < kind && kind < low) || low != writes.len() - 1 {
        return TestResult::Fail("immediate flip out of order");
    }
    if at(base + VMID_SETTINGS_0).is_some() {
        return TestResult::Fail("immediate flip programmed VMID");
    }
    let v = &e.io.values;
    if v[(base + FLIP_CONTROL) as usize] & FLIP_TYPE == 0
        || v[(base + FLIP_CONTROL2) as usize] & SURFACE_GSL_ENABLE == 0
        || v[(base + VMID_SETTINGS_0) as usize] != 0x5
        || v[(base + PRIMARY_SURFACE_ADDRESS) as usize] != 0x2345_6700
    {
        return TestResult::Fail("immediate flip fields");
    }
    // Latched the same way as a VSYNC flip.
    e.io.values[(base + FLIP_CONTROL) as usize] &= !FLIP_PENDING;
    e.io.values[(base + EARLIEST_INUSE) as usize] = 0x2345_6700;
    e.io.values[(base + EARLIEST_INUSE_HIGH) as usize] = 0x1;
    if e.pending() != Ok(false) {
        return TestResult::Fail("latched immediate flip still pending");
    }
    if e.program_flip(0x0001_0000_0000).is_err() {
        return TestResult::Fail("VSYNC flip after an immediate one");
    }
    let v = &e.io.values;
    if v[(base + FLIP_CONTROL) as usize] & FLIP_TYPE != 0
        || v[(base + FLIP_CONTROL2) as usize] & SURFACE_GSL_ENABLE != 0
        || v[(base + VMID_SETTINGS_0) as usize] != 0
    {
        return TestResult::Fail("VSYNC flip kept immediate state");
    }
    // An ODM pair's slices flip immediately together under the OTG lock.
    let mut odm = engine(0);
    odm.odm = Some(5);
    if odm.program_flip_as(0x0081_821a_4000, true).is_err() {
        return TestResult::Fail("ODM immediate flip refused");
    }
    for pipe in [0, 5] {
        let base = pipe * HUBP_STRIDE;
        if odm.io.values[(base + FLIP_CONTROL) as usize] & FLIP_TYPE == 0
            || odm.io.values[(base + FLIP_CONTROL2) as usize] & SURFACE_GSL_ENABLE == 0
        {
            return TestResult::Fail("ODM slice not immediate");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    dcn30_flip_immediate_programs_flip_type_and_gsl
);

fn dcn30_flip_completes_only_when_earliest_inuse_names_new_surface() -> TestResult {
    let mut e = engine(0);
    e.io.values[EARLIEST_INUSE as usize] = 0x1000;
    e.adopt(0x1000);
    if e.pending() != Ok(false) {
        return TestResult::Fail("adopted surface pending");
    }
    let _ = e.program_flip(0x2000);
    if e.pending() != Ok(true) {
        return TestResult::Fail("armed flip not pending");
    }
    let mut wake = Count(0);
    if run(e.wait_flip(1_000_000, &mut wake)).is_err() || e.in_use() != Ok(0x2000) {
        return TestResult::Fail("latched flip not observed");
    }
    // Pending cleared but the old surface is still the earliest in use.
    let _ = e.program_flip(0x3000);
    e.io.armed = None;
    e.io.values[FLIP_CONTROL as usize] &= !FLIP_PENDING;
    if e.pending() != Ok(true) {
        return TestResult::Fail("old surface still fetched counted as done");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    dcn30_flip_completes_only_when_earliest_inuse_names_new_surface
);

fn dcn30_flip_timeout_and_device_loss_propagate() -> TestResult {
    let mut e = engine(1);
    e.io.latch_after = None;
    e.adopt(0x1000);
    let _ = e.program_flip(0x2000);
    let mut wake = Poll;
    if run(e.wait_flip(3_000, &mut wake)) != Err(Error::Timeout) {
        return TestResult::Fail("stuck flip did not time out");
    }
    // The flip stays requested: the old surface is still considered live.
    if e.pending() != Ok(true) || e.requested != Some(0x2000) {
        return TestResult::Fail("timeout forgot the outstanding flip");
    }
    e.io.gone = true;
    if run(e.wait_flip(3_000, &mut wake)) != Err(Error::DeviceGone) {
        return TestResult::Fail("device loss not reported");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    dcn30_flip_timeout_and_device_loss_propagate
);

fn dcn30_display_interrupts_follow_irq_service_dcn30() -> TestResult {
    let mut e = engine(3);
    let otg = OTG_GLOBAL_SYNC_STATUS + 3 * OTG_STRIDE;
    let hubp = FLIP_INTERRUPT + 3 * HUBP_STRIDE;
    // Pending events must not be acknowledged by an enable.
    e.io.values[otg as usize] = VSTARTUP_EVENT_CLEAR | VUPDATE_NO_LOCK_EVENT_CLEAR | 0x4;
    if e.set_interrupt(Interrupt::Vupdate, true).is_err()
        || e.io.values[otg as usize] != VUPDATE_NO_LOCK_INT_EN | 0x4
    {
        return TestResult::Fail("vupdate enable");
    }
    if e.set_interrupt(Interrupt::Vblank, true).is_err()
        || e.io.values[otg as usize] != VUPDATE_NO_LOCK_INT_EN | VSTARTUP_INT_EN | 0x4
    {
        return TestResult::Fail("vblank enable");
    }
    if e.ack(Interrupt::Vupdate).is_err()
        || e.io.values[otg as usize] != VUPDATE_NO_LOCK_INT_EN | VSTARTUP_INT_EN | 0x4 | 1 << 16
    {
        return TestResult::Fail("vupdate ack");
    }
    if e.set_interrupt(Interrupt::Flip, true).is_err()
        || e.io.values[hubp as usize] != FLIP_INT_MASK
        || e.ack(Interrupt::Flip).is_err()
        || e.io.values[hubp as usize] != FLIP_INT_MASK | FLIP_CLEAR
        || e.set_interrupt(Interrupt::Flip, false).is_err()
        || e.io.values[hubp as usize] != 0
    {
        return TestResult::Fail("pflip enable/ack");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    dcn30_display_interrupts_follow_irq_service_dcn30
);

fn dcn30_position_samples_a_stable_frame_count() -> TestResult {
    let mut e = engine(0);
    e.io.values[OTG_V_BLANK_START_END as usize] = 41 << 16 | 1121;
    e.io.values[OTG_STATUS_POSITION as usize] = 1000 << 16 | 500;
    e.io.values[OTG_STATUS_FRAME_COUNT as usize] = 0x0100_0010;
    e.io.racing = 1;
    let Ok(p) = e.position() else {
        return TestResult::Fail("position refused");
    };
    if p != (Position {
        frame: 0x11,
        vpos: 500,
        hpos: 1000,
        vblank_start: 1121,
        vblank_end: 41,
    }) {
        return TestResult::Fail("position fields");
    }
    e.io.racing = 100;
    if e.position() != Err(Error::Busy) {
        return TestResult::Fail("unstable frame count accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    dcn30_position_samples_a_stable_frame_count
);

fn dcn30_flip_drr_trigger_follows_surface_address_publication() -> TestResult {
    let mut e = engine(2);
    if e.program_flip(0x1_2345_6700).is_err() || e.manual_trigger().is_err() {
        return TestResult::Fail("DRR flip arm/trigger");
    }
    let last = e.io.writes.last().copied();
    if last != Some((0x1c3a, 1))
        || e.io
            .writes
            .iter()
            .position(|w| w.0 == PRIMARY_SURFACE_ADDRESS + 2 * HUBP_STRIDE)
            .is_none_or(|i| i + 1 != e.io.writes.len() - 1)
    {
        return TestResult::Fail("manual trigger preceded address or used another pipe");
    }
    let writes = e.io.writes.len();
    e.authority.revoke();
    if e.manual_trigger() != Err(Error::Revoked) || e.io.writes.len() != writes {
        return TestResult::Fail("revoked authority triggered DRR");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    dcn30_flip_drr_trigger_follows_surface_address_publication
);

fn dcn30_flip_samples_last_drr_total_with_position() -> TestResult {
    let mut e = engine(1);
    let base = OTG_STRIDE;
    e.io.values[(base + OTG_STATUS_FRAME_COUNT) as usize] = 7;
    e.io.values[(base + OTG_STATUS_POSITION) as usize] = 1400;
    e.io.values[(base + OTG_V_BLANK_START_END) as usize] = 1084 | 41 << 16;
    e.io.values[(base + 0x1b9b) as usize] = 1688 << 16;
    if e.position_drr().map_or(true, |(p, total)| {
        p.vpos != 1400 || p.frame != 7 || total != 1688
    }) {
        return TestResult::Fail("stretched-frame sample lost hardware total");
    }
    // Physical 4K capture: programmed V_TOTAL=0x8ad (2221), but
    // LAST_USED_BY_DRR=0x8ae (2222). The status field is already a count.
    e.io.values[(base + 0x1b9b) as usize] = 0x08ae_0000;
    if e.position_drr().map(|(_, total)| total) != Ok(2222) {
        return TestResult::Fail("completed DRR line count was incremented");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    dcn30_flip_samples_last_drr_total_with_position
);

fn dcn30_flip_odm_arms_both_slices_under_one_otg_lock() -> TestResult {
    let mut e = engine(0);
    e.odm = Some(5);
    let address = 0x0081_821a_4000;
    if e.program_flip(address).is_err() {
        return TestResult::Fail("ODM flip refused");
    }
    let writes = &e.io.writes;
    let at = |reg: u64, value: Option<u32>| {
        writes
            .iter()
            .position(|&(r, v)| r == reg && value.is_none_or(|x| x == v))
    };
    let lock = at(OTG_MASTER_UPDATE_LOCK, Some(1));
    let unlock = at(OTG_MASTER_UPDATE_LOCK, Some(0));
    let left = at(PRIMARY_SURFACE_ADDRESS, None);
    let right = at(5 * HUBP_STRIDE + PRIMARY_SURFACE_ADDRESS, None);
    match (lock, left, right, unlock) {
        (Some(l), Some(a), Some(b), Some(u)) if l < a && a < b && b < u => {}
        _ => return TestResult::Fail("ODM slices not armed inside the OTG lock"),
    }
    let v = &e.io.values;
    for pipe in [0, 5] {
        let base = pipe * HUBP_STRIDE;
        if v[(base + PRIMARY_SURFACE_ADDRESS_HIGH) as usize] != 0x81
            || v[(base + PRIMARY_SURFACE_ADDRESS) as usize] != 0x821a_4000
        {
            return TestResult::Fail("ODM slice address");
        }
    }
    // Pending until every slice has latched the new surface.
    for pipe in [0, 5] {
        let base = pipe * HUBP_STRIDE;
        e.io.values[(base + FLIP_CONTROL) as usize] &= !FLIP_PENDING;
    }
    e.io.values[EARLIEST_INUSE as usize] = 0x821a_4000;
    e.io.values[EARLIEST_INUSE_HIGH as usize] = 0x81;
    if e.pending() != Ok(true) {
        return TestResult::Fail("right slice still on the old surface was not pending");
    }
    e.io.values[(5 * HUBP_STRIDE + EARLIEST_INUSE) as usize] = 0x821a_4000;
    e.io.values[(5 * HUBP_STRIDE + EARLIEST_INUSE_HIGH) as usize] = 0x81;
    if e.pending() != Ok(false) {
        return TestResult::Fail("both slices latched but flip still pending");
    }
    // One pipe: the existing sequence, no OTG lock.
    let mut single = engine(0);
    if single.program_flip(address).is_err()
        || single
            .io
            .writes
            .iter()
            .any(|&(r, _)| r == OTG_MASTER_UPDATE_LOCK)
    {
        return TestResult::Fail("single-pipe flip took the OTG lock");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    dcn30_flip_odm_arms_both_slices_under_one_otg_lock
);

/// The overlay HUBP arms its own address at VUPDATE, and the flip stays
/// pending until the overlay has latched too — then the release forgets it.
fn dcn30_flip_overlay_arms_its_own_address_and_holds_the_flip() -> TestResult {
    let mut e = engine(0);
    // The latch never fires on its own: the test drives it by hand.
    e.io.latch_after = None;
    e.overlay = Some(5);
    let primary = 0x0081_821a_4000;
    let overlay = 0x0082_1234_5000;
    if e.program_flip(primary).is_err() || e.program_overlay_locked(overlay).is_err() {
        return TestResult::Fail("overlay flip refused");
    }
    let v = &e.io.values;
    let base = 5 * HUBP_STRIDE;
    if v[(base + PRIMARY_SURFACE_ADDRESS_HIGH) as usize] != 0x82
        || v[(base + PRIMARY_SURFACE_ADDRESS) as usize] != 0x1234_5000
    {
        return TestResult::Fail("overlay address wrong");
    }
    if e.pending() != Ok(true) {
        return TestResult::Fail("armed flip not pending");
    }
    // The primary latches; the overlay still holds the flip.
    e.io.values[FLIP_CONTROL as usize] &= !FLIP_PENDING;
    e.io.values[EARLIEST_INUSE as usize] = 0x821a_4000;
    e.io.values[EARLIEST_INUSE_HIGH as usize] = 0x81;
    if e.pending() != Ok(true) {
        return TestResult::Fail("unlatched overlay did not hold the flip");
    }
    // The overlay latches; nothing is pending.
    e.io.values[(base + FLIP_CONTROL) as usize] &= !FLIP_PENDING;
    e.io.values[(base + EARLIEST_INUSE) as usize] = 0x1234_5000;
    e.io.values[(base + EARLIEST_INUSE_HIGH) as usize] = 0x82;
    if e.pending() != Ok(false) {
        return TestResult::Fail("latched overlay still pending");
    }
    // Released: a stale overlay HUBP no longer holds the flip.
    e.clear_overlay();
    e.io.values[(base + FLIP_CONTROL) as usize] |= FLIP_PENDING;
    e.io.values[(base + EARLIEST_INUSE) as usize] = 0;
    if e.pending() != Ok(false) {
        return TestResult::Fail("released overlay still holds the flip");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    dcn30_flip_overlay_arms_its_own_address_and_holds_the_flip
);

/// The overlay flip without an overlay, and with a bad address, is refused;
/// with one, it takes the OTG lock around the address like the ODM flip.
fn dcn30_flip_overlay_needs_an_overlay_and_takes_the_lock() -> TestResult {
    let mut bare = engine(0);
    bare.io.latch_after = None;
    let address = 0x0082_1234_5000;
    if bare.program_overlay(address).is_ok() || bare.program_overlay_locked(address).is_ok() {
        return TestResult::Fail("overlay flip without an overlay accepted");
    }
    let mut e = engine(0);
    e.io.latch_after = None;
    e.overlay = Some(5);
    if e.program_overlay_locked(0).is_ok()
        || e.program_overlay_locked(0x1001).is_ok()
        || e.program_overlay_locked(1 << 48).is_ok()
    {
        return TestResult::Fail("bad overlay address accepted");
    }
    if e.program_overlay(address).is_err() {
        return TestResult::Fail("overlay flip refused");
    }
    let writes = &e.io.writes;
    let at = |reg: u64, value: Option<u32>| {
        writes
            .iter()
            .position(|&(r, v)| r == reg && value.is_none_or(|x| x == v))
    };
    let lock = at(OTG_MASTER_UPDATE_LOCK, Some(1));
    let armed = at(5 * HUBP_STRIDE + PRIMARY_SURFACE_ADDRESS, None);
    let unlock = at(OTG_MASTER_UPDATE_LOCK, Some(0));
    match (lock, armed, unlock) {
        (Some(l), Some(a), Some(u)) if l < a && a < u => {}
        _ => return TestResult::Fail("overlay address not armed inside the OTG lock"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    dcn30_flip_overlay_needs_an_overlay_and_takes_the_lock
);
