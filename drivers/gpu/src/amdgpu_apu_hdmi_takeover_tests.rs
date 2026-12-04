// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::{collections::BTreeMap, vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

const PROFILES: [Profile; 5] = [
    Profile::Dcn21,
    Profile::Dcn312,
    Profile::Dcn314,
    Profile::Dcn315,
    Profile::Dcn35,
];
#[derive(Clone)]
struct Model {
    regs: BTreeMap<(u8, u64), u32>,
    reads: Vec<(u8, u64)>,
}
impl Model {
    fn read(&mut self, bank: u8, reg: u64) -> Result<u32, Error> {
        self.reads.push((bank, reg));
        self.regs.get(&(bank, reg)).copied().ok_or(Error::Invalid)
    }
    fn capture(&mut self, profile: Profile) -> Result<Option<Route>, Error> {
        capture_route(profile, 3, |bank, reg| self.read(bank, reg))
    }
    fn set(&mut self, bank: u8, reg: u64, value: u32) {
        self.regs.insert((bank, reg), value);
    }
}
// Literal register addresses from the family headers, independent of the
// production mapping. Every block deliberately uses a different instance:
// backend3 -> frontend4 -> OTG1 -> OPP2 -> MPCC0 -> HUBP3.
fn fixture(profile: Profile) -> Model {
    let (fe, be, stride, otg, bank, mpcc, mpcc_stride, mux, shift) = match profile {
        Profile::Dcn21 => (0x2068, 0x20af, 0x100, 0x1b41, 2, 0x1271, 0x1b, 0x1385, 8),
        Profile::Dcn312 | Profile::Dcn315 => (0x208b, 0x20b0, 0x100, 0x1b41, 3, 0, 0x20, 0x580, 16),
        Profile::Dcn314 => (0x208b, 0x20b1, 0x100, 0x1b41, 3, 0, 0x20, 0x580, 16),
        Profile::Dcn35 => (0x2093, 0x20bc, 0x124, 0x1b43, 3, 0, 0x15, 0x3d8, 16),
        _ => unreachable!(),
    };
    let mut m = Model {
        regs: BTreeMap::new(),
        reads: Vec::new(),
    };
    for i in 0..5 {
        m.set(2, be + 1 + stride * i, u32::from(i == 3));
        m.set(
            2,
            be + stride * i,
            if i == 3 { 3 << 16 | 1 << 12 } else { 0 },
        );
        m.set(2, fe + stride * i, if i == 4 { 1 } else { 0 });
    }
    if profile == Profile::Dcn35 {
        // Legacy DIG_MODE is intentionally DP: DCN35 must use BE_CLK_CNTL.
        m.set(2, be + stride * 3, 1 << 12);
        m.set(2, be - 1 + stride * 3, 0x13);
    }
    for i in 0..4 {
        m.set(2, otg + 0x80 * i, u32::from(i == 1));
        m.set(
            bank,
            mpcc + 2 + mpcc_stride * i,
            if i == 0 { 2 } else { 0xf },
        );
    }
    m.set(2, 0x1adb, 2 << shift);
    m.set(bank, mux + 8, 0);
    m.set(bank, mpcc, 3);
    m.set(bank, mpcc + 1, 0xf);
    m.set(2, 0x5f4 + 3 * 0xdc, 1);
    m.set(2, 0x5f3 + 3 * 0xdc, 1 << 4);
    m
}
fn apu_hdmi_takeover_routes_are_read_only_and_generation_exact() -> TestResult {
    for profile in PROFILES {
        let mut m = fixture(profile);
        let before = m.regs.clone();
        if m.capture(profile)
            != Ok(Some(Route {
                frontend: 4,
                pipe: 1,
                opp: Some(2),
                plane: Some(PlaneRoute {
                    mpcc: 0,
                    hubp: 3,
                    clocked: true,
                }),
            }))
            || m.regs != before
        {
            return TestResult::Fail("inherited nonidentity route/layout changed or rejected");
        }
        for key in m.reads.clone() {
            let mut gone = fixture(profile);
            gone.regs.insert(key, u32::MAX);
            if gone.capture(profile) != Err(Error::Block(BlockError::DeviceGone)) {
                return TestResult::Fail("all-ones inherited register admitted");
            }
        }
        let (_, en) = hdmi::backend_registers(profile, 3);
        let mut idle = Model {
            regs: BTreeMap::from([((2, en), 0)]),
            reads: Vec::new(),
        };
        if idle.capture(profile) != Ok(None) || idle.reads != [(2, en)] {
            return TestResult::Fail("idle backend accessed gated downstream registers");
        }
        let mut stopped = fixture(profile);
        let layout = Layout::new(profile).unwrap();
        stopped.set(2, layout.otg_control + 0x80, 0);
        // Any plane access now fails instead of reading an inaccessible domain.
        stopped.regs.remove(&(2, 0x1adb));
        if stopped.capture(profile)
            != Ok(Some(Route {
                frontend: 4,
                pipe: 1,
                opp: None,
                plane: None,
            }))
        {
            return TestResult::Fail("stopped OTG required plane/ODM access");
        }
        let mut gated = fixture(profile);
        gated.set(2, HUBP_CLOCK + 3 * 0xdc, 0);
        gated.regs.remove(&(2, HUBP_CONTROL + 3 * 0xdc));
        if !matches!(
            gated.capture(profile),
            Ok(Some(Route {
                plane: Some(PlaneRoute { clocked: false, .. }),
                ..
            }))
        ) {
            return TestResult::Fail("gated HUBP required inaccessible request-status register");
        }
        let mut pattern = fixture(profile);
        let (bank, _, _, mux) = mpc_layout(profile);
        pattern.set(bank, mux + 8, 0xf);
        pattern.regs.remove(&(2, HUBP_CLOCK + 3 * 0xdc));
        if !matches!(
            pattern.capture(profile),
            Ok(Some(Route {
                opp: Some(2),
                plane: None,
                ..
            }))
        ) {
            return TestResult::Fail("pattern-only output required a plane");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/apu-hdmi-takeover",
    apu_hdmi_takeover_routes_are_read_only_and_generation_exact
);

fn apu_hdmi_takeover_refuses_shared_or_ambiguous_routes() -> TestResult {
    for profile in PROFILES {
        let (be, _) = hdmi::backend_registers(profile, 3);
        for sources in [0, 3, 1 << 5, 1 << 6] {
            let mut m = fixture(profile);
            m.set(2, be, 3 << 16 | sources << 8);
            if m.capture(profile) != Err(Error::Busy) {
                return TestResult::Fail("empty/multiple/out-of-range frontend route admitted");
            }
        }
        let mut dp = fixture(profile);
        if profile == Profile::Dcn35 {
            dp.set(2, be - 1, 0x10);
        } else {
            dp.set(2, be, 1 << 12);
        }
        if dp.capture(profile) != Err(Error::Busy) {
            return TestResult::Fail("native takeover accepted a DP stream");
        }
        let mut invalid = fixture(profile);
        invalid.set(2, hdmi::register(profile, DIG_FE_CNTL, 4), 7);
        if invalid.capture(profile) != Err(Error::Busy) {
            return TestResult::Fail("unknown OTG admitted");
        }
        for fe in [4, 2] {
            let mut shared = fixture(profile);
            let (other, en) = hdmi::backend_registers(profile, 0);
            shared.set(2, en, 1);
            shared.set(2, other, 1 << (8 + fe));
            shared.set(2, hdmi::register(profile, DIG_FE_CNTL, fe), 1);
            if shared.capture(profile) != Err(Error::Busy) {
                return TestResult::Fail("shared frontend or cloned OTG admitted");
            }
        }
        let shift = if profile == Profile::Dcn21 { 8 } else { 16 };
        for odm in [1 | 2 << shift, 0xf << shift] {
            let mut m = fixture(profile);
            m.set(2, 0x1adb, odm);
            if m.capture(profile) != Err(Error::Busy) {
                return TestResult::Fail("combined ODM/unknown OPP admitted");
            }
        }
        let mut shared = fixture(profile);
        shared.set(2, Layout::new(profile).unwrap().otg_control, 1);
        shared.set(2, ODM_SOURCE, 2 << shift);
        if shared.capture(profile) != Err(Error::Busy) {
            return TestResult::Fail("OPP shared by another running OTG admitted");
        }
        let (bank, first, stride, _) = mpc_layout(profile);
        let mut overlay = fixture(profile);
        overlay.set(bank, first + 1, 2);
        if overlay.capture(profile) != Err(Error::Busy) {
            return TestResult::Fail("overlay tree admitted by single-plane takeover");
        }
        let mut shared = fixture(profile);
        shared.set(bank, first + stride + 2, 1);
        shared.set(bank, first + stride, 3);
        if shared.capture(profile) != Err(Error::Busy) {
            return TestResult::Fail("shared HUBP admitted");
        }
        let mut wrong_vtg = fixture(profile);
        wrong_vtg.set(2, HUBP_CONTROL + 3 * 0xdc, 2 << 4);
        if wrong_vtg.capture(profile) != Err(Error::Busy) {
            return TestResult::Fail("plane timing disagreed with OTG");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/apu-hdmi-takeover",
    apu_hdmi_takeover_refuses_shared_or_ambiguous_routes
);

#[derive(Default)]
struct RetireModel {
    fail: Option<Step>,
    second: Option<Step>,
    trace: Vec<Step>,
}
impl Retirement for RetireModel {
    async fn step(&mut self, step: Step) -> Result<(), Error> {
        self.trace.push(step);
        if self.fail == Some(step) {
            Err(Error::Block(BlockError::Timeout))
        } else if self.second == Some(step) {
            Err(Error::Block(BlockError::DeviceGone))
        } else {
            Ok(())
        }
    }
}
fn apu_hdmi_takeover_shutdown_keeps_first_error_and_finishes_safe_steps() -> TestResult {
    let steps = vec![
        Step::Mute,
        Step::Packets,
        Step::Transmitter,
        Step::Fifo,
        Step::Disconnect,
        Step::BackendIdle,
        Step::BlankOpp,
        Step::DrainHubp,
        Step::ReleasePlane,
        Step::StopOtg,
    ];
    let mut model = RetireModel::default();
    if narf_scheduler::block_on_spin(retire_with(&mut model, true)).is_err() || model.trace != steps
    {
        return TestResult::Fail("inherited retirement order");
    }
    for step in &steps {
        let mut model = RetireModel {
            fail: Some(*step),
            ..RetireModel::default()
        };
        let mut expected = steps.clone();
        if *step == Step::DrainHubp {
            expected.retain(|s| *s != Step::ReleasePlane);
        }
        if narf_scheduler::block_on_spin(retire_with(&mut model, true))
            != Err(Error::Block(BlockError::Timeout))
            || model.trace != expected
        {
            return TestResult::Fail("retirement error swallowed or safe shutdown skipped");
        }
    }
    let mut twice = RetireModel {
        fail: Some(Step::Transmitter),
        second: Some(Step::StopOtg),
        ..RetireModel::default()
    };
    if narf_scheduler::block_on_spin(retire_with(&mut twice, true))
        != Err(Error::Block(BlockError::Timeout))
        || twice.trace != steps
    {
        return TestResult::Fail("later retirement failure replaced the first error");
    }
    let mut stopped = RetireModel::default();
    if narf_scheduler::block_on_spin(retire_with(&mut stopped, false)).is_err()
        || stopped.trace != steps[..6]
    {
        return TestResult::Fail("stopped OTG attempted gated plane wait");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/apu-hdmi-takeover",
    apu_hdmi_takeover_shutdown_keeps_first_error_and_finishes_safe_steps
);
