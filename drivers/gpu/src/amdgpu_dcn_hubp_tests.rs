// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use crate::amdgpu_dml::{
    ClockState, Config, Memory, MemoryKind, Plane, Timing, DEFAULT_DENTIST_VCO_KHZ,
};
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

struct Fake {
    values: Vec<u32>,
    writes: Vec<(u64, u32)>,
    gone: bool,
    /// Outstanding requests never retire, to exercise the blank timeout.
    stuck: bool,
}
impl Fake {
    fn new() -> Self {
        Self {
            values: vec![0; LAST_REG as usize + 1],
            writes: Vec::new(),
            gone: false,
            stuck: false,
        }
    }
}
impl Io for Fake {
    fn wait_poll_limit(&self) -> Option<u32> {
        Some(16)
    }
    fn read(&mut self, reg: u64) -> u32 {
        if self.gone {
            return u32::MAX;
        }
        let value = self.values[reg as usize];
        // The pipe reports its requests retired unless held busy.
        if reg % STRIDE == DCHUBP_CNTL % STRIDE && !self.stuck {
            return value | 1 << 1;
        }
        value
    }
    fn write(&mut self, reg: u64, value: u32) {
        self.writes.push((reg, value));
        self.values[reg as usize] = value;
    }
}
fn engine(instance: u8) -> Engine<Fake> {
    Engine {
        io: Fake::new(),
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        instance,
        blanked: true,
        profile: Profile::Dcn314,
        blank_stalls: 0,
    }
}
fn timing() -> Timing {
    Timing {
        pixel_clock_khz: 148_500,
        h_active: 1920,
        h_total: 2200,
        h_front_porch: 88,
        h_sync_width: 44,
        v_active: 1080,
        v_total: 1125,
        v_front_porch: 4,
        v_sync_width: 5,
        h_sync_positive: true,
        v_sync_positive: true,
    }
}
fn config() -> Config {
    Config {
        dcn: crate::amdgpu_dml::Dcn::Dcn314,
        timing: timing(),
        plane: Plane {
            format: Format::Rgb32,
            surface_width: 1920,
            surface_height: 1080,
            viewport_width: 1920,
            viewport_height: 1080,
            pitch: 1920,
            h_taps: 1,
            v_taps: 1,
        },
        dentist_vco_khz: DEFAULT_DENTIST_VCO_KHZ,
        cursors: 0,
    }
}
fn registers() -> Registers {
    let config = config();
    let geometry = config.geometry().unwrap();
    let clocks = ClockState {
        dcfclk_khz: 600_000,
        fclk_khz: 1_200_000,
        socclk_khz: 600_000,
        dispclk_khz: 151_579,
        dppclk_khz: 150_000,
        deep_sleep_dcfclk_khz: 10_674,
    };
    let memory = Memory {
        kind: MemoryKind::Ddr5,
        channels: 4,
        channel_width_bytes: 4,
        speed_mts: 5600,
    };
    let wm = config.watermarks(&memory, &clocks).unwrap();
    let prefetch = config.prefetch(&geometry, &clocks, &wm).unwrap();
    Registers::new(&config, &geometry, &clocks, &wm, &prefetch, 100_000).unwrap()
}
fn surface() -> Surface {
    Surface {
        address: 0x2_0010_0000,
        format: Format::Rgb32,
        pitch: 1920,
        viewport_width: 1920,
        viewport_height: 1080,
    }
}
fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}
fn hubp_navi22_preserves_pack_control_and_uses_sixth_pipe() -> TestResult {
    let mut hubp = engine(0);
    hubp.profile = Profile::Navi22;
    hubp.instance = 5;
    hubp.io.values.resize(0x0ab9, 0);
    hubp.io.values[0x0ab8] = 0x1fff;
    hubp.program_pacing(&registers()).unwrap();
    hubp.program_surface(&surface()).unwrap();
    if hubp.io.values[0x0ab8] & 0x1fff != 0x1000 || hubp.io.values[0x0a53] != surface().pitch - 1 {
        return TestResult::Fail("DCN30 DET field clobbered PACK or pipe5 pitch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-hubp",
    hubp_navi22_preserves_pack_control_and_uses_sixth_pipe
);

fn hubp_surface_programming_uses_the_owned_instance() -> TestResult {
    let mut hubp = engine(2);
    let regs = registers();
    if hubp.program_pacing(&regs).is_err() || hubp.program_surface(&surface()).is_err() {
        return TestResult::Fail("programming rejected");
    }
    let at = |reg: u64| reg + 2 * STRIDE;
    let v = &hubp.io.values;
    // ARGB8888 is format code 8, not its bit depth, and linear is swizzle zero.
    if v[at(DCSURF_SURFACE_CONFIG) as usize] & 0x7f != 8 {
        return TestResult::Fail("pixel format");
    }
    if v[at(DCSURF_TILING_CONFIG) as usize] & 0x1f != SW_MODE_LINEAR {
        return TestResult::Fail("tiling");
    }
    // The pitch register holds one less than the pitch.
    if v[at(DCSURF_SURFACE_PITCH) as usize] != 1919 {
        return TestResult::Fail("pitch");
    }
    if v[at(DCSURF_PRI_VIEWPORT_DIMENSION) as usize] != 1920 | 1080 << 16
        || v[at(DCSURF_PRI_VIEWPORT_START) as usize] != 0
    {
        return TestResult::Fail("viewport");
    }
    if v[at(DCSURF_PRIMARY_SURFACE_ADDRESS) as usize] != 0x0010_0000
        || v[at(DCSURF_PRIMARY_SURFACE_ADDRESS_HIGH) as usize] != 2
    {
        return TestResult::Fail("surface address");
    }
    // The low half must be written last, since that is what arms the address.
    let high_at = hubp
        .io
        .writes
        .iter()
        .rposition(|(r, _)| *r == at(DCSURF_PRIMARY_SURFACE_ADDRESS_HIGH));
    let low_at = hubp
        .io
        .writes
        .iter()
        .rposition(|(r, _)| *r == at(DCSURF_PRIMARY_SURFACE_ADDRESS));
    if high_at >= low_at {
        return TestResult::Fail("address armed before its high half");
    }
    // Neither trusted memory nor DCC.
    if v[at(DCSURF_SURFACE_CONTROL) as usize] & 3 != 0 {
        return TestResult::Fail("surface control");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-hubp",
    hubp_surface_programming_uses_the_owned_instance
);

fn hubp_first_surface_replaces_inherited_fetch_state() -> TestResult {
    for profile in [Profile::Navi22, Profile::Dcn314] {
        let mut hubp = engine(2);
        hubp.profile = profile;
        let at = |reg: u64| (reg + 2 * STRIDE) as usize;
        // A previously rotated, mirrored, separately-alpha, compressed plane.
        // Keep unrelated fields set to catch writes that clobber the register.
        hubp.io.values[at(DCSURF_SURFACE_CONFIG)] = 0x8000_0f00;
        hubp.io.values[at(DCSURF_TILING_CONFIG)] = 0x8000_0b9f;
        hubp.io.values[at(DCSURF_SURFACE_CONTROL)] = 0x8001_0003;
        // VMID 7, stereo flip and a held surface update lock must not survive
        // adoption of a single VMID-0 RGB surface. These are the Linux DCN30
        // / DCN314 VMID_SETTINGS_0 and DCSURF_FLIP_CONTROL registers.
        hubp.io.values[at(0x0609)] = 0x8000_0007;
        hubp.io.values[at(0x061b)] = 0x8001_3003;
        if hubp.program_surface(&surface()).is_err() {
            return TestResult::Fail("inherited surface programming rejected");
        }
        if hubp.io.values[at(DCSURF_SURFACE_CONFIG)] != 0x8000_0008 {
            return TestResult::Fail("inherited rotation/mirror/alpha plane survived");
        }
        if hubp.io.values[at(DCSURF_TILING_CONFIG)] != 0x8000_0180 {
            return TestResult::Fail("inherited metadata/pipe alignment survived");
        }
        if hubp.io.values[at(DCSURF_SURFACE_CONTROL)] != 0x8000_0000 {
            return TestResult::Fail("inherited DCC or trusted metadata survived");
        }
        if hubp.io.values[at(0x0609)] != 0x8000_0000 || hubp.io.values[at(0x061b)] != 0x8000_0000 {
            return TestResult::Fail("first surface kept a client VMID/stereo flip");
        }
        let low = DCSURF_PRIMARY_SURFACE_ADDRESS + 2 * STRIDE;
        if hubp.io.writes.last().map(|w| w.0) != Some(low) {
            return TestResult::Fail("fetch configuration changed after address latch");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-hubp",
    hubp_first_surface_replaces_inherited_fetch_state
);

fn hubp_initialization_uses_device_geometry_and_checks_before_writes() -> TestResult {
    let mut hubp = engine(1);
    hubp.profile = Profile::Dcn320;
    if hubp.initialize(0x343) != Err(Error::Unsupported) || !hubp.io.writes.is_empty() {
        return TestResult::Fail("APU initialization admitted an unsupported discrete pipe");
    }
    for profile in [Profile::Dcn312, Profile::Dcn314, Profile::Dcn315] {
        let mut apu = engine(1);
        apu.profile = profile;
        if apu.initialize(0x343).is_err()
            || apu.io.values[(DCSURF_ADDR_CONFIG + STRIDE) as usize] != 0x0003_1003
        {
            return TestResult::Fail("APU initialization lost captured fabric geometry");
        }
    }
    hubp.profile = Profile::Navi22;
    let at = |r: u64| (r + STRIDE) as usize;
    hubp.io.values[at(DCSURF_ADDR_CONFIG)] = 0x8007_30c7;
    hubp.io.values[at(DCHUBP_CNTL)] = 0x1100;
    if hubp.initialize(0x343).is_err()
        || hubp.io.values[at(DCSURF_ADDR_CONFIG)] != 0x8003_1003
        || hubp.io.values[at(HUBPREQ_DEBUG)] != 1 << 26
        || hubp.io.values[at(DCHUBP_CNTL)] & 0x1100 != 0x100
    {
        return TestResult::Fail("HUBP init lost fabric geometry, ECO or TTU state");
    }
    let count = hubp.io.writes.len();
    if hubp.initialize(u32::MAX) != Err(Error::DeviceGone)
        || hubp.initialize(1 << 3) != Err(Error::Unsupported)
        || hubp.initialize(4 << 3) != Err(Error::Unsupported)
        || hubp.io.writes.len() != count
    {
        return TestResult::Fail("unsupported HUBP geometry changed registers");
    }
    hubp.blanked = false;
    if hubp.initialize(0x343) != Err(Error::Busy) || hubp.io.writes.len() != count {
        return TestResult::Fail("HUBP init changed a fetching pipe");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-hubp",
    hubp_initialization_uses_device_geometry_and_checks_before_writes
);

fn hubp_rejects_surfaces_the_pipe_cannot_fetch() -> TestResult {
    let mut hubp = engine(0);
    for bad in [
        // Not on a 256-byte request boundary.
        Surface {
            address: 0x2_0010_0010,
            ..surface()
        },
        // Beyond the pipe's 48-bit addressing.
        Surface {
            address: 1 << 48,
            ..surface()
        },
        // A null address would fetch from the start of VRAM.
        Surface {
            address: 0,
            ..surface()
        },
        // A surface narrower than its viewport would fetch past each line.
        Surface {
            pitch: 1000,
            ..surface()
        },
        Surface {
            pitch: 0,
            ..surface()
        },
        // The pitch's 14-bit field must not spill into META_PITCH.
        Surface {
            pitch: 0x4001,
            ..surface()
        },
        Surface {
            pitch: 0x4000,
            viewport_width: 0x4000,
            ..surface()
        },
        Surface {
            viewport_height: 0x4000,
            ..surface()
        },
        Surface {
            viewport_height: 0,
            ..surface()
        },
    ] {
        let writes = hubp.io.writes.len();
        if hubp.program_surface(&bad) != Err(Error::Invalid) {
            return TestResult::Fail("unfetchable surface accepted");
        }
        if hubp.io.writes.len() != writes {
            return TestResult::Fail("invalid surface changed hardware");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-hubp",
    hubp_rejects_surfaces_the_pipe_cannot_fetch
);

fn hubp_pacing_registers_carry_the_derived_deadlines() -> TestResult {
    let mut hubp = engine(0);
    let regs = registers();
    // Seed the two HUBPRET_CONTROL bits this path must not disturb:
    // PACK_3TO2_ELEMENT_DISABLE 0x00008000, which no DCN hubp code in Linux
    // writes, and CROSSBAR_SRC_ALPHA 0x00030000 / CROSSBAR_SRC_Y_G 0x000C0000,
    // which `hubp2_program_pixel_format` leaves alone (it is a REG_UPDATE_2
    // over CB_B and CR_R only).
    hubp.io.values[HUBPRET_CONTROL as usize] = 0x0000_8000 | 0x0004_0000;
    if hubp.program_pacing(&regs).is_err() {
        return TestResult::Fail("pacing rejected");
    }
    let pret = hubp.io.values[HUBPRET_CONTROL as usize];
    if pret & 0x0000_8000 == 0 {
        return TestResult::Fail("PACK_3TO2_ELEMENT_DISABLE is not ours to clear");
    }
    if pret & 0x0003_0000 != 0x0000_0000 || pret & 0x000C_0000 != 0x0004_0000 {
        return TestResult::Fail("the alpha and Y/G crossbar fields must survive");
    }
    // regHUBPRET0_HUBPRET_CONTROL__DET_BUF_PLANE1_BASE_ADDRESS_MASK is
    // 0x00001FF0 — nine bits at 4, not twelve. There is no second detile plane
    // on this path, so the field lands zero.
    if pret & 0x0000_1FF0 != 0 {
        return TestResult::Fail("no second detile plane means a zero base address");
    }
    // CROSSBAR_SRC_CR_R 0x00C00000 = 3 and CROSSBAR_SRC_CB_B 0x00300000 = 2 —
    // `red_bar`/`blue_bar` for a non-byte-swapped A*GB surface.
    if (pret & 0x00C0_0000) >> 22 != 3 || (pret & 0x0030_0000) >> 20 != 2 {
        return TestResult::Fail("the RGB crossbar is not straight through");
    }
    let v = &hubp.io.values;
    // Request sizes. The shifts are the ones `dcn_3_1_4_sh_mask.h` gives, not
    // the ones this module carries: SWATH_HEIGHT 0x00000007,
    // PTE_ROW_HEIGHT_LINEAR 0x00000070, CHUNK_SIZE 0x00000700, MIN_CHUNK_SIZE
    // 0x00001800, META_CHUNK_SIZE 0x00030000, MIN_META_CHUNK_SIZE 0x000C0000,
    // DPTE_GROUP_SIZE 0x00700000, VM_GROUP_SIZE 0x07000000. Note the three
    // unused bits between MIN_CHUNK_SIZE and META_CHUNK_SIZE — the run is not
    // evenly spaced, which is what the old expectation assumed.
    let req = v[DCHUBP_REQ_SIZE_CONFIG as usize];
    let field = |mask: u32| (req & mask) >> mask.trailing_zeros();
    for (mask, want, name) in [
        (0x0000_0007u32, regs.rq.swath_height, "SWATH_HEIGHT"),
        (
            0x0000_0070,
            regs.rq.pte_row_height_linear,
            "PTE_ROW_HEIGHT_LINEAR",
        ),
        (0x0000_0700, regs.rq.chunk_size, "CHUNK_SIZE"),
        (0x0000_1800, regs.rq.min_chunk_size, "MIN_CHUNK_SIZE"),
        (0x0003_0000, regs.rq.meta_chunk_size, "META_CHUNK_SIZE"),
        (
            0x000C_0000,
            regs.rq.min_meta_chunk_size,
            "MIN_META_CHUNK_SIZE",
        ),
        (0x0070_0000, regs.rq.dpte_group_size, "DPTE_GROUP_SIZE"),
        (0x0700_0000, regs.rq.mpte_group_size, "VM_GROUP_SIZE"),
    ] {
        if field(mask) != want {
            let _ = name;
            return TestResult::Fail("request size config field in the wrong place");
        }
    }
    // Nothing may land outside the eight fields: bits 15:13, 19, 23 and 31:27
    // are reserved, and the old shifts put META_CHUNK_SIZE's value in 15:14.
    let defined = 0x0000_0007u32
        | 0x0000_0070
        | 0x0000_0700
        | 0x0000_1800
        | 0x0003_0000
        | 0x000C_0000
        | 0x0070_0000
        | 0x0700_0000;
    if req & !defined != 0 {
        return TestResult::Fail("request size config wrote a reserved bit");
    }
    // The two meta fields are the ones that were misplaced, and both are
    // non-zero here, so a wrong shift is visible rather than latent.
    if regs.rq.meta_chunk_size == 0 || regs.rq.min_meta_chunk_size == 0 {
        return TestResult::Fail("this fixture must exercise the meta fields");
    }
    // Expansion modes are not in the order the fields are named.
    if v[DCN_EXPANSION_MODE as usize]
        != regs.rq.drq_expansion_mode
            | regs.rq.crq_expansion_mode << 2
            | regs.rq.mrq_expansion_mode << 4
            | regs.rq.prq_expansion_mode << 6
    {
        return TestResult::Fail("expansion modes");
    }
    // There is no chroma plane, so its request sizes must be cleared, not left
    // behind for a previous owner's plane to keep fetching against.
    if v[DCHUBP_REQ_SIZE_CONFIG_C as usize] != 0 {
        return TestResult::Fail("chroma request sizes retained");
    }
    // Deadlines, with the prefetch budget in the high byte.
    if v[PREFETCH_SETTINGS as usize] != regs.dlg.vratio_prefetch | regs.dlg.dst_y_prefetch << 24 {
        return TestResult::Fail("prefetch settings");
    }
    if v[VBLANK_PARAMETERS_0 as usize]
        != regs.dlg.dst_y_per_vm_vblank | regs.dlg.dst_y_per_row_vblank << 8
    {
        return TestResult::Fail("vblank parameters");
    }
    if v[BLANK_OFFSET_0 as usize] != regs.dlg.refcyc_h_blank_end | regs.dlg.dlg_vblank_end << 16 {
        return TestResult::Fail("blank offsets");
    }
    if v[DST_AFTER_SCALER as usize]
        != regs.dlg.refcyc_x_after_scaler | regs.dlg.dst_y_after_scaler << 16
    {
        return TestResult::Fail("after-scaler delay");
    }
    if v[REF_FREQ_TO_PIX_FREQ as usize] != regs.dlg.ref_freq_to_pix_freq {
        return TestResult::Fail("reference clock ratio");
    }
    // Throttle thresholds.
    if v[DCN_GLOBAL_TTU_CNTL as usize] != regs.ttu.min_ttu_vblank | regs.ttu.qos_level_flip << 28 {
        return TestResult::Fail("global TTU");
    }
    if v[DCN_SURF0_TTU_CNTL0 as usize]
        != regs.ttu.refcyc_per_req_delivery_l
            | regs.ttu.qos_level_fixed_l << 24
            | regs.ttu.qos_ramp_disable_l << 28
    {
        return TestResult::Fail("surface TTU");
    }
    if v[DCN_SURF0_TTU_CNTL1 as usize] != regs.ttu.refcyc_per_req_delivery_pre_l {
        return TestResult::Fail("prefetch request delivery");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-hubp",
    hubp_pacing_registers_carry_the_derived_deadlines
);

fn hubp_blank_waits_for_outstanding_requests() -> TestResult {
    let mut hubp = engine(1);
    hubp.program_pacing(&registers()).unwrap();
    hubp.program_surface(&surface()).unwrap();
    if run(hubp.set_blank(false)).is_err() || hubp.blanked {
        return TestResult::Fail("unblank rejected");
    }
    if hubp.io.values[(DCHUBP_CNTL + STRIDE) as usize] & 1 != 0 {
        return TestResult::Fail("pipe left blanked");
    }
    if run(hubp.set_blank(true)).is_err() || !hubp.blanked {
        return TestResult::Fail("blank rejected");
    }
    if hubp.io.values[(DCHUBP_CNTL + STRIDE) as usize] & 1 != 1 {
        return TestResult::Fail("pipe not blanked");
    }
    // hubp2_set_blank_regs: REG_WAIT(HUBP_NO_OUTSTANDING_REQ) only logs on
    // timeout and the blank is still written. A pipe whose requests never
    // retire (a GOP pipe at takeover) must not fail the caller's sequence.
    let mut stuck = engine(1);
    stuck.io.values[(DCHUBP_CNTL + STRIDE) as usize] = 1 << 12;
    stuck.io.stuck = true;
    stuck.blanked = false;
    if run(stuck.set_blank(true)).is_err() {
        return TestResult::Fail("stalled outstanding-request wait failed the blank");
    }
    if !stuck.blanked || stuck.blank_stalls != 1 {
        return TestResult::Fail("stalled blank not recorded");
    }
    if stuck.io.values[(DCHUBP_CNTL + STRIDE) as usize] & (1 | 1 << 12) != 1 {
        return TestResult::Fail("blank not written (or TTU left disabled) after the wait expired");
    }
    stuck.io.gone = true;
    if run(stuck.set_blank(true)) != Err(Error::DeviceGone) {
        return TestResult::Fail("removed device blanked");
    }
    // A powered-down pipe reads back zero and needs no wait at all.
    let mut gated = engine(1);
    gated.io.stuck = true;
    gated.io.values[(DCHUBP_CNTL + STRIDE) as usize] = 0;
    if run(gated.set_blank(true)).is_err() || gated.blank_stalls != 0 {
        return TestResult::Fail("power-gated pipe waited");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-hubp",
    hubp_blank_waits_for_outstanding_requests
);

fn hubp_dcn30_viewport_and_pitch_follow_min_set_viewport() -> TestResult {
    let mut hubp = engine(2);
    hubp.profile = Profile::Navi22;
    let at = |reg: u64| (reg + 2 * STRIDE) as usize;
    // An inherited meta pitch must not survive a linear surface's pitch.
    hubp.io.values[at(DCSURF_SURFACE_PITCH)] = 0x1234_0000;
    // The left-clipped 2x upscale's viewport: x 48, 912 x 540.
    if hubp.set_viewport(48, 0, 912, 540).is_err() || hubp.set_pitch(960).is_err() {
        return TestResult::Fail("viewport refused");
    }
    let v = |hubp: &Engine<Fake>, reg: u64| hubp.io.values[at(reg)];
    let start = 48;
    let dimension = 912 | 540 << 16;
    for (reg, want) in [
        (DCSURF_PRI_VIEWPORT_START, start),
        (DCSURF_PRI_VIEWPORT_DIMENSION, dimension),
        (DCSURF_SEC_VIEWPORT_START, start),
        (DCSURF_SEC_VIEWPORT_DIMENSION, dimension),
        (DCSURF_PRI_VIEWPORT_START_C, start),
        (DCSURF_PRI_VIEWPORT_DIMENSION_C, dimension),
        (DCSURF_SEC_VIEWPORT_START_C, start),
        (DCSURF_SEC_VIEWPORT_DIMENSION_C, dimension),
        (DCSURF_SURFACE_PITCH, 959),
    ] {
        if v(&hubp, reg) != want {
            return TestResult::Fail("viewport or pitch register");
        }
    }
    // A y start lands in the upper field.
    if hubp.set_viewport(0, 600, 55, 55).is_err()
        || v(&hubp, DCSURF_PRI_VIEWPORT_START) != 600 << 16
    {
        return TestResult::Fail("viewport y start");
    }
    // Fields are 14 bits; nothing is written for a value that does not fit.
    let count = hubp.io.writes.len();
    if hubp.set_viewport(0x4000, 0, 16, 16) != Err(Error::Invalid)
        || hubp.set_viewport(0, 0, 0, 16) != Err(Error::Invalid)
        || hubp.set_pitch(0) != Err(Error::Invalid)
        || hubp.set_pitch(0x4001) != Err(Error::Invalid)
        || hubp.io.writes.len() != count
    {
        return TestResult::Fail("out-of-range viewport or pitch");
    }
    // DCN3.1.4 keeps its own viewport layout.
    let mut other = engine(0);
    if other.set_viewport(0, 0, 16, 16) != Err(Error::Unsupported) {
        return TestResult::Fail("DCN3.1.4 viewport");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-hubp",
    hubp_dcn30_viewport_and_pitch_follow_min_set_viewport
);

fn hubp_dcn21_relocates_deadlines_and_preserves_reserved_fields() -> TestResult {
    let mut h = engine(1);
    h.profile = Profile::Dcn21;
    let stride = 0xdc;
    h.io.values[0x5e5 + stride] = 1 << 11; // reserved on DCN21
    h.io.values[0x66c + stride] = 0x8000;
    let gb = 2 | (3 << 12) | (1 << 19) | (2 << 26) | (2 << 6);
    if h.initialize(gb).is_err()
        || h.program_surface(&surface()).is_err()
        || h.program_pacing(&registers()).is_err()
    {
        return TestResult::Fail("DCN21 HUBP programming");
    }
    if h.io.values[0x5e6 + stride] != 0x291a
        || h.io.values[0x5e5 + stride] & (1 << 11) == 0
        || h.io.values[0x66c + stride] & 0x8000 == 0
    {
        return TestResult::Fail("DCN21 GC9 geometry or reserved field");
    }
    // Literal DCN21 addresses, not the code's address translation.
    if !h.io.writes.iter().any(|&(r, _)| r == 0x708)
        || !h.io.writes.iter().any(|&(r, _)| r == 0x722)
        || !h.io.writes.iter().any(|&(r, _)| r == 0x73b)
        || h.io.writes.iter().any(|&(r, _)| r == 0x705 || r == 0x720)
    {
        return TestResult::Fail("DCN21 request/deadline register bank");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-hubp",
    hubp_dcn21_relocates_deadlines_and_preserves_reserved_fields
);

fn hubp_strict_blank_requires_retirement_and_stops_fetch_first() -> TestResult {
    let mut h = engine(0);
    h.blanked = false;
    h.io.stuck = true;
    // A zero register must not be treated as retirement evidence.
    if narf_scheduler::block_on_spin(h.blank_strict()) != Err(Error::Timeout)
        || h.blanked
        || h.blank_stalls != 1
        || h.io.writes.first() != Some(&(0x5f3, 1))
    {
        return TestResult::Fail("strict blank released an unretired fetch");
    }
    h.io.stuck = false;
    if narf_scheduler::block_on_spin(h.blank_strict()).is_err() || !h.blanked {
        return TestResult::Fail("strict blank did not accept retired requests");
    }
    h.io.gone = true;
    if narf_scheduler::block_on_spin(h.blank_strict()) != Err(Error::DeviceGone) {
        return TestResult::Fail("strict blank ignored device removal");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-hubp",
    hubp_strict_blank_requires_retirement_and_stops_fetch_first
);

fn hubp_dcn35_relocated_pacing_and_green_crossbar() -> TestResult {
    let mut h = engine(0);
    h.profile = Profile::Dcn35;
    h.io.values[0x66c] = 0x8000;
    if h.initialize(2).is_err() || h.program_pacing(&registers()).is_err() {
        return TestResult::Fail("DCN35 HUBP programming");
    }
    if h.io.values[0x5f9] != 1 << 26
        || h.io.values[0x5f4] & 0x1000000 == 0
        || h.io.values[0x66c] & 0x00fcfff0 != 0x00e48000
    {
        return TestResult::Fail("DCN35 debug/FGCG/green crossbar or DET mask");
    }
    if !h.io.writes.iter().any(|&(reg, _)| reg == 0x628)
        || !h.io.writes.iter().any(|&(reg, _)| reg == 0x643)
        || !h.io.writes.iter().any(|&(reg, _)| reg == 0x65c)
        || h.io
            .writes
            .iter()
            .any(|&(reg, _)| reg == 0x5f7 || reg == 0x65d)
    {
        return TestResult::Fail("DCN35 TTU/DLG relocation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-hubp",
    hubp_dcn35_relocated_pacing_and_green_crossbar
);
