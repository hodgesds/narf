// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Reference vectors for the DCN3.0 port. The expected values come from a
//! double-precision transliteration of the same Linux functions
//! (`display_mode_vba_30.c`, `display_rq_dlg_calc_30.c`, `dcn30_fpu.c`
//! constants) run on the host, at a Navi22-shaped SoC state: 1200 MHz DCFCLK
//! (and fabric), 16000 MT/s on twelve 16-bit channels, 1330 MHz display clock
//! ceilings, a 3650 MHz DENTIST VCO and a 50 MHz DCHUB reference.
use super::*;
use crate::amdgpu_dml::{Format, Plane, Timing};
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

fn soc() -> Soc {
    Soc {
        dcn_revision: 0,
        dcfclk_khz: 1_200_000,
        fabric_khz: 1_200_000,
        socclk_khz: 1_000_000,
        dram_speed_mts: 16_000,
        channels: 12,
        channel_width_bytes: 2,
        max_dispclk_khz: 1_330_000,
        max_dppclk_khz: 1_330_000,
        max_phyclk_khz: 810_000,
        dentist_vco_khz: 3_650_000,
        dchub_refclk_khz: 50_000,
    }
}
#[allow(clippy::too_many_arguments)]
fn config(
    pclk: u32,
    hact: u32,
    htotal: u32,
    hfp: u32,
    hsync: u32,
    vact: u32,
    vtotal: u32,
    vfp: u32,
) -> Config {
    Config {
        dcn: crate::amdgpu_dml::Dcn::Dcn314,
        timing: Timing {
            pixel_clock_khz: pclk,
            h_active: hact,
            h_total: htotal,
            h_front_porch: hfp,
            h_sync_width: hsync,
            v_active: vact,
            v_total: vtotal,
            v_front_porch: vfp,
            v_sync_width: 5,
            h_sync_positive: true,
            v_sync_positive: true,
        },
        plane: Plane {
            format: Format::Rgb32,
            surface_width: hact,
            surface_height: vact,
            viewport_width: hact,
            viewport_height: vact,
            pitch: hact,
            h_taps: 1,
            v_taps: 1,
        },
        dentist_vco_khz: 3_650_000,
        cursors: 0,
    }
}
/// Retained DCN3.0 DML regression snapshot with original Linux provenance.
const VECTORS: &str = include_str!("../tests/navi22_dml30/vectors.txt");

/// One vector line's configuration: the SoC and its streams.
fn vector_inputs(fields: &[u32]) -> Option<(Soc, Vec<Stream>)> {
    let s = fields.get(..10)?;
    let soc = Soc {
        dcn_revision: 0,
        dcfclk_khz: s[0],
        fabric_khz: s[0],
        socclk_khz: 1_000_000,
        dram_speed_mts: s[1],
        channels: s[2],
        channel_width_bytes: s[3],
        max_dispclk_khz: s[4],
        max_dppclk_khz: s[5],
        max_phyclk_khz: s[6],
        dentist_vco_khz: s[7],
        dchub_refclk_khz: s[8],
    };
    let mut streams = Vec::new();
    for k in 0..s[9] as usize {
        let f = fields.get(10 + 13 * k..23 + 13 * k)?;
        let mut config = config(f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]);
        config.timing.v_sync_width = f[8];
        config.plane.pitch = (f[1] * 4).next_multiple_of(256) / 4;
        config.dentist_vco_khz = s[7];
        config.cursors = f[9];
        streams.push(Stream {
            config,
            dsc: (f[10] != 0).then_some(Dsc {
                slices: f[10],
                bits_per_pixel_x16: f[11],
            }),
            // TMDS runs the PHY at the pixel clock, DP at its link rate.
            phy_khz: if f[12] != 0 { f[0] } else { s[6] },
            odm: Odm::None,
            scale: None,
        });
    }
    Some((soc, streams))
}

/// The retained fixture's PLAN tokens for `plan`, in their serialized order.
fn observed_joint(plan: &JointPlan) -> Vec<u32> {
    let w = &plan.hubbub.a;
    let mut out = alloc::vec![
        plan.prefetch_mode as u32,
        plan.clocks.dispclk_khz,
        plan.clocks.dppclk_khz,
        plan.clocks.deep_sleep_dcfclk_khz,
        match plan.dram_clock_change {
            DramClockChange::Vactive => 0,
            DramClockChange::Vblank => 1,
            DramClockChange::Unsupported => 2,
        },
        w.urgent,
        w.urgent_latency,
        w.sr_enter,
        w.sr_exit,
        w.dram_clock_change,
        w.frac_urg_bw_nom,
    ];
    for plane in &plan.planes {
        let p = &plane.prefetch;
        for pipe in plane.pipes.iter().flatten() {
            let d = &pipe.registers.dlg;
            let t = &pipe.registers.ttu;
            let c = pipe.cursor;
            out.extend_from_slice(&[
                u32::MAX,
                plane.odm.pipes(),
                p.v_startup,
                p.v_update_offset_pix,
                p.v_update_width_pix,
                p.v_ready_offset_pix,
                plane.dppclk_khz,
                d.ref_freq_to_pix_freq,
                d.refcyc_per_htotal,
                d.refcyc_h_blank_end,
                d.min_dst_y_next_start,
                d.refcyc_x_after_scaler,
                d.dst_y_after_scaler,
                d.dst_y_prefetch,
                d.dst_y_per_vm_vblank,
                d.dst_y_per_row_vblank,
                d.vratio_prefetch,
                d.refcyc_per_pte_group_vblank_l,
                d.dst_y_per_pte_row_nom_l,
                d.refcyc_per_pte_group_nom_l,
                d.refcyc_per_line_delivery_l,
                d.refcyc_per_line_delivery_pre_l,
                t.refcyc_per_req_delivery_l,
                t.refcyc_per_req_delivery_pre_l,
                t.min_ttu_vblank,
                t.qos_level_high_wm,
                d.vready_after_vcount0,
                c.map_or(0, |c| c.refcyc_per_req_delivery),
                c.map_or(0, |c| c.refcyc_per_req_delivery_pre),
            ]);
        }
    }
    out
}

/// Fixed point and Linux's double/float DML may round a truncated product
/// to adjacent integers only where the exact value sits within 2^-24 of an
/// integer, and Linux truncates the clocks the port rounds up; every field
/// is a single truncation of a well-conditioned value, so allow one LSB.
/// The deep-sleep DCFCLK gets two: Linux's `dml_max` returns it through a
/// float and truncates (24.3 MHz becomes 24299 kHz) where the port rounds
/// its sum up (24301 kHz), the safe side. The prefetch mode, DRAM clock
/// change support, pipe count per plane and the separators match exactly.
fn vector_matches(got: &[u32], want: &[u32]) -> bool {
    got.len() == want.len()
        && got.iter().zip(want).enumerate().all(|(i, (g, w))| {
            let exact = i == 0 || i == 4 || *w == u32::MAX || (i > 0 && want[i - 1] == u32::MAX);
            if exact {
                g == w
            } else if i == 3 {
                g.abs_diff(*w) <= 2 && g >= w
            } else {
                g.abs_diff(*w) <= 1
            }
        })
}

fn dml30_matches_linux_dml_vectors() -> TestResult {
    let mut checked = 0;
    for line in VECTORS.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (inputs, kind, rest) = match (line.find('='), line.find('!')) {
            (Some(i), _) => (&line[..i], '=', &line[i + 1..]),
            (None, Some(i)) => (&line[..i], '!', &line[i + 1..]),
            _ => return TestResult::Fail("malformed vector line"),
        };
        let fields: Vec<u32> = inputs
            .split_whitespace()
            .filter_map(|f| f.parse().ok())
            .collect();
        let Some((soc, streams)) = vector_inputs(&fields) else {
            return TestResult::Fail("malformed vector inputs");
        };
        let result = plan_joint(&streams, &soc);
        match (kind, result) {
            ('!', Err(_)) => {}
            ('!', Ok(_)) => {
                return TestResult::Fail("Linux rejects a configuration the port plans")
            }
            ('=', Err(_)) => {
                return TestResult::Fail("Linux plans a configuration the port rejects")
            }
            ('=', Ok(plan)) => {
                let want: Vec<u32> = rest
                    .split_whitespace()
                    .map(|t| {
                        if t == "|" {
                            u32::MAX
                        } else {
                            t.parse().unwrap_or(u32::MAX - 1)
                        }
                    })
                    .collect();
                if !vector_matches(&observed_joint(&plan), &want) {
                    return TestResult::Fail("plan differs from Linux DML30");
                }
            }
            _ => return TestResult::Fail("malformed vector kind"),
        }
        checked += 1;
    }
    if checked < 40 {
        return TestResult::Fail("vector file truncated");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/dml30", dml30_matches_linux_dml_vectors);

fn dml30_uses_dcn30_parameters_not_dcn314() -> TestResult {
    let plan = plan(&config(148_500, 1920, 2200, 88, 44, 1080, 1125, 4), &soc()).unwrap();
    // 184 KiB DET, linear one-line swath, 84 PTE requests (row height 128),
    // MIN_DST_Y_NEXT_START from vblank start, not DCN3.1.4's VBA expression.
    if plan.geometry.det_buffer_bytes != 184 * 1024
        || plan.geometry.swath_height != 1
        || plan.registers.requests.dpte_row_height != 128
        || plan.registers.dlg.min_dst_y_next_start != (1125 - 4) * 4
        || plan.registers.rq.drq_expansion_mode != 2
        || plan.registers.rq.pte_row_height_linear != 4
    {
        return TestResult::Fail("DCN30 geometry");
    }
    // (191 + 32) / DCFCLK plus reordering and one pixel chunk over ReturnBW;
    // urgent latency adjusted by the fabric clock: 4 + (1000/1200 - 1).
    let w = &plan.watermarks;
    let expected_urgent = Fx::int(4)
        .plus(Fx::int(1000).over(Fx::int(1200)))
        .minus(Fx::ONE);
    if w.urgent_latency_us.raw().abs_diff(expected_urgent.raw()) > 4
        || w.pstate_change_us.minus(w.urgent_us) != Fx::int(404)
        || w.z8_stutter_exit_us != Fx::ZERO
    {
        return TestResult::Fail("DCN30 latencies");
    }
    // 8 line-buffer lines plus 24 DET lines (184 KiB / 7680 B) of 14.8 us
    // outlast the 404 us switch plus urgent watermark: Linux reports vactive.
    if plan.dram_clock_change != DramClockChange::Vactive {
        return TestResult::Fail("1080p60 vactive p-state margin");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/dml30", dml30_uses_dcn30_parameters_not_dcn314);

fn dml30_refuses_unsupported_and_unschedulable_modes() -> TestResult {
    let base = config(148_500, 1920, 2200, 88, 44, 1080, 1125, 4);
    // Taps on a bypassed scaler and a second cursor (DCN30's
    // number_of_cursors is 1) are refused.
    let mut taps = base;
    taps.plane.h_taps = 4;
    let mut cursor = base;
    cursor.cursors = 2;
    if plan(&taps, &soc()) != Err(Error::Unsupported)
        || plan(&cursor, &soc()) != Err(Error::Unsupported)
    {
        return TestResult::Fail("out-of-scope plane admitted");
    }
    // A viewport larger than the active area with no scaler cannot be shown.
    let mut wide = base;
    wide.plane.viewport_width = 2560;
    wide.plane.surface_width = 2560;
    wide.plane.pitch = 2560;
    if plan(&wide, &soc()) != Err(Error::Invalid) {
        return TestResult::Fail("unscaled viewport past the active area");
    }
    // A pixel clock above the PHY or display clock ceiling.
    let mut fast = soc();
    fast.max_phyclk_khz = 100_000;
    let mut slow = soc();
    slow.max_dispclk_khz = 100_000;
    if plan(&base, &fast) != Err(Error::Unsupported)
        || plan(&base, &slow) != Err(Error::Unsupported)
    {
        return TestResult::Fail("clock ceilings");
    }
    // A vertical blank too short for any prefetch.
    let mut tight = config(148_500, 1920, 2200, 88, 44, 1080, 1083, 1);
    tight.timing.v_sync_width = 1;
    if plan(&tight, &soc()) != Err(Error::NoTimeForPrefetch) {
        return TestResult::Fail("no prefetch time");
    }
    // Past the 8192-pixel linear swath limit.
    let wide = config(600_000, 8200, 8400, 64, 32, 1080, 1125, 4);
    if plan(&wide, &soc()) != Err(Error::ViewportTooLarge) {
        return TestResult::Fail("DET overflow admitted");
    }
    // Missing board data fails closed.
    let mut zero = soc();
    zero.channels = 0;
    if plan(&base, &zero) != Err(Error::Invalid) {
        return TestResult::Fail("missing channel count");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dml30",
    dml30_refuses_unsupported_and_unschedulable_modes
);

fn dml30_budgets_one_cursor_like_dcn20_populate_dml_pipes() -> TestResult {
    let base = config(148_500, 1920, 2200, 88, 44, 1080, 1125, 4);
    let mut with = base;
    with.cursors = 1;
    let (Ok(plain), Ok(cursor)) = (plan(&base, &soc()), plan(&with, &soc())) else {
        return TestResult::Fail("1080p60 with a cursor");
    };
    if plain.cursor.is_some() {
        return TestResult::Fail("cursor TTU without a cursor");
    }
    let Some(ttu) = cursor.cursor else {
        return TestResult::Fail("no cursor TTU");
    };
    // calculate_ttu_cursor: 256 px / 4 requests at ref_freq_to_pix_freq
    // 50/148.5, in U?.10: floor(64 * 50 / 148.5 * 1024) = 22066 (within
    // the fixed point's last bit).
    if ttu.refcyc_per_req_delivery.abs_diff(22_066) > 1 {
        return TestResult::Fail("cursor request delivery");
    }
    if ttu.qos_level_fixed != 8 || ttu.qos_ramp_disable != 0 || ttu.refcyc_per_req_delivery_pre == 0
    {
        return TestResult::Fail("cursor TTU fields");
    }
    // dppclk_delay_cnvc_cursor (6 DPPCLK) moves the after-scaler point, and
    // the cursor's 1 KiB per line raises the urgent bandwidth fraction.
    if cursor.prefetch.dst_x_after_scaler == plain.prefetch.dst_x_after_scaler
        && cursor.prefetch.dst_y_after_scaler == plain.prefetch.dst_y_after_scaler
    {
        return TestResult::Fail("cursor DPPCLK delay");
    }
    if cursor.urgent_bandwidth_thousandths <= plain.urgent_bandwidth_thousandths {
        return TestResult::Fail("cursor bandwidth");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dml30",
    dml30_budgets_one_cursor_like_dcn20_populate_dml_pipes
);

fn stream(config: Config) -> Stream {
    let mut config = config;
    config.cursors = 1;
    Stream::tmds(config)
}

fn dml30_joint_plan_shares_clocks_latency_and_watermarks() -> TestResult {
    let a = config(148_500, 1920, 2200, 88, 44, 1080, 1125, 4);
    let b = config(533_250, 3840, 4000, 48, 32, 2160, 2222, 3);
    let (Ok(one), Ok(two)) = (
        plan_joint(&[stream(a)], &soc()),
        plan_joint(&[stream(a), stream(b)], &soc()),
    ) else {
        return TestResult::Fail("two-stream configuration refused");
    };
    if two.planes.len() != 2 || two.pipes() != 2 {
        return TestResult::Fail("one plane and pipe per stream");
    }
    // One DISPCLK for both, at least the faster stream's; each plane its own
    // DPPCLK share and the global DPPCLK the larger.
    let fast = &two.planes[1];
    if two.clocks.dispclk_khz < 533_250
        || two.clocks.dppclk_khz != fast.dppclk_khz
        || two.planes[0].dppclk_khz >= fast.dppclk_khz
    {
        return TestResult::Fail("shared clocks");
    }
    // CalculateExtraLatency counts every active DPP's pixel chunk: a second
    // pipe raises the urgent watermark every plane runs under.
    if two.watermarks.extra_latency_us <= one.watermarks.extra_latency_us
        || two.hubbub.a.urgent <= one.hubbub.a.urgent
    {
        return TestResult::Fail("extra latency per active DPP");
    }
    // One MinTTUVBlank for the whole configuration.
    let ttu = |p: &PlanePlan| p.pipes[0].map(|x| x.registers.ttu.min_ttu_vblank);
    if ttu(&two.planes[0]) != ttu(&two.planes[1]) {
        return TestResult::Fail("min TTU differs between planes");
    }
    // Neither display alone is refused, yet six 4K streams on a slow memory
    // state exceed the bandwidth display may use: joint admission refuses
    // what single admission of each would allow.
    let slow = Soc {
        dcfclk_khz: 500_000,
        fabric_khz: 500_000,
        dram_speed_mts: 2_000,
        channels: 6,
        ..soc()
    };
    let six = [stream(b); 6];
    if plan_joint(&six[..1], &slow).is_err() || plan_joint(&six, &slow).is_ok() {
        return TestResult::Fail("joint bandwidth admission");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dml30",
    dml30_joint_plan_shares_clocks_latency_and_watermarks
);

fn dml30_odm_combines_where_one_pipe_cannot_carry_the_stream() -> TestResult {
    // A 600 MHz DISPCLK ceiling: 2160p60 (594 MHz) needs both halves.
    let low = Soc {
        max_dispclk_khz: 600_000,
        max_dppclk_khz: 600_000,
        ..soc()
    };
    let uhd = config(594_000, 3840, 4400, 176, 88, 2160, 2250, 8);
    let Ok(joint) = plan_joint(&[stream(uhd)], &low) else {
        return TestResult::Fail("2160p60 on ODM refused");
    };
    let plane = &joint.planes[0];
    let (Some(left), Some(right)) = (plane.pipes[0], plane.pipes[1]) else {
        return TestResult::Fail("ODM 2:1 without two pipes");
    };
    if plane.odm != Odm::TwoToOne
        || joint.pipes() != 2
        || left.viewport_x != 0
        || right.viewport_x != 1920
        || left.viewport_width != 1920
        || plane.geometry.swath_width != 1920
    {
        return TestResult::Fail("ODM slices");
    }
    // The right slice's blank ends 1920 pixels later; everything else is the
    // same pacing.
    let (l, r) = (left.registers.dlg, right.registers.dlg);
    // (blank end 4400 - 176 - 3840 = 384, plus 1920) x 50 / 594.
    if r.refcyc_h_blank_end.abs_diff((384 + 1920) * 50 / 594) > 1
        || r.refcyc_x_after_scaler != l.refcyc_x_after_scaler
        || r.dst_y_prefetch != l.dst_y_prefetch
    {
        return TestResult::Fail("ODM slice registers");
    }
    // The single-pipe entry point refuses what needs ODM.
    if plan(&uhd, &low) != Err(Error::Unsupported) {
        return TestResult::Fail("single-pipe plan admitted an ODM stream");
    }
    // More than six pipes, or 4:1, are refused.
    let eight_k = Stream {
        dsc: Some(Dsc {
            slices: 4,
            bits_per_pixel_x16: 192,
        }),
        phy_khz: 810_000,
        ..stream(config(2_039_800, 7680, 7760, 48, 32, 4320, 4381, 3))
    };
    let four = [eight_k; 4];
    if plan_joint(&four[..3], &soc()).map(|p| p.pipes()) != Ok(6)
        || plan_joint(&four, &soc()).is_ok()
    {
        return TestResult::Fail("pipe budget");
    }
    let mut fast = uhd;
    fast.timing.pixel_clock_khz = 1_188_000;
    if plan_joint(&[stream(fast)], &low).is_ok() {
        return TestResult::Fail("ODM 4:1 admitted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dml30",
    dml30_odm_combines_where_one_pipe_cannot_carry_the_stream
);

/// The RX 6750 XT board: the top state's DCFCLK, UCLK 1124 MHz on twelve
/// 16-bit channels.
fn navi22() -> Soc {
    Soc {
        dram_speed_mts: 1124 * 16,
        ..soc()
    }
}
/// The DAL table the board's PMFW reports: DCEFCLK fine-grained 418..1200
/// MHz, UCLK 96/456/675/1124 MHz.
fn navi22_states() -> States {
    States::bounding_box(navi22(), &[418, 1200], &[96, 456, 675, 1124]).expect("bounding box")
}
fn clocks_of(states: &States) -> Vec<(u32, u32)> {
    (0..states.len())
        .filter_map(|i| states.state(i))
        .map(|s| (s.dcfclk_khz / 1000, s.dram_speed_mts))
        .collect()
}

/// `dcn30_update_bw_bounding_box`: the DCFCLK STA targets {694, 875, 1000,
/// 1200} paired with the first UCLK whose optimal DCFCLK (40% of its DRAM
/// bandwidth over 60% of a 64-byte return bus) exceeds them, merged with
/// each UCLK at its optimal DCFCLK while that fits the top DCFCLK.
fn dml30_bounding_box_matches_dcn30_update_bw_bounding_box() -> TestResult {
    // Twelve channels: 96 MHz needs 384 MHz DCFCLK (raised to the 418 MHz
    // DPM0), 456 MHz 1824 — above the top, so every STA target pairs with
    // 456 MHz and 675/1124 MHz have no state of their own.
    let states = navi22_states();
    if clocks_of(&states)
        != vec![
            (418, 1536),
            (694, 7296),
            (875, 7296),
            (1000, 7296),
            (1200, 7296),
        ]
    {
        return TestResult::Fail("RX 6750 XT bounding box");
    }
    let top = states.top();
    if top.dcfclk_khz != 1_200_000
        || top.fabric_khz != 1_200_000
        || top.dram_speed_mts != 7296
        || top.max_dispclk_khz != navi22().max_dispclk_khz
        || states.max_memclk_khz() != 1_124_000
        || states.max_dram_speed_mts() != 1124 * 16
    {
        return TestResult::Fail("top state and UCLK ceiling");
    }
    // Four channels: lower optimal DCFCLKs interleave with the targets.
    let narrow = Soc {
        channels: 4,
        ..navi22()
    };
    let Ok(narrow) = States::bounding_box(narrow, &[418, 1200], &[96, 456, 675, 1124]) else {
        return TestResult::Fail("four-channel bounding box refused");
    };
    if clocks_of(&narrow)
        != vec![
            (418, 1536),
            (608, 7296),
            (694, 10_800),
            (875, 10_800),
            (900, 10_800),
            (1000, 17_984),
            (1200, 17_984),
        ]
    {
        return TestResult::Fail("interleaved bounding box");
    }
    // A top DCFCLK between targets caps the first target above it and drops
    // the rest; one above them all is appended.
    let low = Soc {
        dcfclk_khz: 900_000,
        fabric_khz: 900_000,
        ..navi22()
    };
    let high = Soc {
        dcfclk_khz: 1_400_000,
        fabric_khz: 1_400_000,
        ..navi22()
    };
    let (Ok(low), Ok(high)) = (
        States::bounding_box(low, &[300, 900], &[96, 456]),
        States::bounding_box(high, &[500, 1400], &[96, 456, 675, 1124]),
    ) else {
        return TestResult::Fail("capped or extended targets refused");
    };
    if clocks_of(&low) != vec![(384, 1536), (694, 7296), (875, 7296), (900, 7296)]
        || clocks_of(&high)
            != vec![
                (500, 1536),
                (694, 7296),
                (875, 7296),
                (1000, 7296),
                (1200, 7296),
                (1400, 7296),
            ]
    {
        return TestResult::Fail("STA target cap and append");
    }
    // No UCLK level, or a board below min_dcfclk, has no bounding box; a
    // DCN 3.0.2/3.0.3 board keeps its one top state.
    let slow = Soc {
        dcfclk_khz: 400_000,
        fabric_khz: 400_000,
        ..navi22()
    };
    if States::bounding_box(navi22(), &[418, 1200], &[]).is_ok()
        || States::bounding_box(slow, &[300, 400], &[96]).is_ok()
        || States::single(navi22()).len() != 1
        || States::single(navi22()).top() != navi22()
    {
        return TestResult::Fail("degenerate bounding boxes");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dml30",
    dml30_bounding_box_matches_dcn30_update_bw_bounding_box
);

/// `dcn30_internal_validate_bw`: the lowest state prefetch mode 0 supports
/// when it also supports the DRAM clock change; otherwise the lowest state
/// prefetch mode 1 supports. The plan is that state's.
fn dml30_admits_at_the_lowest_supporting_uclk_state() -> TestResult {
    // Six channels, UCLK 125/1000 MHz: DPM0 is the slow state the joint
    // admission test refuses six 4K streams on.
    let board = Soc {
        channels: 6,
        ..soc()
    };
    let Ok(states) = States::bounding_box(board, &[500, 1200], &[125, 1000]) else {
        return TestResult::Fail("bounding box refused");
    };
    if clocks_of(&states)
        != vec![
            (500, 2000),
            (694, 16_000),
            (875, 16_000),
            (1000, 16_000),
            (1200, 16_000),
        ]
    {
        return TestResult::Fail("six-channel bounding box");
    }
    let a = stream(config(148_500, 1920, 2200, 88, 44, 1080, 1125, 4));
    let b = stream(config(533_250, 3840, 4000, 48, 32, 2160, 2222, 3));
    let wm_a = Fx::int(DRAM_CLOCK_CHANGE_LATENCY_US);
    for set in [vec![a], vec![b], vec![a, b], vec![b; 6]] {
        let Ok((i, plan)) = plan_joint_lowest(&set, &states) else {
            return TestResult::Fail("configuration refused at every state");
        };
        let Some(soc) = states.state(i) else {
            return TestResult::Fail("state index");
        };
        // A prefetch mode 0 plan is the first state mode 0 supports, with
        // p-state support there. A prefetch mode 1 plan means that state
        // (if any) lacks p-state support, and is the first mode 1 supports.
        let mode0 = |s: &Soc| joint(&set, s, s.dcfclk_khz, 0, wm_a).ok();
        let mode1 = |s: &Soc| joint(&set, s, s.dcfclk_khz, 1, wm_a).is_ok();
        let lower = || (0..i).filter_map(|k| states.state(k));
        let first0 = (0..states.len())
            .filter_map(|k| states.state(k).and_then(|s| mode0(&s).map(|p| (k, p))))
            .next();
        let skipped = match (plan.prefetch_mode, first0) {
            (0, Some((k, p))) => k != i || p.dram_clock_change == DramClockChange::Unsupported,
            (0, None) => true,
            (_, first0) => {
                lower().any(|s| mode1(&s))
                    || first0
                        .is_some_and(|(_, p)| p.dram_clock_change != DramClockChange::Unsupported)
            }
        };
        if skipped || plan.dramclk_khz != soc.dram_speed_mts * 1000 / 16 {
            return TestResult::Fail("not the lowest supporting state");
        }
        // One stream fits DPM0; six 4K streams exceed it.
        if (set.len() == 1 && i != 0) || (set.len() == 6 && i == 0) {
            return TestResult::Fail("voltage level for the bandwidth");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dml30",
    dml30_admits_at_the_lowest_supporting_uclk_state
);

/// CTA VIC 97 (594 MHz 4K60) over HDMI with one cursor.
fn vic97() -> Stream {
    let mut c = config(594_000, 3840, 4400, 176, 88, 2160, 2250, 8);
    c.timing.v_sync_width = 10;
    stream(c)
}
/// The live desktop (CTA VIC 97, 594 MHz 4K60 over HDMI, one cursor): DPM0
/// supports it with prefetch mode 0 and a vblank DRAM clock change, so DC
/// asks for UCLK 96 MHz. Mode support ran at DPM0's 418 MHz; the plan, its
/// watermarks and its DCEFCLK floor at min_dcfclk (500 MHz).
fn dml30_4k60_desktop_runs_at_uclk_dpm0() -> TestResult {
    let Ok((state, plan)) = plan_joint_lowest(&[vic97()], &navi22_states()) else {
        return TestResult::Fail("4K60 refused");
    };
    let dc = plan.dc_clocks();
    if state != 0
        || plan.prefetch_mode != 0
        || plan.dram_clock_change != DramClockChange::Vblank
        || plan.dramclk_khz != 96_000
        || dc.dramclk_khz != 96_000
        || !dc.p_state_change_support
        || dc.dcfclk_khz != 500_000
        || plan.clocks.dcfclk_khz != 500_000
    {
        return TestResult::Fail("4K60 voltage level");
    }
    // DCFCLKDeepSleep: the pixel rate over the DPP's 64-byte delivery
    // (Linux 40.837 MHz at the top state), sent rounded up.
    if !(40_830..=40_840).contains(&dc.dcfclk_deep_sleep_khz) {
        return TestResult::Fail("deep-sleep DCFCLK");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/dml30", dml30_4k60_desktop_runs_at_uclk_dpm0);

/// `dcn30_fpu_calculate_wm_and_dlg`: set C runs on the dummy p-state
/// latency for the state's DRAM speed (`dummy_pstate_table`, largest entry
/// below it plus 160 MT/s, DPM0's below all); set B on set A's latencies;
/// D is A. They differ only in the p-state watermark.
fn dml30_watermark_sets_a_to_d_follow_dcn30_fpu() -> TestResult {
    let table = [
        (1536, 38),
        (1600, 38),
        (7296, 38),
        // The margin comparison is strict: 7840 + 160 is not above 8000.
        (7840, 38),
        (7841, 9),
        (8000, 9),
        (9841, 8),
        (10_800, 8),
        (15_840, 8),
        (15_841, 5),
        (17_984, 5),
    ];
    if table
        .iter()
        .any(|&(mts, us)| dummy_pstate_latency_us(mts) != us)
    {
        return TestResult::Fail("dummy p-state index");
    }
    let Ok((_, plan)) = plan_joint_lowest(&[vic97()], &navi22_states()) else {
        return TestResult::Fail("4K60 refused");
    };
    let w = plan.hubbub;
    // The urgent and self-refresh watermarks do not depend on the p-state
    // latency (the prefetch schedule, and with it frac_urg_bw, may).
    let same_but_pstate = |x: &WatermarkSet, y: &WatermarkSet| {
        (x.urgent, x.urgent_latency, x.sr_enter, x.sr_exit)
            == (y.urgent, y.urgent_latency, y.sr_enter, y.sr_exit)
    };
    // DPM0 (1536 MT/s): 38 us against set A's 404 us.
    if w.a != w.b
        || w.d != w.a
        || !same_but_pstate(&w.a, &w.c)
        || w.c.dram_clock_change == 0
        || w.c.dram_clock_change >= w.a.dram_clock_change
    {
        return TestResult::Fail("p-state supported sets");
    }
    // Without p-state support (the reference vectors' 1440p240 DP stream,
    // which only prefetch mode 1 carries) set A takes set C's values with no
    // p-state watermark, and C runs at the top UCLK's 5 us; in prefetch mode
    // 1 the p-state latency does not move the prefetch schedule, so A is
    // otherwise B.
    let dp = Stream {
        phy_khz: 810_000,
        ..stream(config(586_586, 2560, 2720, 48, 32, 1440, 1525, 3))
    };
    let Ok((_, unsupported)) = plan_joint_lowest(&[dp], &States::single(soc())) else {
        return TestResult::Fail("1440p240 refused");
    };
    let w = unsupported.hubbub;
    if unsupported.dram_clock_change != DramClockChange::Unsupported
        || unsupported.prefetch_mode != 1
        || unsupported.dc_clocks().p_state_change_support
        || w.a.dram_clock_change != 0
        || w.a
            != (WatermarkSet {
                dram_clock_change: 0,
                ..w.c
            })
        || w.a
            != (WatermarkSet {
                dram_clock_change: 0,
                ..w.b
            })
        || w.d != w.a
        || w.c.dram_clock_change == 0
        || w.c.dram_clock_change >= w.b.dram_clock_change
    {
        return TestResult::Fail("p-state unsupported sets");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dml30",
    dml30_watermark_sets_a_to_d_follow_dcn30_fpu
);

/// Mode-only validation (`dm_validate_stream_and_context`): the top state,
/// prefetch mode 1; it answers the ODM mode support chose.
fn dml30_validate_mode_checks_the_top_state() -> TestResult {
    let states = navi22_states();
    let uhd = config(594_000, 3840, 4400, 176, 88, 2160, 2250, 8);
    let low = Soc {
        max_dispclk_khz: 600_000,
        max_dppclk_khz: 600_000,
        ..states.top()
    };
    let mut fast = uhd;
    fast.timing.pixel_clock_khz = 1_188_000;
    if validate_mode(&uhd, &states.top()) != Ok(Odm::None)
        || validate_mode(&uhd, &low) != Ok(Odm::TwoToOne)
        || validate_mode(&fast, &low).is_ok()
    {
        return TestResult::Fail("mode-only validation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dml30",
    dml30_validate_mode_checks_the_top_state
);

/// `base`'s timing showing a `vp` viewport of a surface that size in a
/// `recout` rectangle with `taps`, the U3.19 ratios `ratio_x19`, and the
/// one cursor DCN30 budgets.
fn scaled(
    base: Config,
    vp: (u32, u32),
    recout: (u32, u32),
    ratio_x19: (i64, i64),
    taps: (u32, u32),
) -> Stream {
    let mut config = base;
    config.cursors = 1;
    config.plane.viewport_width = vp.0;
    config.plane.viewport_height = vp.1;
    config.plane.surface_width = vp.0;
    config.plane.surface_height = vp.1;
    config.plane.pitch = vp.0.next_multiple_of(64);
    config.plane.h_taps = taps.0;
    config.plane.v_taps = taps.1;
    let scale = Scale {
        h_ratio: Fx::ratio(ratio_x19.0, 1 << 19),
        v_ratio: Fx::ratio(ratio_x19.1, 1 << 19),
        recout_width: recout.0,
        recout_height: recout.1,
    };
    Stream {
        scale: Some(scale),
        ..Stream::tmds(config)
    }
}

/// `value` within one unit of `want` (fixed point against DML's doubles).
fn near(value: u32, want: f64) -> bool {
    (value as f64 - want).abs() <= 1.0
}

fn dml30_admits_positioned_and_scaled_planes_like_linux() -> TestResult {
    let mut base = config(148_500, 1920, 2200, 88, 44, 1080, 1125, 4);
    base.cursors = 1;
    let one = 1i64 << 19;
    let Ok(full) = plan_joint(&[Stream::tmds(base)], &soc()) else {
        return TestResult::Fail("1080p60 refused");
    };
    // Positioned, unscaled (no Scale: the recout is the viewport): a quarter
    // of the screen. The DSCL stays in bypass (16-cycle LB-only delay), the
    // fetch is the viewport's, and a line's delivery is paced over its 960
    // recout pixels: refclk x 960 / pclk = 50 x 960 / 148.5.
    let mut quarter = base;
    quarter.plane.viewport_width = 960;
    quarter.plane.viewport_height = 540;
    let Ok(positioned) = plan_joint(&[Stream::tmds(quarter)], &soc()) else {
        return TestResult::Fail("positioned plane refused");
    };
    let p = &positioned.planes[0];
    let (Some(pipe), Some(full_pipe)) = (p.pipes[0], full.planes[0].pipes[0]) else {
        return TestResult::Fail("no pipe");
    };
    // swath_width_ub = ceil(959, 64) + 64 = 1024: 16 requests per swath.
    if p.geometry.swath_width != 960
        || p.geometry.swath_width_ub != 1024
        || pipe.registers.requests.req_per_swath_ub != 16
        || !near(
            pipe.registers.dlg.refcyc_per_line_delivery_l,
            50.0 * 960.0 / 148.5,
        )
        || !near(
            pipe.registers.ttu.refcyc_per_req_delivery_l,
            50.0 * 960.0 / 148.5 / 16.0 * 1024.0,
        )
        || p.dppclk_khz != full.planes[0].dppclk_khz
        || p.prefetch.dst_x_after_scaler != full.planes[0].prefetch.dst_x_after_scaler
    {
        return TestResult::Fail("positioned plane pacing");
    }

    // 2x upscale of 960x540 into the full screen: ratio 0.5, 4 taps each way
    // (dpp3_get_optimal_number_of_taps' upscale default). DPPCLK stays at
    // the pixel rate (max(4/6 x 0.5, 0.25 / 2, 1) = 1), the scaler adds its
    // 50-cycle DPP delay, the prefetch fills floor((0.5 + 4 + 1) / 2) = 2
    // lines (3 source lines), and a PTE row of 128 source lines lasts 256
    // destination lines.
    let up = scaled(base, (960, 540), (1920, 1080), (one / 2, one / 2), (4, 4));
    let Ok(up) = plan_joint(&[up], &soc()) else {
        return TestResult::Fail("2x upscale refused");
    };
    let u = &up.planes[0];
    let Some(upipe) = u.pipes[0] else {
        return TestResult::Fail("no pipe");
    };
    if u.dppclk_khz != full.planes[0].dppclk_khz
        || u.prefetch.dst_x_after_scaler <= full.planes[0].prefetch.dst_x_after_scaler
        || u.prefetch.v_init_pre_fill != Fx::int(2)
        || u.prefetch.prefetch_source_lines != Fx::int(3)
        || upipe.registers.dlg.dst_y_per_pte_row_nom_l != 256 * 4
        || upipe.registers.dlg.dst_y_per_pte_row_nom_l
            != 2 * full_pipe.registers.dlg.dst_y_per_pte_row_nom_l
        || !near(
            upipe.registers.dlg.refcyc_per_line_delivery_l,
            50.0 * 1920.0 / 148.5,
        )
    {
        return TestResult::Fail("2x upscale");
    }
    // The cursor is paced over 256 / 0.5 destination pixels.
    let (Some(ucur), Some(fcur)) = (upipe.cursor, full_pipe.cursor) else {
        return TestResult::Fail("cursor TTU");
    };
    if ucur
        .refcyc_per_req_delivery
        .abs_diff(2 * fcur.refcyc_per_req_delivery)
        > 2
    {
        return TestResult::Fail("upscaled cursor pacing");
    }

    // 2:1 downscale of a 3840x2160 surface onto the 1080p screen: 4 taps
    // each way (2 x ceil(2) and ceil(2 x 2)), PSCL throughput min(4, 2 x 2
    // / 1) = 4, DPPCLK max(4/6, 4/4, 1) x pclk. Twice the source lines per
    // line doubles the read bandwidth; above VRatio 1 a line is delivered
    // at the scaler's rate, swath_width_ub / (min(2 x 2, 4) x DPPCLK).
    let down = scaled(base, (3840, 2160), (1920, 1080), (2 * one, 2 * one), (4, 4));
    let Ok(down) = plan_joint(&[down], &soc()) else {
        return TestResult::Fail("2:1 downscale refused");
    };
    let d = &down.planes[0];
    let Some(dpipe) = d.pipes[0] else {
        return TestResult::Fail("no pipe");
    };
    let dppclk_mhz = d.dppclk_khz as f64 / 1000.0;
    if d.dppclk_khz != full.planes[0].dppclk_khz
        || d.geometry.swath_width != 3840
        || d.geometry.swath_width_ub != 3840
        || dpipe.registers.dlg.dst_y_per_pte_row_nom_l
            != full_pipe.registers.dlg.dst_y_per_pte_row_nom_l / 2
        || !near(
            dpipe.registers.dlg.refcyc_per_line_delivery_l,
            50.0 * 3840.0 / (4.0 * dppclk_mhz),
        )
        || !near(
            dpipe.registers.ttu.refcyc_per_req_delivery_l,
            50.0 * 3840.0 / (4.0 * dppclk_mhz) / 60.0 * 1024.0,
        )
        || d.prefetch.prefetch_source_lines != Fx::int(4)
        || down.urgent_bandwidth_thousandths <= 2 * full.urgent_bandwidth_thousandths
    {
        return TestResult::Fail("2:1 downscale");
    }
    // 3:1 needs 6 taps and more than the pixel rate from the scaler:
    // min(4, 2 x 3) = 4 pixels per clock for 9 source pixels per output
    // pixel: 2.25 x 148.5 MHz x 1.005 before the DFS step.
    let three = scaled(base, (5760, 3240), (1920, 1080), (3 * one, 3 * one), (6, 6));
    let Ok(three) = plan_joint(&[three], &soc()) else {
        return TestResult::Fail("3:1 downscale refused");
    };
    if (three.planes[0].dppclk_khz as f64) < 148_500.0 * 2.25 * 1.005 {
        return TestResult::Fail("3:1 DPPCLK");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dml30",
    dml30_admits_positioned_and_scaled_planes_like_linux
);

fn dml30_refuses_scaling_linux_refuses() -> TestResult {
    let mut base = config(148_500, 1920, 2200, 88, 44, 1080, 1125, 4);
    base.cursors = 1;
    let one = 1i64 << 19;
    let refused = |s: Stream| plan_joint(&[s], &soc()) == Err(Error::Unsupported);
    // ScaleRatioAndTapsSupport: past the 6:1 limit, more ratio than taps,
    // an odd horizontal tap count, and taps on an identity ratio.
    let cases = [
        scaled(base, (1920, 1080), (240, 135), (8 * one, 8 * one), (8, 8)),
        scaled(base, (3840, 2160), (1920, 1080), (2 * one, 2 * one), (1, 4)),
        scaled(base, (3840, 2160), (1920, 1080), (2 * one, 2 * one), (3, 4)),
        scaled(base, (960, 540), (960, 540), (one, one), (4, 4)),
    ];
    if !cases.into_iter().all(refused) {
        return TestResult::Fail("scale ratio and taps support");
    }
    // 6:1 at 2160p60 needs 594 MHz x 36 / 4 of DPPCLK: one pipe cannot,
    // and this port never splits a plane across MPC pipes.
    let uhd = config(594_000, 3840, 4400, 176, 88, 2160, 2250, 8);
    let six = scaled(uhd, (7680, 4320), (1280, 720), (6 * one, 6 * one), (8, 8));
    if !refused(six) {
        return TestResult::Fail("DPPCLK past the ceiling");
    }
    // A recout outside the active area is malformed.
    let outside = scaled(base, (960, 540), (2560, 1080), (one / 2, one / 2), (4, 4));
    if plan_joint(&[outside], &soc()) != Err(Error::Invalid) {
        return TestResult::Fail("recout past the active area");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/dml30", dml30_refuses_scaling_linux_refuses);
