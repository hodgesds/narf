// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pure admission/resource tests; register writes are covered by the shared
//! DDC/HDMI models. Family values are taken from the respective DCN headers.
use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn apu_hdmi_layouts_follow_each_display_generation() -> TestResult {
    for (profile, otg, clock, request, dto, plls) in [
        (Profile::Dcn21, 0x1b41, 0x1b86, 0xb2, 0x10, 5),
        (Profile::Dcn312, 0x1b41, 0x1b86, 0x93, 0x1000, 5),
        (Profile::Dcn314, 0x1b41, 0x1b85, 0x95, 0x3000, 5),
        (Profile::Dcn315, 0x1b41, 0x1b86, 0x93, 0x1000, 5),
        (Profile::Dcn35, 0x1b43, 0x1b84, 0xa0, 0x3000, 4),
    ] {
        let layout = match Layout::new(profile) {
            Ok(layout) => layout,
            Err(_) => return TestResult::Fail("recognized APU has no HDMI layout"),
        };
        if (
            layout.otg_control,
            layout.otg_clock,
            layout.ip_request,
            layout.dto_mask,
            layout.plls,
        ) != (otg, clock, request, dto, plls)
            || profile.pipes() != 4
            || profile.streams() != 5
        {
            return TestResult::Fail("APU HDMI resources borrowed from another generation");
        }
    }
    for profile in [
        Profile::Navi22,
        Profile::Dcn302,
        Profile::Dcn303,
        Profile::Dcn320,
        Profile::Dcn321,
    ] {
        if !matches!(Layout::new(profile), Err(Error::Unsupported)) {
            return TestResult::Fail("APU HDMI constructor accepted a discrete GPU");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/apu-hdmi",
    apu_hdmi_layouts_follow_each_display_generation
);

fn apu_hdmi_pll_allocator_preserves_live_firmware_clocks() -> TestResult {
    for profile in [
        Profile::Dcn21,
        Profile::Dcn312,
        Profile::Dcn314,
        Profile::Dcn315,
        Profile::Dcn35,
    ] {
        let layout = Layout::new(profile).unwrap();
        let mut pipes = [(0, 0, 0); 4];
        // Running pipes can share a PLL. Disabled pipes do not reserve their
        // stale selector; DP DTO pipes do not consume a combo PHY pixel PLL.
        pipes[0] = (1, 0, 0);
        pipes[1] = (1, 0, 0);
        pipes[2] = (1, layout.dto_mask & layout.dto_mask.wrapping_neg(), 1);
        pipes[3] = (0, 0, 1);
        if free_pll(layout, &pipes) != Ok(1) {
            return TestResult::Fail("live PLL clobbered or stale/DTO selector reserved");
        }
        // Every combo PLL consumed: Strix has only four, the other families
        // retain the fifth PLL for the new pipe.
        pipes = [(1, 0, 0), (1, 0, 1), (1, 0, 2), (1, 0, 3)];
        let want = if profile == Profile::Dcn35 {
            Err(Error::Busy)
        } else {
            Ok(4)
        };
        if free_pll(layout, &pipes) != want {
            return TestResult::Fail("family PLL count ignored");
        }
        for source in [0x10, u32::from(layout.plls), 7] {
            pipes = [(0, 0, 0); 4];
            pipes[0] = (1, 0, source);
            if free_pll(layout, &pipes) != Err(Error::Busy) {
                return TestResult::Fail("legacy or unknown PLL source guessed");
            }
        }
        for slot in 0..3 {
            pipes = [(0, 0, 0); 4];
            pipes[0] = match slot {
                0 => (u32::MAX, 0, 0),
                1 => (0, u32::MAX, 0),
                _ => (0, 0, u32::MAX),
            };
            if free_pll(layout, &pipes) != Err(Error::Busy) {
                return TestResult::Fail("unreadable hardware treated as an unused PLL");
            }
        }
    }
    // The two-bit mux defines 0=PHYPLL,1=DPDTO,2=DTBCLKDTO. Value3 is
    // undocumented and cannot prove that a combo PLL is available.
    for profile in [Profile::Dcn314, Profile::Dcn35] {
        let layout = Layout::new(profile).unwrap();
        if free_pll(layout, &[(1, 0x3000, 0), (0, 0, 0), (0, 0, 0), (0, 0, 0)]) != Err(Error::Busy)
        {
            return TestResult::Fail("unknown DTO mux source accepted as a free PLL");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/apu-hdmi",
    apu_hdmi_pll_allocator_preserves_live_firmware_clocks
);

fn apu_hdmi_admission_keeps_rgb8_and_requires_the_tmds_capabilities() -> TestResult {
    use crate::amdgpu_dcn30_hdmi::tests::{edid, hf_vsdb, vsdb, DTD_1080P};
    const DTD_2160P60: [u8; 18] = [
        0x08, 0xe8, 0x00, 0x30, 0xf2, 0x70, 0x5a, 0x80, 0xb0, 0x58, 0x8a, 0x00, 0, 0, 0, 0, 0, 0x1e,
    ];
    let deep = edid(DTD_1080P, &[vsdb(0x38, 68), vec![0x41, 16]]);
    let timing = crate::amdgpu_navi48_boot::edid_timings(&deep)[0];
    let Some(stream) = mode(&deep, &timing, true) else {
        return TestResult::Fail("RGB8 1080p HDMI rejected");
    };
    if stream.format != hdmi::Format::RGB8
        || stream.pixel_khz != 148_500
        || stream.character_khz != 148_500
        || stream.avi.is_none()
    {
        return TestResult::Fail("APU HDMI silently selected deep color or chroma subsampling");
    }
    let uhd = edid(
        DTD_2160P60,
        &[vsdb(0x38, 68), hf_vsdb(120, 0x80), vec![0x41, 97]],
    );
    let timing = crate::amdgpu_navi48_boot::edid_timings(&uhd)[0];
    if mode(&uhd, &timing, true)
        .is_none_or(|s| s.format != hdmi::Format::RGB8 || s.scramble != hdmi::Scramble::Above340)
        || mode(&uhd, &timing, false).is_some()
    {
        return TestResult::Fail("HDMI 2.0 admission ignored sink SCDC or board 6G capability");
    }
    let only420 = edid(
        DTD_2160P60,
        &[vsdb(0, 68), hf_vsdb(120, 0x80), vec![0xe2, 14, 97]],
    );
    let no_scdc = edid(DTD_2160P60, &[vsdb(0, 68), vec![0x41, 97]]);
    if mode(&only420, &timing, true).is_some() || mode(&no_scdc, &timing, true).is_some() {
        return TestResult::Fail("RGB8 emitted for 420-only or unscrambled 594 MHz sink");
    }
    let dvi = edid(DTD_1080P, &[]);
    let timing = crate::amdgpu_navi48_boot::edid_timings(&dvi)[0];
    if mode(&dvi, &timing, true).is_some() {
        return TestResult::Fail("DVI admitted to the HDMI data-island path");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/apu-hdmi",
    apu_hdmi_admission_keeps_rgb8_and_requires_the_tmds_capabilities
);

fn apu_hdmi_ddc_pad_ownership_includes_ambiguous_hdmi_routes() -> TestResult {
    let path = Path {
        connector: inventory::Connector::HdmiTypeA,
        connector_instance: 1,
        transmitter: 0,
        aux: Some(2),
        hpd: 1,
        device_tag: 1,
        max_speed_mhz: 0,
    };
    let paths = [
        path,
        Path {
            aux: Some(4),
            ..path
        },
        Path {
            connector: inventory::Connector::DisplayPort,
            aux: Some(1),
            ..path
        },
        Path {
            connector: inventory::Connector::EmbeddedDisplayPort,
            aux: Some(3),
            ..path
        },
        Path { aux: None, ..path },
        Path {
            aux: Some(8),
            ..path
        },
        // Duplicate declarations are still owned by native HDMI DDC, even
        // when topology validation refuses constructing a runnable output.
        Path {
            transmitter: 1,
            ..path
        },
    ];
    if hdmi_pads(&paths) != (1 << 2) | (1 << 4) {
        return TestResult::Fail("native AUX can touch an HDMI-wired pad");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/apu-hdmi",
    apu_hdmi_ddc_pad_ownership_includes_ambiguous_hdmi_routes
);
