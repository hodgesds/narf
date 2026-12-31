// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-crate smoke tests for `narf-graphics`.
//!
//! Tests register via `narf_kernel_test::kernel_test_in!` so the
//! runner groups output under `"graphics"`.

use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_graphics_pixel_format() -> TestResult {
    use crate::Pixel32;
    if Pixel32::BLACK.raw() != 0xFF00_0000 {
        return TestResult::Fail("BLACK");
    }
    if Pixel32::WHITE.raw() != 0xFFFF_FFFF {
        return TestResult::Fail("WHITE");
    }
    if Pixel32::RED.raw() != 0xFFFF_0000 {
        return TestResult::Fail("RED");
    }
    if Pixel32::GREEN.raw() != 0xFF00_FF00 {
        return TestResult::Fail("GREEN");
    }
    if Pixel32::BLUE.raw() != 0xFF00_00FF {
        return TestResult::Fail("BLUE");
    }
    let p = Pixel32::rgb(0x12, 0x34, 0x56);
    if p.raw() != 0xFF12_3456 {
        return TestResult::Fail("rgb pack");
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_graphics_pixel_format);

fn smoke_graphics_clear_and_fill_rect() -> TestResult {
    use crate::{Framebuffer, Pixel32};
    use alloc::vec;
    // Build a small in-memory framebuffer (8×4) backed by a heap Vec.
    let mut buf = vec![0u32; 32];
    let ptr = buf.as_mut_ptr();
    // SAFETY: backing store outlives the Framebuffer borrow.
    let mut fb = unsafe { Framebuffer::new(ptr, 8, 4, 8) };
    fb.clear(Pixel32::WHITE);
    if !buf.iter().all(|&p| p == Pixel32::WHITE.raw()) {
        return TestResult::Fail("clear didn't paint every pixel");
    }
    fb.fill_rect(2, 1, 4, 2, Pixel32::RED);
    // Inside-rect pixels should be RED, outside should still be WHITE.
    for y in 0..4 {
        for x in 0..8 {
            let p = buf[y * 8 + x];
            let inside = (2..6).contains(&x) && (1..3).contains(&y);
            let want = if inside {
                Pixel32::RED.raw()
            } else {
                Pixel32::WHITE.raw()
            };
            if p != want {
                return TestResult::Fail("fill_rect pixel mismatch");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_graphics_clear_and_fill_rect);

fn smoke_graphics_kind_default_domain() -> TestResult {
    use narf_drivers::BoundKind;
    if BoundKind::Graphics.default_domain() != 7 {
        return TestResult::Fail("Graphics domain != 7");
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_graphics_kind_default_domain);

fn smoke_graphics_font_glyph_lookup() -> TestResult {
    use crate::font8x8;
    // Space is a printable code → empty glyph (all zero bytes).
    let space = font8x8::lookup(b' ');
    if !space.iter().all(|&b| b == 0) {
        return TestResult::Fail("space glyph not blank");
    }
    // Non-printable → also empty.
    let nul = font8x8::lookup(0);
    if !nul.iter().all(|&b| b == 0) {
        return TestResult::Fail("non-printable glyph not blank");
    }
    // 'A' has a non-blank glyph in our font.
    let a = font8x8::lookup(b'A');
    if a.iter().all(|&b| b == 0) {
        return TestResult::Fail("A glyph empty");
    }
    // 'A' should have its leftmost-pixel-of-row pattern be a triangle peak.
    // Just verify the top row has the 0x18 pattern (a centred 2-pixel cap).
    if a[0] != 0b00011000 {
        return TestResult::Fail("A glyph top row drifted");
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_graphics_font_glyph_lookup);

fn smoke_cursor_move_clamps_to_bounds() -> TestResult {
    use crate::{Cursor, Pixel32};
    let mut c = Cursor::new(0, 0, Pixel32::WHITE);
    // Move past right edge — should clamp.
    c.move_relative(1000, 0, 100, 100);
    if c.x != 99 || c.y != 0 {
        return TestResult::Fail("right-clamp wrong");
    }
    // Move past bottom — clamp.
    c.move_relative(0, 1000, 100, 100);
    if c.y != 99 {
        return TestResult::Fail("bottom-clamp wrong");
    }
    // Negative — clamp to 0.
    c.move_relative(-1000, -1000, 100, 100);
    if c.x != 0 || c.y != 0 {
        return TestResult::Fail("zero-clamp wrong");
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_cursor_move_clamps_to_bounds);

fn smoke_cursor_draw_at_paints_arrow_tip() -> TestResult {
    use crate::{Cursor, Framebuffer, Pixel32};
    use alloc::vec;
    // 16x16 in-memory FB. Cursor at (0,0) — top-left pixel of arrow
    // is bit 7 of the first sprite row (0b10000000), so pixel (0,0)
    // is FG.
    let mut buf = vec![0u32; 16 * 16];
    let ptr = buf.as_mut_ptr();
    // SAFETY: backing buffer outlives the borrow.
    let mut fb = unsafe { Framebuffer::new(ptr, 16, 16, 16) };
    let mut c = Cursor::new(0, 0, Pixel32::WHITE);
    c.draw_at(&mut fb);
    if buf[0] != Pixel32::WHITE.raw() {
        return TestResult::Fail("arrow tip pixel not painted");
    }
    if c.draw_count != 1 {
        return TestResult::Fail("draw_count not bumped");
    }
    // Second column of the first row — sprite row is 0b10000000,
    // bit 6 = 0 → pixel left untouched (still 0).
    if buf[1] != 0 {
        return TestResult::Fail("transparent pixel got painted");
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_cursor_draw_at_paints_arrow_tip);

fn smoke_splash_render_with_no_console_returns_false() -> TestResult {
    use crate::{render_splash, BootInfo};
    // Reset the global FB console so render() returns false.
    crate::console::__reset_for_test();
    let info = BootInfo {
        arch: "x86_64",
        version: "test",
        commit: None,
        cpu_count: 1,
        numa_nodes: 1,
        bound_drivers: 0,
        backend: "pks",
        cpu_model: "",
        mem_bytes: 1 << 30,
        problems: 0,
    };
    if render_splash(&info) {
        return TestResult::Fail("render returned true with no console");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics",
    smoke_splash_render_with_no_console_returns_false
);

fn smoke_splash_render_with_console_paints() -> TestResult {
    use crate::{render_splash, BootInfo, FbConsole, Framebuffer, Pixel32};
    use alloc::vec;
    let mut buf = vec![0u32; 64 * 48];
    let ptr = buf.as_mut_ptr();
    // SAFETY: backing buffer outlives the borrow.
    let fb = unsafe { Framebuffer::new(ptr, 64, 48, 64) };
    let con = FbConsole::new(fb, Pixel32::WHITE, Pixel32::BLACK);
    crate::install_fb_console(con);
    let info = BootInfo {
        arch: "x86_64",
        version: "0.0.0",
        commit: None,
        cpu_count: 2,
        numa_nodes: 1,
        bound_drivers: 8,
        backend: "pks",
        cpu_model: "",
        mem_bytes: 1 << 30,
        problems: 0,
    };
    let painted = render_splash(&info);
    // Cleanup.
    crate::console::__reset_for_test();
    if !painted {
        return TestResult::Fail("render returned false with console installed");
    }
    // Title bar should have written non-zero pixels in the first row.
    if buf.iter().take(64).all(|&p| p == 0) {
        return TestResult::Fail("title bar didn't paint");
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_splash_render_with_console_paints);

fn smoke_splash_sloths_survive_the_boot_log() -> TestResult {
    use crate::{
        console::GLOBAL_FB_CONSOLE,
        logo::{blit, BOOT_TILE, TILE_GAP, TILE_HEIGHT, TILE_WIDTH},
        render_splash,
        splash::{HEADER_BOTTOM, TILE_ROW_TOP},
        BootInfo, FbConsole, Framebuffer, Pixel32,
    };
    use alloc::vec;
    const W: u32 = 1024;
    const H: u32 = 400;
    // What one tile looks like on the panel: the sloth over the
    // background showing through its transparent ground.
    let mut tile = vec![Pixel32::NARF_BG.raw(); (TILE_WIDTH * TILE_HEIGHT) as usize];
    // SAFETY: backing buffer outlives the borrow.
    let mut tfb =
        unsafe { Framebuffer::new(tile.as_mut_ptr(), TILE_WIDTH, TILE_HEIGHT, TILE_WIDTH) };
    blit(&mut tfb, &BOOT_TILE, 0, 0);
    let mut buf = vec![0u32; (W * H) as usize];
    // SAFETY: backing buffer outlives the console (reset below).
    let fb = unsafe { Framebuffer::new(buf.as_mut_ptr(), W, H, W) };
    crate::install_fb_console(FbConsole::new(fb, Pixel32::NARF_FG, Pixel32::NARF_BG));
    crate::console::write_bytes(b"early boot log line\n");
    let info = BootInfo {
        arch: "x86_64",
        version: "0.0.0",
        commit: None,
        cpu_count: 4,
        numa_nodes: 2,
        bound_drivers: 15,
        backend: "pks",
        cpu_model: "",
        mem_bytes: 1 << 30,
        problems: 0,
    };
    let painted = render_splash(&info);
    // The log that follows the splash scrolls the console many times
    // over; the pinned header must come through untouched.
    for _ in 0..200 {
        crate::console::write_bytes(b"later boot log line that scrolls\n");
    }
    let header_px = GLOBAL_FB_CONSOLE
        .lock()
        .as_ref()
        .map(|c| c.header_px())
        .unwrap_or(0);
    // Every pixel of every tile must match the reference, so a
    // console clear of any text row through the tiles shows up.
    let header_intact = |buf: &[u32]| {
        let px = |x: u32, y: u32| buf[(y * W + x) as usize];
        (0..4u32).all(|i| {
            let x0 = i * (TILE_WIDTH + TILE_GAP);
            (0..TILE_HEIGHT).all(|y| {
                (0..TILE_WIDTH)
                    .all(|x| px(x0 + x, TILE_ROW_TOP + y) == tile[(y * TILE_WIDTH + x) as usize])
            })
        }) && px(W - 1, 0) == Pixel32::rgb(0x20, 0x40, 0x80).raw()
    };
    let survived_log = header_intact(&buf);
    // A desktop compositor draws over the whole screen; switching back
    // to the text VT must bring the header back with the text.
    if let Some(c) = GLOBAL_FB_CONSOLE.lock().as_mut() {
        c.fb_mut().fill_rect(0, 0, W, H, Pixel32::RED);
    }
    crate::console::repaint_installed(1);
    let survived_vt_switch = header_intact(&buf);
    crate::console::__reset_for_test();
    if !painted {
        return TestResult::Fail("render returned false with console installed");
    }
    if crate::console::TOP_BAND_PX + header_px != HEADER_BOTTOM {
        return TestResult::Fail("text region does not start below the header");
    }
    if !survived_log {
        return TestResult::Fail("sloth row or title bar erased by the boot log");
    }
    if !survived_vt_switch {
        return TestResult::Fail("VT-switch repaint did not restore the header");
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_splash_sloths_survive_the_boot_log);

/// The title bar of a `width`-pixel screen showing `info`.
fn title_bar(width: u32, info: &crate::BootInfo<'_>) -> alloc::vec::Vec<u32> {
    const H: u32 = 24;
    let mut buf = alloc::vec![0u32; (width * H) as usize];
    // SAFETY: backing buffer outlives the borrow.
    let mut fb = unsafe { crate::Framebuffer::new(buf.as_mut_ptr(), width, H, width) };
    crate::splash::paint_header(&mut fb, info);
    buf
}

fn smoke_splash_title_drops_facts_one_by_one() -> TestResult {
    use crate::{splash::PROBLEM_BG, BootInfo};
    let full = BootInfo {
        arch: "x86_64",
        version: "7.0.0",
        commit: Some("0123456789ab-dirty"),
        cpu_count: 16,
        numa_nodes: 2,
        bound_drivers: 15,
        backend: "pks",
        cpu_model: "AMD Ryzen 7 8840HS w/ Radeon 780M Graphics",
        mem_bytes: 32 << 30,
        problems: 2,
    };
    let no_model = BootInfo {
        cpu_model: "",
        ..full
    };
    let no_mem = BootInfo {
        mem_bytes: 1 << 30,
        ..no_model
    };
    let healthy = BootInfo {
        problems: 0,
        ..full
    };
    // Everything fits on a wide screen.
    if title_bar(1920, &full) == title_bar(1920, &no_model) {
        return TestResult::Fail("CPU model missing on a wide screen");
    }
    // At 1024 the CPU model goes first and the memory stays.
    if title_bar(1024, &full) != title_bar(1024, &no_model) {
        return TestResult::Fail("CPU model not the first to go");
    }
    if title_bar(1024, &no_model) == title_bar(1024, &no_mem) {
        return TestResult::Fail("memory dropped with the CPU model");
    }
    // At 480 only the problem count is left, and nothing without one.
    let narrow = title_bar(480, &full);
    if narrow != title_bar(480, &no_mem) || narrow[479] != PROBLEM_BG.raw() {
        return TestResult::Fail("problem count not the last to go");
    }
    if title_bar(480, &healthy).contains(&PROBLEM_BG.raw()) {
        return TestResult::Fail("problem count shown with no problems");
    }
    // Too narrow for any fact: the left half alone, and no panic.
    if title_bar(200, &full) != title_bar(200, &healthy) {
        return TestResult::Fail("fact drawn where none fits");
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_splash_title_drops_facts_one_by_one);

fn smoke_splash_fact_formats() -> TestResult {
    use crate::splash::{format_mem, short_cpu_model};
    for (brand, want) in [
        (
            "AMD Ryzen 7 8840HS w/ Radeon 780M Graphics     ",
            "AMD Ryzen 7 8840HS",
        ),
        (
            "AMD Ryzen 7 4800H with Radeon Graphics",
            "AMD Ryzen 7 4800H",
        ),
        ("AMD Ryzen 9 5950X 16-Core Processor", "AMD Ryzen 9 5950X"),
        (
            "Intel(R) Core(TM) i7-8650U CPU @ 1.90GHz",
            "Intel Core i7-8650U",
        ),
        (
            "12th Gen Intel(R) Core(TM) i7-1260P",
            "12th Gen Intel Core i7-1260P",
        ),
        ("AMD FX(tm)-8350 Eight-Core Processor", "AMD FX-8350"),
        ("QEMU TCG CPU version 2.5+", "QEMU TCG CPU version 2.5+"),
        ("", ""),
    ] {
        if short_cpu_model(brand) != want {
            return TestResult::Fail("CPU model trimmed wrong");
        }
    }
    for (bytes, want) in [
        (512u64 << 20, "512 MiB"),
        (1 << 30, "1.0 GiB"),
        ((31 << 30) + (820 << 20), "31.8 GiB"),
        ((32 << 30) - 4096, "31.9 GiB"),
    ] {
        if format_mem(bytes) != want {
            return TestResult::Fail("memory size formatted wrong");
        }
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_splash_fact_formats);

fn smoke_edid_parses_known_block() -> TestResult {
    use crate::edid::{Edid, EdidError};
    let mut blob = [0u8; 128];
    blob[0..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
    // Manufacturer "NRF" — N=14, R=18, F=6.
    let mfr_raw: u16 = ((14u16) << 10) | ((18u16) << 5) | 6;
    blob[8] = (mfr_raw >> 8) as u8;
    blob[9] = mfr_raw as u8;
    blob[10..12].copy_from_slice(&0x1234u16.to_le_bytes());
    blob[16] = 30; // week
    blob[17] = 30; // year = 1990 + 30 = 2020
    blob[18] = 1;
    blob[19] = 4;
    // Detailed timing #1 at offset 0x36: 1920x1080 @ 148.5 MHz.
    blob[0x36..0x38].copy_from_slice(&14850u16.to_le_bytes());
    let h_active: u16 = 1920;
    let h_blanking: u16 = 280;
    blob[0x38] = (h_active & 0xFF) as u8;
    blob[0x39] = (h_blanking & 0xFF) as u8;
    blob[0x3A] = (((h_active >> 8) << 4) as u8) | ((h_blanking >> 8) & 0x0F) as u8;
    let v_active: u16 = 1080;
    let v_blanking: u16 = 45;
    blob[0x3B] = (v_active & 0xFF) as u8;
    blob[0x3C] = (v_blanking & 0xFF) as u8;
    blob[0x3D] = (((v_active >> 8) << 4) as u8) | ((v_blanking >> 8) & 0x0F) as u8;
    blob[0x3E] = 88;
    blob[0x3F] = 44;
    blob[0x40] = (4u8 << 4) | 5;
    blob[0x41] = 0;
    let s: u8 = blob[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    blob[127] = 0u8.wrapping_sub(s);

    let parsed = match Edid::parse(&blob) {
        Ok(e) => e,
        Err(_) => return TestResult::Fail("Edid::parse rejected synthetic block"),
    };
    if parsed.manufacturer() != *b"NRF" {
        return TestResult::Fail("manufacturer mis-decoded");
    }
    if parsed.product_code() != 0x1234 {
        return TestResult::Fail("product_code mis-decoded");
    }
    if parsed.manufacture_year() != 2020 {
        return TestResult::Fail("manufacture_year mis-decoded");
    }
    let timing = match parsed.preferred_timing() {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("preferred_timing rejected"),
    };
    if timing.h_active != 1920 || timing.v_active != 1080 {
        return TestResult::Fail("active resolution mis-decoded");
    }
    if timing.pixel_clock_khz != 148_500 {
        return TestResult::Fail("pixel clock mis-decoded");
    }
    let r = timing.refresh_hz();
    if !(58..=62).contains(&r) {
        return TestResult::Fail("refresh rate not ~60 Hz");
    }
    let mut bad = blob;
    bad[127] ^= 0xFF;
    match Edid::parse(&bad) {
        Err(EdidError::BadChecksum) => TestResult::Pass,
        _ => TestResult::Fail("checksum corruption not surfaced"),
    }
}
kernel_test_in!("graphics", smoke_edid_parses_known_block);

// ── DisplayPort AUX / DPCD smokes ──────────────────────────────────

fn smoke_dp_aux_native_write_command_byte_layout() -> TestResult {
    use crate::dp_aux::{build_native_write, AUX_CMD_NATIVE_WRITE};
    let req = build_native_write(0x12345, &[0xDE, 0xAD]).expect("build");
    // byte 0: cmd<<4 | (addr>>16)&0xF = 0x80 | 0x01 = 0x81
    if req[0] != ((AUX_CMD_NATIVE_WRITE << 4) | 0x01) {
        return TestResult::Fail("command byte should pack cmd nibble + addr[19:16]");
    }
    if req[1] != 0x23 || req[2] != 0x45 {
        return TestResult::Fail("address LE bytes wrong");
    }
    if req[3] != 1 {
        return TestResult::Fail("length field is len-1");
    }
    if req[4..] != [0xDE, 0xAD] {
        return TestResult::Fail("write payload must follow length");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/dp-aux",
    smoke_dp_aux_native_write_command_byte_layout
);

fn smoke_dp_aux_native_read_request_layout() -> TestResult {
    use crate::dp_aux::{build_native_read, AUX_CMD_NATIVE_READ};
    let req = build_native_read(0x00000, 16).expect("build");
    if req[0] != (AUX_CMD_NATIVE_READ << 4) {
        return TestResult::Fail("native read cmd nibble = 0x9");
    }
    if req[3] != 15 {
        return TestResult::Fail("16-byte read encodes length=15 (length-1)");
    }
    if req.len() != 4 {
        return TestResult::Fail("native read = 4-byte request");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/dp-aux", smoke_dp_aux_native_read_request_layout);

fn smoke_dp_aux_rejects_oversize_payload() -> TestResult {
    use crate::dp_aux::{build_native_write, AuxError};
    let bytes = [0u8; 17];
    match build_native_write(0, &bytes) {
        Err(AuxError::BadLength) => TestResult::Pass,
        _ => TestResult::Fail(">16-byte payload must be rejected"),
    }
}
kernel_test_in!("graphics/dp-aux", smoke_dp_aux_rejects_oversize_payload);

fn smoke_dp_aux_rejects_oversize_address() -> TestResult {
    use crate::dp_aux::{build_native_read, AuxError};
    match build_native_read(0x10_0000, 1) {
        Err(AuxError::BadAddress) => TestResult::Pass,
        _ => TestResult::Fail("addr > 20 bits must be rejected"),
    }
}
kernel_test_in!("graphics/dp-aux", smoke_dp_aux_rejects_oversize_address);

fn smoke_dp_aux_reply_byte_decode() -> TestResult {
    use crate::dp_aux::{parse_reply_byte, AUX_REPLY_ACK, AUX_REPLY_DEFER};
    let (code, _) = parse_reply_byte(AUX_REPLY_ACK << 4);
    if code != AUX_REPLY_ACK {
        return TestResult::Fail("ACK reply nibble mismatch");
    }
    let (code, _) = parse_reply_byte(AUX_REPLY_DEFER << 4);
    if code != AUX_REPLY_DEFER {
        return TestResult::Fail("DEFER reply nibble mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/dp-aux", smoke_dp_aux_reply_byte_decode);

fn smoke_dpcd_link_rate_constants() -> TestResult {
    use crate::dp_aux::link_rate;
    // DPCD encodes link rate as bw / 0.27 GHz → integer multipliers.
    if link_rate::RBR != 0x06 {
        return TestResult::Fail("RBR (1.62 Gbps) = 6");
    }
    if link_rate::HBR != 0x0A {
        return TestResult::Fail("HBR (2.7 Gbps) = 10");
    }
    if link_rate::HBR2 != 0x14 {
        return TestResult::Fail("HBR2 (5.4 Gbps) = 20");
    }
    if link_rate::HBR3 != 0x1E {
        return TestResult::Fail("HBR3 (8.1 Gbps) = 30");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/dp-aux", smoke_dpcd_link_rate_constants);

fn smoke_dpcd_lane_status_all_trained_helper() -> TestResult {
    use crate::dp_aux::lane_status;
    // For two lanes packed in one byte, "all done" means
    // CR_DONE | CHANNEL_EQ_DONE | SYMBOL_LOCKED in each nibble.
    let byte: u8 = (lane_status::CR_DONE
        | lane_status::CHANNEL_EQ_DONE
        | lane_status::SYMBOL_LOCKED)
        | ((lane_status::CR_DONE | lane_status::CHANNEL_EQ_DONE | lane_status::SYMBOL_LOCKED) << 4);
    if byte != lane_status::ALL_LANES_TRAINED {
        return TestResult::Fail("ALL_LANES_TRAINED helper should match the packed mask");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/dp-aux", smoke_dpcd_lane_status_all_trained_helper);

fn smoke_dp_aux_i2c_read_mot_for_edid_drain() -> TestResult {
    use crate::dp_aux::{build_i2c_read_mot, AUX_CMD_I2C_READ_MOT};
    // EDID DDC slave address is 0x50.
    let req = build_i2c_read_mot(0x50, 16).expect("build");
    if req[0] != (AUX_CMD_I2C_READ_MOT << 4) {
        return TestResult::Fail("I2C-Read-MOT nibble = 0x5");
    }
    if req[2] != 0x50 {
        return TestResult::Fail("EDID slave address goes in low byte of address");
    }
    if req[3] != 15 {
        return TestResult::Fail("16-byte chunk encodes length-1");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/dp-aux", smoke_dp_aux_i2c_read_mot_for_edid_drain);

// ── DSC PPS smokes ─────────────────────────────────────────────────

fn smoke_dsc_pps_size_constant() -> TestResult {
    if crate::dsc::DSC_PPS_SIZE != 128 {
        return TestResult::Fail("DSC PPS is 128 bytes per §3.4");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/dsc", smoke_dsc_pps_size_constant);

fn smoke_dsc_pps_round_trip_4k_8bpc_at_8bpp() -> TestResult {
    use crate::dsc::Pps;
    let p = Pps {
        dsc_version_major: 1,
        dsc_version_minor: 2,
        pps_identifier: 0,
        bits_per_component: 8,
        linebuf_depth: 9,
        bits_per_pixel: 8 * 16, // 8.0 bpp encoded as 128
        pic_height: 2160,
        pic_width: 3840,
        slice_height: 108,
        slice_width: 1920,
        chunk_size: 1920,
        initial_xmit_delay: 512,
        initial_dec_delay: 526,
        initial_scale_value: 32,
        scale_increment_interval: 113,
        scale_decrement_interval: 1024,
        first_line_bpg_offset: 12,
        nfl_bpg_offset: 1024,
        slice_bpg_offset: 1024,
        initial_offset: 6144,
        final_offset: 4336,
        flatness_min_qp: 7,
        flatness_max_qp: 16,
        rc_model_size: 8192,
        rc_buf_thresh: [
            14, 28, 42, 56, 70, 84, 98, 105, 112, 119, 121, 123, 125, 126,
        ],
        rc_range_parameters: [
            crate::dsc::pack_range_parameter(0, 4, 0),
            crate::dsc::pack_range_parameter(0, 6, 0),
            crate::dsc::pack_range_parameter(0, 8, 1),
            crate::dsc::pack_range_parameter(2, 9, 1),
            crate::dsc::pack_range_parameter(4, 9, 2),
            crate::dsc::pack_range_parameter(6, 9, 2),
            crate::dsc::pack_range_parameter(8, 9, 3),
            crate::dsc::pack_range_parameter(8, 10, 3),
            crate::dsc::pack_range_parameter(10, 11, 3),
            crate::dsc::pack_range_parameter(10, 12, 4),
            crate::dsc::pack_range_parameter(12, 14, 4),
            crate::dsc::pack_range_parameter(12, 14, 6),
            crate::dsc::pack_range_parameter(13, 15, 8),
            crate::dsc::pack_range_parameter(15, 15, 12),
            crate::dsc::pack_range_parameter(15, 16, 14),
        ],
    };
    let buf = p.encode();
    let back = Pps::parse(&buf).expect("parse");
    if back != p {
        return TestResult::Fail("PPS round-trip mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/dsc", smoke_dsc_pps_round_trip_4k_8bpc_at_8bpp);

fn smoke_dsc_bpp_fractional_split() -> TestResult {
    use crate::dsc::Pps;
    let p = Pps {
        dsc_version_major: 1,
        bits_per_pixel: 8 * 16 + 5, // 8.3125 bpp
        ..Default::default()
    };
    if p.bpp_integer_part() != 8 {
        return TestResult::Fail("integer part = high 12 bits / 16");
    }
    if p.bpp_fractional_sixteenths() != 5 {
        return TestResult::Fail("fractional part = low 4 bits");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/dsc", smoke_dsc_bpp_fractional_split);

fn smoke_dsc_pack_range_parameter_layout() -> TestResult {
    use crate::dsc::pack_range_parameter;
    // bpg_offset = 4 → bits 15..11 = 4 << 11
    // max_qp = 9 → bits 10..6 = 9 << 6
    // min_qp = 2 → bits 5..0 = 2
    let v = pack_range_parameter(4, 9, 2);
    if (v >> 11) & 0x1F != 4 {
        return TestResult::Fail("bpg_offset at bits 15..11");
    }
    if (v >> 6) & 0x1F != 9 {
        return TestResult::Fail("max_qp at bits 10..6");
    }
    if v & 0x1F != 2 {
        return TestResult::Fail("min_qp at bits 5..0");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/dsc", smoke_dsc_pack_range_parameter_layout);

fn smoke_dsc_pps_rejects_zero_version() -> TestResult {
    use crate::dsc::{DscError, Pps};
    let buf = [0u8; 128];
    match Pps::parse(&buf) {
        Err(DscError::BadVersion) => TestResult::Pass,
        _ => TestResult::Fail("DSC version 0 must be rejected"),
    }
}
kernel_test_in!("graphics/dsc", smoke_dsc_pps_rejects_zero_version);

// ── PSR / Adaptive-Sync DPCD smokes ────────────────────────────────

fn smoke_dp_psr_dpcd_addresses() -> TestResult {
    use crate::dp_psr::{DPCD_PSR_CONFIGURATION, DPCD_PSR_STATUS, DPCD_PSR_SUPPORT};
    if DPCD_PSR_SUPPORT != 0x70 {
        return TestResult::Fail("PSR_SUPPORT lives at 0x070");
    }
    if DPCD_PSR_CONFIGURATION != 0x170 {
        return TestResult::Fail("PSR_CONFIGURATION lives at 0x170");
    }
    if DPCD_PSR_STATUS != 0x2007 {
        return TestResult::Fail("PSR_STATUS lives at 0x2007");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/dp-psr", smoke_dp_psr_dpcd_addresses);

fn smoke_dp_psr_caps_decode_setup_time() -> TestResult {
    use crate::dp_psr::PsrCaps;
    // Setup time index = 4 (110 µs), deep-sleep on exit = 1.
    let b = (4u8 << 5) | 0x10;
    let c = PsrCaps::decode(b);
    if c.setup_time_index != 4 {
        return TestResult::Fail("setup time index field at bits 7..5");
    }
    if !c.deep_sleep_on_exit {
        return TestResult::Fail("deep-sleep bit lost");
    }
    if c.setup_time() != 110 {
        return TestResult::Fail("setup-time index 4 = 110 µs");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/dp-psr", smoke_dp_psr_caps_decode_setup_time);

fn smoke_dp_psr_state_constants() -> TestResult {
    use crate::dp_psr::{PSR_STATE_ACTIVE_NO_FRAME, PSR_STATE_INACTIVE, PSR_STATE_INTERNAL_ERROR};
    if PSR_STATE_INACTIVE != 0 {
        return TestResult::Fail("PSR state 0 = inactive");
    }
    if PSR_STATE_ACTIVE_NO_FRAME != 3 {
        return TestResult::Fail("PSR state 3 = active no frame");
    }
    if PSR_STATE_INTERNAL_ERROR != 7 {
        return TestResult::Fail("PSR state 7 = internal error");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/dp-psr", smoke_dp_psr_state_constants);

fn smoke_dp_psr2_caps_constants() -> TestResult {
    use crate::dp_psr::{DPCD_PSR2_CAPS, PSR2_CAP_SU, PSR2_CAP_SU_GRANULARITY_REQUIRED};
    if DPCD_PSR2_CAPS != 0x2030 {
        return TestResult::Fail("PSR2_CAPS lives at 0x2030 per eDP 1.5");
    }
    if PSR2_CAP_SU != 1 {
        return TestResult::Fail("Selective Update bit at bit 0");
    }
    if PSR2_CAP_SU_GRANULARITY_REQUIRED != 2 {
        return TestResult::Fail("granularity-required at bit 1");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/dp-psr", smoke_dp_psr2_caps_constants);

fn smoke_dp_adaptive_sync_dpcd() -> TestResult {
    use crate::dp_psr::{
        ADAPTIVE_SYNC_CAP_SUPPORT, DPCD_ADAPTIVE_SYNC_CAPABILITY,
        DPCD_DOWN_STREAM_PORT_PRESENT_MSA_TIMING_PAR_IGNORED,
    };
    if DPCD_DOWN_STREAM_PORT_PRESENT_MSA_TIMING_PAR_IGNORED != 0x40 {
        return TestResult::Fail("MSA-VSYNC-IGNORE bit at DPCD 0x05[6]");
    }
    if DPCD_ADAPTIVE_SYNC_CAPABILITY != 0x7001 {
        return TestResult::Fail("Adaptive-Sync capability lives at 0x7001");
    }
    if ADAPTIVE_SYNC_CAP_SUPPORT != 1 {
        return TestResult::Fail("support bit at bit 0");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/dp-psr", smoke_dp_adaptive_sync_dpcd);

// ── MIPI DSI host packet codec ────────────────────────────────────

fn smoke_dsi_short_packet_round_trip() -> TestResult {
    use crate::dsi::{build_short, dcs, decode_header, dt};

    let buf = build_short(0, dt::DCS_SHORT_WRITE_1, dcs::SET_PIXEL_FORMAT, 0x77);

    if buf.len() != 4 {
        return TestResult::Fail("short packet must be 4 bytes");
    }

    let h = match decode_header(&buf) {
        Ok(h) => h,

        Err(_) => return TestResult::Fail("header decode/ECC failed"),
    };

    if h.virtual_channel != 0 || h.data_type != dt::DCS_SHORT_WRITE_1 {
        return TestResult::Fail("VC/DT lost");
    }

    if h.data0 != dcs::SET_PIXEL_FORMAT || h.data1 != 0x77 {
        return TestResult::Fail("data bytes lost");
    }

    TestResult::Pass
}

kernel_test_in!("graphics/dsi", smoke_dsi_short_packet_round_trip);

fn smoke_dsi_short_packet_ecc_detects_corruption() -> TestResult {
    use crate::dsi::{build_short, decode_header, dt, DsiError};

    let mut buf = build_short(1, dt::DCS_SHORT_WRITE_0, 0x29, 0);

    buf[1] ^= 0x10; // flip a header bit

    match decode_header(&buf) {
        Err(DsiError::BadEcc) => TestResult::Pass,

        _ => TestResult::Fail("ECC must reject corrupted header"),
    }
}

kernel_test_in!(
    "graphics/dsi",
    smoke_dsi_short_packet_ecc_detects_corruption
);

fn smoke_dsi_long_packet_payload_round_trip() -> TestResult {
    use crate::dsi::{build_long, decode_long_payload, dt};

    let payload: [u8; 6] = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];

    let buf = build_long(2, dt::GENERIC_LONG_WRITE, &payload);

    let (hdr, body) = match decode_long_payload(&buf) {
        Ok(t) => t,

        Err(_) => return TestResult::Fail("long packet decode failed"),
    };

    if hdr.virtual_channel != 2 || hdr.data_type != dt::GENERIC_LONG_WRITE {
        return TestResult::Fail("VC/DT lost");
    }

    if body != payload {
        return TestResult::Fail("payload round-trip failed");
    }

    TestResult::Pass
}

kernel_test_in!("graphics/dsi", smoke_dsi_long_packet_payload_round_trip);

fn smoke_dsi_long_packet_crc_detects_corruption() -> TestResult {
    use crate::dsi::{build_long, decode_long_payload, dt, DsiError};

    let mut buf = build_long(0, dt::DCS_LONG_WRITE, &[1, 2, 3, 4]);

    let payload_off = 4;

    buf[payload_off] ^= 0x80;

    match decode_long_payload(&buf) {
        Err(DsiError::BadCrc) => TestResult::Pass,

        _ => TestResult::Fail("CRC must reject corrupted payload"),
    }
}

kernel_test_in!("graphics/dsi", smoke_dsi_long_packet_crc_detects_corruption);

fn smoke_dsi_panel_init_sequence_shape() -> TestResult {
    use crate::dsi::{build_panel_init, dcs, decode_header, dt};

    let pkts = build_panel_init(0, 0x77); // 0x77 = 24bpp / 24bpp DPI / 24bpp DBI

    if pkts.len() != 3 {
        return TestResult::Fail("init sequence should be 3 packets");
    }

    let h0 = decode_header(&pkts[0]).expect("h0");

    if h0.data0 != dcs::EXIT_SLEEP_MODE || h0.data_type != dt::DCS_SHORT_WRITE_0 {
        return TestResult::Fail("first packet should be exit-sleep");
    }

    let h1 = decode_header(&pkts[1]).expect("h1");

    if h1.data0 != dcs::SET_PIXEL_FORMAT || h1.data1 != 0x77 {
        return TestResult::Fail("set-pixel-format wrong");
    }

    let h2 = decode_header(&pkts[2]).expect("h2");

    if h2.data0 != dcs::SET_DISPLAY_ON {
        return TestResult::Fail("final packet should be display-on");
    }

    TestResult::Pass
}

kernel_test_in!("graphics/dsi", smoke_dsi_panel_init_sequence_shape);

fn smoke_dsi_crc16_ccitt_known_vector() -> TestResult {
    use crate::dsi::crc16_ccitt;

    // Empty input: CRC stays at init = 0xFFFF.

    if crc16_ccitt(&[]) != 0xFFFF {
        return TestResult::Fail("empty CRC must be 0xFFFF");
    }

    // Spec test vector: 'A'.. 'Z' lower-case 'abcdefghijklmnopqrstuvwxyz' has well-known CRC-CCITT

    // We just check determinism + nonzero and that flipping one bit changes it.

    let a = crc16_ccitt(b"narf");

    let b = crc16_ccitt(b"narp");

    if a == b || a == 0 || b == 0 {
        return TestResult::Fail("CRC degenerate");
    }

    TestResult::Pass
}

kernel_test_in!("graphics/dsi", smoke_dsi_crc16_ccitt_known_vector);

// ── MIPI CSI-2 packet codec ───────────────────────────────────────

fn smoke_csi2_short_packet_round_trip() -> TestResult {
    use crate::csi2::{build_short, decode_short, dt};

    let buf = build_short(2, dt::FRAME_START, 0x1234);

    let p = decode_short(&buf).expect("decode");

    if p.virtual_channel != 2 || p.data_type != dt::FRAME_START || p.data != 0x1234 {
        return TestResult::Fail("short round-trip");
    }

    TestResult::Pass
}

kernel_test_in!("graphics/csi2", smoke_csi2_short_packet_round_trip);

fn smoke_csi2_long_packet_payload_round_trip() -> TestResult {
    use crate::csi2::{build_long, decode_long_payload, dt};

    let payload: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];

    let buf = build_long(0, dt::RAW10, &payload);

    let (h, body) = decode_long_payload(&buf).expect("decode");

    if h.data_type != dt::RAW10 || h.word_count != 8 {
        return TestResult::Fail("long header");
    }

    if body != payload {
        return TestResult::Fail("payload");
    }

    TestResult::Pass
}

kernel_test_in!("graphics/csi2", smoke_csi2_long_packet_payload_round_trip);

fn smoke_csi2_long_packet_crc_detects_corruption() -> TestResult {
    use crate::csi2::{build_long, decode_long_payload, dt, CsiError};

    let mut buf = build_long(0, dt::RAW8, &[0xAA, 0xBB, 0xCC, 0xDD]);

    buf[5] ^= 0x10;

    match decode_long_payload(&buf) {
        Err(CsiError::BadCrc) => TestResult::Pass,

        _ => TestResult::Fail("CRC must reject corruption"),
    }
}

kernel_test_in!(
    "graphics/csi2",
    smoke_csi2_long_packet_crc_detects_corruption
);

fn smoke_csi2_reassembler_tracks_frame_boundaries() -> TestResult {
    use crate::csi2::{build_short, decode_short, dt, Reassembler, StreamEvent};

    let mut r = Reassembler::new();

    let fs = decode_short(&build_short(0, dt::FRAME_START, 7)).expect("fs");

    if !matches!(r.feed_short(fs), StreamEvent::FrameBegan { frame: 7 }) {
        return TestResult::Fail("FS");
    }

    if !r.in_frame {
        return TestResult::Fail("in_frame");
    }

    let ls = decode_short(&build_short(0, dt::LINE_START, 100)).expect("ls");

    if !matches!(r.feed_short(ls), StreamEvent::LineBegan { line: 100 }) {
        return TestResult::Fail("LS");
    }

    let fe = decode_short(&build_short(0, dt::FRAME_END, 7)).expect("fe");

    if !matches!(r.feed_short(fe), StreamEvent::FrameEnded { frame: 7 }) {
        return TestResult::Fail("FE");
    }

    if r.in_frame {
        return TestResult::Fail("frame should end");
    }

    TestResult::Pass
}

kernel_test_in!(
    "graphics/csi2",
    smoke_csi2_reassembler_tracks_frame_boundaries
);

fn smoke_csi2_data_type_constants() -> TestResult {
    use crate::csi2::{dt, is_sync_short};

    if !is_sync_short(dt::FRAME_START) || !is_sync_short(dt::LINE_END) || is_sync_short(dt::RAW10) {
        return TestResult::Fail("sync classifier");
    }

    if dt::RAW10 != 0x2B || dt::YUV422_8 != 0x1E || dt::RGB888 != 0x24 {
        return TestResult::Fail("data type values");
    }

    TestResult::Pass
}

kernel_test_in!("graphics/csi2", smoke_csi2_data_type_constants);

fn smoke_graphics_logo_blit_copies_pixels() -> TestResult {
    use crate::{
        logo::{blit, BOOT_TILE, SPLASH_SLOTH},
        Framebuffer, Pixel32,
    };
    use alloc::vec;
    // 128x128 in-memory FB, cleared to black.
    let mut buf = vec![Pixel32::BLACK.raw(); 128 * 128];
    let ptr = buf.as_mut_ptr();
    // SAFETY: backing buffer outlives the borrow.
    let mut fb = unsafe { Framebuffer::new(ptr, 128, 128, 128) };
    blit(&mut fb, &BOOT_TILE, 32, 32);
    // Absolute anchors from the source art through the RGB565
    // expansion in `logo::rgb565_to_pixel32`: the tile's corner is
    // transparent (the black underneath shows), its centre is sloth
    // brown and the outline above the face is near-black.
    if buf[32 * 128 + 32] != Pixel32::BLACK.raw() {
        return TestResult::Fail("tile corner not transparent");
    }
    if buf[(32 + 22) * 128 + (32 + 40)] != Pixel32::rgb(198, 130, 82).raw() {
        return TestResult::Fail("tile centre not sloth brown");
    }
    if buf[(32 + 14) * 128 + (32 + 25)] != Pixel32::rgb(24, 12, 8).raw() {
        return TestResult::Fail("tile outline not near-black");
    }
    // Over a white ground the corner stays white: the key is skipped,
    // not drawn as a colour.
    let mut wbuf = vec![Pixel32::WHITE.raw(); 128 * 128];
    let wptr = wbuf.as_mut_ptr();
    // SAFETY: backing buffer outlives the borrow.
    let mut wfb = unsafe { Framebuffer::new(wptr, 128, 128, 128) };
    blit(&mut wfb, &BOOT_TILE, 32, 32);
    if wbuf[32 * 128 + 32] != Pixel32::WHITE.raw() {
        return TestResult::Fail("transparent pixel painted over white");
    }
    // Nothing outside the tile was touched.
    if buf[0] != Pixel32::BLACK.raw() || buf[31 * 128 + 31] != Pixel32::BLACK.raw() {
        return TestResult::Fail("blit wrote outside the tile");
    }
    // The splash is the same sloth: transparent corner, brown centre.
    let (w, h) = (SPLASH_SLOTH.width, SPLASH_SLOTH.height);
    let mut buf2 = vec![Pixel32::WHITE.raw(); (w * h) as usize];
    let ptr2 = buf2.as_mut_ptr();
    // SAFETY: backing buffer outlives the borrow.
    let mut fb2 = unsafe { Framebuffer::new(ptr2, w, h, w) };
    blit(&mut fb2, &SPLASH_SLOTH, 0, 0);
    if buf2[0] != Pixel32::WHITE.raw() {
        return TestResult::Fail("splash corner not transparent");
    }
    if buf2[(h / 2 * w + w / 2) as usize] != Pixel32::rgb(189, 121, 74).raw() {
        return TestResult::Fail("splash centre not sloth brown");
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_graphics_logo_blit_copies_pixels);

fn smoke_graphics_logo_cpu_tiles() -> TestResult {
    use crate::{
        logo::{draw_cpu_tiles, tiles_that_fit, TILE_GAP, TILE_HEIGHT, TILE_WIDTH},
        Framebuffer, Pixel32,
    };
    use alloc::vec;
    if tiles_that_fit(1024) != 11 {
        return TestResult::Fail("1024px should fit 11 tiles");
    }
    if tiles_that_fit(TILE_WIDTH - 1) != 0 {
        return TestResult::Fail("one pixel short of a tile should fit 0 tiles");
    }
    // 4 CPUs on a 1024-wide fb -> 4 tiles, left-aligned.
    let mut buf = vec![Pixel32::BLACK.raw(); 128 * 1024];
    let ptr = buf.as_mut_ptr();
    // SAFETY: backing buffer outlives the borrow.
    let mut fb = unsafe { Framebuffer::new(ptr, 1024, 128, 1024) };
    let drawn = draw_cpu_tiles(&mut fb, 4, 0);
    if drawn != 4 {
        return TestResult::Fail("4 cpus should draw 4 tiles");
    }
    // Each tile's centre is sloth brown; the gaps between tiles stay
    // background on every row.
    let brown = Pixel32::rgb(198, 130, 82).raw();
    for i in 0..4u32 {
        let x = i * (TILE_WIDTH + TILE_GAP) + 40;
        if buf[(22 * 1024 + x) as usize] != brown {
            return TestResult::Fail("tile centre not sloth brown");
        }
    }
    for y in 0..TILE_HEIGHT {
        for x in TILE_WIDTH..TILE_WIDTH + TILE_GAP {
            if buf[(y * 1024 + x) as usize] != Pixel32::BLACK.raw() {
                return TestResult::Fail("gap pixel painted");
            }
        }
    }
    // Unknown CPU count (0) draws exactly one tile.
    let mut buf1 = vec![Pixel32::BLACK.raw(); 128 * 1024];
    let ptr1 = buf1.as_mut_ptr();
    // SAFETY: backing buffer outlives the borrow.
    let mut fb1 = unsafe { Framebuffer::new(ptr1, 1024, 128, 1024) };
    if draw_cpu_tiles(&mut fb1, 0, 0) != 1 {
        return TestResult::Fail("0 cpus should draw 1 tile");
    }
    // One CPU: the single tile is centered, not cornered.
    let centred_x = (1024 - TILE_WIDTH) / 2;
    if buf1[(22 * 1024 + centred_x + 40) as usize] != brown {
        return TestResult::Fail("single tile not centered");
    }
    if (0..TILE_HEIGHT).any(|y| buf1[(y * 1024 + 40) as usize] != Pixel32::BLACK.raw()) {
        return TestResult::Fail("single tile leaked to the corner");
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_graphics_logo_cpu_tiles);

fn smoke_graphics_logo_tiles_cap_and_clip() -> TestResult {
    use crate::{
        logo::{blit, draw_cpu_tiles, BOOT_TILE},
        Framebuffer, Pixel32,
    };
    use alloc::vec;
    // 200px wide, 8 CPUs: only 2 tiles fit — no shrink, no wrap.
    let mut buf = vec![Pixel32::BLACK.raw(); 128 * 200];
    let ptr = buf.as_mut_ptr();
    // SAFETY: backing buffer outlives the borrow.
    let mut fb = unsafe { Framebuffer::new(ptr, 200, 128, 200) };
    if draw_cpu_tiles(&mut fb, 8, 0) != 2 {
        return TestResult::Fail("200px should cap at 2 tiles");
    }
    // Rightmost column untouched: nothing was drawn past the edge.
    for y in 0..128 {
        if buf[y * 200 + 199] != Pixel32::BLACK.raw() {
            return TestResult::Fail("tile wrote past the right edge");
        }
    }
    // A framebuffer narrower than one tile draws nothing at all.
    let mut small = vec![Pixel32::BLACK.raw(); 40 * 40];
    let sptr = small.as_mut_ptr();
    // SAFETY: backing buffer outlives the borrow.
    let mut sfb = unsafe { Framebuffer::new(sptr, 40, 40, 40) };
    if draw_cpu_tiles(&mut sfb, 4, 0) != 0 {
        return TestResult::Fail("40px fb should draw 0 tiles");
    }
    if small.iter().any(|&p| p != Pixel32::BLACK.raw()) {
        return TestResult::Fail("narrow fb was touched");
    }
    // A blit half off the framebuffer clips instead of writing OOB.
    let mut clip = vec![Pixel32::BLACK.raw(); 64 * 64];
    let cptr = clip.as_mut_ptr();
    // SAFETY: backing buffer outlives the borrow.
    let mut cfb = unsafe { Framebuffer::new(cptr, 64, 64, 64) };
    blit(&mut cfb, &BOOT_TILE, 32, 32);
    if clip[(32 + 14) * 64 + (32 + 25)] != Pixel32::rgb(24, 12, 8).raw() {
        return TestResult::Fail("clipped blit pixel wrong");
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_graphics_logo_tiles_cap_and_clip);

fn smoke_graphics_logo_many_cpus_stay_one_row() -> TestResult {
    use crate::{
        logo::{draw_cpu_tiles, tiles_that_fit, TILE_GAP, TILE_HEIGHT, TILE_WIDTH},
        Framebuffer, Pixel32,
    };
    use alloc::vec;
    // A 256-CPU box on a 1024x768 screen: the row caps at what fits
    // on one line (the CPU count is in the title bar) and never wraps.
    const W: u32 = 1024;
    const H: u32 = 4 * TILE_HEIGHT;
    let mut buf = vec![Pixel32::BLACK.raw(); (W * H) as usize];
    let ptr = buf.as_mut_ptr();
    // SAFETY: backing buffer outlives the borrow.
    let mut fb = unsafe { Framebuffer::new(ptr, W, H, W) };
    let fit = tiles_that_fit(W);
    if draw_cpu_tiles(&mut fb, 256, 0) != fit || draw_cpu_tiles(&mut fb, u32::MAX, 0) != fit {
        return TestResult::Fail("many cpus should cap at one row of tiles");
    }
    // Nothing below the one row was painted: no second row.
    if buf[(TILE_HEIGHT * W) as usize..]
        .iter()
        .any(|&p| p != Pixel32::BLACK.raw())
    {
        return TestResult::Fail("tiles wrapped to a second row");
    }
    // And nothing past the last tile on the row itself.
    let row_end = fit * TILE_WIDTH + (fit - 1) * TILE_GAP;
    for y in 0..TILE_HEIGHT {
        for x in row_end..W {
            if buf[(y * W + x) as usize] != Pixel32::BLACK.raw() {
                return TestResult::Fail("tile drawn past the last that fits");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_graphics_logo_many_cpus_stay_one_row);

/// The fb console on a portrait panel with a padded stride (the
/// Pixel 7's 1080x2400 shape at half scale, #5683): text stays
/// inside the visible width, the stride padding and the memory
/// past the last row are never written, and scrolling a screenful
/// of lines keeps the grid bounded.
fn smoke_fb_console_portrait_padded_stride() -> TestResult {
    use crate::{FbConsole, Framebuffer, Pixel32};
    use alloc::vec;
    const W: u32 = 540;
    const H: u32 = 1200;
    const STRIDE: u32 = W + 8;
    const SENTINEL: u32 = 0x5eed_5eed;
    // One guard row past the framebuffer.
    let mut buf = vec![SENTINEL; (STRIDE * (H + 1)) as usize];
    // SAFETY: backing buffer outlives the console.
    let fb = unsafe { Framebuffer::new(buf.as_mut_ptr(), W, H, STRIDE) };
    let mut con = FbConsole::new(fb, Pixel32::WHITE, Pixel32::BLACK);
    if con.cols() == 0 || con.rows() == 0 || con.cols() > W / 8 || con.rows() > H / 8 {
        return TestResult::Fail("portrait console grid out of bounds");
    }
    for _ in 0..400 {
        con.write_bytes(b"panther console line that scrolls the portrait panel\n");
    }
    // Stride padding untouched on every row; guard row untouched.
    for y in 0..H as usize {
        for x in W as usize..STRIDE as usize {
            if buf[y * STRIDE as usize + x] != SENTINEL {
                return TestResult::Fail("console wrote into stride padding");
            }
        }
    }
    if buf[(STRIDE * H) as usize..].iter().any(|&p| p != SENTINEL) {
        return TestResult::Fail("console wrote past the last row");
    }
    // And text actually landed in the visible area.
    let visible = (0..H as usize).any(|y| {
        buf[y * STRIDE as usize..y * STRIDE as usize + W as usize]
            .iter()
            .any(|&p| p == Pixel32::WHITE.raw())
    });
    if !visible {
        return TestResult::Fail("console text not visible on portrait panel");
    }
    TestResult::Pass
}
kernel_test_in!("graphics", smoke_fb_console_portrait_padded_stride);
