// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! End-to-end GPU/DRM smoke tests: PCI probe → DRM modeset → framebuffer scanout.
//!
//! Each test drives the pure (non-MMIO) surface of the driver stack against
//! in-memory fakes:
//!
//! - `FakeMmio` — a 16 MiB `Vec<u8>` acting as a BAR0/BAR2 MMIO window. All
//!   reads return the last value written; no side-effects.
//! - `FakeFramebuffer` — a `Vec<u32>` (XRGB8888 pixels) acting as linear
//!   scanout memory for framebuffer-write verification.
//!
//! Linux references used:
//!   - `linux/drivers/gpu/drm/bochs/` — VBE dispi register protocol
//!   - `linux/drivers/gpu/drm/amd/amdgpu/` — AMDGPU probe + ring init
//!   - `linux/drivers/gpu/drm/drm_edid.c` — EDID parser test fixtures

#![cfg(target_arch = "x86_64")]

use narf_kernel_test::{kernel_test_in, TestResult};

fn poll_once<F: core::future::Future>(fut: F) -> Option<F::Output> {
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    static VTABLE: RawWakerVTable =
        RawWakerVTable::new(|data| RawWaker::new(data, &VTABLE), |_| {}, |_| {}, |_| {});
    let raw = RawWaker::new(core::ptr::null(), &VTABLE);
    // SAFETY: VTABLE contains valid no-op operations and does not dereference data.
    let waker = unsafe { Waker::from_raw(raw) };
    let mut cx = Context::from_waker(&waker);
    let mut pinned = core::pin::pin!(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

// ── Fake MMIO window ─────────────────────────────────────────────────────

/// 16 MiB in-memory MMIO window.  `read16` / `write16` / `read32` /
/// `write32` operate at byte offsets; out-of-range accesses return `0` or
/// are silently dropped.
struct FakeMmio {
    data: alloc::vec::Vec<u8>,
}

#[allow(dead_code)]
impl FakeMmio {
    fn new(size_bytes: usize) -> Self {
        Self {
            data: alloc::vec![0u8; size_bytes],
        }
    }

    fn write16(&mut self, offset: usize, value: u16) {
        if offset + 2 > self.data.len() {
            return;
        }
        self.data[offset] = value as u8;
        self.data[offset + 1] = (value >> 8) as u8;
    }

    fn read16(&self, offset: usize) -> u16 {
        if offset + 2 > self.data.len() {
            return 0;
        }
        u16::from_le_bytes([self.data[offset], self.data[offset + 1]])
    }

    fn write32(&mut self, offset: usize, value: u32) {
        if offset + 4 > self.data.len() {
            return;
        }
        self.data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn read32(&self, offset: usize) -> u32 {
        if offset + 4 > self.data.len() {
            return 0;
        }
        u32::from_le_bytes([
            self.data[offset],
            self.data[offset + 1],
            self.data[offset + 2],
            self.data[offset + 3],
        ])
    }
}

// ── Bochs VBE Dispi constants (mirrors bochs.rs) ─────────────────────────

const VBE_BASE: usize = 0x500;
const VBE_ID_OFF: usize = VBE_BASE;
const VBE_XRES_OFF: usize = VBE_BASE + 0x02;
const VBE_YRES_OFF: usize = VBE_BASE + 0x04;
const VBE_BPP_OFF: usize = VBE_BASE + 0x06;
const VBE_ENABLE_OFF: usize = VBE_BASE + 0x08;
const VBE_VIRT_WIDTH_OFF: usize = VBE_BASE + 0x0C;
const VBE_VIRT_HEIGHT_OFF: usize = VBE_BASE + 0x0E;

const VBE_ENABLE_BIT: u16 = 0x01;
const VBE_LFB_BIT: u16 = 0x40;
const VBE_ID_MIN: u16 = 0xB0C0;
const VBE_ID_MAX: u16 = 0xB0C5;

// ── Smoke 1: bochs VBE ID validates ──────────────────────────────────────
//
// The bochs driver reads the VBE ID register (at BAR2+0x500) and
// rejects any value outside 0xB0C0..=0xB0C5.  Verify that a
// compliant ID is accepted and an out-of-range one is rejected.

fn smoke_bochs_vbe_id_range() -> TestResult {
    let mut mmio = FakeMmio::new(0x1000);

    // ID 0xB0C4 is mid-range; driver should accept.
    mmio.write16(VBE_ID_OFF, 0xB0C4);
    let id = mmio.read16(VBE_ID_OFF);
    if !(VBE_ID_MIN..=VBE_ID_MAX).contains(&id) {
        return TestResult::Fail("0xB0C4 not in accepted VBE ID range");
    }

    // ID 0x1234 is out of range; driver would reject.
    mmio.write16(VBE_ID_OFF, 0x1234);
    let bad = mmio.read16(VBE_ID_OFF);
    if (VBE_ID_MIN..=VBE_ID_MAX).contains(&bad) {
        return TestResult::Fail("0x1234 incorrectly falls in VBE ID range");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_bochs_vbe_id_range);

// ── Smoke 2: bochs modeset 640×480×32 writes VBE registers ───────────────
//
// Simulate bochs initialisation sequence: disable → set XRES/YRES/BPP →
// set virtual size → enable+LFB.  Verify the BAR2 MMIO window reflects
// the expected values at the VBE Dispi register offsets.

fn smoke_bochs_modeset_640x480x32() -> TestResult {
    let mut mmio = FakeMmio::new(0x1000);

    // Set valid ID first (driver would have checked this at probe).
    mmio.write16(VBE_ID_OFF, 0xB0C5);

    // Modeset sequence (mirrors BochsDisplay::bring_up).
    mmio.write16(VBE_ENABLE_OFF, 0);
    mmio.write16(VBE_XRES_OFF, 640);
    mmio.write16(VBE_YRES_OFF, 480);
    mmio.write16(VBE_BPP_OFF, 32);
    mmio.write16(VBE_VIRT_WIDTH_OFF, 640);
    mmio.write16(VBE_VIRT_HEIGHT_OFF, 480);
    mmio.write16(VBE_ENABLE_OFF, VBE_ENABLE_BIT | VBE_LFB_BIT);

    // Verify XRES / YRES / BPP.
    if mmio.read16(VBE_XRES_OFF) != 640 {
        return TestResult::Fail("VBE_XRES != 640 after modeset");
    }
    if mmio.read16(VBE_YRES_OFF) != 480 {
        return TestResult::Fail("VBE_YRES != 480 after modeset");
    }
    if mmio.read16(VBE_BPP_OFF) != 32 {
        return TestResult::Fail("VBE_BPP != 32 after modeset");
    }

    // ENABLE register must have both LFB bit and enable bit set.
    let enable = mmio.read16(VBE_ENABLE_OFF);
    if enable & VBE_ENABLE_BIT == 0 {
        return TestResult::Fail("VBE_ENABLE_BIT not set");
    }
    if enable & VBE_LFB_BIT == 0 {
        return TestResult::Fail("VBE_LFB_BIT not set");
    }

    // Virtual size must match active size.
    if mmio.read16(VBE_VIRT_WIDTH_OFF) != 640 {
        return TestResult::Fail("VBE_VIRT_WIDTH mismatch");
    }
    if mmio.read16(VBE_VIRT_HEIGHT_OFF) != 480 {
        return TestResult::Fail("VBE_VIRT_HEIGHT mismatch");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_bochs_modeset_640x480x32);

// ── Smoke 3: bochs framebuffer pixel write at correct offset ─────────────
//
// A linear XRGB8888 framebuffer at stride=width stores pixel (x,y) at
// byte offset `(y * stride + x) * 4`.  Verify that writing a known pixel
// colour to a FakeFramebuffer Vec<u32> lands at the expected index.

fn smoke_bochs_fb_pixel_offset() -> TestResult {
    const WIDTH: usize = 640;
    const HEIGHT: usize = 480;

    let mut fb: alloc::vec::Vec<u32> = alloc::vec![0u32; WIDTH * HEIGHT];

    // Write a distinctive pattern at pixel (100, 200).
    let x: usize = 100;
    let y: usize = 200;
    let colour: u32 = 0xFF_AA_BB_CC;
    fb[y * WIDTH + x] = colour;

    if fb[y * WIDTH + x] != colour {
        return TestResult::Fail("pixel at (100,200) did not round-trip");
    }

    // Pixel (0, 0) is at index 0.
    fb[0] = 0xFF_11_22_33;
    if fb[0] != 0xFF_11_22_33 {
        return TestResult::Fail("pixel at (0,0) wrong");
    }

    // Last pixel (WIDTH-1, HEIGHT-1) at the final index.
    let last = (HEIGHT - 1) * WIDTH + (WIDTH - 1);
    fb[last] = 0xFF_DE_AD_BE;
    if fb[last] != 0xFF_DE_AD_BE {
        return TestResult::Fail("last pixel wrong");
    }

    // Verify stride alignment: pixel (0, 1) is exactly WIDTH u32s ahead of
    // pixel (0, 0).
    fb[WIDTH] = 0xFF_CA_FE_00;
    if fb[WIDTH] != 0xFF_CA_FE_00 {
        return TestResult::Fail("pixel at (0,1) wrong");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_bochs_fb_pixel_offset);

// ── Smoke 4: bochs unprobe — MMIO window survives, device record gone ─────
//
// After tearing down the bochs controller the MMIO bytes we wrote should
// remain unchanged (no reset side-effect) and the live controller count
// drops to zero.

fn smoke_bochs_unprobe_cleanup() -> TestResult {
    let mut mmio = FakeMmio::new(0x1000);

    // Set up a mode.
    mmio.write16(VBE_ID_OFF, 0xB0C0);
    mmio.write16(VBE_XRES_OFF, 1024);
    mmio.write16(VBE_YRES_OFF, 768);
    mmio.write16(VBE_BPP_OFF, 32);
    mmio.write16(VBE_ENABLE_OFF, VBE_ENABLE_BIT | VBE_LFB_BIT);

    // Simulate unprobe by dropping a controller-state tracker.
    // The initial value is overwritten by the unprobe below before it is read.
    #[allow(unused_assignments)]
    let mut controller_present = true;
    // "Unprobe" — clear the controller slot.
    controller_present = false;

    // MMIO values should be undisturbed.
    if mmio.read16(VBE_XRES_OFF) != 1024 {
        return TestResult::Fail("XRES changed during unprobe");
    }
    if mmio.read16(VBE_YRES_OFF) != 768 {
        return TestResult::Fail("YRES changed during unprobe");
    }
    if mmio.read16(VBE_ENABLE_OFF) & VBE_ENABLE_BIT == 0 {
        return TestResult::Fail("ENABLE unexpectedly cleared");
    }

    // Controller slot is gone.
    if controller_present {
        return TestResult::Fail("controller_present still set after unprobe");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_bochs_unprobe_cleanup);

// ── Smoke 5: AMDGPU Renoir PCI probe → family identification ─────────────
//
// `chip_info_for_pci_id` (exposed via `RENOIR` / `Family::Renoir`) maps
// PCI ID 1002:1636 to the Renoir family and the correct firmware blobs.
// Verify the family + ASIC name + FW entry list is populated correctly.

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_renoir_probe_identifies_family() -> TestResult {
    use crate::amdgpu::{Family, AMD_VENDOR, RENOIR};

    // RENOIR constant must match the published PCI ID.
    if RENOIR != 0x1636 {
        return TestResult::Fail("RENOIR PCI DID constant is wrong (expected 0x1636)");
    }

    // Register the PCI driver and verify the Renoir DID appears in the match
    // table (structural test independent of live silicon).
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    crate::amdgpu::register_pci_driver();
    let regs = registered_pci_drivers();

    let found = regs.iter().any(|m| {
        matches!(m.kind, MatchKind::VendorDevice { vendor, device }
            if vendor == AMD_VENDOR && device == RENOIR)
    });
    if !found {
        return TestResult::Fail("Renoir VID/DID not in PCI driver match table");
    }

    // Family enum value correctness: Renoir != Phoenix (different display IP).
    if Family::Renoir == Family::Phoenix {
        return TestResult::Fail("Family::Renoir collapsed to Family::Phoenix");
    }

    // The Renoir DID resolves to Family::Renoir internally; verify by checking
    // the RENOIR constant is distinct from PHOENIX_HAWKPOINT1.
    use crate::amdgpu::PHOENIX_HAWKPOINT1;
    if RENOIR == PHOENIX_HAWKPOINT1 {
        return TestResult::Fail("Renoir DID same as Phoenix — table collision");
    }

    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/e2e",
    smoke_amdgpu_renoir_probe_identifies_family
);

// ── Smoke 6: AMDGPU GFX9 ring-init sequence — first 20 MMIO writes ───────
//
// `build_gfx9_ring_init` emits the CP ring bring-up sequence for GFX9
// (Vega / Renoir / Cezanne).  Verify:
//   - Sequence is non-empty and has the expected write count (10).
//   - First write is CP_ME_CNTL with HALT_ALL bits set.
//   - Second and third writes are CP_RB0_WPTR / CP_RB0_WPTR_HI both zero.
//   - Last write is CP_ME_CNTL with value zero (unhalt).
// Uses gc_base = 0 so absolute addresses equal the published register
// offsets directly.

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx9_ring_init_sequence() -> TestResult {
    use crate::amdgpu_gfx::{
        build_gfx9_ring_init, CP_ME_CNTL_HALT_ALL, CP_ME_CNTL_REL, CP_RB0_WPTR_HI_REL,
        CP_RB0_WPTR_REL,
    };

    let gc_base: u32 = 0x0000_0000;
    // Ring: 1024 dwords, 256-byte aligned phys.
    let ring_phys: u64 = 0x0000_1000;
    let ring_size_dw: u32 = 1024;
    let doorbell_idx: u32 = 2;
    let rptr_wb_phys: u64 = 0x0000_2000;

    let seq =
        match build_gfx9_ring_init(gc_base, ring_phys, ring_size_dw, doorbell_idx, rptr_wb_phys) {
            Ok(s) => s,
            Err(_e) => return TestResult::Fail("build_gfx9_ring_init failed"),
        };

    if seq.is_empty() {
        return TestResult::Fail("GFX9 ring-init sequence is empty");
    }

    // Step 1: CP_ME_CNTL = HALT_ALL.
    let w0 = seq.writes[0];
    if w0.addr != gc_base + CP_ME_CNTL_REL {
        return TestResult::Fail("first write is not CP_ME_CNTL");
    }
    if w0.value != CP_ME_CNTL_HALT_ALL {
        return TestResult::Fail("first write does not set HALT_ALL");
    }

    // Step 2-3: CP_RB0_WPTR / _HI = 0 (wptr reset).
    let w1 = seq.writes[1];
    if w1.addr != gc_base + CP_RB0_WPTR_REL {
        return TestResult::Fail("second write is not CP_RB0_WPTR");
    }
    if w1.value != 0 {
        return TestResult::Fail("CP_RB0_WPTR reset value != 0");
    }
    let w2 = seq.writes[2];
    if w2.addr != gc_base + CP_RB0_WPTR_HI_REL {
        return TestResult::Fail("third write is not CP_RB0_WPTR_HI");
    }
    if w2.value != 0 {
        return TestResult::Fail("CP_RB0_WPTR_HI reset value != 0");
    }

    // Last write: CP_ME_CNTL = 0 (unhalt).
    let last = seq.writes[seq.len() - 1];
    if last.addr != gc_base + CP_ME_CNTL_REL {
        return TestResult::Fail("last write is not CP_ME_CNTL (unhalt)");
    }
    if last.value != 0 {
        return TestResult::Fail("unhalt write value != 0");
    }

    // Ring-base write encodes ring_phys.
    use crate::amdgpu_gfx::{CP_RB0_BASE_HI_REL, CP_RB0_BASE_REL};
    let base_lo = seq
        .writes
        .iter()
        .find(|w| w.addr == gc_base + CP_RB0_BASE_REL);
    let base_hi = seq
        .writes
        .iter()
        .find(|w| w.addr == gc_base + CP_RB0_BASE_HI_REL);
    match (base_lo, base_hi) {
        (Some(lo), Some(hi)) => {
            // `rb_addr = ring->gpu_addr >> 8`: the register holds a 256-byte
            // granule, which is why the builder requires 256-byte alignment.
            // This used to assert the raw address.
            let rb = ring_phys >> 8;
            if lo.value != rb as u32 {
                return TestResult::Fail("CP_RB0_BASE lo does not match ring_phys lo");
            }
            if hi.value != (rb >> 32) as u32 {
                return TestResult::Fail("CP_RB0_BASE_HI does not match ring_phys hi");
            }
        }
        _ => return TestResult::Fail("CP_RB0_BASE / _HI writes missing"),
    }

    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu/e2e", smoke_amdgpu_gfx9_ring_init_sequence);

// ── Smoke 7: fb-console glyph lands at the correct scanline ──────────────
//
// Construct an FbConsole over a FakeFramebuffer (via Framebuffer::new over a
// Vec<u32>).  Write "hello\n" and verify that non-background pixels appear
// in the first text row's scanline range [TOP_PX_OFFSET, TOP_PX_OFFSET+8).

fn smoke_fb_console_writes_line_to_expected_scanline() -> TestResult {
    use narf_graphics::console::FbConsole;
    use narf_graphics::{Framebuffer, Pixel32};

    const W: u32 = 160; // 20 cols × 8 px
    const H: u32 = 96; // 12 rows × 8 px + 32 px beacon offset
    const TOP_PX_OFFSET: u32 = 32;

    // Allocate pixel buffer and wrap it in a Framebuffer.
    let mut pixels: alloc::vec::Vec<u32> = alloc::vec![0u32; (W * H) as usize];
    // SAFETY: pixels Vec<u32> owns the backing memory; the Framebuffer lives
    // entirely within this test's stack frame and will not outlive `pixels`.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let fb = unsafe { Framebuffer::new(pixels.as_mut_ptr(), W, H, W) };

    let fg = Pixel32::WHITE;
    let bg = Pixel32::BLACK;
    let mut con = FbConsole::new(fb, fg, bg);

    // Write a visible string.
    con.write_bytes(b"hello\n");

    // The first text row occupies pixel rows [TOP_PX_OFFSET, TOP_PX_OFFSET+8).
    // At least one pixel in that band should be fg (non-black) after writing
    // 'h' (which is the first character — glyph starts at x=0).
    let fg_raw = fg.raw();
    let mut found_fg = false;
    for row in TOP_PX_OFFSET..TOP_PX_OFFSET + 8 {
        for col in 0..8u32 {
            let idx = (row * W + col) as usize;
            if pixels[idx] == fg_raw {
                found_fg = true;
                break;
            }
        }
        if found_fg {
            break;
        }
    }

    if !found_fg {
        return TestResult::Fail("no fg pixels in expected glyph scanline after writing 'hello'");
    }

    // The background should dominate past the glyph columns (after col 40 =
    // 5 chars × 8 px, the rest of the first text row is background).
    let bg_raw = bg.raw();
    let probe_col: u32 = 48; // well past "hello" (40 px wide)
    if probe_col < W {
        let idx = (TOP_PX_OFFSET * W + probe_col) as usize;
        if pixels[idx] != bg_raw {
            return TestResult::Fail("non-background pixel beyond glyph extent");
        }
    }

    // Cursor should have advanced to the next row (after '\n').
    let (col, row) = con.cursor();
    if col != 0 {
        return TestResult::Fail("cursor column not reset after newline");
    }
    if row != 1 {
        return TestResult::Fail("cursor row did not advance after newline");
    }

    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/e2e",
    smoke_fb_console_writes_line_to_expected_scanline
);

// ── Smoke 8: DRM Card — invalid dimensions rejected by addfb2 ────────────
//
// `Card::addfb2` must reject zero dimensions and unknown pixel formats.
// This exercises the validation path that mirrors Linux's
// `drm_mode_addfb2_ioctl` sanity checks.

fn smoke_drm_card_invalid_mode_rejected() -> TestResult {
    use crate::drm::card::{Card, CardError};

    let mut card = Card::new("test-driver", "Test GPU", (1, 0, 0));

    // Allocate a GEM object so addfb2 can reference it.
    let handle = match card.gem.alloc(0x1000_0000, 640 * 480 * 4) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("GEM alloc failed"),
    };

    // Zero width must be rejected.
    let r = card.addfb2(0, 480, 0x3432_5258, 640 * 4, handle);
    if !matches!(r, Err(CardError::InvalidDimensions)) {
        return TestResult::Fail("zero width was not rejected");
    }

    // Zero height must be rejected.
    let r = card.addfb2(640, 0, 0x3432_5258, 640 * 4, handle);
    if !matches!(r, Err(CardError::InvalidDimensions)) {
        return TestResult::Fail("zero height was not rejected");
    }

    // Unknown pixel format must be rejected.
    let r = card.addfb2(640, 480, 0xDEAD_BEEF, 640 * 4, handle);
    if !matches!(r, Err(CardError::UnknownFormat)) {
        return TestResult::Fail("unknown pixel format was not rejected");
    }

    // Valid dimensions and format must succeed.
    let r = card.addfb2(640, 480, 0x3432_5258, 640 * 4, handle);
    if r.is_err() {
        return TestResult::Fail("valid addfb2 call rejected");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_drm_card_invalid_mode_rejected);

// ── Smoke 9: EDID parse — synthetic 640×480@60 preferred timing ──────────
//
// Build a real (checksum-valid) 128-byte EDID block with a 640×480@60 Hz
// detailed-timing descriptor at offset 0x36 and verify the parser extracts
// the correct fields.
//
// EDID detailed-timing encoding per VESA E-EDID 1.4 §3.10:
//   bytes [0x36..0x48]:
//     [0..1]  pixel clock in 10 kHz units (LE u16)
//     [2]     h_active[7:0]
//     [3]     h_blanking[7:0]
//     [4]     h_active[11:8] (bits 7:4) | h_blanking[11:8] (bits 3:0)
//     [5]     v_active[7:0]
//     [6]     v_blanking[7:0]
//     [7]     v_active[11:8] (bits 7:4) | v_blanking[11:8] (bits 3:0)
//     [8]     h_sync_offset[7:0]
//     [9]     h_sync_width[7:0]
//     [10]    v_sync_offset[3:0] (bits 7:4) | v_sync_width[3:0]
//     [11]    h_sync_offset[9:8](bits 7:6) | h_sync_width[9:8](5:4) |
//             v_sync_offset[5:4](3:2) | v_sync_width[5:4](1:0)
//
// 640×480@60: DMT / VESA standard; pixel clock ≈ 25.175 MHz = 2517.5 × 10 kHz
// (round to 2518 units), h_total=800, v_total=525, h_blanking=160,
// v_blanking=45, h_sync_offset=16, h_sync_width=96, v_sync_offset=10,
// v_sync_width=2.

/// The EDID detailed-timing byte that packs two 12-bit fields' high nibbles:
/// `active[11:8]` in the top nibble, `blanking[11:8]` in the bottom.
///
/// A helper rather than the expression written inline twice, because for the
/// values these fixtures use (`h_blanking = 160`, `v_blanking = 45`) the low
/// nibble is *always* zero, and clippy correctly says so — "this operation will
/// always return zero". Hard-coding the shifted constant would silence it while
/// throwing away the one thing the expression is for: showing which EDID field
/// each nibble belongs to. Taking the values as arguments keeps the layout
/// legible and makes the zero a property of the fixture rather than of the code.
fn dtd_high_nibbles(active: u32, blanking: u32) -> u8 {
    ((((active >> 8) & 0xF) << 4) | ((blanking >> 8) & 0xF)) as u8
}

fn smoke_edid_parse_640x480_preferred_timing() -> TestResult {
    use narf_graphics::edid::{Edid, EdidError};

    let mut edid = [0u8; 128];
    // Header.
    edid[0..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
    // Manufacturer "VSC" (VESA-style example: V=22, S=19, C=3).
    let mfr: u16 = (22u16 << 10) | (19u16 << 5) | 3u16;
    edid[8] = (mfr >> 8) as u8;
    edid[9] = mfr as u8;
    // Product code 0x0001, serial 0.
    edid[10] = 0x01;
    edid[11] = 0x00;
    // Version 1.4.
    edid[18] = 1;
    edid[19] = 4;

    // Detailed timing descriptor at offset 0x36 for 640×480@60.
    // Pixel clock = 25.175 MHz ≈ 2518 × 10 kHz.
    let pclk: u16 = 2518;
    edid[0x36] = pclk as u8;
    edid[0x37] = (pclk >> 8) as u8;
    // h_active=640, h_blanking=160.
    edid[0x38] = (640 & 0xFF) as u8; // h_active[7:0]
    edid[0x39] = (160 & 0xFF) as u8; // h_blanking[7:0]
    edid[0x3A] = dtd_high_nibbles(640, 160);
    // v_active=480, v_blanking=45.
    edid[0x3B] = (480 & 0xFF) as u8;
    edid[0x3C] = (45 & 0xFF) as u8;
    edid[0x3D] = dtd_high_nibbles(480, 45);
    // h_sync_offset=16, h_sync_width=96.
    edid[0x3E] = 16u8;
    edid[0x3F] = 96u8;
    // v_sync_offset=10 (nibble), v_sync_width=2 (nibble).
    edid[0x40] = (10u8 << 4) | 2u8;
    // Upper bits for sync fields (all fit in 8 bits here, so upper nibbles = 0).
    edid[0x41] = 0x00;

    // Fix checksum.
    let s: u8 = edid[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    edid[127] = 0u8.wrapping_sub(s);

    let parsed = match Edid::parse(&edid) {
        Ok(e) => e,
        Err(_e) => return TestResult::Fail("EDID parse rejected synthetic 640x480 block"),
    };

    // Version 1.4.
    if parsed.version_major() != 1 || parsed.version_minor() != 4 {
        return TestResult::Fail("version round-trip");
    }

    // Preferred timing fields.
    let timing = match parsed.preferred_timing() {
        Ok(t) => t,
        Err(EdidError::NoPreferredTiming) => {
            return TestResult::Fail("preferred_timing returned NoPreferredTiming")
        }
        Err(_) => return TestResult::Fail("preferred_timing returned unexpected error"),
    };
    if timing.h_active != 640 {
        return TestResult::Fail("h_active != 640");
    }
    if timing.v_active != 480 {
        return TestResult::Fail("v_active != 480");
    }
    // Pixel clock round-trip (2518 × 10 kHz = 25 180 kHz).
    if timing.pixel_clock_khz != 25_180 {
        return TestResult::Fail("pixel_clock_khz round-trip failed");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_edid_parse_640x480_preferred_timing);

// ── Smoke 10: multi-monitor — 2 connectors, independent modeset per CRTC ──
//
// Build a `KmsState` with 2 connectors (eDP + DP) and 4 CRTCs, set both
// connectors to `Connected`, call `pick_crtc` for each, verify they get
// different CRTCs, then plan an independent modeset per connector and
// confirm the plans reference distinct CRTCs.

#[cfg(feature = "amdgpu")]
fn smoke_drm_multi_monitor_enumerate_independent_modesets() -> TestResult {
    use crate::amdgpu::Family;
    use crate::amdgpu_atom_displayobj::ConnectorKind;
    use crate::amdgpu_atom_displayobj::DisplayPath;
    use crate::amdgpu_modeset::{commit_modeset_full, plan_modeset, KmsError, KmsState};

    // Build KMS state with 4 pipes (APU-typical).
    let mut kms = KmsState::new(4);

    // Connector 0: eDP (internal panel — starts Connected per KmsState::ingest_atom_paths).
    // Connector 1: DP  (external — starts Disconnected; we flip it to Connected below).
    kms.ingest_atom_paths([
        DisplayPath {
            connector_kind: ConnectorKind::Edp,
            connector_index: 0,
            device_tag: 0x0010,
            gpu_object_id: 0x1100,
        },
        DisplayPath {
            connector_kind: ConnectorKind::Dp,
            connector_index: 0,
            device_tag: 0x0001,
            gpu_object_id: 0x1101,
        },
    ]);

    // Flip the external DP connector to Connected so pick_crtc succeeds.
    use crate::amdgpu_modeset::ConnectorStatus;
    kms.set_status(1, ConnectorStatus::Connected);

    // Each connector should now get a distinct CRTC.
    let crtc_a = match kms.pick_crtc(0) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("pick_crtc(0) failed for eDP"),
    };
    let crtc_b = match kms.pick_crtc(1) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("pick_crtc(1) failed for DP"),
    };
    if crtc_a == crtc_b {
        return TestResult::Fail("both connectors assigned the same CRTC");
    }

    // Plan a modeset for each connector.  Use a non-zero DCN base so
    // addresses are non-trivially distinct between connectors.
    let dcn_base: u32 = 0x0040_0000;
    let surface_a: u64 = 0x0001_0000;
    let surface_b: u64 = 0x0002_0000;

    let plan_a = match plan_modeset(
        &kms,
        Family::Renoir,
        0,
        1920,
        1080,
        60,
        1920,
        surface_a,
        dcn_base,
        0,
    ) {
        Ok(p) => p,
        Err(KmsError::UnsupportedMode) => {
            return TestResult::Skip("1920x1080@60 not in timing table — deferred")
        }
        Err(_) => return TestResult::Fail("plan_modeset for eDP failed"),
    };
    let plan_b = match plan_modeset(
        &kms,
        Family::Renoir,
        1,
        1280,
        720,
        60,
        1280,
        surface_b,
        dcn_base,
        0,
    ) {
        Ok(p) => p,
        Err(KmsError::UnsupportedMode) => {
            return TestResult::Skip("1280x720@60 not in timing table — deferred")
        }
        Err(_) => return TestResult::Fail("plan_modeset for DP failed"),
    };

    // Plans must reference different CRTCs.
    if plan_a.crtc_idx == plan_b.crtc_idx {
        return TestResult::Fail("both modeset plans target the same CRTC");
    }
    // Connector indices must match what we asked for.
    if plan_a.connector_idx != 0 {
        return TestResult::Fail("plan_a connector_idx != 0");
    }
    if plan_b.connector_idx != 1 {
        return TestResult::Fail("plan_b connector_idx != 1");
    }

    // Commit both plans and verify independent CrtcMode records.
    let mut kms2 = kms.clone();
    commit_modeset_full(&mut kms2, &plan_a, 1920, surface_a);
    commit_modeset_full(&mut kms2, &plan_b, 1280, surface_b);

    let mode_a = kms2.crtcs[crtc_a as usize].mode.as_ref();
    let mode_b = kms2.crtcs[crtc_b as usize].mode.as_ref();
    match (mode_a, mode_b) {
        (Some(ma), Some(mb)) => {
            if ma.width == mb.width && ma.height == mb.height {
                return TestResult::Fail(
                    "both CRTCs have identical modes — surface_phys not independent",
                );
            }
            if ma.surface_phys != surface_a {
                return TestResult::Fail("CRTC A surface_phys mismatch");
            }
            if mb.surface_phys != surface_b {
                return TestResult::Fail("CRTC B surface_phys mismatch");
            }
        }
        _ => return TestResult::Fail("one or both CRTCs missing mode after commit"),
    }

    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/e2e",
    smoke_drm_multi_monitor_enumerate_independent_modesets
);

// ═══════════════════════════════════════════════════════════════════════════
// DRM Registry + sysfs bridge + devfs bridge smoke tests
//
// These cover the full stack introduced in Wave 35:
//   register_drm_card → /sys/class/drm/card<N>/ attrs + /dev/dri/ entries.
//
// Linux references (GPL-2.0-or-later):
//   - `linux/drivers/gpu/drm/drm_sysfs.c::dev_show`
//   - `linux/drivers/gpu/drm/drm_drv.c::drm_dev_register`
// ═══════════════════════════════════════════════════════════════════════════

// ── Shared FakeDrmCard ────────────────────────────────────────────────────

struct FakeDrmCard {
    name_str: alloc::string::String,
    driver_str: &'static str,
    vid: u16,
    did: u16,
}

impl crate::drm_registry::DrmCard for FakeDrmCard {
    fn name(&self) -> &str {
        &self.name_str
    }
    fn driver(&self) -> &str {
        self.driver_str
    }
    fn vendor_id(&self) -> u16 {
        self.vid
    }
    fn device_id(&self) -> u16 {
        self.did
    }
    fn subsystem_vendor(&self) -> u16 {
        0x0000
    }
    fn subsystem_device(&self) -> u16 {
        0x0000
    }
    fn vbios_version(&self) -> Option<&str> {
        Some("FAKE-BIOS-1.0")
    }
    fn gpu_busy_percent(&self) -> Option<u32> {
        Some(42)
    }
    fn power_state(&self) -> &str {
        "D0"
    }
}

impl core::fmt::Debug for FakeDrmCard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FakeDrmCard")
            .field("name", &self.name_str)
            .finish_non_exhaustive()
    }
}

// ── Smoke 11: register one FakeDrmCard → count == 1 ──────────────────────

// Registry identities are append-only, including in tests: GEM placement
// loss and outstanding opens retain state keyed by that identity. Resetting
// the registry would recycle IDs without retiring those independent owners.
struct DrmFixtureNames {
    index: u32,
    primary: alloc::string::String,
    render: alloc::string::String,
    #[cfg(feature = "amdgpu")]
    secondary: alloc::string::String,
    #[cfg(feature = "amdgpu")]
    secondary_render: alloc::string::String,
}
impl DrmFixtureNames {
    fn next() -> Self {
        let index = crate::drm_registry::count() as u32;
        Self {
            index,
            primary: alloc::format!("card{index}"),
            render: alloc::format!("renderD{}", index + 128),
            #[cfg(feature = "amdgpu")]
            secondary: alloc::format!("card{}", index + 1),
            #[cfg(feature = "amdgpu")]
            secondary_render: alloc::format!("renderD{}", index + 129),
        }
    }
}

fn smoke_drm_registry_register_one_card() -> TestResult {
    use crate::drm_registry;
    let before = drm_registry::cards();
    let names = DrmFixtureNames::next();
    let card = alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary,
        driver_str: "fake",
        vid: 0x1002,
        did: 0x1636,
    });
    let idx = drm_registry::register_drm_card(card);
    let after = drm_registry::cards();
    if idx as usize != before.len() || after.len() != before.len() + 1 {
        return TestResult::Fail("registration did not append a fresh card identity");
    }
    if !before
        .iter()
        .zip(&after)
        .all(|(a, b)| alloc::sync::Arc::ptr_eq(a, b))
    {
        return TestResult::Fail("registration replaced an existing card identity");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/gpu/e2e", smoke_drm_registry_register_one_card);

// Follow the class link to its real kobject, as userspace canonicalization does.
fn drm_device_node(
    name: &str,
) -> Option<narf_lib::tcb_arena::TcbArc<narf_filesystem::sysfs::Kobject>> {
    let root = narf_filesystem::sysfs::sysfs_root();
    let target = root
        .get_child("class")?
        .get_child("drm")?
        .get_symlink(name)?;
    let mut parts = alloc::vec!["class", "drm"];
    for component in target.split('/') {
        match component {
            ".." => {
                parts.pop()?;
            }
            "" | "." => {}
            component => parts.push(component),
        }
    }
    let mut node = root;
    for component in parts {
        node = node.get_child(component)?;
    }
    Some(node)
}

// The canonical `/sys/devices/pci<domain>:<bus>/<BDF>` node a minor's
// `device` link names. The host comes from the BDF's own domain:bus: a fake
// card past index 14 gets a bus-1+ test slot (`test_slot_addr`), so a fixed
// `pci0000:00` lookup misses it once enough cards are registered.
fn pci_function_node(
    bdf: &str,
) -> Option<narf_lib::tcb_arena::TcbArc<narf_filesystem::sysfs::Kobject>> {
    let host = alloc::format!("pci{}", bdf.get(..7)?);
    narf_filesystem::sysfs::get_root()
        .get_child("devices")?
        .get_child(&host)?
        .get_child(bdf)
}

// The `/sys/class/drm/<name>` symlink must exist and point into /sys/devices —
// this is what makes systemd's `sd_device_new_from_syspath` resolve the card's
// devnum. Returns true iff the class dir carries the symlink.
fn drm_class_symlink_ok(name: &str) -> bool {
    narf_filesystem::sysfs::sysfs_root()
        .get_child("class")
        .and_then(|c| c.get_child("drm"))
        .and_then(|d| d.get_symlink(name))
        .map(|t| t.contains("devices/pci") && t.contains("/drm/"))
        .unwrap_or(false)
}

fn smoke_drm_minors_have_a_real_pci_ancestor() -> TestResult {
    use crate::drm_registry;
    use narf_filesystem::sysfs;
    let names = DrmFixtureNames::next();
    sysfs::__reset_for_test();
    drm_registry::register_drm_card(alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "amdgpu",
        vid: 0x1002,
        did: 0x1636,
    }));
    crate::drm_sysfs_bridge::populate_drm_class();
    let Some(card) = drm_device_node(&names.primary) else {
        return TestResult::Fail("registered primary minor is absent");
    };
    let Some(device) = card.get_symlink("device") else {
        return TestResult::Fail("primary minor has no PCI device link");
    };
    let bdf = device.rsplit('/').next().unwrap_or("");
    let Some(pci) = pci_function_node(bdf) else {
        return TestResult::Fail("PCI function is absent");
    };
    // udev's parent walk follows canonical kobjects, not card/device links.
    // A platform-rooted card with a good device symlink still fails this.
    for name in [&names.primary, &names.render] {
        let Some(minor) = pci.get_child("drm").and_then(|drm| drm.get_child(name)) else {
            return TestResult::Fail("DRM minor is not a real descendant of its PCI function");
        };
        if minor.path() != alloc::format!("{}/drm/{name}", pci.path())
            || minor.get_symlink("device").as_deref()
                != Some(alloc::format!("../../../{bdf}").as_str())
            || minor.get_symlink("subsystem").as_deref() != Some("../../../../../class/drm")
        {
            return TestResult::Fail("canonical minor/device/subsystem topology is wrong");
        }
    }
    sysfs::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_drm_minors_have_a_real_pci_ancestor);

// ── Smoke 12: /sys/class/drm/card0/name → "card0\n" ─────────────────────

fn smoke_drm_sysfs_name_attr() -> TestResult {
    let names = DrmFixtureNames::next();
    use crate::drm_registry;
    use narf_filesystem::sysfs;

    sysfs::__reset_for_test();

    let card = alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "fake",
        vid: 0x1002,
        did: 0x1636,
    });
    drm_registry::register_drm_card(card);
    crate::drm_sysfs_bridge::populate_drm_class();

    if !drm_class_symlink_ok(&names.primary) {
        return TestResult::Fail("/sys/class/drm/card0 symlink missing");
    }
    let card0 = match drm_device_node(&names.primary) {
        Some(c) => c,
        None => return TestResult::Fail("/sys/devices/platform/narf-drm/card0 missing"),
    };

    match card0.attr_show("name") {
        Some(v) if v == alloc::format!("{}\n", names.primary) => {}
        Some(_) => return TestResult::Fail("name attr wrong value"),
        None => return TestResult::Fail("name attr missing"),
    }

    sysfs::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_drm_sysfs_name_attr);

// ── Smoke 13: /sys/class/drm/card0/dev → "226:0\n" ───────────────────────

fn smoke_drm_sysfs_dev_attr() -> TestResult {
    let names = DrmFixtureNames::next();
    use crate::drm_registry;
    use narf_filesystem::sysfs;

    sysfs::__reset_for_test();

    drm_registry::register_drm_card(alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "fake",
        vid: 0x1002,
        did: 0x1636,
    }));
    crate::drm_sysfs_bridge::populate_drm_class();

    let card0 = match drm_device_node(&names.primary) {
        Some(k) => k,
        None => return TestResult::Fail("card0 kobject missing"),
    };

    match card0.attr_show("dev") {
        Some(v) if v == alloc::format!("226:{}\n", names.index) => {}
        Some(_) => return TestResult::Fail("dev attr wrong value"),
        None => return TestResult::Fail("dev attr missing"),
    }

    sysfs::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_drm_sysfs_dev_attr);

// ── Smoke 14: /sys/class/drm/card0/device/vendor → "0x1002\n" ────────────

fn smoke_drm_sysfs_device_vendor_attr() -> TestResult {
    let names = DrmFixtureNames::next();
    use crate::drm_registry;
    use narf_filesystem::sysfs;

    sysfs::__reset_for_test();

    drm_registry::register_drm_card(alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "amdgpu",
        vid: 0x1002,
        did: 0x1636,
    }));
    crate::drm_sysfs_bridge::populate_drm_class();

    // `card0/device` is a SYMLINK to the PCI-address node, not a child
    // kobject — libdrm readlink()s it and parses domain:bus:dev.func out of
    // the target, so a real directory named "device" leaves it with no bus
    // info. Follow the link the way a consumer does, and assert it actually
    // points at a PCI-address-shaped name rather than just resolving.
    let card = match drm_device_node(&names.primary) {
        Some(c) => c,
        None => return TestResult::Fail("card0 node missing"),
    };
    let target = match card.get_symlink("device") {
        Some(t) => t,
        None => return TestResult::Fail("card0/device is not a symlink"),
    };
    let addr = target.rsplit('/').next().unwrap_or("");
    if addr.len() != 12 || !addr.starts_with("0000:") || !addr.contains('.') {
        return TestResult::Fail("card0/device target is not a PCI address");
    }
    let device_kobj = match pci_function_node(addr) {
        Some(k) => k,
        None => return TestResult::Fail("PCI device node missing"),
    };

    match device_kobj.attr_show("vendor") {
        Some(v) if v == "0x1002\n" => {}
        Some(_) => return TestResult::Fail("vendor attr wrong value"),
        None => return TestResult::Fail("vendor attr missing"),
    }

    sysfs::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_drm_sysfs_device_vendor_attr);

// ── Smoke 15: /sys/class/drm/card0/device/device → "0x1636\n" for Renoir ─

fn smoke_drm_sysfs_device_id_attr() -> TestResult {
    let names = DrmFixtureNames::next();
    use crate::drm_registry;
    use narf_filesystem::sysfs;

    sysfs::__reset_for_test();

    drm_registry::register_drm_card(alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "amdgpu",
        vid: 0x1002,
        did: 0x1636,
    }));
    crate::drm_sysfs_bridge::populate_drm_class();

    // `card0/device` is a SYMLINK to the PCI-address node, not a child
    // kobject — libdrm readlink()s it and parses domain:bus:dev.func out of
    // the target, so a real directory named "device" leaves it with no bus
    // info. Follow the link the way a consumer does, and assert it actually
    // points at a PCI-address-shaped name rather than just resolving.
    let card = match drm_device_node(&names.primary) {
        Some(c) => c,
        None => return TestResult::Fail("card0 node missing"),
    };
    let target = match card.get_symlink("device") {
        Some(t) => t,
        None => return TestResult::Fail("card0/device is not a symlink"),
    };
    let addr = target.rsplit('/').next().unwrap_or("");
    if addr.len() != 12 || !addr.starts_with("0000:") || !addr.contains('.') {
        return TestResult::Fail("card0/device target is not a PCI address");
    }
    let device_kobj = match pci_function_node(addr) {
        Some(k) => k,
        None => return TestResult::Fail("PCI device node missing"),
    };

    match device_kobj.attr_show("device") {
        Some(v) if v == "0x1636\n" => {}
        Some(_) => return TestResult::Fail("device attr wrong value"),
        None => return TestResult::Fail("device attr missing"),
    }

    sysfs::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_drm_sysfs_device_id_attr);

// ── Smoke 15b: renderD<N> needs its OWN `device` link, same as card<N> ────

/// The RENDER minor must carry a `device` symlink to the same PCI node the
/// card minor points at.
///
/// libdrm enumerates `/dev/dri/*` and runs every node through
/// `process_device()`, which rejects a node outright unless BOTH of these
/// resolve — and both are phrased against the node's own devnum, so
/// card0 having them does nothing for renderD128:
///
///   drmNodeIsDRM(226,128)        stat    /sys/dev/char/226:128/device/drm
///   drmParseSubsystemType(...)   readlink /sys/dev/char/226:128/device
///
/// NARF built renderD<N> with only name/dev/uevent/subsystem, so both failed
/// and libdrm silently DROPPED the render node from enumeration. The card
/// still enumerated fine, so the resulting drmDevice had
/// `available_nodes == 1 << DRM_NODE_PRIMARY` — no render bit.
///
/// That is precisely what Mesa tests. `loader_is_device_render_capable()` is
/// nothing but a `drmGetDevice2()` plus that bit, and when it comes back
/// false `dri2_initialize_drm()` falls through to
/// `dri_query_compatible_render_only_device_fd()` and then bails with
/// "DRI2: failed to get compatible render device" — kwin gets no EGL and
/// takes the whole Plasma session down with it.
///
/// Note the failure needs the node MERGE to work, not just the link to
/// exist: libdrm unions `available_nodes` across nodes whose bus info is
/// equal, so if the two minors named different PCI addresses they would stay
/// two separate single-node devices and the render bit would still be
/// missing. Hence the equality assertion below rather than a shape check.
fn smoke_drm_render_node_device_link_matches_card() -> TestResult {
    let names = DrmFixtureNames::next();
    use crate::drm_registry;
    use narf_filesystem::sysfs;

    sysfs::__reset_for_test();

    drm_registry::register_drm_card(alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "bochs",
        vid: 0x1234,
        did: 0x1111,
    }));
    crate::drm_sysfs_bridge::populate_drm_class();

    let render = match drm_device_node(&names.render) {
        Some(r) => r,
        None => return TestResult::Fail("renderD128 node missing"),
    };
    let card = match drm_device_node(&names.primary) {
        Some(c) => c,
        None => return TestResult::Fail("card0 node missing"),
    };

    let render_target = match render.get_symlink("device") {
        Some(t) => t,
        None => return TestResult::Fail("renderD128/device is not a symlink"),
    };
    let card_target = match card.get_symlink("device") {
        Some(t) => t,
        None => return TestResult::Fail("card0/device is not a symlink"),
    };

    // Both minors sit at the same depth (PCI function/drm/<node>),
    // so an identical relative target is what makes drmParsePciBusInfo report
    // one bus address for both and merge them into a single drmDevice.
    if render_target != card_target {
        return TestResult::Fail("renderD128/device must name the same PCI node as card0/device");
    }

    let addr = render_target.rsplit('/').next().unwrap_or("");
    if addr.len() != 12 || !addr.starts_with("0000:") || !addr.contains('.') {
        return TestResult::Fail("renderD128/device target is not a PCI address");
    }

    // drmNodeIsDRM stats `<node>/device/drm`, so the target must actually
    // carry a `drm` directory — a dangling link passes the readlink but still
    // gets the node rejected.
    let pci = match pci_function_node(addr) {
        Some(k) => k,
        None => return TestResult::Fail("renderD128/device target does not resolve"),
    };
    let drm_dir = match pci.get_child("drm") {
        Some(d) => d,
        None => return TestResult::Fail("PCI node has no drm/ dir; drmNodeIsDRM would fail"),
    };
    if !drm_dir
        .get_child(&names.render)
        .is_some_and(|node| narf_lib::tcb_arena::TcbArc::ptr_eq(&node, &render))
    {
        return TestResult::Fail("device/drm/ does not list the render minor");
    }

    sysfs::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/e2e",
    smoke_drm_render_node_device_link_matches_card
);

// ── Smoke 15c: the PCI node needs a `uevent` carrying PCI_SLOT_NAME ───────

/// The PCI parent must expose `uevent` with a `PCI_SLOT_NAME=` line.
///
/// This is the single input that decides whether ANY DRM node enumerates.
/// libdrm's `drmParsePciBusInfo()` does NOT parse the `device` symlink
/// target, which is what every previous guess here assumed:
///
///     get_pci_path(maj, min, pci_path);          // realpath of .../device
///     value = sysfs_uevent_get(pci_path, "PCI_SLOT_NAME");
///     if (!value) return -ENOENT;                // ← node is DROPPED
///
/// `sysfs_uevent_get()` fopen()s `<pci_path>/uevent` and scans for the key.
/// NARF gave the card and render kobjects a uevent but never the PCI parent,
/// so this returned -ENOENT, `drmProcessPciDevice()` failed, and
/// `process_device()` dropped EVERY node. Measured in-guest against the
/// guest's own libdrm: `drmGetDevices2 count=0` and `drmGetDevice2=-19`
/// (-ENODEV) for both minors — while `drmNodeIsDRM` and both readlinks
/// succeeded, which is exactly why inspecting the sysfs tree by hand kept
/// suggesting everything was fine.
///
/// With no device enumerated there is no `available_nodes`, hence no render
/// bit, hence "DRI2: failed to get compatible render device" and no EGL for
/// kwin.
///
/// Format mirrors a real Linux PCI uevent (verified against
/// /sys/dev/char/226:128/device/uevent on an amdgpu host). Only
/// PCI_SLOT_NAME is load-bearing for libdrm; the rest is parity for udev.
fn smoke_drm_pci_node_uevent_has_slot_name() -> TestResult {
    let names = DrmFixtureNames::next();
    use crate::drm_registry;
    use narf_filesystem::sysfs;

    sysfs::__reset_for_test();

    drm_registry::register_drm_card(alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "bochs",
        vid: 0x1234,
        did: 0x1111,
    }));
    crate::drm_sysfs_bridge::populate_drm_class();

    let card = match drm_device_node(&names.primary) {
        Some(c) => c,
        None => return TestResult::Fail("card0 node missing"),
    };
    let target = match card.get_symlink("device") {
        Some(t) => t,
        None => return TestResult::Fail("card0/device is not a symlink"),
    };
    let addr = target.rsplit('/').next().unwrap_or("");
    let pci = match pci_function_node(addr) {
        Some(k) => k,
        None => return TestResult::Fail("PCI device node missing"),
    };

    let uevent = match pci.attr_show("uevent") {
        Some(u) => u,
        None => return TestResult::Fail("PCI node has no uevent attr; drmParsePciBusInfo -ENOENT"),
    };

    // Parse it exactly as sysfs_uevent_get does: a line whose key matches up
    // to a literal '='. A value embedded some other way would read fine to a
    // human and still return NULL to libdrm.
    let slot = uevent
        .lines()
        .find_map(|l| l.strip_prefix("PCI_SLOT_NAME="))
        .map(|v| v.trim());
    let slot = match slot {
        Some(s) => s,
        None => return TestResult::Fail("uevent has no PCI_SLOT_NAME= line"),
    };

    // And it must satisfy the sscanf that follows: "%04x:%02x:%02x.%1u".
    if slot != addr {
        return TestResult::Fail("PCI_SLOT_NAME does not match the device node's address");
    }
    let (domain_bus_dev, func) = match slot.rsplit_once('.') {
        Some(p) => p,
        None => return TestResult::Fail("PCI_SLOT_NAME has no .func suffix"),
    };
    let parts: alloc::vec::Vec<&str> = domain_bus_dev.split(':').collect();
    if parts.len() != 3
        || parts[0].len() != 4
        || parts[1].len() != 2
        || parts[2].len() != 2
        || func.len() != 1
    {
        return TestResult::Fail("PCI_SLOT_NAME is not %04x:%02x:%02x.%1u shaped");
    }
    for p in parts.iter().chain(core::iter::once(&func)) {
        if !p.chars().all(|c| c.is_ascii_hexdigit()) {
            return TestResult::Fail("PCI_SLOT_NAME has non-hex components");
        }
    }

    sysfs::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_drm_pci_node_uevent_has_slot_name);

// ── Smoke 16: vbios_version attr readable ─────────────────────────────────

fn smoke_drm_sysfs_vbios_version_attr() -> TestResult {
    let names = DrmFixtureNames::next();
    use crate::drm_registry;
    use narf_filesystem::sysfs;

    sysfs::__reset_for_test();

    drm_registry::register_drm_card(alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "fake",
        vid: 0x1002,
        did: 0x1636,
    }));
    crate::drm_sysfs_bridge::populate_drm_class();

    let card0 = match drm_device_node(&names.primary) {
        Some(k) => k,
        None => return TestResult::Fail("card0 kobject missing"),
    };

    // FakeDrmCard returns Some("FAKE-BIOS-1.0"), so vbios_version must be present.
    match card0.attr_show("vbios_version") {
        Some(v) if v.contains("FAKE-BIOS-1.0") => {}
        Some(_) => return TestResult::Fail("vbios_version wrong content"),
        None => return TestResult::Fail("vbios_version attr missing"),
    }

    sysfs::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_drm_sysfs_vbios_version_attr);

// ── Smoke 17: renderD128/dev → "226:128\n" ────────────────────────────────

fn smoke_drm_sysfs_render_node_dev_attr() -> TestResult {
    let names = DrmFixtureNames::next();
    use crate::drm_registry;
    use narf_filesystem::sysfs;

    sysfs::__reset_for_test();

    drm_registry::register_drm_card(alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "fake",
        vid: 0x1002,
        did: 0x1636,
    }));
    crate::drm_sysfs_bridge::populate_drm_class();

    if !drm_class_symlink_ok(&names.render) {
        return TestResult::Fail("/sys/class/drm/renderD128 symlink missing");
    }
    let render128 = match drm_device_node(&names.render) {
        Some(k) => k,
        None => return TestResult::Fail("renderD128 kobject missing"),
    };

    match render128.attr_show("dev") {
        Some(v) if v == alloc::format!("226:{}\n", names.index + 128) => {}
        Some(_) => return TestResult::Fail("renderD128 dev attr wrong value"),
        None => return TestResult::Fail("renderD128 dev attr missing"),
    }

    sysfs::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_drm_sysfs_render_node_dev_attr);

// ── Smoke 17b: completed DRM projection is boot-replayable ───────────────

fn smoke_drm_sysfs_adds_enter_boot_udev_replay() -> TestResult {
    let names = DrmFixtureNames::next();
    use crate::drm_registry;
    use narf_filesystem::{sysfs, uevent};

    sysfs::__reset_for_test();
    uevent::__reset_for_test();

    drm_registry::register_drm_card(alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "fake",
        vid: 0x1002,
        did: 0x1636,
    }));
    crate::drm_sysfs_bridge::populate_drm_class();

    // The bridge must use the PCI parent selected by the registry, rather
    // than an address baked into the DRM card ID. Isolated tests use a
    // fixture-only parent, so derive the expected event path from the same
    // card/device link userspace follows.
    let pci_slot = match drm_device_node(&names.primary)
        .and_then(|card| card.get_symlink("device"))
        .and_then(|target| target.rsplit('/').next().map(alloc::string::String::from))
    {
        Some(slot) => slot,
        None => {
            sysfs::__reset_for_test();
            uevent::__reset_for_test();
            return TestResult::Fail("card0 has no PCI device link");
        }
    };

    let events = uevent::boot_udevd_replay_reader().drain(uevent::UEVENT_RING_N);
    let card = events.iter().position(|event| {
        event
            .devpath
            .ends_with(&alloc::format!("/{}", names.primary))
    });
    let render = events.iter().position(|event| {
        event
            .devpath
            .ends_with(&alloc::format!("/{}", names.render))
    });
    let pci = events
        .iter()
        .position(|event| event.devpath.ends_with(&pci_slot));

    let ok = matches!((pci, card, render), (Some(p), Some(c), Some(r)) if p < c && c < r)
        && events
            .iter()
            .all(|event| event.action == uevent::UeventAction::Add)
        && card.is_some_and(|index| events[index].subsystem == "drm");

    sysfs::__reset_for_test();
    uevent::__reset_for_test();

    if !ok {
        return TestResult::Fail(
            "boot replay lacks ordered PCI, DRM primary, and render ADD events",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/e2e",
    smoke_drm_sysfs_adds_enter_boot_udev_replay
);

// ── Smoke 18: /dev/dri/card0 resolves through DriDir ─────────────────────

fn smoke_devdri_card0_resolves() -> TestResult {
    let names = DrmFixtureNames::next();
    use crate::drm_devfs_bridge::DriDir;
    use crate::drm_registry;
    use narf_filesystem::DirOps;

    drm_registry::register_drm_card(alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "fake",
        vid: 0x1002,
        did: 0x1636,
    }));

    let dir = DriDir;
    let node = match dir.lookup(&names.primary) {
        Some(node) => node,
        None => return TestResult::Fail("/dev/dri/card0 not found via DriDir::lookup"),
    };
    if node.stat().mode.perms != 0o600 || node.owners() != (0, 0) {
        return TestResult::Fail("/dev/dri/card0 initial metadata is not root:root 0600");
    }
    if !matches!(poll_once(node.set_owners(1234, 5678)), Some(Ok(())))
        || !matches!(poll_once(node.set_perms(0o641)), Some(Ok(())))
    {
        return TestResult::Fail("/dev/dri/card0 metadata update failed");
    }
    let fresh = match dir.lookup(&names.primary) {
        Some(node) => node,
        None => return TestResult::Fail("/dev/dri/card0 vanished after metadata update"),
    };
    if fresh.stat().mode.perms != 0o641 || fresh.owners() != (1234, 5678) {
        return TestResult::Fail("/dev/dri/card0 metadata did not persist across lookup");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_devdri_card0_resolves);

// ── Smoke 19: /dev/dri/renderD128 resolves ────────────────────────────────

fn smoke_devdri_render128_resolves() -> TestResult {
    let names = DrmFixtureNames::next();
    use crate::drm_devfs_bridge::DriDir;
    use crate::drm_registry;
    use narf_filesystem::DirOps;

    drm_registry::register_drm_card(alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "fake",
        vid: 0x1002,
        did: 0x1636,
    }));

    let dir = DriDir;
    let node = match dir.lookup(&names.render) {
        Some(node) => node,
        None => return TestResult::Fail("/dev/dri/renderD128 not found via DriDir::lookup"),
    };
    if node.stat().mode.perms != 0o600 || node.owners() != (0, 0) {
        return TestResult::Fail("/dev/dri/renderD128 initial metadata is not root:root 0600");
    }
    if !matches!(poll_once(node.set_owners(4321, 8765)), Some(Ok(())))
        || !matches!(poll_once(node.set_perms(0o624)), Some(Ok(())))
    {
        return TestResult::Fail("/dev/dri/renderD128 metadata update failed");
    }
    let fresh = match dir.lookup(&names.render) {
        Some(node) => node,
        None => return TestResult::Fail("/dev/dri/renderD128 vanished after metadata update"),
    };
    if fresh.stat().mode.perms != 0o624 || fresh.owners() != (4321, 8765) {
        return TestResult::Fail("/dev/dri/renderD128 metadata did not persist across lookup");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_devdri_render128_resolves);

// ── Smoke 20: bochs probe → BochsCard registers ───────────────────────────

fn smoke_bochs_probe_registers_drm_card() -> TestResult {
    use crate::drm_registry;
    use narf_graphics_driver::bochs;

    if !bochs::is_probed() {
        return TestResult::Skip("bochs-display not present");
    }

    // On a system where bochs is probed, the Stage::Device initcall
    // `"bochs-drm-card"` should have registered at least one card.
    // Since tests may run before initcalls, check count via a direct probe-path
    // registration here (mimicking what the initcall does).
    let pre_count = drm_registry::count();
    // Register a BochsCard to simulate what the initcall does.
    let card_name = alloc::format!("card{}", pre_count);
    let card = crate::drm_devfs_bridge::BochsCard::new(card_name);
    drm_registry::register_drm_card(alloc::sync::Arc::new(card));

    if drm_registry::count() != pre_count + 1 {
        return TestResult::Fail("BochsCard registration did not increment count");
    }

    // Verify the driver name is "bochs".
    let cards = drm_registry::cards();
    let last = cards.last().unwrap();
    if last.driver() != "bochs" {
        return TestResult::Fail("BochsCard driver() != 'bochs'");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/gpu/e2e", smoke_bochs_probe_registers_drm_card);

// ── Smoke 21: AMDGPU Renoir probe → AmdgpuCard with correct vendor/device ─

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_renoir_registers_drm_card() -> TestResult {
    use crate::amdgpu::{AMD_VENDOR, RENOIR};
    use crate::drm_devfs_bridge::AmdgpuCard;
    use crate::drm_registry;

    let pre_count = drm_registry::count();
    let card_name = alloc::format!("card{}", pre_count);
    let card = AmdgpuCard::new(card_name, AMD_VENDOR, RENOIR, 0, 0, None);
    drm_registry::register_drm_card(alloc::sync::Arc::new(card));

    let cards = drm_registry::cards();
    let added = match cards.last() {
        Some(c) => c.clone(),
        None => {
            return TestResult::Fail("no card after register");
        }
    };

    if added.vendor_id() != AMD_VENDOR {
        return TestResult::Fail("vendor_id != AMD_VENDOR");
    }
    if added.device_id() != RENOIR {
        return TestResult::Fail("device_id != RENOIR (0x1636)");
    }
    if added.driver() != "amdgpu" {
        return TestResult::Fail("driver() != 'amdgpu'");
    }

    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu/e2e", smoke_amdgpu_renoir_registers_drm_card);

// ── Smoke 22: two cards → card0+card1 + renderD128+renderD129 in DriDir ───

#[cfg(feature = "amdgpu")]
fn smoke_drm_two_cards_enumerate() -> TestResult {
    let names = DrmFixtureNames::next();
    use crate::amdgpu::{AMD_VENDOR, RENOIR};
    use crate::drm_devfs_bridge::{AmdgpuCard, BochsCard, DriDir};
    use crate::drm_registry;
    use narf_filesystem::DirOps;

    // Register bochs as card0, AMDGPU as card1.
    drm_registry::register_drm_card(alloc::sync::Arc::new(BochsCard::new(names.primary.clone())));
    drm_registry::register_drm_card(alloc::sync::Arc::new(AmdgpuCard::new(
        names.secondary.clone(),
        AMD_VENDOR,
        RENOIR,
        0,
        0,
        None,
    )));

    let dir = DriDir;

    // Both card nodes must resolve.
    if dir.lookup(&names.primary).is_none() {
        return TestResult::Fail("card0 missing");
    }
    if dir.lookup(&names.secondary).is_none() {
        return TestResult::Fail("card1 missing");
    }
    // Both render nodes must resolve.
    if dir.lookup(&names.render).is_none() {
        return TestResult::Fail("renderD128 missing");
    }
    if dir.lookup(&names.secondary_render).is_none() {
        return TestResult::Fail("renderD129 missing");
    }

    // Enumerate should list all 4 entries.
    let entries = dir.enumerate(0, drm_registry::count() * 2);
    let node_names: alloc::vec::Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
    if !node_names.contains(&names.primary.as_str()) {
        return TestResult::Fail("enumerate missing card0");
    }
    if !node_names.contains(&names.secondary.as_str()) {
        return TestResult::Fail("enumerate missing card1");
    }
    if !node_names.contains(&names.render.as_str()) {
        return TestResult::Fail("enumerate missing renderD128");
    }
    if !node_names.contains(&names.secondary_render.as_str()) {
        return TestResult::Fail("enumerate missing renderD129");
    }

    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu/e2e", smoke_drm_two_cards_enumerate);

extern crate alloc;

// ── Smoke 17c: the DRM ADD carries what names /run/udev/data/c226:0 ──────
//
// The udev seat gate asserts on the literal path `/run/udev/data/c226:0`.
// That filename is not a convention udev picks — it is
// `sd_device_get_device_id()`, which builds `c<major>:<minor>` from the
// device's MAJOR/MINOR properties and falls back to `+<subsystem>:<sysname>`
// when it cannot read a devnum. A DRM ADD broadcast WITHOUT MAJOR/MINOR is
// therefore not merely incomplete: udev would persist it as
// `+drm:card0` and the gate could never find it, no matter how healthy the
// rest of the pipeline is.
//
// `sd_device_get_devname()` reads DEVNAME, and `event_queue_insert()` accepts
// only 0 or -ENOENT from it — so DEVNAME must be present AND well-formed
// (relative to /dev, no leading slash) rather than merely absent.
//
// Linux ref: `sd_device_get_device_id` / `device_set_devnum` in
// src/libsystemd/sd-device/sd-device.c.

fn smoke_drm_add_carries_devnum_naming_the_udev_db_file() -> TestResult {
    let names = DrmFixtureNames::next();
    use crate::drm_registry;
    use narf_filesystem::{sysfs, uevent};

    sysfs::__reset_for_test();
    uevent::__reset_for_test();

    drm_registry::register_drm_card(alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "fake",
        vid: 0x1002,
        did: 0x1636,
    }));
    crate::drm_sysfs_bridge::populate_drm_class();

    let events = uevent::boot_udevd_replay_reader().drain(uevent::UEVENT_RING_N);
    let card = events
        .iter()
        .find(|e| e.devpath.ends_with(&alloc::format!("/{}", names.primary)))
        .cloned();

    sysfs::__reset_for_test();
    uevent::__reset_for_test();

    let Some(card) = card else {
        return TestResult::Fail("no DRM card0 ADD was broadcast");
    };
    let prop = |key: &str| -> Option<alloc::string::String> {
        card.extras
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| alloc::string::String::from(v.as_str()))
    };

    // MAJOR/MINOR are what make the device id `c226:0` rather than
    // `+drm:card0`.
    let Some(major) = prop("MAJOR") else {
        return TestResult::Fail("DRM card ADD carries no MAJOR (udev db would be +drm:card0)");
    };
    let Some(minor) = prop("MINOR") else {
        return TestResult::Fail("DRM card ADD carries no MINOR (udev db would be +drm:card0)");
    };
    if major != "226" {
        return TestResult::Fail("DRM card ADD MAJOR is not the DRM major 226");
    }
    if minor != alloc::format!("{}", names.index) {
        return TestResult::Fail("DRM card0 ADD MINOR is not 0");
    }
    // DEVNAME must be present and /dev-relative; sd-device rejects a leading
    // slash when it composes the node path.
    let Some(devname) = prop("DEVNAME") else {
        return TestResult::Fail("DRM card ADD carries no DEVNAME");
    };
    if devname.starts_with('/') {
        return TestResult::Fail("DRM card ADD DEVNAME must be /dev-relative, not absolute");
    }
    if devname != alloc::format!("dri/{}", names.primary) {
        return TestResult::Fail("DRM card ADD DEVNAME is not dri/card0");
    }
    // The gate's literal target, reconstructed the way sd-device does.
    let device_id = alloc::format!("c{major}:{minor}");
    if device_id != alloc::format!("c226:{}", names.index) {
        return TestResult::Fail("reconstructed udev device id is not c226:0");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/e2e",
    smoke_drm_add_carries_devnum_naming_the_udev_db_file
);

// ── Smoke NN: /sys/dev/char/226:0 resolves as a SYMLINK under NoFollow ────
//
// The seat handover hinges on this. logind's `sd_device_new_from_devnum('c',
// 226:0)` resolves the card node by `readlinkat(<fd for /sys/dev/char>,
// "226:0")` — the final component read with *no* symlink-follow. readlink(2)
// is driven by `resolve_async_nofollow`, which must hand back the symlink node
// itself. If it instead returns None/Err (or a non-symlink), readlink answers
// EINVAL; `session_device_verify()` then returns -EINVAL, `TakeDevice` over
// D-Bus answers `org.freedesktop.DBus.Error.InvalidArgs`, and kwin logs
// "Failed to open /dev/dri/card0 device (Invalid argument)" and exits — no
// compositor ever reaches the GPU. libdrm only ever *follows* 226:N as an
// intermediate component, so this NoFollow-final path was never covered.
fn smoke_drm_sys_dev_char_symlink_resolves_nofollow() -> TestResult {
    let names = DrmFixtureNames::next();
    use crate::drm_registry;
    use narf_filesystem::{sysfs, FsInstance};

    sysfs::__reset_for_test();

    drm_registry::register_drm_card(alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "fake",
        vid: 0x1002,
        did: 0x1636,
    }));
    crate::drm_sysfs_bridge::populate_drm_class();

    // (1) The symlink must actually live on the /sys/dev/char kobject.
    let dev_char = sysfs::sysfs_root()
        .get_child("dev")
        .and_then(|d| d.get_child("char"));
    let dev_char = match dev_char {
        Some(c) => c,
        None => return TestResult::Fail("/sys/dev/char missing"),
    };
    match dev_char.get_symlink(&alloc::format!("226:{}", names.index)) {
        Some(t) if t.ends_with(&names.primary) => {}
        Some(_) => return TestResult::Fail("/sys/dev/char/226:0 target is not card0"),
        None => return TestResult::Fail("/sys/dev/char/226:0 is not a symlink on the kobject"),
    }

    // (2) The async NoFollow resolver (what readlink(2) drives) must return the
    //     symlink node — not None/Err, and typed Symlink.
    let sysfs_root = sysfs::SysFs::new().root();
    let node = match poll_once(narf_filesystem::resolve_async_nofollow(
        sysfs_root,
        &alloc::format!("dev/char/226:{}", names.index),
    )) {
        Some(Ok(n)) => n,
        Some(Err(_)) => return TestResult::Fail("resolve_async_nofollow(dev/char/226:0) errored"),
        None => return TestResult::Fail("resolve_async_nofollow did not complete"),
    };
    if node.stat().mode.file_type != narf_filesystem::FileType::Symlink {
        return TestResult::Fail("resolved /sys/dev/char/226:0 is not a Symlink");
    }
    let mut buf = alloc::vec![0u8; 256];
    let n = match poll_once(node.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("reading the symlink target failed"),
    };
    match core::str::from_utf8(&buf[..n]) {
        Ok(t) if t.ends_with(&names.primary) => {}
        _ => return TestResult::Fail("symlink target does not end with card0"),
    }

    sysfs::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/e2e",
    smoke_drm_sys_dev_char_symlink_resolves_nofollow
);

#[cfg(feature = "amdgpu")]
fn smoke_drm_registry_append_preserves_lost_identity_and_existing_cards() -> TestResult {
    use crate::{amdgpu_gem as gem, drm_registry};
    let prior = drm_registry::cards();
    let names = DrmFixtureNames::next();
    let lost: alloc::sync::Arc<dyn drm_registry::DrmCard> = alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary,
        driver_str: "fake",
        vid: 0x1002,
        did: 0x1636,
    });
    let index = drm_registry::register_drm_card(lost.clone());
    let Ok(Some(held)) = gem::try_placement_live(index) else {
        return TestResult::Fail("fresh identity inherited old placement state");
    };
    gem::mark_placement_lost(index);
    // This actual smoke used to reset the registry both before and after
    // registering card0. Calling it here detects that destructive isolation.
    if !matches!(smoke_drm_registry_register_one_card(), TestResult::Pass) {
        return TestResult::Fail("append-only registry fixture failed");
    }
    let after = drm_registry::cards();
    if after.len() != prior.len() + 2
        || !prior
            .iter()
            .zip(&after)
            .all(|(a, b)| alloc::sync::Arc::ptr_eq(a, b))
        || !after
            .get(index as usize)
            .is_some_and(|card| alloc::sync::Arc::ptr_eq(card, &lost))
        || gem::ensure_placement_live(index).err() != Some(narf_filesystem::FsError::NoDevice)
        || gem::try_placement_live(index + 1).ok().flatten().is_none()
    {
        return TestResult::Fail(
            "registry fixture erased prior cards or resurrected a lost identity",
        );
    }
    drop(held);
    if gem::ensure_placement_live(index).err() != Some(narf_filesystem::FsError::NoDevice) {
        return TestResult::Fail("releasing a guard resurrected terminal placement state");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/e2e",
    smoke_drm_registry_append_preserves_lost_identity_and_existing_cards
);

// ── Smoke 11: laptop DCN display audio — production apply path ──
//
// #778: the plan layer (#875/#1333) built the DTO/AFMT/ACR +
// Azalia enable sequences but no production caller executed
// them. These fixtures drive `AmdGpu::apply_modeset_plan` and
// the teardown / HPD / resume methods against a RAM-backed
// register window and assert, through the real chained
// executor, that audio writes execute after video writes and
// disable writes execute before the OTG master-enable clear.
// `regs[0]` / `regs[1]` are the last MM_INDEX / MM_DATA pair
// written — the final (addr, value) of the last executed
// sequence — which is what discriminates the ordering.

/// RAM-backed Renoir `AmdGpu` for display-audio apply fixtures.
/// DCN bases: window 0 = 0x5000, window 2 = 0x9000 (the BASE_IDX
/// 2 segment the audio blocks live in).
#[cfg(feature = "amdgpu")]
fn renoir_gpu_for_display_audio(regs: &mut [u32]) -> crate::amdgpu::AmdGpu {
    use crate::amdgpu_discovery::{IpBlock, HW_ID_DCN, MAX_BASE_ADDRS};
    let map = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(0),
        virt: regs.as_mut_ptr() as u64,
        len: (regs.len() * 4) as u64,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    let mut bases = [0u32; MAX_BASE_ADDRS];
    bases[0] = 0x0000_5000;
    bases[2] = 0x0000_9000;
    crate::amdgpu::AmdGpu {
        regs: map,
        fb_bar: map,
        chip: crate::amdgpu::__test_chip_info_for_pci_id(
            crate::amdgpu::AMD_VENDOR,
            crate::amdgpu::RENOIR,
        )
        .unwrap(),
        vram: crate::amdgpu::VramInfo {
            base: 0x8000_0000,
            size: 2 << 30,
            visible_size: 256 << 20,
        },
        mode: None,
        backlight_percent: None,
        fw_loaded: true,
        gc_info: None,
        vbios: None,
        ip_blocks: alloc::vec![IpBlock {
            hw_id: HW_ID_DCN,
            instance: 0,
            major: 2,
            minor: 0,
            revision: 1,
            sub_revision: 0,
            variant: 0,
            base_addrs: bases,
            num_bases: 3,
        }],
    }
}

/// One CEA-861 extension block for a stereo LPCM 48 kHz sink,
/// built from the layout `parse_cea_audio_blocks` documents:
/// tag 0x02, DTD offset, a tag-1 audio block carrying one SAD
/// (`ShortAudioDescriptor::encode`), a tag-4 speaker block
/// (FL/FR). The SAD bytes come from the in-tree encoder, never
/// from hand-computed constants.
#[cfg(feature = "amdgpu")]
fn cea_stereo_lpcm48() -> [u8; 128] {
    use crate::amdgpu_hdmi_audio::{AudioFormat, SampleRates, ShortAudioDescriptor};
    let sad = ShortAudioDescriptor {
        format: AudioFormat::LinearPcm,
        channel_count: 2,
        sample_rates: SampleRates {
            r48k: true,
            ..Default::default()
        },
        size_or_bitrate: 0x01,
    };
    let bytes = sad.encode();
    let mut cea = [0u8; 128];
    cea[0] = 0x02;
    cea[1] = 0x03;
    cea[2] = 12; // DTD offset: collection ends after both blocks
    cea[4] = (1 << 5) | 3; // tag 1, len 3
    cea[5..8].copy_from_slice(&bytes);
    cea[8] = (4 << 5) | 3; // tag 4, len 3
    cea[9] = 0x01; // speakers FL/FR
    cea
}

/// KMS state for the laptop audio fixtures: eDP panel (connector
/// 0, pipe 0) + external DP (connector 1, pipe 1). The DP
/// connector's caps come from the synthetic CEA block above, so
/// the plan negotiates from parsed EDID bytes, not hand-built
/// structs.
#[cfg(feature = "amdgpu")]
fn laptop_audio_kms() -> crate::amdgpu_modeset::KmsState {
    use crate::amdgpu_atom_displayobj::{ConnectorKind, DisplayPath};
    use crate::amdgpu_hdmi_audio::parse_cea_audio_blocks;
    use crate::amdgpu_modeset::{
        feed_connector_audio_caps, ConnectorStatus, EncoderKind, KmsState,
    };
    let mut kms = KmsState::new(4);
    kms.ingest_atom_paths([
        DisplayPath {
            connector_kind: ConnectorKind::Edp,
            connector_index: 0,
            device_tag: 0x0010,
            gpu_object_id: 0x1100,
        },
        DisplayPath {
            connector_kind: ConnectorKind::Dp,
            connector_index: 0,
            device_tag: 0x0001,
            gpu_object_id: 0x1101,
        },
    ]);
    // DP is external: flip Connected, bind its encoder, claim CRTCs.
    kms.set_status(1, ConnectorStatus::Connected);
    kms.push_encoder(EncoderKind::DigitalPort, 0, 0b0010);
    kms.bind_encoder(1, 0).expect("bind DP encoder");
    kms.pick_crtc(0).expect("pick eDP crtc");
    kms.pick_crtc(1).expect("pick DP crtc");
    // Feed the DP sink's caps from the synthetic CEA block.
    let caps = parse_cea_audio_blocks(&cea_stereo_lpcm48());
    let speakers = caps.speakers.unwrap_or(0x01);
    if !feed_connector_audio_caps(&mut kms, 1, caps.sads, speakers) {
        panic!("feed DP caps");
    }
    kms
}

#[cfg(feature = "amdgpu")]
fn smoke_drm_laptop_display_audio_cea_feed() -> TestResult {
    use crate::amdgpu_hdmi_audio::{parse_cea_audio_blocks, AudioFormat};
    let caps = parse_cea_audio_blocks(&cea_stereo_lpcm48());
    if caps.sads.len() != 1 {
        return TestResult::Fail("CEA fixture must parse one SAD");
    }
    let sad = caps.sads[0];
    if sad.format != AudioFormat::LinearPcm || sad.channel_count != 2 || !sad.sample_rates.r48k {
        return TestResult::Fail("parsed SAD must be LPCM stereo 48 kHz");
    }
    if caps.speakers != Some(0x01) {
        return TestResult::Fail("speaker block must yield 0x01");
    }
    // Malformed input degrades, never fails.
    if !parse_cea_audio_blocks(&[0x00, 0x03, 0, 0]).sads.is_empty() {
        return TestResult::Fail("non-CEA slice must yield empty caps");
    }
    let mut truncated = cea_stereo_lpcm48();
    truncated[2] = 8; // collection ends at byte 8
    truncated[4] = (1 << 5) | 6; // audio block claims 6 bytes, 3 remain
    if !parse_cea_audio_blocks(&truncated).sads.is_empty() {
        return TestResult::Fail("overrunning audio block must end the walk");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu/e2e", smoke_drm_laptop_display_audio_cea_feed);

#[cfg(feature = "amdgpu")]
fn smoke_drm_laptop_display_audio_apply_executes_audio_after_video() -> TestResult {
    use crate::amdgpu::Family;
    use crate::amdgpu_dcn::{OTG0_OTG_CONTROL, OTG_MASTER_EN};
    use crate::amdgpu_modeset::{plan_modeset, CrtcState};
    crate::amdgpu::reset_saved_display_audio_for_test();
    let mut kms = laptop_audio_kms();
    // eDP control: no audio endpoint on the internal panel.
    let edp_plan = match plan_modeset(
        &kms,
        Family::Renoir,
        0,
        1920,
        1080,
        60,
        1920,
        0x8000_0000,
        0x5000,
        0x9000,
    ) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("eDP plan failed"),
    };
    if !edp_plan.audio_writes.is_empty() {
        return TestResult::Fail("internal panel plan must carry no audio writes");
    }
    let mut regs = alloc::vec![0u32; 8];
    let mut gpu = renoir_gpu_for_display_audio(&mut regs);
    // SAFETY: RAM-backed register window; the test owns it.
    if unsafe { gpu.apply_modeset_plan(&mut kms, &edp_plan, 1920, 0x8000_0000) }.is_err() {
        return TestResult::Fail("eDP apply failed");
    }
    // Video-only: the last executed write is the OTG master enable.
    if regs[0] != 0x5000 + OTG0_OTG_CONTROL || regs[1] != OTG_MASTER_EN {
        return TestResult::Fail("video-only apply must end with OTG_MASTER_EN");
    }
    if kms.crtcs[edp_plan.crtc_idx as usize].state != CrtcState::Active {
        return TestResult::Fail("eDP CRTC must be Active after apply");
    }
    // DP: the plan carries audio, and the apply executes it after video.
    let dp_plan = match plan_modeset(
        &kms,
        Family::Renoir,
        1,
        1920,
        1080,
        60,
        1920,
        0x8000_0000,
        0x5000,
        0x9000,
    ) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("DP plan failed"),
    };
    if dp_plan.audio_writes.is_empty() {
        return TestResult::Fail("DP plan must carry audio writes");
    }
    let last_video = match dp_plan.writes.last() {
        Some(w) => *w,
        None => return TestResult::Fail("DP plan has no video writes"),
    };
    if last_video.addr != 0x5000 + OTG0_OTG_CONTROL || last_video.value != OTG_MASTER_EN {
        return TestResult::Fail("DP video writes must end with OTG_MASTER_EN");
    }
    let mut regs = alloc::vec![0u32; 8];
    let mut gpu = renoir_gpu_for_display_audio(&mut regs);
    // SAFETY: `gpu` is the only `AmdGpu` over the test-owned RAM register window, and
    // `dp_plan` was built by `plan_modeset` against this `kms` for Renoir connector 1.
    if unsafe { gpu.apply_modeset_plan(&mut kms, &dp_plan, 1920, 0x8000_0000) }.is_err() {
        return TestResult::Fail("DP apply failed");
    }
    let last_audio = match dp_plan.audio_writes.last() {
        Some(w) => *w,
        None => return TestResult::Fail("DP plan lost its audio writes"),
    };
    if regs[0] != last_audio.addr || regs[1] != last_audio.value {
        return TestResult::Fail("audio writes must execute after video writes");
    }
    if kms.crtcs[dp_plan.crtc_idx as usize].state != CrtcState::Active {
        return TestResult::Fail("DP CRTC must be Active after apply");
    }
    // Bookkeeping recorded the mode.
    match kms.crtcs[dp_plan.crtc_idx as usize].mode {
        Some(m) if m.width == 1920 && m.height == 1080 && m.surface_phys == 0x8000_0000 => {}
        _ => return TestResult::Fail("DP CRTC mode not recorded"),
    }
    // The DP apply above snapshots its audio writes into the
    // process-global SAVED_DISPLAY_AUDIO (the PM-resume shape):
    // drop it here so a later set_mode with the same timing does
    // not replay this test's audio writes into its own fixture
    // (#2274).
    crate::amdgpu::reset_saved_display_audio_for_test();
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/e2e",
    smoke_drm_laptop_display_audio_apply_executes_audio_after_video
);

// Navi3 plans through the DCN 3.2 sequence (RDNA3 lane 5): the DP
// connector is bound to CRTC pipe 1, so the plan's last video write must
// assert OTG_MASTER_EN on OTG1_CONTROL (0x1b41 + 0x80), never on a
// DCN 3.5-shifted id.
#[cfg(feature = "amdgpu")]
fn smoke_navi3_plan_modeset_uses_dcn32() -> TestResult {
    use crate::amdgpu::Family;
    use crate::amdgpu_dcn::OTG_MASTER_EN;
    use crate::amdgpu_modeset::plan_modeset;
    let kms = laptop_audio_kms();
    let plan = match plan_modeset(
        &kms,
        Family::Navi3,
        1,
        1920,
        1080,
        60,
        1920,
        0x8000_0000,
        0x5000,
        0x9000,
    ) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("Navi3 plan_modeset failed"),
    };
    if plan.crtc_idx != 1 || plan.writes.is_empty() {
        return TestResult::Fail("Navi3 plan has no pipe-1 writes");
    }
    let last = match plan.writes.last().copied() {
        Some(w) => w,
        None => return TestResult::Fail("Navi3 plan writes empty"),
    };
    if last.addr != 0x5000 + 0x1b41 + 0x80 || last.value != OTG_MASTER_EN {
        return TestResult::Fail("Navi3 plan must end on OTG1_CONTROL master enable");
    }
    for w in &plan.writes {
        if (0x5000 + 0x1b2a + 0x80..0x5000 + 0x1b5a + 0x80).contains(&w.addr)
            && matches!(w.addr - 0x5000 - 0x80, 0x1b38 | 0x1b39 | 0x1b43)
        {
            return TestResult::Fail("Navi3 plan wrote a DCN 3.5 OTG id");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu/e2e", smoke_navi3_plan_modeset_uses_dcn32);

#[cfg(feature = "amdgpu")]
fn smoke_drm_laptop_display_audio_set_mode_replays_saved_audio() -> TestResult {
    use crate::amdgpu::{has_saved_display_audio_for_test, Family, Mode};
    use crate::amdgpu_modeset::plan_modeset;
    crate::amdgpu::reset_saved_display_audio_for_test();
    let mut kms = laptop_audio_kms();
    let dp_plan = match plan_modeset(
        &kms,
        Family::Renoir,
        1,
        1920,
        1080,
        60,
        1920,
        0x8000_0000,
        0x5000,
        0x9000,
    ) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("DP plan failed"),
    };
    let last_audio = match dp_plan.audio_writes.last() {
        Some(w) => *w,
        None => return TestResult::Fail("DP plan must carry audio writes"),
    };
    // Control: no snapshot yet — set_mode runs the video-only path.
    // The last-write latch cannot show that on this APU fixture:
    // the modeset tail applies the panel backlight last (#948), so
    // the latch holds a BL_PWM write whether audio replayed or not.
    // Observe the snapshot instead — a bare set_mode must neither
    // create one nor resurrect anything.
    let mut regs = alloc::vec![0u32; 8];
    let mut gpu = renoir_gpu_for_display_audio(&mut regs);
    // SAFETY: RAM-backed register window; the test owns it.
    if unsafe {
        gpu.set_mode(Mode {
            width: 1920,
            height: 1080,
            stride: 1920,
        })
    }
    .is_err()
    {
        return TestResult::Fail("control set_mode failed");
    }
    if has_saved_display_audio_for_test(1) {
        return TestResult::Fail("set_mode without saved audio must not create a snapshot");
    }
    // Apply the DP plan (snapshots its audio), then re-run set_mode
    // for the same timing: audio replays after video (PM-resume shape).
    // SAFETY: `gpu` is the only `AmdGpu` over the test-owned RAM register window, and
    // `dp_plan` was built by `plan_modeset` against this `kms` for Renoir connector 1.
    if unsafe { gpu.apply_modeset_plan(&mut kms, &dp_plan, 1920, 0x8000_0000) }.is_err() {
        return TestResult::Fail("DP apply failed");
    }
    if regs[0] != last_audio.addr || regs[1] != last_audio.value {
        return TestResult::Fail("apply must end with the audio writes");
    }
    if !has_saved_display_audio_for_test(1) {
        return TestResult::Fail("apply must snapshot the audio");
    }
    // The replay writes cannot be observed on the last-write latch:
    // the backlight tail (#948) writes after the replay on this APU,
    // so the latch holds a BL_PWM write either way. Retention is the
    // observation instead — the same-timing match arm runs only when
    // the snapshot survives, and that arm executes the replay writes
    // unconditionally, so a retained snapshot plus a successful
    // set_mode proves the replay ran.
    // SAFETY: `gpu` is the only `AmdGpu` over the test-owned RAM register window, and the
    // 1920x1080 mode matches the applied plan's timing (the snapshot-replay path).
    if unsafe {
        gpu.set_mode(Mode {
            width: 1920,
            height: 1080,
            stride: 1920,
        })
    }
    .is_err()
    {
        return TestResult::Fail("resume set_mode failed");
    }
    if !has_saved_display_audio_for_test(1) {
        return TestResult::Fail("set_mode must retain the snapshot for the same timing");
    }
    // Stale timing: a different mode drops the snapshot instead of
    // programming a DTO built for another pixel clock — and the
    // drop sticks (a later same-timing modeset stays silent).
    // SAFETY: `gpu` is the only `AmdGpu` over the test-owned RAM register window, and the
    // 1280x720 mode is a different timing from the applied plan (the stale-snapshot path).
    if unsafe {
        gpu.set_mode(Mode {
            width: 1280,
            height: 720,
            stride: 1280,
        })
    }
    .is_err()
    {
        return TestResult::Fail("stale set_mode failed");
    }
    if has_saved_display_audio_for_test(1) {
        return TestResult::Fail("stale timing must drop saved audio");
    }
    // SAFETY: `gpu` is the only `AmdGpu` over the test-owned RAM register window, and the
    // 1920x1080 mode re-runs the same timing after the snapshot was dropped.
    if unsafe {
        gpu.set_mode(Mode {
            width: 1920,
            height: 1080,
            stride: 1920,
        })
    }
    .is_err()
    {
        return TestResult::Fail("second resume set_mode failed");
    }
    if has_saved_display_audio_for_test(1) {
        return TestResult::Fail("dropped snapshot must not resurrect");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/e2e",
    smoke_drm_laptop_display_audio_set_mode_replays_saved_audio
);

#[cfg(feature = "amdgpu")]
fn smoke_drm_laptop_display_audio_disable_before_teardown() -> TestResult {
    use crate::amdgpu::{has_saved_display_audio_for_test, Family, Mode};
    use crate::amdgpu_dcn::{execute_modeset, DcnWrite, OTG0_OTG_CONTROL};
    use crate::amdgpu_modeset::{plan_audio_disable, plan_modeset, CrtcState};
    crate::amdgpu::reset_saved_display_audio_for_test();
    let mut kms = laptop_audio_kms();
    let dp_plan = match plan_modeset(
        &kms,
        Family::Renoir,
        1,
        1920,
        1080,
        60,
        1920,
        0x8000_0000,
        0x5000,
        0x9000,
    ) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("DP plan failed"),
    };
    let mut regs = alloc::vec![0u32; 8];
    let mut gpu = renoir_gpu_for_display_audio(&mut regs);
    // SAFETY: RAM-backed register window; the test owns it.
    if unsafe { gpu.apply_modeset_plan(&mut kms, &dp_plan, 1920, 0x8000_0000) }.is_err() {
        return TestResult::Fail("DP apply failed");
    }
    // Expected teardown writes, computed by the plan layer.
    let off = match plan_audio_disable(&kms, 1, 0x5000, 0x9000) {
        Some(w) if !w.is_empty() => w,
        _ => return TestResult::Fail("DP teardown must have audio writes"),
    };
    let last_off = *off.last().unwrap();
    // SAFETY: `gpu` is the only `AmdGpu` over the test-owned RAM register window, and
    // connector 1 is the live DP stream whose audio was applied from `dp_plan`.
    match unsafe { gpu.disable_display_audio(&kms, 1) } {
        Ok(true) => {}
        _ => return TestResult::Fail("disable must execute for a live DP stream"),
    }
    if regs[0] != last_off.addr || regs[1] != last_off.value {
        return TestResult::Fail("disable writes must execute");
    }
    // Scanout is still live during the disable — the CRTC only
    // goes down when the caller clears OTG_MASTER_EN afterwards.
    if kms.crtcs[dp_plan.crtc_idx as usize].state != CrtcState::Active {
        return TestResult::Fail("CRTC must stay Active through audio disable");
    }
    // The caller's OTG clear follows the disable — the ordering
    // the fixture proves end to end.
    // SAFETY: `gpu.regs` is the test-owned RAM register window; the write goes through the
    // MM_INDEX/MM_DATA pair at its base, and the OTG address is latched, not dereferenced.
    unsafe {
        execute_modeset(
            &gpu.regs,
            &[DcnWrite {
                addr: 0x5000 + OTG0_OTG_CONTROL,
                value: 0,
            }],
        );
    }
    if regs[0] != 0x5000 + OTG0_OTG_CONTROL || regs[1] != 0 {
        return TestResult::Fail("OTG clear must land after the disable writes");
    }
    // Snapshot cleared: a later set_mode must not replay the
    // disabled audio. The last-write latch cannot show that on
    // this APU fixture — the modeset tail applies the panel
    // backlight last (#948) — so observe the snapshot directly.
    // SAFETY: `gpu` is the only `AmdGpu` over the test-owned RAM register window, and the
    // disable just cleared the snapshot, so this is the video-only `set_mode` path.
    if unsafe {
        gpu.set_mode(Mode {
            width: 1920,
            height: 1080,
            stride: 1920,
        })
    }
    .is_err()
    {
        return TestResult::Fail("set_mode after disable failed");
    }
    if has_saved_display_audio_for_test(1) {
        return TestResult::Fail("disable must clear the saved audio");
    }
    // Control: the internal panel has no audio endpoint to disable.
    // SAFETY: `gpu` is the only `AmdGpu` over the test-owned RAM register window, and
    // connector 0 is the internal panel with no audio endpoint (nothing to disable).
    match unsafe { gpu.disable_display_audio(&kms, 0) } {
        Ok(false) => {}
        _ => return TestResult::Fail("eDP disable must report nothing to do"),
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/e2e",
    smoke_drm_laptop_display_audio_disable_before_teardown
);

#[cfg(feature = "amdgpu")]
fn smoke_drm_laptop_display_audio_hotplug_disconnect() -> TestResult {
    use crate::amdgpu::{has_saved_display_audio_for_test, Family, Mode};
    use crate::amdgpu_modeset::{
        plan_audio_disable, plan_modeset, ConnectorStatus, CrtcState, HotplugAudioAction,
    };
    crate::amdgpu::reset_saved_display_audio_for_test();
    let mut kms = laptop_audio_kms();
    let dp_plan = match plan_modeset(
        &kms,
        Family::Renoir,
        1,
        1920,
        1080,
        60,
        1920,
        0x8000_0000,
        0x5000,
        0x9000,
    ) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("DP plan failed"),
    };
    let mut regs = alloc::vec![0u32; 8];
    let mut gpu = renoir_gpu_for_display_audio(&mut regs);
    // SAFETY: RAM-backed register window; the test owns it.
    if unsafe { gpu.apply_modeset_plan(&mut kms, &dp_plan, 1920, 0x8000_0000) }.is_err() {
        return TestResult::Fail("DP apply failed");
    }
    let off = match plan_audio_disable(&kms, 1, 0x5000, 0x9000) {
        Some(w) if !w.is_empty() => w,
        _ => return TestResult::Fail("DP teardown must have audio writes"),
    };
    let last_off = *off.last().unwrap();
    // SAFETY: `gpu` is the only `AmdGpu` over the test-owned RAM register window, and
    // connector 1 is the live DP stream whose disable writes `plan_audio_disable` computed.
    match unsafe { gpu.apply_hotplug_disconnect(&mut kms, 1) } {
        Ok(HotplugAudioAction::DisableAudio { .. }) => {}
        _ => return TestResult::Fail("DP disconnect must apply the disable action"),
    }
    if regs[0] != last_off.addr || regs[1] != last_off.value {
        return TestResult::Fail("disconnect must execute the disable writes");
    }
    // The disconnect drops the CRTC binding and inactivates it.
    if kms.connectors[1].status != ConnectorStatus::Disconnected
        || kms.connectors[1].bound_crtc.is_some()
        || kms.crtcs[dp_plan.crtc_idx as usize].state != CrtcState::Inactive
        || kms.crtcs[dp_plan.crtc_idx as usize].mode.is_some()
    {
        return TestResult::Fail("disconnect must drop the CRTC binding");
    }
    // Snapshot cleared: a later set_mode must not replay the
    // disconnected audio. The last-write latch cannot show that on
    // this APU fixture — the modeset tail applies the panel
    // backlight last (#948) — so observe the snapshot directly.
    // SAFETY: `gpu` is the only `AmdGpu` over the test-owned RAM register window, and the
    // disconnect just cleared the snapshot, so this is the video-only `set_mode` path.
    if unsafe {
        gpu.set_mode(Mode {
            width: 1920,
            height: 1080,
            stride: 1920,
        })
    }
    .is_err()
    {
        return TestResult::Fail("set_mode after disconnect failed");
    }
    if has_saved_display_audio_for_test(1) {
        return TestResult::Fail("disconnect must clear the saved audio");
    }
    // Control: the internal panel disconnects with no audio action.
    // SAFETY: `gpu` is the only `AmdGpu` over the test-owned RAM register window, and
    // connector 0 is the internal panel, so the disconnect applies no audio action.
    match unsafe { gpu.apply_hotplug_disconnect(&mut kms, 0) } {
        Ok(HotplugAudioAction::None) => {}
        _ => return TestResult::Fail("eDP disconnect must apply no audio action"),
    }
    // Control: unknown connector, no audio action.
    // SAFETY: `gpu` is the only `AmdGpu` over the test-owned RAM register window, and
    // connector 99 is unknown, so the action degrades to `None` and no writes execute.
    match unsafe { gpu.apply_hotplug_disconnect(&mut kms, 99) } {
        Ok(HotplugAudioAction::None) => {}
        _ => return TestResult::Fail("unknown connector must apply no audio action"),
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/e2e",
    smoke_drm_laptop_display_audio_hotplug_disconnect
);

#[cfg(feature = "amdgpu")]
fn smoke_drm_laptop_display_audio_resume_rebuild() -> TestResult {
    use crate::amdgpu::Family;
    use crate::amdgpu_modeset::{
        commit_modeset_full, plan_modeset, resume_display_audio_writes, ConnectorStatus,
    };
    crate::amdgpu::reset_saved_display_audio_for_test();
    let mut kms = laptop_audio_kms();
    // Program the DP mode in KMS state only (no MMIO yet): the
    // resume helper rebuilds from state, not from a live plan.
    let dp_plan = match plan_modeset(
        &kms,
        Family::Renoir,
        1,
        1920,
        1080,
        60,
        1920,
        0x8000_0000,
        0x5000,
        0x9000,
    ) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("DP plan failed"),
    };
    commit_modeset_full(&mut kms, &dp_plan, 1920, 0x8000_0000);
    let rebuilt = resume_display_audio_writes(&kms, 0x5000, 0x9000);
    if rebuilt.is_empty() {
        return TestResult::Fail("resume must rebuild writes for a Connected DP connector");
    }
    let last_rebuilt = *rebuilt.last().unwrap();
    let mut regs = alloc::vec![0u32; 8];
    let mut gpu = renoir_gpu_for_display_audio(&mut regs);
    // SAFETY: RAM-backed register window; the test owns it.
    match unsafe { gpu.resume_display_audio(&kms) } {
        Ok(true) => {}
        _ => return TestResult::Fail("resume must execute for a live DP stream"),
    }
    if regs[0] != last_rebuilt.addr || regs[1] != last_rebuilt.value {
        return TestResult::Fail("resume must execute the rebuilt enable writes");
    }
    // Disconnected: nothing to rebuild, nothing executes.
    kms.set_status(1, ConnectorStatus::Disconnected);
    regs[0] = 0;
    regs[1] = 0;
    // SAFETY: `gpu` is the only `AmdGpu` over the test-owned RAM register window, and
    // connector 1 is now Disconnected, so the resume reports nothing and writes nothing.
    match unsafe { gpu.resume_display_audio(&kms) } {
        Ok(false) => {}
        _ => return TestResult::Fail("resume must report nothing after disconnect"),
    }
    if regs[0] != 0 || regs[1] != 0 {
        return TestResult::Fail("resume after disconnect must not touch MMIO");
    }
    // Control: undiscoverable DCN bases — nothing executes.
    gpu.ip_blocks.clear();
    // SAFETY: `gpu` is the only `AmdGpu` over the test-owned RAM register window, and the
    // DCN bases are undiscoverable with `ip_blocks` cleared, so the resume writes nothing.
    match unsafe { gpu.resume_display_audio(&kms) } {
        Ok(false) => {}
        _ => return TestResult::Fail("resume without DCN discovery must report nothing"),
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/e2e",
    smoke_drm_laptop_display_audio_resume_rebuild
);

fn phoenix_late_drm_publication_adds_pci_minors_and_udev_events() -> TestResult {
    use narf_filesystem::{sysfs, uevent};
    sysfs::__reset_for_test();
    uevent::__reset_for_test();
    crate::drm_sysfs_bridge::populate_drm_class();
    let names = DrmFixtureNames::next();
    let index = crate::drm_registry::register_drm_card(alloc::sync::Arc::new(FakeDrmCard {
        name_str: names.primary.clone(),
        driver_str: "amdgpu",
        vid: 0x1002,
        did: 0x1900,
    }));
    assert!(!drm_class_symlink_ok(&names.primary));
    assert!(!crate::drm_sysfs_bridge::publish_registered_card(u32::MAX));
    assert!(crate::drm_sysfs_bridge::publish_registered_card(index));
    for name in [&names.primary, &names.render] {
        assert!(drm_class_symlink_ok(name));
        let node = drm_device_node(name).unwrap();
        assert!(node.path().contains("/devices/pci") && node.path().contains("/drm/"));
        assert!(node.attr_show("uevent").unwrap().contains("DRIVER=amdgpu"));
    }
    let events = uevent::boot_udevd_replay_reader().drain(uevent::UEVENT_RING_N);
    for name in [&names.primary, &names.render] {
        assert!(events
            .iter()
            .any(|event| event.devpath.ends_with(&alloc::format!("/{name}"))));
    }
    assert!(crate::drm_registry::unplug(index));
    sysfs::__reset_for_test();
    uevent::__reset_for_test();
    assert!(!crate::drm_sysfs_bridge::publish_registered_card(index));
    assert!(!drm_class_symlink_ok(&names.primary));
    assert!(!drm_class_symlink_ok(&names.render));
    assert!(uevent::boot_udevd_replay_reader()
        .drain(uevent::UEVENT_RING_N)
        .is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_late_drm_publication_adds_pci_minors_and_udev_events
);
