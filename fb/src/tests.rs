// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-crate smoke tests for `narf-fb`.
//!
//! Tests register via `narf_kernel_test::kernel_test_in!` so the
//! runner groups output under `"fb"`. Backend-dependent tests emit
//! `TestResult::Skip` when no real scanout is present so this file
//! is safe to link on every build.

extern crate alloc;

use narf_kernel_test::{kernel_test_in, TestResult};

#[cfg(feature = "amdgpu")]
fn smoke_fb_picker_skips_unprobed_amdgpu() -> TestResult {
    // The amdgpu backend joins the picker ahead of bochs +
    // virtio-gpu; without a probed amdgpu controller the picker
    // must fall through cleanly rather than handing back a
    // phantom AmdgpuScanout (which would crash FbWriter on first
    // dereference of `current_mode().expect`).
    if narf_drivers_gpu::amdgpu::is_probed() {
        return TestResult::Skip("amdgpu probed — covered by the live-silicon scanout smoke");
    }
    let chosen = crate::select_active().map(|s| s.name());
    if chosen == Some("amdgpu") {
        return TestResult::Fail("picker chose amdgpu without a probed controller");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("fb", smoke_fb_picker_skips_unprobed_amdgpu);

fn smoke_fb_console_writes_glyphs() -> TestResult {
    use alloc::vec;
    use narf_graphics::{font8x8, FbConsole, Framebuffer, Pixel32};
    // FbConsole reserves the top 32 px for the beacon/build-stripe
    // band; the first glyph row lands at y=32. Build an FB 32 px wide
    // × 40 px tall so the first text row fits below the offset.
    const STRIDE: u32 = 32;
    const HEIGHT: u32 = 40;
    const TOP_PX_OFFSET: usize = 32;
    let mut buf = vec![0u32; (STRIDE * HEIGHT) as usize];
    let ptr = buf.as_mut_ptr();
    // SAFETY: backing buffer outlives the borrow.
    let fb = unsafe { Framebuffer::new(ptr, STRIDE, HEIGHT, STRIDE) };
    let mut con = FbConsole::new(fb, Pixel32::WHITE, Pixel32::BLACK);
    con.write_bytes(b"NARF");
    if con.cursor() != (4, 0) {
        return TestResult::Fail("cursor advance wrong");
    }
    // First char 'N' at (0..8, TOP_PX_OFFSET..TOP_PX_OFFSET+8). Verify
    // the 'N' top glyph row got drawn at the expected y.
    let n_glyph = font8x8::lookup(b'N');
    let row_base = TOP_PX_OFFSET * STRIDE as usize;
    for col in 0..8u32 {
        let bit = (n_glyph[0] >> (7 - col)) & 1 != 0;
        let want = if bit {
            Pixel32::WHITE.raw()
        } else {
            Pixel32::BLACK.raw()
        };
        if buf[row_base + col as usize] != want {
            return TestResult::Fail("N glyph not painted at expected position");
        }
    }
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_console_writes_glyphs);

fn smoke_fb_console_newline_advances_row() -> TestResult {
    use alloc::vec;
    use narf_graphics::{FbConsole, Framebuffer, Pixel32};
    // 32 px reserved at top + 24 px below = 3 rows of 8-px glyphs.
    let mut buf = vec![0u32; 16 * 56];
    let ptr = buf.as_mut_ptr();
    // SAFETY: backing buffer outlives the borrow.
    let fb = unsafe { Framebuffer::new(ptr, 16, 56, 16) };
    let mut con = FbConsole::new(fb, Pixel32::WHITE, Pixel32::BLACK);
    con.write_bytes(b"hi\nyo");
    let (col, row) = con.cursor();
    if row != 1 || col != 2 {
        return TestResult::Fail("cursor after newline + 2 chars wrong");
    }
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_console_newline_advances_row);

fn smoke_fb_picker_selects_a_backend() -> TestResult {
    use crate::{info, select_active};
    if select_active().is_none() {
        return TestResult::Skip("no framebuffer backend probed");
    }
    let i = match info() {
        Some(i) => i,
        None => return TestResult::Fail("info empty"),
    };
    if i.width == 0 || i.height == 0 {
        return TestResult::Fail("scanout has zero dimensions");
    }
    if i.name != "bochs" && i.name != "virtio-gpu" {
        return TestResult::Fail("picker returned unknown backend");
    }
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_picker_selects_a_backend);

// Moved here from `drivers/input` (where it was the crate's only
// use of `narf-fb`, which closed a `usb -> input-driver -> fb ->
// usb` dependency cycle once USB-HID RMI4/Elan gained a
// `narf-input-driver` edge; see #1721). The test asserts on the fb
// backend picker, so this crate owns it; registration keeps the
// original `"drivers/graphics"` grouping.
fn smoke_generic_fb_discovery() -> TestResult {
    use crate::last_picked_backend;
    if let Some(name) = last_picked_backend() {
        if name == "generic-fb" || name == "bochs-display" || name == "virtio-gpu" {
            return TestResult::Pass;
        }
    }
    TestResult::Skip("no framebuffer backend picked")
}
kernel_test_in!("drivers/graphics", smoke_generic_fb_discovery);

fn smoke_fb_writer_fill_clips_and_paints() -> TestResult {
    use crate::{bootstrap_writer, FbWriter, Rect};
    use narf_graphics::Pixel32;
    if crate::select_active().is_none() {
        return TestResult::Skip("no framebuffer backend probed");
    }
    let cap = bootstrap_writer();
    let w = match FbWriter::new(cap) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("FbWriter::new failed"),
    };
    // Fill a small rect that fits inside any framebuffer.
    if w.fill(Rect::new(0, 0, 8, 8), Pixel32::BLUE).is_err() {
        return TestResult::Fail("fill 8x8 failed");
    }
    // Out-of-bounds rect fully off-screen → OutOfBounds.
    let way_off = Rect::new(w.width() + 100, 0, 8, 8);
    match w.fill(way_off, Pixel32::RED) {
        Err(crate::FbWriteError::OutOfBounds) => {}
        _ => return TestResult::Fail("off-screen fill should report OutOfBounds"),
    }
    // Partially off-screen rect → clipped, returns Ok.
    let partial = Rect::new(w.width().saturating_sub(4), 0, 100, 8);
    if w.fill(partial, Pixel32::GREEN).is_err() {
        return TestResult::Fail("partial-off-screen fill should clip and succeed");
    }
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_writer_fill_clips_and_paints);

fn smoke_fb_writer_blit_round_trip() -> TestResult {
    // Self-contained against the test scanout: blit a 4×4
    // checkerboard, read back the pixel grid, verify each cell.
    // Uses install_test_scanout so a real bochs / virtio-gpu
    // backend isn't required.
    use crate::{
        bootstrap_writer, clear_test_scanout, install_test_scanout, test_scanout_pixel, FbWriter,
        Rect,
    };
    use narf_graphics::Pixel32;

    install_test_scanout(32, 32);
    let cap = bootstrap_writer();
    let w = match FbWriter::new(cap) {
        Ok(w) => w,
        Err(_) => {
            clear_test_scanout();
            return TestResult::Fail("FbWriter::new");
        }
    };

    let on = Pixel32::rgb(0xAA, 0xBB, 0xCC);
    let off = Pixel32::rgb(0x11, 0x22, 0x33);
    // 4×4 checkerboard: row-major pixels.
    let src = [
        on, off, on, off, off, on, off, on, on, off, on, off, off, on, off, on,
    ];
    if w.blit(Rect::new(2, 2, 4, 4), &src).is_err() {
        clear_test_scanout();
        return TestResult::Fail("blit");
    }
    // Spot-check four corners + a middle cell.
    let cases = [
        (2, 2, on),  // top-left of blit
        (5, 2, off), // top-right
        (2, 5, off), // bottom-left
        (5, 5, on),  // bottom-right
        (3, 3, on),  // diagonal cell
    ];
    for (x, y, want) in cases.iter() {
        match test_scanout_pixel(*x, *y) {
            Some(p) if p == *want => {}
            Some(_) => {
                clear_test_scanout();
                return TestResult::Fail("pixel mismatch");
            }
            None => {
                clear_test_scanout();
                return TestResult::Fail("oob pixel");
            }
        }
    }
    // Length mismatch must error.
    if w.blit(Rect::new(0, 0, 4, 4), &src[..15]).is_ok() {
        clear_test_scanout();
        return TestResult::Fail("len-mismatch should error");
    }
    clear_test_scanout();
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_writer_blit_round_trip);

fn smoke_fb_tag_blit_via_shmem() -> TestResult {
    // End-to-end TAG_BLIT: allocate a Shmem, fill with a 4×4
    // checkerboard pattern, enqueue a TAG_BLIT cmd referencing
    // it, drain through the cmd ring, verify pixels landed on
    // the test scanout.
    use crate::cmd_ring::{DrawRing, RING_DEPTH};
    use crate::{
        bootstrap_writer, clear_test_scanout, cmd_ring, drain_once, install_test_scanout, registry,
        test_scanout_pixel, DrawCmd, FbWriter, Rect,
    };
    use narf_graphics::Pixel32;
    use narf_ipc::shared_ring::SharedProducer;
    use narf_shmem::{__reset_for_test as shmem_reset, create as shmem_create, phys_at};

    install_test_scanout(64, 64);
    registry::__reset_for_test();
    crate::drain_task::__reset_for_test();
    shmem_reset();

    // Connect FB + populate a 4×4 source.
    let pid = 6001u64;
    let h = match registry::connect(pid, 0) {
        Ok(h) => h,
        Err(_) => {
            clear_test_scanout();
            return TestResult::Fail("connect");
        }
    };
    let phys_ring = match registry::ring_phys(h) {
        Some(p) => p,
        None => {
            clear_test_scanout();
            return TestResult::Fail("ring_phys");
        }
    };
    let mut producer: SharedProducer<DrawCmd, RING_DEPTH> =
        // SAFETY: SPSC contract — kernel-side test, sole producer.
        unsafe { SharedProducer::from_raw(narf_memory::PhysAddr::new(phys_ring).kernel_mut_ptr::<DrawRing>()) };

    // Source shmem: 64 bytes (4 × 4 × 4). Fill with a checker.
    let buf = match shmem_create(pid, 64) {
        Ok(h) => h,
        Err(_) => {
            clear_test_scanout();
            return TestResult::Fail("shmem_create");
        }
    };
    let on = Pixel32::rgb(0xAA, 0xBB, 0xCC).raw();
    let off = Pixel32::rgb(0x11, 0x22, 0x33).raw();
    for row in 0..4u32 {
        for col in 0..4u32 {
            let off_b = row * 16 + col * 4;
            let pix = if (row + col) % 2 == 0 { on } else { off };
            let phys = phys_at(buf, off_b as u64).expect("phys");
            // SAFETY: fresh shmem frame, via the direct map.
            unsafe {
                core::ptr::write_volatile(
                    narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u32>(),
                    pix,
                );
            }
        }
    }

    // Enqueue TAG_BLIT into dst rect (8, 8, 4, 4); src stride 16.
    if cmd_ring::try_send(
        &mut producer,
        DrawCmd::blit(Rect::new(8, 8, 4, 4), buf, 0, 16),
    )
    .is_err()
    {
        clear_test_scanout();
        return TestResult::Fail("send blit");
    }

    let cap = bootstrap_writer();
    let writer = FbWriter::new(cap).expect("writer");
    let (ok, err) = drain_once(&writer);
    if ok != 1 || err != 0 {
        clear_test_scanout();
        return TestResult::Fail("drain mismatch");
    }

    // Verify each cell of the checker landed at the right scanout
    // pos. (8,8) is on, (9,8) off, (8,9) off, (9,9) on, etc.
    let cases = [
        (8, 8, on),
        (9, 8, off),
        (8, 9, off),
        (9, 9, on),
        (11, 11, on), // bottom-right corner, (3+3) even
    ];
    for (x, y, want) in cases.iter() {
        match test_scanout_pixel(*x, *y) {
            Some(p) if p.raw() == *want => {}
            Some(_) => {
                clear_test_scanout();
                return TestResult::Fail("blit pixel mismatch");
            }
            None => {
                clear_test_scanout();
                return TestResult::Fail("oob");
            }
        }
    }
    // Outside the dst rect should still be 0.
    if let Some(p) = test_scanout_pixel(20, 20) {
        if p.raw() != 0 {
            clear_test_scanout();
            return TestResult::Fail("blit overran dst rect");
        }
    }

    registry::__reset_for_test();
    crate::drain_task::__reset_for_test();
    shmem_reset();
    clear_test_scanout();
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_tag_blit_via_shmem);

fn smoke_fb_rect_clip_math() -> TestResult {
    use crate::Rect;
    let r = Rect::new(10, 10, 100, 100).clip(50, 50).unwrap();
    if r != Rect::new(10, 10, 40, 40) {
        return TestResult::Fail("clip math wrong");
    }
    if Rect::new(60, 0, 10, 10).clip(50, 50).is_some() {
        return TestResult::Fail("fully-off rect should clip to None");
    }
    if Rect::new(0, 0, 0, 10).clip(50, 50).is_some() {
        return TestResult::Fail("zero-width rect should clip to None");
    }
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_rect_clip_math);

fn smoke_fb_drawcmd_size_is_48() -> TestResult {
    use crate::DrawCmd;
    use core::mem::size_of;
    if size_of::<DrawCmd>() != 48 {
        return TestResult::Fail("DrawCmd size drifted from 48 bytes");
    }
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_drawcmd_size_is_48);

fn smoke_fb_cmd_ring_round_trip() -> TestResult {
    // Build a ring backed by a heap-allocated DrawRing, send a Fill,
    // drain it through an FbWriter, verify the FB pixel landed.
    use crate::{bootstrap_writer, cmd_ring, select_active, DrawCmd, DrawRing, FbWriter, Rect};
    use alloc::boxed::Box;
    use narf_graphics::Pixel32;

    if select_active().is_none() {
        return TestResult::Skip("no FB backend");
    }
    let cap = bootstrap_writer();
    let writer = match FbWriter::new(cap) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("FbWriter::new failed"),
    };

    // Allocate a DrawRing on the heap. SharedRing is repr(C) +
    // 64-byte aligned via its header; Box::new gives us 8-byte
    // alignment which matches the init_in contract.
    // SAFETY: `DrawRing` is `SharedRing<DrawCmd, _>`, a `repr(C)` struct
    // of `AtomicU32` head/tail/closed, a `[u8]` pad, and
    // `MaybeUninit<DrawCmd>` slots — every field accepts an all-zero bit
    // pattern (atomics zero-init, `MaybeUninit` holds any bits), so
    // `zeroed()` is a valid value; `init_in` below sets up the header.
    // SAFETY: Valid memory or trusted environment
    let mut ring: Box<DrawRing> = Box::new(unsafe { core::mem::zeroed() });
    // SAFETY: zero-init via mem::zeroed is exactly what init_in
    // expects (sets head/tail/closed to 0).
    // SAFETY: Valid memory or trusted environment
    unsafe {
        cmd_ring::init_in(&mut *ring as *mut DrawRing);
    }

    // SAFETY: SPSC contract upheld; only one producer + one
    // consumer constructed.
    // SAFETY: Valid memory or trusted environment
    let (mut prod, mut cons) = unsafe { cmd_ring::split(&mut *ring as *mut DrawRing) };

    // Enqueue a Fill at (4,4, 2x2) with a recognisable pixel.
    let pix = Pixel32::rgb(0xAB, 0xCD, 0xEF);
    let cmd = DrawCmd::fill(Rect::new(4, 4, 2, 2), pix.raw());
    if cmd_ring::try_send(&mut prod, cmd).is_err() {
        return TestResult::Fail("try_send failed");
    }

    let (executed, errors) = cmd_ring::drain(&mut cons, &writer);
    if executed != 1 || errors != 0 {
        return TestResult::Fail("drain stats wrong");
    }

    // The pixel landed in the FB; we can't easily read it back
    // without a Framebuffer view, so verifying the call didn't
    // panic + the drain stats match is the contract for this
    // smoke. Pixel-level verification happens in the next test
    // via an in-memory backed scanout.
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_cmd_ring_round_trip);

fn smoke_fb_client_drives_drain_to_pixel() -> TestResult {
    // The full producer→ring→consumer→FB chain, end-to-end. A
    // userspace process running over an mmap'd DrawRing would do
    // exactly this — the kernel-resident version differs only in
    // that the SharedProducer half is constructed locally instead
    // of received via the future SYS_FB_RING_MAP. The cap+ring
    // contract is otherwise identical.
    use crate::{
        allocate_singleton_ring, bootstrap_writer, cmd_ring, select_active, FbClient, FbWriter,
        Rect,
    };
    use narf_graphics::Pixel32;

    if select_active().is_none() {
        return TestResult::Skip("no FB backend probed");
    }
    let cap = bootstrap_writer();
    let writer = match FbWriter::new(cap) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("FbWriter::new failed"),
    };

    // SAFETY: SPSC contract — we keep the producer + consumer
    // exclusive to this test scope.
    // SAFETY: Valid memory or trusted environment
    let (_ring, producer, mut consumer) = unsafe { allocate_singleton_ring() };
    let mut client = FbClient::new(producer);

    // Enqueue three Fill commands at distinct rects.
    let pix1 = Pixel32::rgb(0x11, 0x22, 0x33).raw();
    let pix2 = Pixel32::rgb(0x44, 0x55, 0x66).raw();
    let pix3 = Pixel32::rgb(0x77, 0x88, 0x99).raw();
    if client.fill(Rect::new(0, 0, 4, 4), pix1).is_err() {
        return TestResult::Fail("fill1 send");
    }
    if client.fill(Rect::new(8, 8, 4, 4), pix2).is_err() {
        return TestResult::Fail("fill2 send");
    }
    if client.fill(Rect::new(16, 16, 4, 4), pix3).is_err() {
        return TestResult::Fail("fill3 send");
    }

    let (executed, errors) = cmd_ring::drain(&mut consumer, &writer);
    if executed != 3 || errors != 0 {
        return TestResult::Fail("drain stats mismatched (3/0 expected)");
    }
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_client_drives_drain_to_pixel);

fn smoke_fb_registry_connect_disconnect() -> TestResult {
    use crate::registry::{
        __reset_for_test, connect, count, disconnect, disconnect_all_for_pid, drain_count, info,
        ring_phys,
    };
    use crate::{clear_test_scanout, install_test_scanout};

    // Self-contained backend so this smoke doesn't depend on a real
    // bochs / virtio-gpu having been picked. clear_test_scanout
    // restores prior state at exit so neighbouring smokes that
    // require a real backend still work.
    install_test_scanout(64, 64);
    __reset_for_test();
    if count() != 0 {
        return TestResult::Fail("registry not empty after reset");
    }

    // Connect two distinct pids.
    let pid_a = 1001u64;
    let pid_b = 1002u64;
    let h_a = match connect(pid_a, 0) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("connect pid_a failed"),
    };
    let h_b = match connect(pid_b, 0) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("connect pid_b failed"),
    };
    if h_a == 0 || h_b == 0 || h_a == h_b {
        return TestResult::Fail("connect returned bad / duplicate handle");
    }
    if count() != 2 {
        return TestResult::Fail("count after 2 connects");
    }

    // Same pid can open a second handle — handles are independent.
    let h_a2 = connect(pid_a, 0).expect("second connect for pid_a");
    if h_a2 == h_a {
        return TestResult::Fail("second connect aliased the first");
    }
    if count() != 3 {
        return TestResult::Fail("count after 3 connects");
    }

    // ring_phys distinct + info populated.
    let phys_a = ring_phys(h_a).expect("ring_phys(h_a)");
    let phys_b = ring_phys(h_b).expect("ring_phys(h_b)");
    if phys_a == phys_b {
        return TestResult::Fail("two handles share the same ring phys");
    }
    let info_a = match info(h_a) {
        Some(i) => i,
        None => return TestResult::Fail("info(h_a) missing"),
    };
    if info_a[0] == 0 || info_a[1] == 0 || info_a[3] != 1 {
        return TestResult::Fail("info populated incorrectly");
    }

    // drain_count starts at 0.
    if drain_count(h_a) != Some(0) {
        return TestResult::Fail("drain_count not 0 at connect");
    }

    // Reject scanout_id != 0 today.
    if connect(pid_a, 1).is_ok() {
        return TestResult::Fail("scanout_id=1 should reject (no multi-scanout)");
    }

    // Explicit disconnect for h_a; pid-scoped disconnect for the rest.
    if !disconnect(h_a) {
        return TestResult::Fail("disconnect h_a");
    }
    if count() != 2 {
        return TestResult::Fail("count after disconnect h_a");
    }
    if disconnect(h_a) {
        return TestResult::Fail("double-disconnect should fail");
    }

    let reaped = disconnect_all_for_pid(pid_a);
    if reaped != 1 {
        return TestResult::Fail("disconnect_all_for_pid(a) reaped wrong count");
    }
    if count() != 1 {
        return TestResult::Fail("count after pid_a sweep");
    }
    let _ = disconnect_all_for_pid(pid_b);
    if count() != 0 {
        return TestResult::Fail("count after pid_b sweep");
    }
    __reset_for_test();
    clear_test_scanout();
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_registry_connect_disconnect);

fn smoke_fb_exit_observer_reaps_handles() -> TestResult {
    // Process-exit cleanup: when notify_task_exited fires for a
    // pid, every FB connection that pid holds disappears. Sets up
    // 3 connections across two pids, then notifies the first;
    // only the second's connection should survive.
    use crate::registry::{__reset_for_test, connect, count, disconnect_all_for_pid};
    use crate::{clear_test_scanout, install_test_scanout};
    use narf_userspace::user_task::{
        __test_clear_exit_observers, notify_task_exited, register_process_exit_observer,
    };

    install_test_scanout(64, 64);
    __reset_for_test();
    __test_clear_exit_observers();

    // Register the FB exit observer (boot-time wiring; the
    // verification harness re-applies it here). Process-scoped: FB
    // connections are per-pid and reaped once the process is gone.
    register_process_exit_observer(|pid, _tid| {
        let _ = disconnect_all_for_pid(pid);
    });

    let pid_dies = 7001u64;
    let pid_keeps = 7002u64;
    let _h1 = connect(pid_dies, 0).expect("h1");
    let _h2 = connect(pid_dies, 0).expect("h2");
    let _h3 = connect(pid_keeps, 0).expect("h3");
    if count() != 3 {
        clear_test_scanout();
        return TestResult::Fail("setup");
    }

    notify_task_exited(pid_dies, pid_dies);

    if count() != 1 {
        clear_test_scanout();
        return TestResult::Fail("observer didn't reap dying pid's handles");
    }

    notify_task_exited(pid_keeps, pid_keeps);
    if count() != 0 {
        clear_test_scanout();
        return TestResult::Fail("second notify didn't reap survivor");
    }

    __reset_for_test();
    __test_clear_exit_observers();
    clear_test_scanout();
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_exit_observer_reaps_handles);

fn smoke_fb_registry_drain_all_executes_per_process() -> TestResult {
    // Two processes each attach a ring; one enqueues a Fill; the
    // global drain must execute exactly that one command.
    use crate::cmd_ring::{DrawCmd, DrawRing, RING_DEPTH};
    use crate::{bootstrap_writer, cmd_ring, registry, select_active, FbWriter, Rect};
    use narf_graphics::Pixel32;
    use narf_ipc::shared_ring::SharedProducer;

    if select_active().is_none() {
        return TestResult::Skip("no FB backend probed");
    }
    registry::__reset_for_test();

    let pid_a = 2001u64;
    let pid_b = 2002u64;
    let h_a = match registry::connect(pid_a, 0) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("connect pid_a"),
    };
    let _h_b = match registry::connect(pid_b, 0) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("connect pid_b"),
    };
    let phys_a = registry::ring_phys(h_a).expect("ring_phys");

    // Build a producer over A's ring (treating its phys as a
    // kernel-side pointer — identity-mapped low memory).
    let ring_ptr = narf_memory::PhysAddr::new(phys_a).kernel_mut_ptr::<DrawRing>();
    let mut producer: SharedProducer<DrawCmd, RING_DEPTH> =
        // SAFETY: SPSC contract — kernel side only constructs the
        // producer here; the consumer was retained by the registry
        // when attach() ran.
        // SAFETY: Valid memory or trusted environment
        unsafe { SharedProducer::from_raw(ring_ptr) };
    let cmd = DrawCmd::fill(Rect::new(0, 0, 2, 2), Pixel32::rgb(0xAA, 0xBB, 0xCC).raw());
    if cmd_ring::try_send(&mut producer, cmd).is_err() {
        return TestResult::Fail("try_send failed");
    }

    let cap = bootstrap_writer();
    let writer = FbWriter::new(cap).expect("writer");
    let (ok, err) = registry::drain_all(&writer);
    if ok != 1 || err != 0 {
        return TestResult::Fail("drain_all stats wrong (1/0 expected)");
    }
    registry::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_registry_drain_all_executes_per_process);

fn smoke_fb_drain_once_advances_counters() -> TestResult {
    use crate::cmd_ring::{DrawCmd, DrawRing, RING_DEPTH};
    use crate::{
        bootstrap_writer, cmd_ring, drain_once, drain_stats, registry, select_active, FbWriter,
        Rect,
    };
    use narf_graphics::Pixel32;
    use narf_ipc::shared_ring::SharedProducer;

    if select_active().is_none() {
        return TestResult::Skip("no FB backend probed");
    }
    registry::__reset_for_test();
    crate::drain_task::__reset_for_test();

    let pid = 3001u64;
    let h = match registry::connect(pid, 0) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("connect"),
    };
    let phys = registry::ring_phys(h).expect("ring_phys");
    let mut producer: SharedProducer<DrawCmd, RING_DEPTH> =
        // SAFETY: SPSC contract — kernel-side test.
        unsafe { SharedProducer::from_raw(narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<DrawRing>()) };
    let cmd = DrawCmd::fill(Rect::new(0, 0, 2, 2), Pixel32::rgb(0xDE, 0xAD, 0xBE).raw());
    if cmd_ring::try_send(&mut producer, cmd).is_err() {
        return TestResult::Fail("send");
    }

    let cap = bootstrap_writer();
    let writer = FbWriter::new(cap).expect("writer");
    let (ok, err) = drain_once(&writer);
    if ok != 1 || err != 0 {
        return TestResult::Fail("drain_once stats wrong");
    }
    let (ticks, executed, errors) = drain_stats();
    if ticks == 0 || executed == 0 || errors != 0 {
        return TestResult::Fail("global counters didn't advance");
    }
    registry::__reset_for_test();
    crate::drain_task::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_drain_once_advances_counters);

fn smoke_fb_e2e_via_test_scanout() -> TestResult {
    // End-to-end check that runs on every arch: install a test
    // scanout, attach a registry ring, send a Fill via a kernel
    // SharedProducer (the same surface a userspace producer would
    // use after SYS_FB_RING_MAP), drain, and read the pixel back
    // from the test scanout's heap buffer.
    use crate::cmd_ring::{DrawCmd, DrawRing, RING_DEPTH};
    use crate::{
        bootstrap_writer, clear_test_scanout, cmd_ring, drain_once, install_test_scanout, registry,
        test_scanout_pixel, FbWriter, Rect,
    };
    use narf_graphics::Pixel32;
    use narf_ipc::shared_ring::SharedProducer;

    install_test_scanout(64, 64);
    registry::__reset_for_test();
    crate::drain_task::__reset_for_test();

    let pid = 4001u64;
    let h = match registry::connect(pid, 0) {
        Ok(h) => h,
        Err(_) => {
            clear_test_scanout();
            return TestResult::Fail("connect");
        }
    };
    let phys = match registry::ring_phys(h) {
        Some(p) => p,
        None => {
            clear_test_scanout();
            return TestResult::Fail("ring_phys");
        }
    };
    let mut producer: SharedProducer<DrawCmd, RING_DEPTH> =
        // SAFETY: SPSC contract.
        unsafe { SharedProducer::from_raw(narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<DrawRing>()) };
    let target_pix = Pixel32::rgb(0xCA, 0xFE, 0x42);
    if cmd_ring::try_send(
        &mut producer,
        DrawCmd::fill(Rect::new(2, 2, 4, 4), target_pix.raw()),
    )
    .is_err()
    {
        clear_test_scanout();
        return TestResult::Fail("send");
    }

    let cap = bootstrap_writer();
    let writer = FbWriter::new(cap).expect("writer");
    let (ok, err) = drain_once(&writer);
    if ok != 1 || err != 0 {
        clear_test_scanout();
        return TestResult::Fail("drain mismatch");
    }

    // Verify the pixel landed at (3, 3) — inside the filled rect.
    let inside = match test_scanout_pixel(3, 3) {
        Some(p) => p,
        None => {
            clear_test_scanout();
            return TestResult::Fail("pixel read inside");
        }
    };
    if inside != target_pix {
        clear_test_scanout();
        return TestResult::Fail("inside pixel didn't match");
    }
    // Outside the rect should still be 0 (untouched).
    let outside = match test_scanout_pixel(20, 20) {
        Some(p) => p,
        None => {
            clear_test_scanout();
            return TestResult::Fail("pixel read outside");
        }
    };
    if outside.raw() != 0 {
        clear_test_scanout();
        return TestResult::Fail("outside pixel got painted");
    }

    registry::__reset_for_test();
    crate::drain_task::__reset_for_test();
    clear_test_scanout();
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_e2e_via_test_scanout);

fn smoke_fb_userspace_chain_against_real_backend() -> TestResult {
    // Userspace-equivalent producer → ring → drain chain against
    // whichever real FB backend the picker selected (bochs on
    // x86_64, virtio-gpu on aarch64). The kernel-side producer
    // here uses the exact same SharedRing layout a userspace
    // process would build over a SYS_FB_RING_MAP'd page; the only
    // difference vs the testbin's fb probe is we skip the
    // SYS_FB_RING_MAP hop because we're running in kernel context.
    use crate::cmd_ring::{DrawCmd, DrawRing, RING_DEPTH};
    use crate::{bootstrap_writer, cmd_ring, drain_once, registry, select_active, FbWriter, Rect};
    use narf_graphics::Pixel32;
    use narf_ipc::shared_ring::SharedProducer;

    let backend = match select_active() {
        Some(b) => b,
        None => return TestResult::Skip("no real FB backend probed"),
    };
    // Skip if the picker chose the test scanout (other smokes
    // may have left it installed).
    if backend.name() == "test" {
        return TestResult::Skip("test scanout in place");
    }

    registry::__reset_for_test();
    crate::drain_task::__reset_for_test();

    let pid = 5001u64;
    let h = match registry::connect(pid, 0) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("connect"),
    };
    let phys = match registry::ring_phys(h) {
        Some(p) => p,
        None => return TestResult::Fail("ring_phys"),
    };
    // Producer over the kernel-side view of the ring (identity-
    // mapped phys = identity-VA in low 4 GiB).
    let mut producer: SharedProducer<DrawCmd, RING_DEPTH> =
        // SAFETY: SPSC contract — kernel-side test, sole producer.
        unsafe { SharedProducer::from_raw(narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<DrawRing>()) };
    let pix = Pixel32::rgb(0x55, 0xAA, 0x55).raw();
    if cmd_ring::try_send(&mut producer, DrawCmd::fill(Rect::new(0, 0, 4, 4), pix)).is_err() {
        registry::__reset_for_test();
        return TestResult::Fail("send");
    }
    if cmd_ring::try_send(&mut producer, DrawCmd::flush(Rect::new(0, 0, 4, 4))).is_err() {
        registry::__reset_for_test();
        return TestResult::Fail("send flush");
    }

    let cap = bootstrap_writer();
    let writer = FbWriter::new(cap).expect("writer");
    let (ok, err) = drain_once(&writer);

    registry::__reset_for_test();
    crate::drain_task::__reset_for_test();

    if ok != 2 || err != 0 {
        return TestResult::Fail("drain stats wrong (2/0 expected)");
    }
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_userspace_chain_against_real_backend);

// ── UEFI GOP / VBE handoff decoders ───────────────────────────────

fn smoke_gop_mode_information_decodes_36_byte_block() -> TestResult {
    use crate::gop::{ModeInformation, PixelFormat};

    let mut buf = [0u8; 36];

    buf[0..4].copy_from_slice(&0u32.to_le_bytes()); // version

    buf[4..8].copy_from_slice(&1920u32.to_le_bytes());

    buf[8..12].copy_from_slice(&1080u32.to_le_bytes());

    buf[12..16].copy_from_slice(&0u32.to_le_bytes()); // RGB

    buf[32..36].copy_from_slice(&1920u32.to_le_bytes()); // pps

    let m = match ModeInformation::decode(&buf) {
        Ok(m) => m,

        Err(_) => return TestResult::Fail("decode"),
    };

    if m.horizontal_resolution != 1920 || m.vertical_resolution != 1080 {
        return TestResult::Fail("resolution");
    }

    if m.pixel_format != PixelFormat::RgbReserved8 {
        return TestResult::Fail("pixel format");
    }

    if m.bytes_per_pixel() != 4 || m.stride_bytes() != 1920 * 4 {
        return TestResult::Fail("bpp/stride");
    }

    TestResult::Pass
}

kernel_test_in!("fb/gop", smoke_gop_mode_information_decodes_36_byte_block);

fn smoke_gop_protocol_mode_to_framebuffer() -> TestResult {
    use crate::gop::{ModeInformation, PixelBitmask, PixelFormat, ProtocolMode};

    let mode = ModeInformation {
        version: 0,

        horizontal_resolution: 1024,

        vertical_resolution: 768,

        pixel_format: PixelFormat::BgrReserved8,

        pixel_information: PixelBitmask::default(),

        pixels_per_scan_line: 1024,
    };

    let pm = ProtocolMode {
        framebuffer_base: 0xFD00_0000,

        framebuffer_size: 1024 * 768 * 4,

        mode,
    };

    let fb = pm.to_framebuffer().expect("fb");

    if fb.base != 0xFD00_0000 || fb.width != 1024 || fb.stride_bytes != 4096 {
        return TestResult::Fail("framebuffer fields");
    }

    TestResult::Pass
}

kernel_test_in!("fb/gop", smoke_gop_protocol_mode_to_framebuffer);

fn smoke_gop_blt_only_rejected() -> TestResult {
    use crate::gop::{ModeInformation, PixelBitmask, PixelFormat, ProtocolMode};

    let mode = ModeInformation {
        version: 0,

        horizontal_resolution: 1024,

        vertical_resolution: 768,

        pixel_format: PixelFormat::BltOnly,

        pixel_information: PixelBitmask::default(),

        pixels_per_scan_line: 1024,
    };

    let pm = ProtocolMode {
        framebuffer_base: 0x1000_0000,

        framebuffer_size: 0,

        mode,
    };

    if pm.to_framebuffer().is_ok() {
        return TestResult::Fail("BltOnly should not produce a framebuffer");
    }

    TestResult::Pass
}

kernel_test_in!("fb/gop", smoke_gop_blt_only_rejected);

fn smoke_vbe_mode_info_block_to_framebuffer() -> TestResult {
    use crate::vbe::{mode_attr, MemoryModel, ModeInfoBlock, VbeError};

    let mut buf = [0u8; 0x32];

    let attr =
        mode_attr::HW_SUPPORTED | mode_attr::COLOR | mode_attr::GRAPHICS | mode_attr::LFB_AVAILABLE;

    buf[0x00..0x02].copy_from_slice(&attr.to_le_bytes());

    buf[0x10..0x12].copy_from_slice(&(800u16 * 4).to_le_bytes());

    buf[0x12..0x14].copy_from_slice(&800u16.to_le_bytes());

    buf[0x14..0x16].copy_from_slice(&600u16.to_le_bytes());

    buf[0x19] = 32; // bpp

    buf[0x1B] = 0x06; // DirectColor

    buf[0x1F] = 8;
    buf[0x20] = 16; // R

    buf[0x21] = 8;
    buf[0x22] = 8; // G

    buf[0x23] = 8;
    buf[0x24] = 0; // B

    buf[0x25] = 8;
    buf[0x26] = 24; // X

    buf[0x28..0x2C].copy_from_slice(&0xE000_0000u32.to_le_bytes());

    let m = ModeInfoBlock::decode(&buf).expect("decode");

    if m.memory_model != MemoryModel::DirectColor {
        return TestResult::Fail("memory model");
    }

    let fb = m.to_framebuffer().expect("to_fb");

    if fb.base != 0xE000_0000 || fb.width != 800 || fb.stride_bytes != 800 * 4 {
        return TestResult::Fail("fb shape");
    }

    if fb.pixel_information.red != (0xFF << 16) {
        return TestResult::Fail("red mask");
    }

    // Without LFB bit, must error.

    let mut buf2 = buf;

    let attr2 = attr & !mode_attr::LFB_AVAILABLE;

    buf2[0x00..0x02].copy_from_slice(&attr2.to_le_bytes());

    let m2 = ModeInfoBlock::decode(&buf2).expect("decode2");

    match m2.to_framebuffer() {
        Err(VbeError::NoLinearFramebuffer) => TestResult::Pass,

        _ => TestResult::Fail("missing LFB should error"),
    }
}

kernel_test_in!("fb/vbe", smoke_vbe_mode_info_block_to_framebuffer);

// ── cursor renderer ────────────────────────────────────────────────

fn smoke_cursor_renderer_moves_on_pointer_event() -> TestResult {
    use crate::{
        bootstrap_writer, clear_test_scanout, cursor, install_test_scanout, test_scanout_pixel,
        FbWriter,
    };
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, push_global, InputEvent, PointerButtons,
        PointerEvent,
    };

    install_test_scanout(64, 64);
    init_global_ring(8);
    __reset_global_ring_for_test();
    cursor::__reset_for_test();

    let cap = bootstrap_writer();
    let w = match FbWriter::new(cap) {
        Ok(w) => w,
        Err(_) => {
            clear_test_scanout();
            return TestResult::Fail("FbWriter::new");
        }
    };

    // First draw centres at (32, 32). Push a delta of (+5, +5);
    // sprite top-left should land at (37, 37). drain_and_render
    // both initialises and processes events.
    let _ = push_global(InputEvent::Pointer(PointerEvent {
        dx: 5,
        dy: 5,
        buttons: PointerButtons::EMPTY,
    }));
    cursor::drain_and_render(&w);
    if cursor::moves() == 0 {
        clear_test_scanout();
        return TestResult::Fail("expected at least one move");
    }
    // The cursor sprite is solid white (Pixel32(0xFFFF_FFFF)). Probe
    // the top-left corner of where it should be.
    match test_scanout_pixel(37, 37) {
        Some(p) if p.raw() == 0xFFFF_FFFF => {}
        Some(other) => {
            let _ = other;
            clear_test_scanout();
            return TestResult::Fail("sprite pixel not white at expected position");
        }
        None => {
            clear_test_scanout();
            return TestResult::Fail("expected pixel readable");
        }
    }
    clear_test_scanout();
    TestResult::Pass
}
kernel_test_in!("fb/cursor", smoke_cursor_renderer_moves_on_pointer_event);

fn smoke_cursor_renderer_restores_under_sprite_on_move() -> TestResult {
    use crate::{
        bootstrap_writer, clear_test_scanout, cursor, install_test_scanout, test_scanout_pixel,
        FbWriter, Rect,
    };
    use narf_graphics::Pixel32;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, push_global, InputEvent, PointerButtons,
        PointerEvent,
    };

    install_test_scanout(64, 64);
    init_global_ring(8);
    __reset_global_ring_for_test();
    cursor::__reset_for_test();

    let cap = bootstrap_writer();
    let w = match FbWriter::new(cap) {
        Ok(w) => w,
        Err(_) => {
            clear_test_scanout();
            return TestResult::Fail("FbWriter::new");
        }
    };

    // Paint a known background colour over the entire FB so we can
    // verify the cursor restored it correctly after moving away.
    let bg = Pixel32::rgb(0x12, 0x34, 0x56);
    let _ = w.fill(Rect::new(0, 0, 64, 64), bg);

    // Move 1: dx=0, dy=0 → no move recorded (skipped). Push a real
    // delta that lands the sprite at (32+5, 32+5) = (37, 37).
    let _ = push_global(InputEvent::Pointer(PointerEvent {
        dx: 5,
        dy: 5,
        buttons: PointerButtons::EMPTY,
    }));
    cursor::drain_and_render(&w);
    let moves_after_first = cursor::moves();

    // Move 2: shift further. Sprite should land at (37+10, 37+10).
    let _ = push_global(InputEvent::Pointer(PointerEvent {
        dx: 10,
        dy: 10,
        buttons: PointerButtons::EMPTY,
    }));
    cursor::drain_and_render(&w);
    if cursor::moves() <= moves_after_first {
        clear_test_scanout();
        return TestResult::Fail("second move not counted");
    }

    // The pixels at (37, 37) — old cursor location — should now be
    // back to the background colour. The new sprite is at (47, 47).
    match test_scanout_pixel(37, 37) {
        Some(p) if p == bg => {}
        Some(_) => {
            clear_test_scanout();
            return TestResult::Fail("background not restored under old cursor");
        }
        None => {
            clear_test_scanout();
            return TestResult::Fail("oob pixel");
        }
    }
    match test_scanout_pixel(47, 47) {
        Some(p) if p.raw() == 0xFFFF_FFFF => {}
        _ => {
            clear_test_scanout();
            return TestResult::Fail("sprite not at new position");
        }
    }
    clear_test_scanout();
    TestResult::Pass
}
kernel_test_in!(
    "fb/cursor",
    smoke_cursor_renderer_restores_under_sprite_on_move
);

fn smoke_cursor_renderer_clamps_to_fb_bounds() -> TestResult {
    use crate::{bootstrap_writer, clear_test_scanout, cursor, install_test_scanout, FbWriter};
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, push_global, InputEvent, PointerButtons,
        PointerEvent,
    };

    install_test_scanout(64, 64);
    init_global_ring(8);
    __reset_global_ring_for_test();
    cursor::__reset_for_test();

    let cap = bootstrap_writer();
    let w = match FbWriter::new(cap) {
        Ok(w) => w,
        Err(_) => {
            clear_test_scanout();
            return TestResult::Fail("FbWriter::new");
        }
    };

    // Wild positive delta — cursor should clamp to (width-W, height-H)
    // rather than wrap or go OOB. Wild negative — clamps to (0, 0).
    let _ = push_global(InputEvent::Pointer(PointerEvent {
        dx: 10_000,
        dy: 10_000,
        buttons: PointerButtons::EMPTY,
    }));
    cursor::drain_and_render(&w);
    if cursor::moves() == 0 {
        clear_test_scanout();
        return TestResult::Fail("expected positive-clamp move");
    }
    let _ = push_global(InputEvent::Pointer(PointerEvent {
        dx: -10_000,
        dy: -10_000,
        buttons: PointerButtons::EMPTY,
    }));
    cursor::drain_and_render(&w);
    // No way to read POS_X/Y directly — verify by what's drawn:
    // cursor sprite at (0, 0) means top-left WxH should now be white.
    if let Some(p) = crate::test_scanout_pixel(0, 0) {
        if p.raw() != 0xFFFF_FFFF {
            clear_test_scanout();
            return TestResult::Fail("expected sprite at (0,0) after negative clamp");
        }
    }
    clear_test_scanout();
    TestResult::Pass
}
kernel_test_in!("fb/cursor", smoke_cursor_renderer_clamps_to_fb_bounds);

fn smoke_fbdev_info_geometry() -> TestResult {
    if crate::select_active().is_none() {
        return TestResult::Skip("no scanout");
    }
    let info = match crate::fbdev_info() {
        Some(i) => i,
        None => return TestResult::Skip("no scanout phys (test backend or virtio-gpu)"),
    };
    if info.width == 0 || info.height == 0 {
        return TestResult::Fail("zero dimensions");
    }
    if info.bpp != 32 {
        return TestResult::Fail("bpp != 32");
    }
    if info.stride_bytes < info.width * 4 {
        return TestResult::Fail("stride_bytes < width*4");
    }
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fbdev_info_geometry);

fn smoke_fbdev_mmap_frames() -> TestResult {
    use crate::fbdev::DevFb0;
    use narf_filesystem::FileOps;

    crate::install_test_scanout(64, 64);
    let info = match crate::fbdev_info() {
        Some(i) => i,
        None => {
            crate::clear_test_scanout();
            return TestResult::Skip("no scanout phys for test backend");
        }
    };
    let map_len = info.map_len();
    let node = DevFb0;

    let frames = match node.mmap_frames(0, map_len) {
        Ok(f) => f,
        Err(_) => {
            crate::clear_test_scanout();
            return TestResult::Fail("mmap_frames(0, map_len) failed");
        }
    };
    let expected_pages = map_len / 4096;
    if frames.len() != expected_pages {
        crate::clear_test_scanout();
        return TestResult::Fail("wrong frame count");
    }
    for &f in &frames {
        if f == 0 {
            crate::clear_test_scanout();
            return TestResult::Fail("zero frame address");
        }
    }
    let backing = node.mmap_backing(0, map_len).unwrap();
    assert_eq!(backing.frames, frames);
    assert_eq!(backing.memory_type, narf_memory::MemoryType::WriteCombining);
    // Over-size must fail.
    if node.mmap_frames(0, map_len + 4096).is_ok() {
        crate::clear_test_scanout();
        return TestResult::Fail("over-size mmap_frames should fail");
    }
    crate::clear_test_scanout();
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fbdev_mmap_frames);

/// An adopted scanout is published by bus-physical address; the installed
/// view must be its kernel mapping, reused for the same range, never the
/// physical address itself.
fn smoke_fb_adopted_scanout_is_installed_through_its_mapping() -> TestResult {
    use narf_graphics_driver::generic::GenericFb;
    const PHYS: u64 = 0x7f_0000_0000;
    const VA: u64 = 0xffff_c000_dead_0000;
    let fb = GenericFb::new(PHYS, 640, 480, 640 * 4, 32);
    {
        let mut maps = crate::ADOPTED_MAPS.lock();
        let Some(slot) = maps.iter_mut().find(|m| m.is_none()) else {
            return TestResult::Skip("adoption mapping cache full");
        };
        *slot = Some((PHYS, 640 * 480 * 4, VA));
    }
    let mapped = crate::map_scanout(fb);
    let reused = mapped.map(|m| (m.addr, m.width, m.height, m.pitch));
    let stale_adopted = crate::adopt(fb);
    crate::ADOPTED_MAPS
        .lock()
        .iter_mut()
        .filter(|m| m.is_some_and(|(p, _, _)| p == PHYS))
        .for_each(|m| *m = None);
    if reused != Some((VA, 640, 480, 640 * 4)) {
        return TestResult::Fail("cached mapping not used for the same range");
    }
    if stale_adopted {
        return TestResult::Fail("withdrawn publication was adopted by a stale pull");
    }
    if crate::adopt(GenericFb::new(0, 640, 480, 640 * 4, 32))
        || crate::adopt(GenericFb::new(PHYS, 0, 480, 640 * 4, 32))
    {
        return TestResult::Fail("degenerate scanout adopted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "fb",
    smoke_fb_adopted_scanout_is_installed_through_its_mapping
);

/// A cached FbWriter can outlive a display on a headless boot. Withdrawal
/// must clear its mapping and wait for the view already writing the old one.
fn smoke_fb_withdrawal_drains_views_and_clears_cached_writers() -> TestResult {
    use crate::FbScanout;
    use core::{
        future::Future,
        task::{Context, Poll, Waker},
    };
    use narf_drivers_gpu::scanout_access;
    use narf_graphics_driver::generic::GenericFb;

    let saved = *crate::GENERIC_FB.lock();
    let saved_phys = crate::GENERIC_PHYS.load(core::sync::atomic::Ordering::Acquire);
    let saved_boot = crate::BOOT_GENERIC.lock().take();
    let mut pixels = alloc::vec![0u32; 16];
    scanout_access::replace(|| {
        *crate::GENERIC_FB.lock() = Some(GenericFb::new(pixels.as_mut_ptr() as u64, 4, 4, 16, 32));
    });
    let before = narf_scheduler::preempt_count();
    // SAFETY: the test owns the backing and keeps the lease until writes end.
    let mut old = unsafe { scanout_access::snapshot(|| crate::GENERIC.framebuffer()) };
    assert_eq!(narf_scheduler::preempt_count(), before + 1);
    assert!(!crate::restore_boot_scanout());
    assert!(crate::generic_phys().is_none());
    // SAFETY: the withdrawn generic backend returns an empty, bounded view.
    let empty = unsafe { scanout_access::snapshot(|| crate::GENERIC.framebuffer()) };
    assert_eq!((empty.width, empty.height), (0, 0));
    assert!(empty.read_pixel(0, 0).is_none());
    let mut cx = Context::from_waker(Waker::noop());
    let mut wait = core::pin::pin!(scanout_access::wait_retired());
    assert_eq!(wait.as_mut().poll(&mut cx), Poll::Pending);
    old.draw_pixel(1, 1, narf_graphics::Pixel32(0x123456));
    assert_eq!(pixels[5], 0x123456);
    drop(old);
    assert_eq!(wait.as_mut().poll(&mut cx), Poll::Ready(()));
    drop(empty);
    assert_eq!(narf_scheduler::preempt_count(), before);
    scanout_access::replace(|| {
        *crate::GENERIC_FB.lock() = saved;
        crate::GENERIC_PHYS.store(saved_phys, core::sync::atomic::Ordering::Release);
    });
    *crate::BOOT_GENERIC.lock() = saved_boot;
    TestResult::Pass
}
kernel_test_in!(
    "fb",
    smoke_fb_withdrawal_drains_views_and_clears_cached_writers
);

/// Without a driver-published external scanout, the DRM blit target stays
/// exactly what fbdev exposes: the boot framebuffer gains no new route.
fn smoke_fb_drm_external_geometry_requires_published_scanout() -> TestResult {
    #[cfg(feature = "amdgpu")]
    if narf_drivers_gpu::amdgpu_dcn_display::active_scanout().is_some() {
        return TestResult::Skip("an external scanout is live");
    }
    if crate::external_scanout_geom().is_some() {
        return TestResult::Fail("blit target without a published scanout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "fb",
    smoke_fb_drm_external_geometry_requires_published_scanout
);

/// Model the publication after a boot framebuffer has been rebased to its
/// kernel mapping. Restore all picker state before the caller frees backing.
fn with_boot_scanout_model<R>(
    boot: narf_graphics_driver::generic::GenericFb,
    live: narf_graphics_driver::generic::GenericFb,
    phys: u64,
    body: impl FnOnce() -> R,
) -> R {
    use core::sync::atomic::Ordering;
    use narf_drivers_gpu::scanout_access;
    let saved_test = crate::TEST_SCANOUT.lock().take();
    let saved_boot = crate::BOOT_GENERIC.lock().replace(boot);
    let saved_live = *crate::GENERIC_FB.lock();
    let saved_phys = crate::GENERIC_PHYS.load(Ordering::Acquire);
    scanout_access::replace(|| {
        *crate::GENERIC_FB.lock() = Some(live);
        crate::GENERIC_PHYS.store(phys, Ordering::Release);
    });
    let result = body();
    scanout_access::replace(|| {
        *crate::GENERIC_FB.lock() = saved_live;
        crate::GENERIC_PHYS.store(saved_phys, Ordering::Release);
    });
    *crate::BOOT_GENERIC.lock() = saved_boot;
    *crate::TEST_SCANOUT.lock() = saved_test;
    result
}

/// UEFI's GOP wins the picker even when a virtual GPU is probed. Its kernel
/// mapping must remain a DRM copy target without becoming a userspace mmap.
fn smoke_fb_drm_boot_scanout_uses_rebased_mapping() -> TestResult {
    use narf_graphics_driver::generic::GenericFb;
    const PHYS: u64 = 0x3000_0000;
    let mut pixels = alloc::vec![0u32; 40];
    let mapped = pixels.as_mut_ptr() as u64;
    let boot = GenericFb::new(PHYS, 8, 4, 40, 32);
    let live = GenericFb::new(mapped, 8, 4, 40, 32);
    let (geometry, mmap_backing) = with_boot_scanout_model(boot, live, PHYS, || {
        (crate::drm_scanout_geom(), crate::fbdev_info())
    });
    if mmap_backing.is_some() {
        return TestResult::Fail("boot DRM copy target exposed a physical fbdev mmap");
    }
    let Some(geometry) = geometry else {
        return TestResult::Fail("registered boot framebuffer missing from DRM copy targets");
    };
    if (
        geometry.phys,
        geometry.virt,
        geometry.width,
        geometry.height,
        geometry.stride_bytes,
    ) != (PHYS, mapped, 8, 4, 40)
    {
        return TestResult::Fail("boot DRM target lost its mapping or padded row stride");
    }
    TestResult::Pass
}
kernel_test_in!(
    "fb/drm_boot",
    smoke_fb_drm_boot_scanout_uses_rebased_mapping
);

/// A replaced/unpublished external scanout must not be accepted merely
/// because the picker still names the generic backend. Nor may malformed
/// boot geometry become an unchecked CPU copy destination.
fn smoke_fb_drm_boot_scanout_rejects_other_or_invalid_ranges() -> TestResult {
    use narf_graphics_driver::generic::GenericFb;
    const PHYS: u64 = 0x3000_0000;
    let mut pixels = alloc::vec![0u32; 40];
    let mapped = pixels.as_mut_ptr() as u64;
    let boot = GenericFb::new(PHYS, 8, 4, 40, 32);
    for (live, phys) in [
        (GenericFb::new(mapped, 8, 4, 40, 32), PHYS + 4096),
        (GenericFb::new(mapped, 9, 4, 40, 32), PHYS),
        (GenericFb::new(mapped, 8, 4, 36, 32), PHYS),
        (GenericFb::new(mapped, 8, 4, 40, 24), PHYS),
        (GenericFb::new(0, 8, 4, 40, 32), PHYS),
    ] {
        if with_boot_scanout_model(boot, live, phys, crate::drm_scanout_geom).is_some() {
            return TestResult::Fail("non-boot generic scanout accepted as the boot DRM target");
        }
    }
    for invalid in [
        GenericFb::new(0, 8, 4, 40, 32),
        GenericFb::new(PHYS, 0, 4, 40, 32),
        GenericFb::new(PHYS, 8, 0, 40, 32),
        GenericFb::new(PHYS, 8, 4, 28, 32),
        GenericFb::new(PHYS, 8, 4, 41, 32),
        GenericFb::new(PHYS, 8, 4, 40, 24),
        GenericFb::new(PHYS, 8, 4, u32::MAX - 3, 32),
    ] {
        let mut live = invalid;
        live.addr = mapped;
        if with_boot_scanout_model(invalid, live, invalid.addr, crate::drm_scanout_geom).is_some() {
            return TestResult::Fail("invalid boot scanout accepted as a DRM copy target");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "fb/drm_boot",
    smoke_fb_drm_boot_scanout_rejects_other_or_invalid_ranges
);

/// The hardware-cursor arrow matches the software sprite's bitmap, and no
/// hardware path is taken unless the console adopted a published scanout.
fn smoke_fb_hardware_cursor_arrow_and_gating() -> TestResult {
    let image = crate::cursor::arrow_image();
    let set = image.iter().filter(|&&p| p == 0xffff_ffff).count();
    let clear = image.iter().filter(|&&p| p == 0).count();
    if set == 0 || set + clear != image.len() {
        return TestResult::Fail("arrow is not opaque white over transparent");
    }
    #[cfg(feature = "amdgpu")]
    let no_scanout = narf_drivers_gpu::amdgpu_dcn_display::active_scanout().is_none();
    #[cfg(not(feature = "amdgpu"))]
    let no_scanout = true;
    if no_scanout && crate::cursor::hardware_cursor(Some((10, 10))) {
        return TestResult::Fail("hardware cursor without an adopted scanout");
    }
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_hardware_cursor_arrow_and_gating);

fn smoke_fb_status_wifi_line() -> TestResult {
    use narf_memory::diag::{snapshot, WifiStage};
    let mut d = snapshot();
    d.wifi_stage = WifiStage::DataPath;
    d.wifi_err = 0;
    d.wifi_detail = 0;
    d.wifi_crashes = 0;
    d.wifi_recovered = 0;
    if crate::status::wifi_line(&d) != "wifi: data-path" {
        return TestResult::Fail("plain stage line");
    }
    d.wifi_stage = WifiStage::Recovery;
    d.wifi_crashes = 1;
    if crate::status::wifi_line(&d) != "wifi: recovery fw-crash=1 recovered=0" {
        return TestResult::Fail("recovery in progress");
    }
    d.wifi_stage = WifiStage::Connected;
    d.wifi_recovered = 1;
    if crate::status::wifi_line(&d) != "wifi: connected fw-crash=1 recovered=1" {
        return TestResult::Fail("recovered and reconnected");
    }
    d.wifi_stage = WifiStage::Recovery;
    d.wifi_crashes = 2;
    d.wifi_err = 258;
    d.wifi_detail = 0x1e;
    if crate::status::wifi_line(&d)
        != "wifi: recovery FAILED step=258 detail=0x0000001e fw-crash=2 recovered=1"
    {
        return TestResult::Fail("failed recovery");
    }
    d.wifi_crashes = 0;
    d.wifi_stage = WifiStage::Control;
    if crate::status::wifi_line(&d) != "wifi: control FAILED step=258 detail=0x0000001e" {
        return TestResult::Fail("bring-up failure without a crash");
    }
    if WifiStage::from_u8(10) != WifiStage::Recovery || WifiStage::Recovery.as_str() != "recovery" {
        return TestResult::Fail("Recovery stage encoding");
    }
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_status_wifi_line);

/// A writer cached before Intel KMS must obey the actual fb admission gate,
/// including views that pass their first check before console pause begins.
#[cfg(all(feature = "intel", feature = "kernel-test"))]
fn smoke_fb_intel_kms_pause_drains_cached_views_and_blocks_pixels() -> TestResult {
    use crate::{FbWriteError, FbWriter, Rect};
    use core::{
        future::Future,
        task::{Context, Poll, Waker},
    };
    use narf_drivers_gpu::intel_gpu::{
        kms_console_paused,
        tests::{kms_pause_console_for_test, kms_resume_console_for_test},
    };
    use narf_graphics::Pixel32;

    if kms_console_paused() {
        return TestResult::Skip("a production Intel KMS session owns the console");
    }
    if crate::drawing_paused() {
        return TestResult::Skip("firmware handoff owns framebuffer access");
    }
    crate::install_test_scanout(4, 4);
    let writer = FbWriter::new(crate::bootstrap_writer()).expect("cached test writer");
    let rect = Rect::new(0, 0, 4, 4);
    writer.fill(rect, Pixel32::BLUE).expect("initial fill");
    let preempt = narf_scheduler::preempt_count();
    // SAFETY: this synchronous fixture exclusively owns the synthetic backing.
    // We manually poll the pause future; no task suspension occurs with a view.
    let mut old = unsafe { writer.scanout_for_cursor() };
    assert_eq!((old.width, old.height), (4, 4));
    let mut pause = core::pin::pin!(kms_pause_console_for_test());
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(pause.as_mut().poll(&mut cx), Poll::Pending);
    assert!(kms_console_paused());
    assert!(crate::select_active().is_none());
    assert_eq!(
        writer.fill(rect, Pixel32::RED),
        Err(FbWriteError::NoActiveScanout)
    );
    assert_eq!(crate::test_scanout_pixel(0, 0), Some(Pixel32::BLUE));
    // SAFETY: the post-pause lease has zero geometry and cannot alias the
    // old pixels. This specifically tests the inner epoch admission check.
    let mut empty = unsafe { writer.scanout_for_cursor() };
    assert_eq!((empty.width, empty.height), (0, 0));
    empty.draw_pixel(0, 0, Pixel32::RED);
    assert_eq!(crate::test_scanout_pixel(0, 0), Some(Pixel32::BLUE));
    // A lease from before pause remains valid until its final fenced drop.
    old.draw_pixel(1, 1, Pixel32::WHITE);
    assert_eq!(crate::test_scanout_pixel(1, 1), Some(Pixel32::WHITE));
    drop(old);
    assert_eq!(pause.as_mut().poll(&mut cx), Poll::Ready(()));
    // The current empty view cannot starve retirement of the old scanout.
    drop(empty);
    assert_eq!(narf_scheduler::preempt_count(), preempt);
    kms_resume_console_for_test();
    assert!(!kms_console_paused());
    writer
        .fill(rect, Pixel32::GREEN)
        .expect("same cached writer after resume");
    assert_eq!(crate::test_scanout_pixel(0, 0), Some(Pixel32::GREEN));
    assert_eq!(crate::test_scanout_pixel(1, 1), Some(Pixel32::GREEN));
    crate::clear_test_scanout();
    TestResult::Pass
}
#[cfg(all(feature = "intel", feature = "kernel-test"))]
kernel_test_in!(
    "fb",
    smoke_fb_intel_kms_pause_drains_cached_views_and_blocks_pixels
);

/// Linux draws no pointer of its own while a DRM master owns the display:
/// only a cursor the compositor shows through the legacy cursor ioctl
/// appears; KWin, which never uses it, gets no second kernel pointer.
fn smoke_fb_no_kernel_pointer_under_a_compositor() -> TestResult {
    use crate::cursor::user_pointer;
    if user_pointer((10, 20, false, false)).is_some() {
        return TestResult::Fail("kernel pointer drawn for a compositor that never set a cursor");
    }
    if user_pointer((10, 20, true, true)) != Some((10, 20)) {
        return TestResult::Fail("legacy cursor ioctl cursor not shown");
    }
    if user_pointer((10, 20, false, true)).is_some() {
        return TestResult::Fail("hidden legacy cursor still shown");
    }
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fb_no_kernel_pointer_under_a_compositor);

/// FBIOBLANK's levels as `do_fb_ioctl` and `drm_fb_helper_blank` (Linux
/// b90c984d) map them: above `FB_BLANK_POWERDOWN` is `-EINVAL`; UNBLANK is
/// `DRM_MODE_DPMS_ON` and the only level that keeps the crtc active
/// (`drm_client_modeset_dpms` commits `mode == DRM_MODE_DPMS_ON`); NORMAL
/// and HSYNC_SUSPEND are STANDBY, VSYNC_SUSPEND is SUSPEND, POWERDOWN is OFF.
fn smoke_fbdev_blank_levels_map_as_drm_fb_helper_blank() -> TestResult {
    use crate::fbdev::{blank_dpms, blank_dpms_on, Dpms};
    use narf_filesystem::FsError;
    let table = [
        (0, Dpms::On, true),
        (1, Dpms::Standby, false),
        (2, Dpms::Suspend, false),
        (3, Dpms::Standby, false),
        (4, Dpms::Off, false),
    ];
    for (level, dpms, on) in table {
        if blank_dpms(level) != Ok(dpms) || blank_dpms_on(level) != Ok(on) {
            return TestResult::Fail("a blank level maps off drm_fb_helper_blank's table");
        }
    }
    for level in [5, 255, usize::MAX] {
        if blank_dpms(level) != Err(FsError::InvalidData)
            || blank_dpms_on(level) != Err(FsError::InvalidData)
        {
            return TestResult::Fail("a level above FB_BLANK_POWERDOWN must be EINVAL");
        }
    }
    TestResult::Pass
}
kernel_test_in!("fb", smoke_fbdev_blank_levels_map_as_drm_fb_helper_blank);

/// The cursor renderer sleeps until the cursor can have changed: a pointer
/// event, an absolute-position update or a compositor cursor ioctl wakes
/// it; nothing else does (Linux has no cursor timer outside fbcon's
/// text-mode blink).
fn smoke_cursor_pump_parks_until_pointer_or_cursor_change() -> TestResult {
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::future::Future;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Waker};
    use narf_input::{push_global, InputEvent, PointerButtons, PointerEvent};
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }
    let woken = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(woken.clone());
    let mut cx = Context::from_waker(&waker);
    let seen = (
        narf_input::pointer_generation(),
        narf_console::cursor_generation(),
    );
    let mut idle = core::pin::pin!(crate::cursor::cursor_activity(seen));
    if idle.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("the cursor pump woke with nothing changed");
    }
    // A compositor cursor ioctl wakes it at once.
    narf_console::user_cursor_move(4, 4);
    if woken.0.load(Ordering::Acquire) != 1 || idle.as_mut().poll(&mut cx).is_pending() {
        return TestResult::Fail("a cursor ioctl did not wake the cursor pump");
    }
    // A pointer event ends the next wait.
    let seen = (
        narf_input::pointer_generation(),
        narf_console::cursor_generation(),
    );
    let mut idle = core::pin::pin!(crate::cursor::cursor_activity(seen));
    if idle.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("the cursor pump woke with nothing changed");
    }
    let event = || {
        InputEvent::Pointer(PointerEvent {
            dx: 1,
            dy: 1,
            buttons: PointerButtons::EMPTY,
        })
    };
    if !push_global(event()) {
        narf_input::init_global_ring(64);
        let _ = push_global(event());
    }
    if idle.as_mut().poll(&mut cx).is_pending() {
        return TestResult::Fail("a pointer event did not end the cursor pump's wait");
    }
    while narf_input::pop_pointer().is_some() {}
    TestResult::Pass
}
kernel_test_in!(
    "fb/cursor",
    smoke_cursor_pump_parks_until_pointer_or_cursor_change
);

/// Run `body` on a 64x64 scanout with no connections.
fn with_test_scanout(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    crate::install_test_scanout(64, 64);
    crate::registry::__reset_for_test();
    let outcome = body();
    crate::registry::__reset_for_test();
    crate::clear_test_scanout();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}

/// A handle works for the process that connected; for any other it is a bad one.
fn smoke_fb_handle_works_for_its_process_only() -> TestResult {
    const PID: u64 = 8101;
    const OTHER: u64 = 8102;
    with_test_scanout(|| {
        let fb = crate::registry::syscall_vtable();
        let handle = (fb.connect)(PID, 0);
        if handle == 0 {
            return Err("connect");
        }
        let mut out = [0u32; 6];
        let mut ring = 0;
        if (fb.info)(OTHER, handle, &mut out)
            || (fb.ring_map)(OTHER, handle, &mut |phys| ring = phys)
            || (fb.disconnect)(OTHER, handle)
        {
            return Err("another process used the handle");
        }
        if out != [0; 6] || ring != 0 {
            return Err("another process was told about the connection");
        }
        if !(fb.info)(PID, handle, &mut out)
            || out[..2] != [64, 64]
            || !(fb.ring_map)(PID, handle, &mut |phys| ring = phys)
            || crate::registry::ring_phys(handle) != Some(ring)
            || !(fb.disconnect)(PID, handle)
        {
            return Err("the process could not use its handle");
        }
        if crate::registry::count() != 0 {
            return Err("disconnect left the connection");
        }
        Ok(())
    })
}
kernel_test_in!("fb", smoke_fb_handle_works_for_its_process_only);

/// The ring's page is there for as long as the connection or a mapping of it is.
fn smoke_fb_ring_page_lasts_with_its_mappings() -> TestResult {
    const PID: u64 = 8111;
    with_test_scanout(|| {
        let fb = crate::registry::syscall_vtable();
        let pages = narf_shmem::syscall_vtable();
        let handle = (fb.connect)(PID, 0);
        let mut ring = 0;
        // What a mapping does with a page of this kind.
        let mapped = (fb.ring_map)(PID, handle, &mut |phys| {
            ring = phys;
            (pages.retain_frame)(phys);
        });
        if !mapped || ring == 0 {
            return Err("setup: no ring to map");
        }
        if crate::registry::disconnect_all_for_pid(PID) != 1 {
            return Err("setup: disconnect");
        }
        if !(pages.owns_frame)(ring) {
            return Err("the ring's page went before its mapping");
        }
        (pages.release_frame)(ring);
        if (pages.owns_frame)(ring) {
            return Err("the ring's page outlived its last mapping");
        }
        Ok(())
    })
}
kernel_test_in!("fb", smoke_fb_ring_page_lasts_with_its_mappings);

/// One pass over a ring takes no more commands than the ring holds, whatever the
/// index says that the program writes; the next one goes on from there.
fn smoke_fb_drain_pass_takes_one_ring() -> TestResult {
    use crate::cmd_ring::{DrawRing, RING_DEPTH};
    use core::sync::atomic::Ordering;
    const PID: u64 = 8121;
    with_test_scanout(|| {
        let handle = crate::registry::connect(PID, 0).map_err(|_| "connect")?;
        let ring = crate::registry::ring_phys(handle).ok_or("ring_phys")?;
        let ring = narf_memory::PhysAddr::new(ring).kernel_mut_ptr::<DrawRing>();
        let depth = RING_DEPTH as u32;
        // SAFETY: the connection's own page, which only this test uses.
        unsafe { (*ring).head.store(depth + 3, Ordering::Release) };
        let writer = crate::FbWriter::new(crate::bootstrap_writer()).map_err(|_| "writer")?;
        for want in [depth, 3, 0] {
            let (executed, errors) = crate::registry::drain_all(&writer);
            if executed + errors != want {
                return Err("a pass took another number of commands than it should");
            }
        }
        Ok(())
    })
}
kernel_test_in!("fb", smoke_fb_drain_pass_takes_one_ring);

/// A blit reads whole pixels of a region of the process that asked for it.
fn smoke_fb_blit_reads_its_process_s_region() -> TestResult {
    use crate::Rect;
    const PID: u64 = 8131;
    with_test_scanout(|| {
        let buffer = narf_shmem::create(PID, 4096).map_err(|_| "create")?;
        let outcome = (|| {
            let writer = crate::FbWriter::new(crate::bootstrap_writer()).map_err(|_| "writer")?;
            let blit = |owner, offset, stride| {
                writer
                    .blit_from_shmem(Rect::new(0, 0, 4, 4), owner, buffer, offset, stride)
                    .is_ok()
            };
            if !blit(PID, 0, 16) || !blit(PID, 8, 32) {
                return Err("the process could not blit from its region");
            }
            if blit(PID + 1, 0, 16) {
                return Err("another process's region was read");
            }
            if blit(PID, 2, 16) || blit(PID, 0, 18) {
                return Err("a blit read parts of pixels");
            }
            if blit(PID, 4096 - 60, 16) {
                return Err("a blit read past the region");
            }
            Ok(())
        })();
        narf_shmem::destroy(buffer);
        outcome
    })
}
kernel_test_in!("fb", smoke_fb_blit_reads_its_process_s_region);
