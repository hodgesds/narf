// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
#[path = "amdgpu_dcn401_scanout_chain_tests.rs"]
mod scanout_chain;

fn crb(index: usize) -> u64 {
    BASE + (0x4ba + index as u64) * 4
}
struct RequestIo {
    inner: MemoryIo,
    pending: [Option<u8>; 5],
    delay: [u8; 5],
    stall: u8,
    pipe: u8,
    reads: u32,
}
impl RequestIo {
    fn fake(&mut self) -> &mut Fake {
        &mut self.inner.surface.inner
    }
}
impl Io for RequestIo {
    fn read(&mut self, at: u64) -> u32 {
        self.reads += 1;
        for index in 0..5 {
            if at == crb(index) && self.stall & (1 << index) == 0 {
                if let Some(size) = self.pending[index] {
                    if self.delay[index] == 0 {
                        let v = self.fake().regs.entry(at).or_default();
                        *v = (*v & !0x1f00) | u32::from(size) << 8;
                        if index == 0 {
                            *v |= 0x40000;
                        }
                        self.pending[index] = None;
                    } else {
                        self.delay[index] -= 1;
                    }
                }
            }
        }
        self.inner.read(at)
    }
    fn write(&mut self, at: u64, value: u32) {
        if (crb(0)..=crb(4)).contains(&at) {
            let mut occupied = 0;
            for index in 0..5 {
                let old = self.fake().regs[&crb(index)];
                if at == crb(index) {
                    // Independent banks can retire while a known COMPBUF
                    // grow applies. Never reuse this bank before its ACK;
                    // count both CURRENT and requested storage below.
                    assert_eq!(
                        old & 0x1f,
                        (old >> 8) & 0x1f,
                        "reuse before CURRENT acknowledgement"
                    );
                }
                let next = if at == crb(index) {
                    value & 0x1f
                } else {
                    old & 0x1f
                };
                occupied += next.max((old >> 8) & 0x1f);
            }
            assert!(occupied <= 21, "transient CRB overcommit");
        }
        if [0x66d, 0x620, 0x5f2, 0x5f3, 0x5f4, 0x5f7, 0x679]
            .iter()
            .any(|&r| at == h(self.pipe, r))
        {
            let p = self.pipe;
            assert_eq!(self.fake().regs[&h(p, 0x5f5)] & 1, 1);
            assert_eq!(self.fake().regs[&h(p, 0x5f4)] & 7, 3);
            assert_eq!(
                self.fake().regs[&(MPC_BASE + (0x2f2 + u64::from(p) * 4) * 4)] & 0xf,
                0xf
            );
        }
        self.inner.write(at, value);
        let f = self.fake();
        if f.reject == Some(f.writes.len()) {
            return;
        }
        if (crb(0)..=crb(4)).contains(&at) {
            self.pending[((at - crb(0)) / 4) as usize] = Some((value & 0x1f) as u8);
        }
    }
}
fn ready_requests(
    p: u8,
    sizes: [u8; 5],
) -> (Vec<u32>, Pool, Engine<RequestIo>, Surfaces, dccg::Applied) {
    ready_requests_with(p, sizes, small(p))
}
fn ready_requests_with(
    p: u8,
    sizes: [u8; 5],
    mode: Mode,
) -> (Vec<u32>, Pool, Engine<RequestIo>, Surfaces, dccg::Applied) {
    let (backing, pool, mut e, mut surfaces, clock) = ready_mpc_with(p, ColorDepth::Bpc8, mode);
    surfaces
        .prepare_mpc(&mut e, p, || Ok((clock, config())))
        .unwrap();
    let f = &mut e.io.surface.inner;
    // The retirement fixture preserves an inherited underflow. Model it as
    // recovered here; requestor preflight separately tests rejection of errors.
    *f.regs.entry(h(p, 0x5f4)).or_default() &= !0xfcf00800;
    for (index, size) in sizes.into_iter().enumerate() {
        f.regs
            .insert(crb(index), 0x40000000 | (u32::from(size) * 0x101));
    }
    for (r, bits) in [
        (0x66d, 0x7ff0),
        (0x620, 0xa9),
        (0x5f2, 0x7701f77),
        (0x5f3, 0x701f77),
        (0x5f4, 0x4f0),
        (0x5f7, 3),
    ] {
        *f.regs.entry(h(p, r)).or_default() |= bits;
    }
    f.regs.insert(BASE + 0x4c4 * 4, 0x40000abc);
    f.writes.clear();
    let e = Engine {
        io: RequestIo {
            inner: e.io,
            pending: [None; 5],
            delay: [2; 5],
            stall: 0,
            pipe: p,
            reads: 0,
        },
        authority: e.authority,
        layout: e.layout,
        status: e.status,
        displays: e.displays,
    };
    (backing, pool, e, surfaces, clock)
}
fn dcn401_requestor_repartitions_crb_without_transient_overcommit() -> TestResult {
    for p in 0..4 {
        for sizes in [[21, 0, 0, 0, 0], [1, 5, 5, 5, 5], [0, 0, 21, 0, 0], [0; 5]] {
            let (_backing, pool, mut e, mut surfaces, clock) = ready_requests(p, sizes);
            let a = run(surfaces.prepare_requestor(&mut e, p, || Ok((clock, config())))).unwrap();
            assert_eq!(a.pipe, p);
            assert_eq!(a.det_bytes, 327680);
            assert_eq!(a.compbuf_bytes, 1048576);
            assert_eq!(a.pixel_chunk_bytes, 8192);
            assert_eq!(a.minimum_chunk_bytes, 1024);
            assert_eq!(e.status.requestor, Some(a));
            assert_eq!(e.status.state, State::RequestorPrepared);
            for index in 0..5 {
                let n = if index == 0 {
                    16
                } else if index == p as usize + 1 {
                    5
                } else {
                    0
                };
                let irq_status = if index == 0 { 0x40000 } else { 0 };
                assert_eq!(
                    e.io.fake().regs[&crb(index)],
                    0x40000000 | irq_status | (n * 0x101)
                );
            }
            for (r, mask, want) in [
                (0x5f2, 0x07701f77, 0x1b00),
                (0x5f3, 0x00701f77, 0x1b00),
                (0x620, 0xff, 0x56),
                (0x66d, 0x7ff0, 0),
                (0x5f4, 0x14f7, 3 | u32::from(p) << 4),
                (0x5f5, 1, 0),
                (0x5f7, 0x1f, 8),
                (0x679, 5, 4),
            ] {
                assert_eq!(e.io.fake().regs[&h(p, r)] & mask, want);
            }
            assert_eq!(e.io.fake().regs[&(BASE + 0x4c4 * 4)], 0x40000100);
            assert_eq!(e.io.fake().regs[&h(p, 0x613)] & 0x100, 0x100); // still not a flip latch
            assert_eq!(
                run(surfaces.prepare_requestor(&mut e, p, || Ok((clock, config())))),
                Err(Error::Busy)
            );
            drop(surfaces);
            assert_eq!(pool.available(), 4096);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn401-requestor",
    dcn401_requestor_repartitions_crb_without_transient_overcommit
);

fn dcn401_requestor_rejects_inherited_transactions_errors_and_stale_owners() -> TestResult {
    let (_backing, _pool, mut e, mut surfaces, clock) = ready_requests(0, [1, 5, 5, 5, 5]);
    assert_eq!(
        run(surfaces.prepare_requestor(&mut e, 4, || Ok((clock, config())))),
        Err(Error::Invalid)
    );
    for (at, value) in [
        (crb(0), 0x10000 | 0x101),
        (crb(0), 0x80000 | 0x101),
        (crb(0), 0x80000101),
        (crb(0), 0x1515),
        (crb(2), 0x506),
        (crb(4), 0x1f1f),
        (h(0, 0x5f4), 0x803),
        (h(0, 0x5f4), 0x10000003),
        (h(0, 0x5f4), 0x100003),
        (MPC_BASE + 3 * 4, 0),
        (BASE + 0x477 * 4, 0),
        (h(0, 0x60a), 0),
    ] {
        let old = e.io.fake().regs.insert(at, value);
        assert!(run(surfaces.prepare_requestor(&mut e, 0, || Ok((clock, config())))).is_err());
        e.io.fake().regs.insert(at, old.unwrap_or(0));
    }
    assert_eq!(
        run(surfaces.prepare_requestor(&mut e, 0, || Ok((
            clock,
            DisplayContext {
                root: 1,
                ..config()
            }
        )))),
        Err(Error::Invalid)
    );
    assert!(e.io.fake().writes.is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn401-requestor",
    dcn401_requestor_rejects_inherited_transactions_errors_and_stale_owners
);

fn dcn401_requestor_lost_writes_and_authority_loss_quarantine() -> TestResult {
    let writes = {
        let (_backing, _pool, mut e, mut surfaces, clock) = ready_requests(2, [1, 5, 5, 5, 5]);
        let result = run(surfaces.prepare_requestor(&mut e, 2, || Ok((clock, config()))));
        assert!(
            result.is_ok(),
            "{result:?}: state={:?}, writes={:?}",
            e.status.state,
            e.io.fake().writes
        );
        e.io.fake().writes.len()
    };
    for mode in 0..3 {
        for n in 1..=writes {
            let (_backing, pool, mut e, mut surfaces, clock) = ready_requests(2, [1, 5, 5, 5, 5]);
            let authority = e.authority;
            match mode {
                0 => e.io.fake().reject = Some(n),
                1 => e.io.fake().revoke = Some((n, authority)),
                _ => e.io.fake().gone = Some(n),
            }
            assert!(run(surfaces.prepare_requestor(&mut e, 2, || Ok((clock, config())))).is_err());
            assert!(matches!(e.status.state, State::Failed(_)));
            assert_eq!(e.status.requestor, None);
            assert_eq!(e.io.fake().writes.len(), n);
            assert_eq!(
                run(surfaces.prepare_requestor(&mut e, 2, || Ok((clock, config())))),
                Err(Error::Busy)
            );
            drop(surfaces);
            assert_eq!(pool.available(), 4096);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn401-requestor",
    dcn401_requestor_lost_writes_and_authority_loss_quarantine
);

fn dcn401_requestor_waits_for_current_and_keeps_resources_on_cancel_or_timeout() -> TestResult {
    for index in [0, 1, 2, 4] {
        // pipe 2 DET already has five segments
        for cancel in [false, true] {
            let (_backing, pool, mut e, mut surfaces, clock) = ready_requests(2, [1, 5, 5, 5, 5]);
            e.io.stall = 1 << index;
            e.io.delay = [0; 5];
            if cancel {
                let mut f = core::pin::pin!(
                    surfaces.prepare_requestor(&mut e, 2, || Ok((clock, config())))
                );
                assert!(f
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending());
            } else {
                assert_eq!(
                    run(surfaces.prepare_requestor(&mut e, 2, || Ok((clock, config())))),
                    Err(Error::Timeout(crb(index)))
                );
            }
            assert!(matches!(
                e.status.state,
                State::PreparingRequestor(2) | State::Failed(Error::Timeout(_))
            ));
            assert_eq!(e.status.requestor, None);
            assert!(e
                .io
                .fake()
                .writes
                .iter()
                .all(|&(at, _)| (crb(0)..=crb(4)).contains(&at)));
            assert_eq!(
                run(surfaces.prepare_requestor(&mut e, 2, || Ok((clock, config())))),
                Err(Error::Busy)
            );
            drop(surfaces);
            assert_eq!(pool.available(), 4096);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn401-requestor",
    dcn401_requestor_waits_for_current_and_keeps_resources_on_cancel_or_timeout
);

fn dcn401_requestor_rechecks_resources_after_buffer_acknowledgement() -> TestResult {
    for (at, value) in [
        (MPC_BASE + 3 * 4, 0),
        (h(0, 0x60a), 0),
        (crb(0), 0x10101),
        (h(0, 0x5f4), 1),
    ] {
        let (_backing, _pool, mut e, mut surfaces, clock) = ready_requests(0, [1, 5, 5, 5, 5]);
        e.io.fake().after_write = Some((1, at, value));
        assert!(run(surfaces.prepare_requestor(&mut e, 0, || Ok((clock, config())))).is_err());
        assert!(matches!(e.status.state, State::Failed(_)));
        assert_eq!(e.io.fake().writes.len(), 1);
        assert_eq!(e.status.requestor, None);
    }
    let (_backing, _pool, mut e, mut surfaces, clock) = ready_requests(0, [1, 5, 5, 5, 5]);
    let mut checks = 0;
    assert_eq!(
        run(surfaces.prepare_requestor(&mut e, 0, || {
            checks += 1;
            if checks == 1 {
                Ok((clock, config()))
            } else {
                Err(Error::PipeClocks(dccg::Error::Revoked))
            }
        })),
        Err(Error::PipeClocks(dccg::Error::Revoked))
    );
    assert_eq!(e.io.fake().writes.len(), 1);
    assert_eq!(e.status.requestor, None);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn401-requestor",
    dcn401_requestor_rechecks_resources_after_buffer_acknowledgement
);

/// With other displays holding DET, a pipe's requestor adds its own default
/// DET beside theirs and the compressed buffer keeps the rest of the CRB.
fn dcn401_requestor_shares_the_crb_with_other_displays() -> TestResult {
    let p = 2;
    for (others, sizes, want) in [
        (0b0001u8, [16, 5, 0, 0, 0], [11u8, 5, 0, 5, 0]),
        (0b1011, [6, 5, 5, 0, 5], [1, 5, 5, 5, 5]),
        (0b1000, [21, 0, 0, 0, 0], [11, 0, 0, 5, 5]),
    ] {
        let (_backing, _pool, mut e, mut surfaces, clock) = ready_requests(p, sizes);
        e.displays.siblings.det = others;
        let Ok(a) = run(surfaces.prepare_requestor(&mut e, p, || Ok((clock, config())))) else {
            return TestResult::Fail("requestor beside other displays' DET");
        };
        for (index, n) in want.into_iter().enumerate() {
            if e.io.fake().regs[&crb(index)] & 0x1f1f != u32::from(n) * 0x101 {
                return TestResult::Fail("CRB partition");
            }
        }
        if a.compbuf_bytes != u32::from(want[0]) * 65536 || e.verify_requestor(p).is_err() {
            return TestResult::Fail("compressed buffer record");
        }
        // A display that left keeps its unused DET: this pipe still checks.
        e.displays.siblings.det = 0;
        if e.verify_requestor(p).is_err() {
            return TestResult::Fail("a departed display's DET blocks this pipe");
        }
        // Another display's DET taken away is a mismatch.
        e.displays.siblings.det = 1 << 1;
        let at = crb(2);
        let v = e.io.fake().regs[&at];
        e.io.fake().regs.insert(at, v & !0x1f1f);
        if e.verify_requestor(p) != Err(Error::Busy) {
            return TestResult::Fail("missing DET of another display verified");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn401-requestor",
    dcn401_requestor_shares_the_crb_with_other_displays
);

/// A 640x480 primary on pipe 0's timing, room in the pool for overlays.
fn overlay_primary() -> Mode {
    let mut t = request(0);
    t.timing.h_active = 640;
    t.timing.v_active = 480;
    Mode {
        surface: SurfaceRequest {
            surface: Default::default(),
            pipe: 0,
            width: 640,
            height: 480,
            format: SurfaceFormat::Xrgb8888,
            odm: SplitPipes::NONE,
            mpc: SplitPipes::NONE,
            plane: None,
        },
        bytes: 2 << 20,
        timing: t,
        clock: clock(t),
    }
}
/// A 256x128 ARGB8888 overlay on `pipe`, downscaled 2:1 to (64, 32) of
/// the 640x480 stream, blended at half plane alpha.
fn overlay_request(pipe: u8) -> SurfaceRequest {
    SurfaceRequest {
        surface: Default::default(),
        pipe,
        width: 256,
        height: 128,
        format: SurfaceFormat::Argb8888,
        odm: SplitPipes::NONE,
        mpc: SplitPipes::NONE,
        plane: Some(PlaneLayout {
            src: crate::amdgpu_dcn401_spl::Rect::new(0, 0, 256, 128),
            dst: crate::amdgpu_dcn401_spl::Rect::new(64, 32, 128, 64),
            stream_width: 640,
            stream_height: 480,
            ycbcr420: false,
            rotation: crate::amdgpu_dcn401_spl::Rotation::R0,
            blend: Blend {
                global_alpha: Some(0x80),
                ..Blend::default_for(SurfaceFormat::Argb8888)
            },
            underlay: false,
        }),
    }
}
/// Stage the primary on pipe 0 through its MPC and each overlay of
/// `overlays` on its own pipe through the real surface, memory, DPP and
/// MPC steps (under pipe 0's stream), then hand the engine to the
/// requestor model.
fn overlay_chain(overlays: &[u8]) -> (Vec<u32>, Pool, Engine<RequestIo>, Surfaces, dccg::Applied) {
    let extra = overlays.iter().fold(0, |m, &o| m | 1 << o);
    let (backing, pool, mut e, mut surfaces, clock) =
        ready_mpc_pipes(0, extra, ColorDepth::Bpc8, overlay_primary(), false);
    surfaces
        .prepare_mpc(&mut e, 0, || Ok((clock, config())))
        .unwrap();
    let mut next = pool.address() + 640 * 4 * 480;
    for &o in overlays {
        // The surface model checks each publication against its address.
        e.io.surface.address = next;
        let a = run(surfaces.prepare(&mut e, &pool, overlay_request(o))).unwrap();
        assert_eq!(a.address, next, "overlay allocation");
        next += a.bytes.div_ceil(4096) * 4096;
        run(surfaces.prepare_memory(&mut e, o, || Ok(config()))).unwrap();
        let mut d = Engine {
            io: DppIo {
                memory: e.io,
                pipe: o,
                waking: 0,
                delay: [0; 2],
                stall: 0,
            },
            authority: e.authority,
            layout: e.layout,
            status: e.status,
            displays: e.displays,
        };
        // The overlay takes the selected display's (pipe 0's) stream.
        let dpp = run(surfaces.prepare_dpp(&mut d, o, || Ok((clock, config())))).unwrap();
        assert_eq!(dpp.timing, d.status.blanks[0].unwrap().timing);
        e = Engine {
            io: d.io.memory,
            authority: d.authority,
            layout: d.layout,
            status: d.status,
            displays: d.displays,
        };
        surfaces
            .prepare_mpc(&mut e, o, || Ok((clock, config())))
            .unwrap();
        // amdgpu_dm's blending: per-pixel premultiplied alpha with the plane
        // alpha as global gain, as staged in MPCC_CONTROL (top only).
        let control = e.io.surface.inner.regs[&(MPC_BASE + (3 + u64::from(o) * 0x15) * 4)];
        assert_eq!(control & 0xffff_00f3, 0x8080_0052);
    }
    let f = &mut e.io.surface.inner;
    for p in core::iter::once(0).chain(overlays.iter().copied()) {
        *f.regs.entry(h(p, 0x5f4)).or_default() &= !0xfcf00800;
        for (r, bits) in [
            (0x66d, 0x7ff0),
            (0x620, 0xa9),
            (0x5f2, 0x7701f77),
            (0x5f3, 0x701f77),
            (0x5f4, 0x4f0),
            (0x5f7, 3),
        ] {
            *f.regs.entry(h(p, r)).or_default() |= bits;
        }
    }
    for index in 0..5 {
        f.regs.insert(
            crb(index),
            0x40000000 | if index == 0 { 21 * 0x101 } else { 0 },
        );
    }
    f.regs.insert(BASE + 0x4c4 * 4, 0x40000abc);
    f.writes.clear();
    let e = Engine {
        io: RequestIo {
            inner: e.io,
            pending: [None; 5],
            delay: [1; 5],
            stall: 0,
            pipe: 0,
            reads: 0,
        },
        authority: e.authority,
        layout: e.layout,
        status: e.status,
        displays: e.displays,
    };
    (backing, pool, e, surfaces, clock)
}

/// Two overlays staged on free pipes above the primary: the requestor
/// gives every plane's HUBP the default DET (the compressed buffer what
/// is left) and the primary's VTG, and records the stack; the display then
/// holds the overlay pipes and their DETs. Overlays on the primary's own
/// pipe, an unstaged pipe or another display's pipe, or more than DCN401's
/// three, are refused before any write; retiring the planes ends the
/// overlays' staging and returns their pipes.
fn dcn401_requestor_stages_overlays_on_free_pipes() -> TestResult {
    let (_backing, _pool, mut e, mut surfaces, clock) = overlay_chain(&[2, 3]);
    let owners = || Ok((clock, config()));
    for (bad, want, why) in [
        (&[0u8][..], Error::Invalid, "overlay on the primary's pipe"),
        (&[1], Error::Invalid, "overlay on an unstaged pipe"),
        (&[2, 2], Error::Invalid, "one pipe twice"),
        (&[2, 3, 1, 1], Error::Unsupported, "four overlays"),
    ] {
        let result = run(surfaces.prepare_requestor_planes(&mut e, 0, bad, None, owners));
        if result != Err(want) {
            let _ = core::fmt::Write::write_fmt(
                &mut narf_console::Writer,
                format_args!("  overlay stack {bad:?}: {result:?}, want {want:?}\n"),
            );
            return TestResult::Fail(why);
        }
        if !e.io.fake().writes.is_empty() {
            return TestResult::Fail("refused stack wrote");
        }
    }
    e.displays.siblings.pipes = 1 << 3;
    if run(surfaces.prepare_requestor_planes(&mut e, 0, &[2, 3], None, owners))
        != Err(Error::Invalid)
    {
        return TestResult::Fail("another display's pipe");
    }
    e.displays.siblings.pipes = 0;
    let Ok(a) = run(surfaces.prepare_requestor_planes(&mut e, 0, &[2, 3], None, owners)) else {
        return TestResult::Fail("two overlays");
    };
    let staged = |o: usize| e.status.surfaces[o];
    if a.overlays != [staged(2), staged(3), None] || e.status.requestor != Some(a) {
        return TestResult::Fail("overlay stack recorded");
    }
    let sizes: alloc::vec::Vec<u32> = (0..5).map(|i| e.io.fake().regs[&crb(i)] & 0x1f).collect();
    if sizes != [6, 5, 0, 5, 5] || a.compbuf_bytes != 6 << 16 {
        return TestResult::Fail("a DET per plane");
    }
    for p in [0u8, 2, 3] {
        if e.io.fake().regs[&h(p, 0x5f4)] & 0x4f0 != 0
            || e.io.fake().regs[&h(p, 0x620)] & 0xff != 0x56
            || e.io.fake().regs[&h(p, 0x5f5)] & 1 != 0
        {
            return TestResult::Fail("plane requestor on the primary's VTG");
        }
    }
    if e.verify_requestor(0).is_err() || e.plane_pipes(0) != [0, 2, 3] {
        return TestResult::Fail("planes verified together");
    }
    let held = Siblings::of(&e.status);
    if held.pipes & 0b1101 != 0b1101 || held.det != 0b1101 {
        return TestResult::Fail("the display holds its overlay pipes");
    }
    e.drop_overlays();
    if e.status.surfaces[2].is_some()
        || e.status.mpcs[3].is_some()
        || e.status
            .requestor
            .is_some_and(|r| r.overlays != [None; MAX_OVERLAYS])
        || e.status.mpcs[0].is_none()
        || Siblings::of(&e.status).pipes & 0b1100 != 0
    {
        return TestResult::Fail("retirement ends overlay staging");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn401-requestor",
    dcn401_requestor_stages_overlays_on_free_pipes
);

/// dcn401_program_compbuf_segments: a DET or compbuf acknowledgement that
/// does not arrive is logged by REG_WAIT, never an error. NARF defers the
/// grow after a slow DET (so the compbuf never takes segments a DET may
/// still hold), keeps it pending for the next optimize pass, and keeps a
/// grown compbuf whose CURRENT is slow. With no grow nothing is waited for.
fn dcn401_slow_compbuf_or_det_ack_is_not_fatal() -> TestResult {
    let (_backing, _pool, mut e, _surfaces, _clock) = ready_requests(2, [1, 5, 5, 5, 5]);
    // DET2 freed: requested 0, CURRENT still 5 and stuck.
    e.io.fake().regs.insert(crb(3), 0x4000_0000 | 5 << 8);
    e.io.stall = 1 << 3;
    let writes = e.io.fake().writes.len();
    if run(e.increase_compbuf()) != Ok([1, 5, 5, 0, 5])
        || e.io.fake().writes.len() != writes
        || e.io.fake().regs[&crb(0)] & 0x1f1f != 0x101
    {
        return TestResult::Fail("slow DET ack fatal, or the compbuf grew over it");
    }
    if !e.displays.compbuf_pending {
        return TestResult::Fail("a deferred grow is not left pending");
    }
    // Still slow: the retry keeps it pending and writes nothing.
    if run(e.retry_compbuf()) != Ok(Some([1, 5, 5, 0, 5]))
        || e.io.fake().writes.len() != writes
        || !e.displays.compbuf_pending
    {
        return TestResult::Fail("a retry grew over a held DET");
    }
    // DET2 acknowledged; the next optimize pass grows the compbuf, whose
    // own CURRENT is slow.
    e.io.fake().regs.insert(crb(3), 0x4000_0000);
    e.io.stall = 1;
    e.status.requestor = Some(RequestorApplied {
        pipe: 2,
        surface: e.status.surfaces[2].expect("staged surface"),
        overlays: [None; MAX_OVERLAYS],
        det_bytes: 5 << 16,
        overlay_det_bytes: [0; MAX_OVERLAYS],
        compbuf_bytes: 1 << 16,
        pixel_chunk_bytes: 8192,
        minimum_chunk_bytes: 1024,
    });
    if run(e.retry_compbuf()) != Ok(Some([6, 5, 5, 0, 5]))
        || e.io.fake().regs[&crb(0)] & 0x1f1f != 0x106
        || e.displays.compbuf_pending
    {
        return TestResult::Fail("slow compbuf ack fatal or the retried grow not written");
    }
    if e.status.requestor.map(|r| r.compbuf_bytes) != Some(6 << 16) {
        return TestResult::Fail("the grown compbuf is not recorded");
    }
    if run(e.retry_compbuf()) != Ok(None) {
        return TestResult::Fail("a retry with nothing pending");
    }
    // No grow needed: a DET whose CURRENT is slow is not waited for (Linux
    // waits only when growing) and nothing is pending.
    e.io.fake().regs.insert(crb(0), 0x4000_0000 | 6 << 8 | 6);
    e.io.fake().regs.insert(crb(4), 0x4000_0000 | 5);
    e.io.stall = 1 << 4;
    let reads = e.io.reads;
    if run(e.increase_compbuf()) != Ok([6, 5, 5, 0, 5])
        || e.displays.compbuf_pending
        || e.io.reads - reads != 5
    {
        return TestResult::Fail("waited for a DET with no compbuf grow");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn401-requestor",
    dcn401_slow_compbuf_or_det_ack_is_not_fatal
);

/// DC's shared DET budget reaches the hardware per plane, including a
/// smaller overlay; bad sizes refuse before repartitioning the hub.
fn dcn401_requestor_uses_each_planes_admitted_det() -> TestResult {
    let (_backing, _pool, mut e, mut surfaces, clock) = overlay_chain(&[3]);
    let soc = dml::Soc {
        umc_channels: 16,
        uclk_khz: 1_250_000,
        fclk_khz: [300_000, 2_500_000],
        dcfclk_khz: [200_000, 1_564_000],
        socclk_khz: 300_000,
        dispclk_max_khz: 2_000_000,
        dppclk_max_khz: 2_000_000,
        dentist_vco_khz: 4_500_000,
        dchub_refclk_khz: 50_000,
    };
    let mut mode = dml::Mode::new(overlay_primary().timing.timing, 640, 4);
    mode.planes[1] = Some(overlay_request(3).dml_plane());
    let plan = dml::admit(&soc, &mode).unwrap();
    let overlay_det = plan.plane(1).unwrap().det_bytes;
    assert_ne!(plan.det_bytes, overlay_det, "distinct plane budgets");
    for bytes in [65536, 131073, 21 * 65536] {
        let mut bad = plan;
        bad.planes[0].as_mut().unwrap().det_bytes = bytes;
        assert!(run(surfaces
            .prepare_requestor_planes(&mut e, 0, &[3], Some(&bad), || Ok((clock, config()))))
        .is_err());
        assert!(e.io.fake().writes.is_empty(), "bad DET wrote hardware");
    }
    let a =
        run(surfaces
            .prepare_requestor_planes(&mut e, 0, &[3], Some(&plan), || Ok((clock, config()))))
        .unwrap();
    assert_eq!(a.det_bytes, plan.det_bytes);
    assert_eq!(a.overlay_det_bytes, [overlay_det, 0, 0]);
    let det_segments = plan
        .planes
        .iter()
        .flatten()
        .map(|p| p.det_bytes / 65536 * u32::from(p.dpps))
        .sum::<u32>();
    assert_eq!(a.compbuf_bytes, (21 - det_segments) * 65536);
    assert!(a.compbuf_bytes >= plan.arbiter.compbuf_segments * 65536);
    assert_eq!(
        e.io.fake().regs[&crb(1)] & 0x1f1f,
        plan.det_bytes / 65536 * 0x101
    );
    assert_eq!(
        e.io.fake().regs[&crb(4)] & 0x1f1f,
        overlay_det / 65536 * 0x101
    );
    assert_eq!(e.verify_requestor(0), Ok(()));
    *e.io.fake().regs.get_mut(&crb(4)).unwrap() -= 0x101;
    assert_eq!(e.verify_requestor(0), Err(Error::Busy));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn401-requestor",
    dcn401_requestor_uses_each_planes_admitted_det
);

/// A different OTG's zero request cannot fund growth until its CURRENT
/// releases the storage, even though the requested final layout fits.
fn dcn401_det_growth_waits_for_owned_idle_capacity() -> TestResult {
    let (_backing, _pool, mut e, _surfaces, _clock) = ready_requests(0, [11, 5, 5, 0, 0]);
    e.io.delay = [0; 5];
    e.io.stall = 1 << 2;
    let target = [4, 17, 0, 0, 0];
    assert!(matches!(
        run(e.prepare_det_space(target)),
        Err(Error::Timeout(_))
    ));
    assert_eq!(e.io.fake().regs[&crb(0)] & 0x1f1f, 4 * 0x101);
    assert_eq!(e.io.fake().regs[&crb(1)] & 0x1f1f, 5 * 0x101);
    assert_eq!(e.io.fake().regs[&crb(2)] & 0x1f1f, 5 << 8);
    assert!(e
        .io
        .fake()
        .writes
        .iter()
        .all(|&(at, value)| at != crb(1) || value & 0x1f != 17));
    assert_eq!(e.displays.retiring_dets & 0b10, 0b10);
    // The original zero request finally completes; only then may the other
    // stream claim its budget. No second zero write or forged mask is needed.
    e.io.stall = 0;
    run(e.prepare_det_space(target)).unwrap();
    e.program_dets(target).unwrap();
    run(e.settle_active_dets(target)).unwrap();
    assert_eq!(e.io.fake().regs[&crb(1)] & 0x1f1f, 17 * 0x101);
    // An inherited asynchronous zero, which this owner never issued, still
    // cannot pass live verification or strict cold adoption.
    e.io.fake().regs.insert(crb(3), 1 << 8);
    assert_eq!(e.crb_live(), Err(Error::Busy));
    assert_eq!(e.crb_stable(), Err(Error::Busy));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn401-requestor",
    dcn401_det_growth_waits_for_owned_idle_capacity
);

fn dcn401_requestor_allocates_unbounded_tiled_rgb_storage() -> TestResult {
    let mut mode = small(0);
    mode.surface.surface.tiling = Tiling {
        swizzle: Swizzle::S64K2D,
        dcc: None,
    };
    mode.bytes = mode.surface.bytes().bytes as usize + 4096;
    let plane = mode.surface.dml_plane();
    let input = dml::Mode {
        planes: [Some(plane), None, None, None],
        ..dml::Mode::new(mode.timing.timing, u32::from(plane.pitch), 4)
    };
    let soc = dml::Soc {
        umc_channels: 16,
        uclk_khz: 1_250_000,
        fclk_khz: [300_000, 2_500_000],
        dcfclk_khz: [200_000, 1_564_000],
        socclk_khz: 300_000,
        dispclk_max_khz: 2_000_000,
        dppclk_max_khz: 2_000_000,
        dentist_vco_khz: 4_500_000,
        dchub_refclk_khz: 50_000,
    };
    let plan = dml::admit(&soc, &input).unwrap();
    assert!(plan.plane(0).unwrap().rq.unbounded_request_enabled);
    let (_backing, _pool, mut e, mut surfaces, clock) =
        ready_requests_with(0, [21, 0, 0, 0, 0], mode);
    let a =
        run(surfaces
            .prepare_requestor_planes(&mut e, 0, &[], Some(&plan), || Ok((clock, config()))))
        .unwrap();
    assert_eq!(a.det_bytes, plan.det_bytes);
    assert_eq!(a.compbuf_bytes, plan.arbiter.compbuf_segments * 65536);
    assert_eq!(
        e.verify_compbuf_minimum(plan.arbiter.compbuf_segments),
        Ok(())
    );
    let needed = plan.arbiter.compbuf_segments;
    e.io.fake().regs.insert(crb(0), needed | (needed - 1) << 8);
    e.io.stall = 1;
    assert_eq!(e.verify_compbuf_minimum(needed), Err(Error::Busy));
    assert!(matches!(
        run(e.settle_compbuf_minimum(needed)),
        Err(Error::Timeout(_))
    ));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn401-requestor",
    dcn401_requestor_allocates_unbounded_tiled_rgb_storage
);

fn dcn401_compbuf_additional_growth_waits_for_owned_prior_grow() -> TestResult {
    let (_backing, _pool, mut e, _surfaces, _clock) = ready_requests(2, [1, 5, 5, 0, 5]);
    e.io.stall = 1;
    assert_eq!(run(e.increase_compbuf()), Ok([6, 5, 5, 0, 5]));
    assert_eq!(e.displays.compbuf_inflight, Some(6));
    // Another idle DET is released while the first COMPBUF grow is slow.
    e.program_det_segments(0, 0).unwrap();
    e.io.delay[1] = 0;
    assert_eq!(run(e.increase_compbuf()), Ok([6, 0, 5, 0, 5]));
    assert!(e.displays.compbuf_pending);
    assert_eq!(e.io.fake().regs[&crb(0)] & 0x1f, 6);
    e.io.stall = 0;
    e.io.delay[0] = 0;
    assert_eq!(run(e.retry_compbuf()), Ok(Some([11, 0, 5, 0, 5])));
    assert!(!e.displays.compbuf_pending);
    assert_eq!(e.io.fake().regs[&crb(0)] & 0x1f1f, 11 * 0x101);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn401-requestor",
    dcn401_compbuf_additional_growth_waits_for_owned_prior_grow
);
