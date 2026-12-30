// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::{collections::BTreeMap, sync::Arc, task::Wake, vec, vec::Vec};
use core::sync::atomic::AtomicUsize;
use narf_kernel_test::{kernel_test_in, TestResult};
const OSS: u64 = 0x10000;
const NBIO: u64 = 0x30000;
const HDP: u64 = 0x40000;
const PHYS: u64 = 0x9000_0000;
const ADDR: u64 = 0x0301_2345_6000;
const DUMMY: u64 = 0x1234_5000;
struct Fake {
    regs: BTreeMap<u64, u32>,
    writes: Vec<(u64, u32)>,
    memory: Vec<u32>,
    hw: u32,
    invalidated: bool,
    /// HDP 5.2.1 (Raphael): no read cache, so ring reads need no invalidate.
    no_read_cache: bool,
    gone: bool,
    forbid_self_iv: bool,
}
impl Io for Fake {
    fn read(&mut self, address: u64) -> u32 {
        assert!(
            !self.forbid_self_iv || ![0x8c, 0x98, 0xc1].iter().any(|r| address == OSS + r * 4),
            "unsupported self-IV read"
        );
        if self.gone {
            return u32::MAX;
        }
        *self.regs.get(&address).unwrap_or(&0)
    }
    fn write(&mut self, address: u64, value: u32) {
        assert!(
            !self.forbid_self_iv || ![0x8c, 0x98, 0xc1].iter().any(|r| address == OSS + r * 4),
            "unsupported self-IV write"
        );
        self.writes.push((address, value));
        self.regs.insert(address, value);
        if address == HDP + 0xd1 * 4 {
            self.invalidated = true;
        }
        // Hardware acknowledges WPTR_OVERFLOW_CLEAR in both pointer copies.
        if address == OSS + 0x80 * 4 && value & OVERFLOW_CLEAR != 0 {
            self.memory[(RING / 4) as usize] &= !RB_OVERFLOW;
            if let Some(wptr) = self.regs.get_mut(&(OSS + 0x84 * 4)) {
                *wptr &= !RB_OVERFLOW;
            }
        }
    }
    fn read_memory(&mut self, map: MmioRegion, offset: u64) -> u32 {
        assert!(self.no_read_cache || self.invalidated, "stale CPU HDP read");
        if self.gone {
            return u32::MAX;
        }
        self.memory[((map.phys.raw() - PHYS + offset) / 4) as usize]
    }
    fn write_memory(&mut self, map: MmioRegion, offset: u64, value: u32) {
        self.memory[((map.phys.raw() - PHYS + offset) / 4) as usize] = value;
    }
}
impl Fake {
    /// IH hardware: append one IV, then update register and writeback wptr.
    fn push(&mut self, dw: [u32; 8]) {
        for (index, word) in dw.into_iter().enumerate() {
            self.memory[(self.hw / 4) as usize + index] = word;
        }
        self.hw = (self.hw + 32) & MASK;
        self.publish(self.hw);
    }
    fn publish(&mut self, wptr: u32) {
        self.memory[(RING / 4) as usize] = wptr;
        self.regs.insert(OSS + 0x84 * 4, wptr);
        self.invalidated = false;
    }
}
fn iv(source: Source, ring: u8, data: u32) -> [u32; 8] {
    [
        u32::from(source.client) | (u32::from(source.src) << 8) | (u32::from(ring) << 16),
        0,
        0,
        0,
        data,
        0,
        0,
        0,
    ]
}
fn fixture() -> (Pool, Arc<Shared<Fake>>, Handle) {
    let map = MmioRegion {
        phys: narf_memory::PhysAddr::new(PHYS),
        virt: 0,
        len: BYTES,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    // SAFETY: Fake performs every memory access; bookkeeping-only mapping.
    let pool = unsafe { Pool::from_owned_range(map, ADDR) }.unwrap();
    let mut regs = BTreeMap::new();
    for (address, value) in [
        (NBIO + 0x12d * 4, 0x7f000),
        (NBIO + 0xf1 * 4, 0x0b),
        (NBIO + 0x1d2 * 4, 0x0002_02f0),
        // Inherited enabled ring with stale MC_VMID/MC_RO and a kept MC_SWAP.
        (OSS + 0x80 * 4, 0x0346_0001),
        (OSS + 0x8c * 4, 0xf005),
        (OSS + 0x98 * 4, 0xf000),
        (OSS + 0xc1 * 4, 0x1f),
    ] {
        regs.insert(address, value);
    }
    let engine = Engine {
        io: Fake {
            regs,
            writes: Vec::new(),
            memory: vec![0xffff_ffff; (BYTES / 4) as usize],
            hw: 0,
            invalidated: false,
            no_read_cache: false,
            gone: false,
            forbid_self_iv: false,
        },
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        layout: Layout {
            oss: OSS,
            nbio: NBIO,
            hdp: Some(HDP),
            nbio_v7_2: None,
            self_wptr_update: true,
        },
        memory: pool.reserve(BYTES).unwrap(),
        dummy: DUMMY,
        state: State::Prepared,
        rptr: 0,
        inherited: false,
    };
    let shared = Arc::new(Shared {
        hub: Hub::new(),
        engine: SharedMutex::new(engine),
    });
    let handle = Handle(shared.clone());
    (pool, shared, handle)
}
fn enable(shared: &Shared<Fake>, msi: bool) -> Result<(), Error> {
    let mut engine = shared.engine.try_lock().unwrap();
    engine.preflight()?;
    engine.program(msi)
}
fn with<T>(shared: &Shared<Fake>, f: impl FnOnce(&mut Engine<Fake>) -> T) -> T {
    f(&mut shared.engine.try_lock().unwrap())
}
fn run<T>(f: impl Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(f)
}
struct Count(AtomicUsize);
impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn ih_navi22_programs_ring0_like_navi10_ih_irq_init() -> TestResult {
    for msi in [true, false] {
        let (pool, shared, _handle) = fixture();
        if enable(&shared, msi).is_err() {
            return TestResult::Fail("IH enable failed");
        }
        let failed = with(&shared, |e| {
            let reg = |r: u64| e.io.regs[&(OSS + r * 4)];
            let rb = if msi { 0xc037_01a1 } else { 0xc017_01a1 };
            let golden = [
                (0x80, rb),
                (0x81, 0x0123_4560),
                (0x82, 3),
                (0x83, 0),
                (0x84, 0),
                (0x85, 0x0301), // WPTR_ADDR_HI precedes LO on OSSSYS 5.0
                (0x86, 0x2349_6000),
                (0x87, 0), // doorbell disabled
                (0x8c, 5),
                (0x98, 0),
                (0xc1, 0x108),
            ];
            if golden.iter().any(|&(r, v)| reg(r) != v)
                || e.io.regs[&(NBIO + 0xf2 * 4)] != (DUMMY >> 8) as u32
                || e.io.regs[&(NBIO + 0xf1 * 4)] != 2
                || e.io.regs[&(NBIO + 0x1d2 * 4)] != 0x2f0
                || !e.inherited
                || e.state != State::Enabled
                || e.io.memory.iter().any(|&w| w != 0)
            {
                return true;
            }
            // Disable first, base before size/writeback, enable after doorbell
            // range, and the self-IV timeout last.
            let at = |address: u64, pred: &dyn Fn(u32) -> bool| {
                e.io.writes
                    .iter()
                    .position(|&(a, v)| a == address && pred(v))
                    .unwrap_or(usize::MAX)
            };
            let off = at(OSS + 0x80 * 4, &|v| v & (ENABLE | ENABLE_INTR) == 0);
            let base = at(OSS + 0x81 * 4, &|_| true);
            let size = at(OSS + 0x80 * 4, &|v| v & WRITEBACK != 0 && v & ENABLE == 0);
            let range = at(NBIO + 0x1d2 * 4, &|_| true);
            let on = at(OSS + 0x80 * 4, &|v| v & ENABLE != 0);
            !(off < base && base < size && size < range && range < on)
                || e.io.writes.last() != Some(&(OSS + 0xc1 * 4, 0x108))
        });
        if failed {
            return TestResult::Fail("IH register sequence or encoding");
        }
        if enable(&shared, msi) != Err(Error::Busy) || pool.available() != 0 {
            return TestResult::Fail("IH replayed or released live ring");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_programs_ring0_like_navi10_ih_irq_init
);
fn ih_navi22_preflight_failure_writes_nothing() -> TestResult {
    for case in 0..3 {
        let (pool, shared, handle) = fixture();
        with(&shared, |e| match case {
            0 => {
                e.io.regs.insert(NBIO + 0x12d * 4, 0);
            }
            1 => e.io.gone = true,
            _ => e.authority.revoke(),
        });
        if enable(&shared, true).is_ok() || with(&shared, |e| !e.io.writes.is_empty()) {
            return TestResult::Fail("IH preflight wrote registers");
        }
        if handle.drain() != Ok(0) {
            return TestResult::Fail("disabled ring drained");
        }
        drop((handle, shared));
        if pool.available() != BYTES {
            return TestResult::Fail("unpublished ring leaked");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_preflight_failure_writes_nothing
);
fn ih_navi22_decodes_wrapping_ring_and_routes_sources() -> TestResult {
    let (_pool, shared, handle) = fixture();
    enable(&shared, true).unwrap();
    let mut sdma = handle.subscribe(source::SDMA0_TRAP).unwrap();
    let mut eop = handle.subscribe(source::GFX_EOP).unwrap();
    with(&shared, |e| {
        e.rptr = MASK + 1 - 64;
        e.io.hw = MASK + 1 - 64;
        e.io.push([
            0x8a5e_e008, // vmid_src, vmid 10, ring 0x5e, src 0xe0, client 8
            0x89ab_cdef,
            0x8000_4567,
            0x0012_3456,
            1,
            2,
            3,
            4,
        ]);
        e.io.push(iv(source::GFX_EOP, 0x5e, 7));
        e.io.push(iv(source::THERMAL_CTF, 0, 0)); // nobody subscribed
        e.io.push(iv(source::GFX_EOP, 0, 8));
    });
    if handle.drain() != Ok(4) {
        return TestResult::Fail("wrapped IVs not drained");
    }
    let first = sdma.try_next().unwrap().unwrap();
    if first
        != (Iv {
            client: 8,
            src: 0xe0,
            ring_id: 0x5e,
            vmid: 10,
            vmid_src: true,
            timestamp: 0x4567_89ab_cdef,
            timestamp_src: true,
            pasid: 0x3456,
            node_id: 0x12,
            src_data: [1, 2, 3, 4],
        })
    {
        return TestResult::Fail("SOC15 IV decode");
    }
    let eops = [eop.try_next(), eop.try_next(), eop.try_next()];
    if eops[0].unwrap().map(|i| (i.src_data[0], i.cp_queue()))
        != Some((
            7,
            CpQueue {
                me: 3,
                pipe: 2,
                queue: 5,
            },
        ))
        || eops[1].unwrap().map(|i| i.src_data[0]) != Some(8)
        || eops[2] != Ok(None)
        || sdma.try_next() != Ok(None)
    {
        return TestResult::Fail("IV routed to wrong owner");
    }
    let stats = handle.stats();
    if stats.unhandled != 1
        || stats.drained != 4
        || with(&shared, |e| e.io.regs[&(OSS + 0x83 * 4)]) != 64
    {
        return TestResult::Fail("rptr writeback or unhandled accounting");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_decodes_wrapping_ring_and_routes_sources
);
fn ih_navi22_overflow_resumes_after_oldest_overwritten_vector() -> TestResult {
    let (_pool, shared, handle) = fixture();
    enable(&shared, true).unwrap();
    let mut eop = handle.subscribe(source::GFX_EOP).unwrap();
    with(&shared, |e| {
        for index in 0..=MASK / 32 {
            e.io.push(iv(source::GFX_EOP, 0, index));
        }
        // Ring wrapped past rptr: hardware reports overflow at wptr 96.
        e.io.hw = 96;
        e.io.publish(96 | RB_OVERFLOW);
        e.io.writes.clear();
    });
    if handle.drain() != Ok(BATCH * ROUNDS) {
        return TestResult::Fail("overflowed ring not drained in bounded rounds");
    }
    let (clear, rptr) = with(&shared, |e| {
        let cntl: Vec<u32> =
            e.io.writes
                .iter()
                .filter(|&&(a, _)| a == OSS + 0x80 * 4)
                .map(|&(_, v)| v)
                .collect();
        (cntl, e.io.regs[&(OSS + 0x83 * 4)])
    });
    let resumed = 128 + (BATCH * ROUNDS) as u32 * 32;
    if clear.len() != 2
        || clear[0] & OVERFLOW_CLEAR == 0
        || clear[1] & OVERFLOW_CLEAR != 0
        || rptr != resumed
        || handle.stats().overflows != 1
    {
        return TestResult::Fail("overflow clear pulse or resume pointer");
    }
    // Oldest mailbox entries are dropped; delivery starts at the newest 64.
    let first = eop.try_next().unwrap().unwrap().src_data[0];
    if eop.lost() != (BATCH * ROUNDS - QUEUE) as u64
        || first != 4 + (BATCH * ROUNDS - QUEUE) as u32
        || handle.stats().dropped != eop.lost()
    {
        return TestResult::Fail("mailbox overflow accounting");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_overflow_resumes_after_oldest_overwritten_vector
);
fn ih_navi22_skips_malformed_entries_and_pointers() -> TestResult {
    let (_pool, shared, handle) = fixture();
    enable(&shared, true).unwrap();
    let mut eop = handle.subscribe(source::GFX_EOP).unwrap();
    with(&shared, |e| {
        e.io.push(iv(
            Source {
                client: 0x25,
                src: 181,
            },
            0,
            0,
        ));
        e.io.push([u32::MAX; 8]);
        e.io.push(iv(source::GFX_EOP, 0, 9));
        let hw = e.io.hw;
        e.io.publish(hw + 4); // misaligned writeback is aligned down
    });
    if handle.drain() != Ok(1)
        || handle.stats().malformed != 3
        || eop.try_next().unwrap().map(|i| i.src_data[0]) != Some(9)
        || with(&shared, |e| e.io.regs[&(OSS + 0x83 * 4)]) != 96
    {
        return TestResult::Fail("malformed IVs dispatched or pointer desync");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_skips_malformed_entries_and_pointers
);
fn ih_navi22_decode_helpers_and_source_tables() -> TestResult {
    let fault = Iv {
        client: source::client::VMC,
        src_data: [0x12345, 0xa5, 0, 0],
        ..Iv::default()
    };
    let utcl2 = Iv {
        client: source::client::UTCL2,
        ..fault
    };
    let other = Iv { src: 1, ..fault };
    let hpd = |context| Iv {
        client: source::client::DCE,
        src: 9,
        src_data: [context, 0, 0, 0],
        ..Iv::default()
    };
    if fault.page_fault()
        != Some(PageFault {
            mmhub: true,
            address: (0x12345 << 12) | (5 << 44),
            retry: true,
            write: true,
        })
        || utcl2.page_fault().map(|f| f.mmhub) != Some(false)
        || other.page_fault().is_some()
        || hpd(7).hpd()
            != Some(Hpd {
                instance: 1,
                rx: true,
            })
        || hpd(5).hpd()
            != Some(Hpd {
                instance: 5,
                rx: false,
            })
        || hpd(12).hpd().is_some()
        || source::vblank(0).map(|s| s.src) != Some(0x3c)
        || source::vblank(5).map(|s| s.src) != Some(0x41)
        || source::vblank(6).is_some()
        || source::vupdate(0).map(|s| s.src) != Some(0x57)
        || source::pflip(5).map(|s| s.src) != Some(0x54)
        || source::GFX_EOP
            != (Source {
                client: 0x14,
                src: 181,
            })
        || source::SDMA1_TRAP
            != (Source {
                client: 9,
                src: 224,
            })
    {
        return TestResult::Fail("IV helper decode or source ids");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_decode_helpers_and_source_tables
);
fn ih_navi22_vector_wakes_one_drainer_then_only_the_addressed_source() -> TestResult {
    let (_pool, shared, handle) = fixture();
    enable(&shared, true).unwrap();
    shared.hub.set_delivery(Delivery::Msi { vector: 0x60 });
    let generation = shared.hub.service.reset();
    let mut owner = core::pin::pin!(shared
        .hub
        .service
        .serve(generation, || shared.drain().is_ok()));
    let service_count = Arc::new(Count(AtomicUsize::new(0)));
    let service_waker = Waker::from(service_count.clone());
    let mut service_cx = Context::from_waker(&service_waker);
    let mut gfx = handle.subscribe(source::GFX_EOP).unwrap();
    let mut thermal = handle.subscribe(source::THERMAL_HIGH).unwrap();
    let gfx_count = Arc::new(Count(AtomicUsize::new(0)));
    let thermal_count = Arc::new(Count(AtomicUsize::new(0)));
    let gfx_waker = Waker::from(gfx_count.clone());
    let thermal_waker = Waker::from(thermal_count.clone());
    let mut gfx_wait = core::pin::pin!(gfx.wait());
    let mut thermal_wait = core::pin::pin!(thermal.wait());
    let mut gfx_cx = Context::from_waker(&gfx_waker);
    let mut thermal_cx = Context::from_waker(&thermal_waker);
    if owner.as_mut().poll(&mut service_cx).is_ready()
        || gfx_wait.as_mut().poll(&mut gfx_cx).is_ready()
        || thermal_wait.as_mut().poll(&mut thermal_cx).is_ready()
    {
        return TestResult::Fail("empty interrupt ring completed a waiter");
    }
    let entry = iv(source::GFX_EOP, 0, 7);
    with(&shared, |e| e.io.push(entry));
    shared.hub.record_interrupt();
    shared.hub.record_interrupt();
    if service_count.0.load(Ordering::Relaxed) != 1
        || gfx_count.0.load(Ordering::Relaxed) != 0
        || thermal_count.0.load(Ordering::Relaxed) != 0
        || owner.as_mut().poll(&mut service_cx).is_ready()
        || gfx_count.0.load(Ordering::Relaxed) != 1
        || thermal_count.0.load(Ordering::Relaxed) != 0
        || gfx_wait.as_mut().poll(&mut gfx_cx) != Poll::Ready(Ok(Iv::decode(entry)))
    {
        return TestResult::Fail("vector or decoded EOP woke the wrong owners");
    }
    shared.hub.close(Closed::Disabled);
    if owner.as_mut().poll(&mut service_cx).is_pending()
        || thermal_wait.as_mut().poll(&mut thermal_cx) != Poll::Ready(Err(Closed::Disabled))
    {
        return TestResult::Fail("shutdown left a drainer or subscriber parked");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_vector_wakes_one_drainer_then_only_the_addressed_source
);

fn ih_navi22_fence_router_runs_in_the_drain_poll() -> TestResult {
    let (_pool, shared, handle) = fixture();
    enable(&shared, true).unwrap();
    shared.hub.set_delivery(Delivery::MsiX { vector: 0x60 });
    let mut gfx = handle.subscribe(source::GFX_EOP).unwrap();
    let mut hpd = handle.subscribe(source::DCN_HPD).unwrap();
    let seen = AtomicUsize::new(0);
    let router = async {
        while let Ok(entry) = gfx.wait().await {
            assert!(shared.engine.try_lock().is_some());
            seen.store(entry.src_data[0] as usize, Ordering::Relaxed);
        }
    };
    let wakes = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    let other = Arc::new(Count(AtomicUsize::new(0)));
    let other_waker = Waker::from(other.clone());
    let mut hpd_wait = core::pin::pin!(hpd.wait());
    assert!(hpd_wait
        .as_mut()
        .poll(&mut Context::from_waker(&other_waker))
        .is_pending());

    // The boot worker's pending edge must survive transfer to the router.
    let boot = shared.hub.service.reset();
    with(&shared, |e| e.io.push(iv(source::GFX_EOP, 0, 7)));
    shared.hub.record_interrupt();
    let generation = shared.hub.service.reset();
    let mut worker = core::pin::pin!(handle.drain_and_route(generation, router));
    assert!(shared
        .hub
        .service
        .poll_drain(boot, &cx, || panic!("stale drain"))
        .is_ready());
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    assert_eq!(seen.load(Ordering::Relaxed), 7);
    with(&shared, |e| {
        e.io.push(iv(source::GFX_EOP, 0, 8));
        e.io.push(iv(source::DCN_HPD, 0, 9));
    });
    shared.hub.record_interrupt();
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    assert_eq!(seen.load(Ordering::Relaxed), 8);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert_eq!(other.0.load(Ordering::Relaxed), 1);

    // Resume replaces the drain, preserving the subscription. A different
    // task draining the ring must still wake the original router.
    shared.hub.service.reset();
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    let before = wakes.0.load(Ordering::Relaxed);
    with(&shared, |e| e.io.push(iv(source::GFX_EOP, 0, 10)));
    assert_eq!(handle.drain(), Ok(1));
    assert_eq!(wakes.0.load(Ordering::Relaxed), before + 1);
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    assert_eq!(seen.load(Ordering::Relaxed), 10);
    shared.hub.close(Closed::Disabled);
    assert!(worker.as_mut().poll(&mut cx).is_ready());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_fence_router_runs_in_the_drain_poll
);

fn ih_navi22_revocation_retires_stale_generations() -> TestResult {
    let (_pool, shared, handle) = fixture();
    enable(&shared, true).unwrap();
    let mut old = handle.subscribe(source::SDMA0_TRAP).unwrap();
    if handle.subscribe(source::SDMA0_TRAP).err() != Some(Error::Busy) {
        return TestResult::Fail("second live owner accepted");
    }
    let woken = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(woken.clone());
    {
        let mut next = core::pin::pin!(old.wait());
        if next
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_ready()
        {
            return TestResult::Fail("empty mailbox completed");
        }
        if !handle.revoke(source::SDMA0_TRAP) || woken.0.load(Ordering::SeqCst) == 0 {
            return TestResult::Fail("revocation did not wake its waiter");
        }
        if next.as_mut().poll(&mut Context::from_waker(&waker)) != Poll::Ready(Err(Closed::Revoked))
        {
            return TestResult::Fail("revoked waiter not terminated");
        }
    }
    let mut new = handle.subscribe(source::SDMA0_TRAP).unwrap();
    with(&shared, |e| e.io.push(iv(source::SDMA0_TRAP, 0, 1)));
    if new.generation() <= old.generation()
        || old.try_next() != Err(Closed::Revoked)
        || new.try_next().unwrap().map(|i| i.src_data[0]) != Some(1)
    {
        return TestResult::Fail("stale generation received a new owner's IV");
    }
    drop(old); // must not remove the newer slot
    with(&shared, |e| e.io.push(iv(source::SDMA0_TRAP, 0, 2)));
    if new.try_next().unwrap().map(|i| i.src_data[0]) != Some(2) {
        return TestResult::Fail("stale drop removed live route");
    }
    drop(new);
    if handle.subscribe(source::SDMA0_TRAP).is_err() || handle.revoke(source::GFX_EOP) {
        return TestResult::Fail("dropped route not released");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_revocation_retires_stale_generations
);
fn ih_navi22_group_isolates_overflow_and_revocation() -> TestResult {
    let (_pool, shared, handle) = fixture();
    let mut group = handle.subscriptions();
    group.add(source::GFX_EOP).unwrap();
    group.add(source::GFX_BAD_OPCODE).unwrap();
    if handle.subscribe(source::GFX_EOP).err() != Some(Error::Busy) {
        return TestResult::Fail("group did not claim the EOP route");
    }
    let eop = |seq| Iv::decode(iv(source::GFX_EOP, 0, seq));
    let fault = Iv::decode(iv(source::GFX_BAD_OPCODE, 0, 55));
    shared.hub.dispatch(&[fault], None);
    for seq in 0..=QUEUE as u32 {
        shared.hub.dispatch(&[eop(seq)], None);
    }
    if handle.stats().dropped != 1
        || group.try_next() != Ok(Some(eop(1)))
        || group.try_next() != Ok(Some(fault))
        || group.try_next() != Ok(Some(eop(2)))
    {
        return TestResult::Fail("overflow crossed sources or starved the fault");
    }
    handle.revoke(source::GFX_EOP);
    let mut replacement = handle.subscribe(source::GFX_EOP).unwrap();
    shared.hub.dispatch(&[eop(100), fault], None);
    if group.try_next() != Ok(Some(fault)) || replacement.try_next() != Ok(Some(eop(100))) {
        return TestResult::Fail("revoked route crossed ownership generations");
    }
    drop(group);
    shared.hub.dispatch(&[eop(101)], None);
    if replacement.try_next() != Ok(Some(eop(101))) {
        return TestResult::Fail("dropping group removed replacement owner");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_group_isolates_overflow_and_revocation
);

fn ih_navi22_cancelled_waits_keep_route_and_terminal_errors_wake() -> TestResult {
    let (_pool, shared, handle) = fixture();
    enable(&shared, false).unwrap();
    shared.hub.set_delivery(Delivery::Polling);
    let mut sub = handle.subscribe(source::GFX_EOP).unwrap();
    {
        let mut next = core::pin::pin!(sub.wait());
        if next
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
        {
            return TestResult::Fail("empty wait completed");
        }
    }
    with(&shared, |e| e.io.push(iv(source::GFX_EOP, 0, 3)));
    if run(sub.wait()).map(|i| i.src_data[0]) != Ok(3) {
        return TestResult::Fail("cancelled wait lost its route");
    }
    if handle.stats().unsignalled == 0 {
        return TestResult::Fail("polled delivery not observable");
    }
    let woken = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(woken.clone());
    let mut next = core::pin::pin!(sub.wait());
    if next
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_ready()
    {
        return TestResult::Fail("empty wait completed");
    }
    with(&shared, |e| e.io.push(iv(source::GFX_EOP, 0, 4)));
    handle.drain().unwrap();
    handle.close(Closed::DeviceLost);
    if woken.0.load(Ordering::SeqCst) == 0
        || next.as_mut().poll(&mut Context::from_waker(&waker))
            != Poll::Ready(Ok(Iv::decode(iv(source::GFX_EOP, 0, 4))))
        || next.as_mut().poll(&mut Context::from_waker(&waker))
            != Poll::Ready(Err(Closed::DeviceLost))
        || handle.subscribe(source::GFX_BAD_OPCODE).err() != Some(Error::Closed(Closed::DeviceLost))
    {
        return TestResult::Fail("terminal delivery after device loss");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_cancelled_waits_keep_route_and_terminal_errors_wake
);
fn ih_navi22_device_loss_and_revocation_terminate_every_waiter() -> TestResult {
    for (case, expected) in [(0, Closed::DeviceLost), (1, Closed::AuthorityRevoked)] {
        let (pool, shared, handle) = fixture();
        enable(&shared, true).unwrap();
        let mut a = handle.subscribe(source::GFX_EOP).unwrap();
        let mut b = handle.subscribe(source::VMC_FAULT).unwrap();
        with(&shared, |e| {
            e.io.push(iv(source::GFX_EOP, 0, 1));
            if case == 0 {
                e.io.gone = true;
            } else {
                e.authority.revoke();
            }
        });
        if handle.drain() != Err(expected)
            || a.try_next() != Err(expected)
            || run(b.wait()) != Err(expected)
            || with(&shared, |e| e.state) != State::Failed
        {
            return TestResult::Fail("device loss left a waiter running");
        }
        drop((a, b, handle, shared));
        if pool.available() != 0 {
            return TestResult::Fail("lost device's ring recycled");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_device_loss_and_revocation_terminate_every_waiter
);
fn ih_navi22_disable_is_bounded_and_closes_waiters() -> TestResult {
    let (_pool, shared, handle) = fixture();
    let mut sub = handle.subscribe(source::GFX_EOP).unwrap();
    if with(&shared, |e| e.disable()) != Err(Error::Busy) {
        return TestResult::Fail("disabled a ring that never started");
    }
    enable(&shared, true).unwrap();
    with(&shared, |e| e.io.writes.clear());
    if with(&shared, |e| e.disable()).is_err() {
        return TestResult::Fail("disable failed");
    }
    shared.hub.close(Closed::Disabled);
    let failed = with(&shared, |e| {
        let reg = |r: u64| e.io.regs[&(OSS + r * 4)];
        reg(0x80) & (ENABLE | ENABLE_INTR) != 0
            || reg(0x80) & GPU_TS == 0
            || reg(0xc1) != 8
            || reg(0x83) != 0
            || reg(0x84) != 0
            || e.state != State::Disabled
            || e.disable() != Err(Error::Busy)
    });
    if failed || run(sub.wait()) != Err(Closed::Disabled) || handle.drain() != Err(Closed::Disabled)
    {
        return TestResult::Fail("disable sequence or terminal delivery");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_disable_is_bounded_and_closes_waiters
);
fn ih_navi22_round_trip_requires_matching_trap_context() -> TestResult {
    let (_pool, shared, handle) = fixture();
    enable(&shared, true).unwrap();
    let mut sub = handle.subscribe(source::SDMA0_TRAP).unwrap();
    let before = shared.hub.interrupts.load(Ordering::SeqCst);
    interrupt(&shared.hub as *const Hub as u64);
    with(&shared, |e| {
        e.io.push(iv(source::SDMA0_TRAP, 0, 0xf000_0001)); // other context
        e.io.push(iv(source::SDMA0_TRAP, 0, 0x0675_0022));
    });
    let proof = run(prove(&shared.hub, &mut sub, 0x0675_0022, before));
    if proof.map(|p| (p.iv.src_data[0], p.interrupt)) != Ok((0x0675_0022, true))
        || handle.stats().unsignalled != 0
    {
        return TestResult::Fail("trap round trip not attributed");
    }
    with(&shared, |e| {
        e.io.push(iv(source::SDMA0_TRAP, 1, 0x0675_0022))
    });
    if run(prove(&shared.hub, &mut sub, 0x0675_0022, 1)) != Err(Error::Timeout) {
        return TestResult::Fail("wrong ring accepted as proof");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_round_trip_requires_matching_trap_context
);
fn ih_navi22_layout_requires_osssys_5_0_3_and_bounds() -> TestResult {
    let base = || {
        let mut gpu = crate::amdgpu_navi22_boot::tests::gpu();
        // The fixture's own OSSSYS block (base 0) is replaced by this one.
        gpu.ip_blocks.retain(|b| b.hw_id != ip::HW_ID_OSSSYS);
        let mut oss = gpu.ip_blocks[0];
        (oss.hw_id, oss.major, oss.minor, oss.revision) = (ip::HW_ID_OSSSYS, 5, 0, 3);
        oss.base_addrs[0] = 0x10a0;
        gpu.ip_blocks.push(oss);
        gpu
    };
    let gpu = base();
    if Layout::resolve(&gpu).map(|l| l.oss) != Ok(0x4280) {
        return TestResult::Fail("OSSSYS bank not resolved from discovery");
    }
    for case in 0..4 {
        let mut gpu = base();
        let last = gpu.ip_blocks.len() - 1;
        match case {
            0 => gpu.ip_blocks[last].revision = 0,
            1 => {
                gpu.ip_blocks.pop();
            }
            2 => gpu.ip_blocks[last].base_addrs[0] = 0x20000 - 0x10,
            _ => gpu.regs.len = 0x7f000,
        }
        if Layout::resolve(&gpu).is_ok() {
            return TestResult::Fail("unsupported IH layout accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_layout_requires_osssys_5_0_3_and_bounds
);

fn rdna2_ih_resolves_exact_asic_and_compatible_oss_before_allocation() -> TestResult {
    for profile in crate::amdgpu_rdna2::PROFILES {
        for &did in profile.pci_ids {
            for revision in 0..4 {
                let mut gpu = crate::amdgpu_cp_navi22::tests::rdna2_gpu(profile, did);
                let oss = gpu
                    .ip_blocks
                    .iter_mut()
                    .find(|b| b.hw_id == ip::HW_ID_OSSSYS)
                    .unwrap();
                oss.revision = revision;
                let resolved = Layout::resolve_rdna2(&gpu).unwrap();
                if resolved.self_wptr_update != (revision >= 3) {
                    return TestResult::Fail(
                        "IH self-IV behavior did not follow discovered OSS version",
                    );
                }
                if (did != crate::amdgpu::NAVI22 || revision != 3) && Layout::resolve(&gpu).is_ok()
                {
                    return TestResult::Fail("shared IH widened native Navi22 gate");
                }
                for id in [
                    ip::HW_ID_GC,
                    ip::HW_ID_OSSSYS,
                    ip::HW_ID_NBIF,
                    ip::HW_ID_HDP,
                ] {
                    for case in 0..5 {
                        let mut bad = crate::amdgpu_cp_navi22::tests::rdna2_gpu(profile, did);
                        bad.ip_blocks
                            .iter_mut()
                            .find(|b| b.hw_id == ip::HW_ID_OSSSYS)
                            .unwrap()
                            .revision = revision;
                        let index = bad.ip_blocks.iter().position(|b| b.hw_id == id).unwrap();
                        match case {
                            0 => bad.ip_blocks[index].major = 0xff,
                            1 => bad.ip_blocks.push(bad.ip_blocks[index]),
                            2 => bad.ip_blocks[index].num_bases = 0,
                            3 => {
                                bad.ip_blocks.remove(index);
                            }
                            _ => bad.ip_blocks[index].base_addrs.fill(u32::MAX),
                        }
                        if Layout::resolve_rdna2(&bad).is_ok() {
                            return TestResult::Fail(
                                "IH accepted foreign, ambiguous or missing register bank",
                            );
                        }
                    }
                }
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_ih_resolves_exact_asic_and_compatible_oss_before_allocation
);

fn rdna2_ih_programs_dispatches_and_disables_with_versioned_self_iv() -> TestResult {
    for profile in crate::amdgpu_rdna2::PROFILES {
        for revision in 0..4 {
            for msi in [false, true] {
                let mut gpu =
                    crate::amdgpu_cp_navi22::tests::rdna2_gpu(profile, profile.pci_ids[0]);
                gpu.ip_blocks
                    .iter_mut()
                    .find(|b| b.hw_id == ip::HW_ID_OSSSYS)
                    .unwrap()
                    .revision = revision;
                let resolved = Layout::resolve_rdna2(&gpu).unwrap();
                let (_pool, shared, handle) = fixture();
                with(&shared, |e| {
                    e.layout.self_wptr_update = resolved.self_wptr_update;
                    e.io.forbid_self_iv = revision < 3;
                });
                enable(&shared, msi).unwrap();
                let mut subscriber = handle.subscribe(source::GFX_EOP).unwrap();
                with(&shared, |e| e.io.push(iv(source::GFX_EOP, 0, 0x1234)));
                if handle.drain() != Ok(1)
                    || subscriber.try_next().unwrap().map(|iv| iv.src_data[0]) != Some(0x1234)
                {
                    return TestResult::Fail("shared IH ring failed to dispatch GFX completion");
                }
                with(&shared, |e| e.disable()).unwrap();
                let bad = with(&shared, |e| {
                    let self_writes: Vec<_> =
                        e.io.writes
                            .iter()
                            .filter(|(a, _)| [0x8c, 0x98, 0xc1].contains(&((*a - OSS) / 4)))
                            .collect();
                    if revision < 3 {
                        !self_writes.is_empty()
                    } else {
                        e.io.regs[&(OSS + IH_CNTL2 as u64 * 4)] & FORCE_ENABLE != 0
                            || self_writes.len() != 6
                    }
                });
                if bad || enable(&shared, msi) != Err(Error::Busy) {
                    return TestResult::Fail(
                        "IH touched unsupported self-IV registers or replayed disabled ring",
                    );
                }
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_ih_programs_dispatches_and_disables_with_versioned_self_iv
);

/// Polls a future only after its waker fired, expiring hrtimers between polls
/// as an executor round does: a wait no wake reaches stays pending, as it
/// would in a task (`block_on_spin` re-polls regardless of wakes).
struct Woken {
    flag: Arc<Flag>,
    waker: Waker,
}
struct Flag(core::sync::atomic::AtomicBool);
impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}
impl Woken {
    fn new() -> Self {
        let flag = Arc::new(Flag(core::sync::atomic::AtomicBool::new(true)));
        Self {
            waker: Waker::from(flag.clone()),
            flag,
        }
    }
    /// Drive `f` for up to `ms` milliseconds; `None` if it did not complete.
    fn run_for<F: Future + ?Sized>(&self, f: Pin<&mut F>, ms: u64) -> Option<F::Output> {
        let mut f = f;
        let deadline = narf_time::Deadline::after_ms(ms);
        loop {
            if self.flag.0.swap(false, Ordering::SeqCst) {
                if let Poll::Ready(v) = f.as_mut().poll(&mut Context::from_waker(&self.waker)) {
                    return Some(v);
                }
            }
            if deadline.expired() {
                return None;
            }
            let _ = narf_time::hrtimer::hrtimer_run_softirq();
            core::hint::spin_loop();
        }
    }
}

/// With MSI delivery a waiter has no IH timer: the vector alone wakes it
/// (`amdgpu_irq_handler` → `amdgpu_ih_process`). A trap round trip whose IV
/// reached the ring with no interrupt for it shows the route delivers
/// nothing, so the ring is sampled instead, as for a route that could not be
/// programmed: a waiter parked before the proof still gets a later IV that
/// raises no interrupt, within 10 ms.
fn ih_navi22_proof_without_interrupt_falls_back_to_polling() -> TestResult {
    let (_pool, shared, handle) = fixture();
    enable(&shared, true).unwrap();
    let Ok(vector) = narf_interrupts::vector::alloc() else {
        return TestResult::Skip("no free host vector");
    };
    shared.hub.set_delivery(Delivery::MsiX { vector });
    let result = (|| {
        let mut trap = handle.subscribe(source::SDMA0_TRAP).unwrap();
        let mut sub = handle.subscribe(source::GFX_EOP).unwrap();
        let driver = Woken::new();
        let mut next = core::pin::pin!(sub.wait());
        if driver.run_for(next.as_mut(), 2).is_some() {
            return TestResult::Fail("empty wait completed");
        }
        // The trap's IV lands; its MSI never comes.
        let interrupts = shared.hub.interrupts.load(Ordering::SeqCst);
        with(&shared, |e| {
            e.io.push(iv(source::SDMA0_TRAP, 0, 0x0675_0022))
        });
        let proof = run(shared.prove_route(&mut trap, 0x0675_0022, interrupts));
        if proof.map(|p| p.interrupt) != Ok(false) {
            return TestResult::Fail("proof did not report the missing interrupt");
        }
        if driver.run_for(next.as_mut(), 2).is_some() {
            return TestResult::Fail("wait completed before its IV");
        }
        with(&shared, |e| e.io.push(iv(source::GFX_EOP, 0, 9)));
        match driver.run_for(next.as_mut(), 10) {
            Some(Ok(iv)) if iv.src_data[0] == 9 => {}
            Some(_) => return TestResult::Fail("wrong delivery"),
            None => return TestResult::Fail("IV raised no interrupt and no waiter woke in 10 ms"),
        }
        if !matches!(handle.delivery(), Delivery::Polling) {
            return TestResult::Fail("delivery still names the silent vector");
        }
        if with(&shared, |e| e.io.regs[&(OSS + 0x80 * 4)]) & RPTR_REARM != 0 {
            return TestResult::Fail("RPTR_REARM left set without MSI (navi10_ih_enable_ring)");
        }
        TestResult::Pass
    })();
    let _ = narf_interrupts::vector::free(vector);
    result
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_proof_without_interrupt_falls_back_to_polling
);

/// Raphael's discovery for the IH: GC 10.3.6, OSSSYS `oss`, NBIO `nbio` with
/// six segments (segment 2 at `NBIO`, the port pair at 0x50000, PCIE_INDEX2
/// at 0x60000), HDP `hdp`.
fn raphael_gpu(oss: (u8, u8, u8), nbio: (u8, u8, u8), hdp: (u8, u8, u8)) -> AmdGpu {
    use crate::amdgpu_discovery as d;
    let mut gpu = crate::amdgpu_navi22_boot::tests::gpu();
    gpu.chip = crate::amdgpu::__test_chip_info_for_pci_id(0x1002, crate::amdgpu::RAPHAEL).unwrap();
    let template = gpu.ip_blocks[0];
    let block = |id, v: (u8, u8, u8), bases: &[u32]| {
        let mut b = template;
        b.hw_id = id;
        (b.major, b.minor, b.revision) = v;
        b.num_bases = bases.len() as u8;
        b.base_addrs[..bases.len()].copy_from_slice(bases);
        b
    };
    let nbio_bases = [
        0x60000 / 4,
        0x50000 / 4,
        (NBIO / 4) as u32,
        0x10400,
        0x241_b000,
        0x404_0000,
    ];
    gpu.ip_blocks = vec![
        block(d::HW_ID_GC, (10, 3, 6), &[0]),
        block(d::HW_ID_OSSSYS, oss, &[(OSS / 4) as u32]),
        block(d::HW_ID_NBIF, nbio, &nbio_bases),
        block(d::HW_ID_HDP, hdp, &[(HDP / 4) as u32]),
    ];
    gpu
}

/// Raphael takes `navi10_ih` on OSSSYS 5.0.x/5.2.x beside NBIO 7.2 and HDP
/// 5.2.1, with no HDP read cache to invalidate; HDP 5.0, NBIO 7.7, OSSSYS 6
/// (`ih_v6_0`) and a discrete GPU are refused, and the discrete layout
/// refuses Raphael.
fn raphael_ih_layout_takes_only_raphaels_blocks() -> TestResult {
    for oss in [(5, 0, 3), (5, 2, 0), (5, 2, 1)] {
        let Ok(l) = Layout::resolve_raphael(&raphael_gpu(oss, (7, 2, 1), (5, 2, 1))) else {
            return TestResult::Fail("Raphael IH layout refused");
        };
        if l.oss != OSS
            || l.nbio != NBIO
            || l.hdp.is_some()
            || !l.self_wptr_update
            || l.nbio_v7_2.is_none_or(|b| b.version != (7, 2, 1))
        {
            return TestResult::Fail("Raphael IH banks");
        }
    }
    let desktop = raphael_gpu((5, 2, 1), (7, 3, 0), (5, 2, 0));
    let Ok(layout) = Layout::resolve_raphael(&desktop) else {
        return TestResult::Fail("Raphael desktop IH refused the discovered IPs");
    };
    let (_pool, shared, handle) = fixture();
    with(&shared, |e| {
        e.layout = layout;
        // Native x86 APU ring memory is coherent on both HDP revisions.
        e.io.no_read_cache = true;
    });
    enable(&shared, true).unwrap();
    let mut eop = handle.subscribe(source::GFX_EOP).unwrap();
    with(&shared, |e| e.io.push(iv(source::GFX_EOP, 0, 9)));
    if handle.drain() != Ok(1)
        || eop.try_next().unwrap().is_none()
        || with(&shared, |e| e.io.writes.contains(&(HDP + 0xd1 * 4, 1)))
    {
        return TestResult::Fail(
            "native Raphael IH failed to receive an IV without HDP invalidation",
        );
    }
    let mut navi22 = raphael_gpu((5, 2, 1), (7, 2, 1), (5, 2, 1));
    navi22.chip =
        crate::amdgpu::__test_chip_info_for_pci_id(0x1002, crate::amdgpu::NAVI22).unwrap();
    for (bad, why) in [
        (
            raphael_gpu((5, 2, 1), (7, 2, 1), (5, 0, 0)),
            "Raphael IH took HDP 5.0",
        ),
        (
            raphael_gpu((5, 2, 1), (7, 7, 0), (5, 2, 1)),
            "Raphael IH took NBIO 7.7",
        ),
        (
            raphael_gpu((6, 0, 0), (7, 2, 1), (5, 2, 1)),
            "Raphael IH took OSSSYS 6",
        ),
        (navi22, "Raphael IH took a discrete GPU"),
    ] {
        if Layout::resolve_raphael(&bad).is_ok() {
            return TestResult::Fail(why);
        }
    }
    if Layout::resolve_rdna2(&raphael_gpu((5, 2, 1), (7, 2, 1), (5, 2, 1))).is_ok() {
        return TestResult::Fail("the discrete IH layout took Raphael");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-raphael",
    raphael_ih_layout_takes_only_raphaels_blocks
);

/// On NBIO 7.2 the ring's doorbell range is released through the port pair
/// (`nbio_v7_2_ih_doorbell_range(use_doorbell = false)`: SIZE cleared, OFFSET
/// kept), never as NBIO 2.3's segment-2 register; and with HDP 5.2.1 the ring
/// is read without an HDP invalidate.
fn raphael_ih_doorbell_and_reads_follow_nbio_7_2() -> TestResult {
    use crate::amdgpu_nbio_v7_2 as nbio;
    let (_pool, shared, handle) = fixture();
    let banks = Layout::resolve_raphael(&raphael_gpu((5, 2, 1), (7, 2, 1), (5, 2, 1)))
        .unwrap()
        .nbio_v7_2
        .unwrap();
    let (index, data) = banks.port_pair();
    let port = banks.port_address(nbio::GDC0_IH_DOORBELL_RANGE).unwrap();
    with(&shared, |e| {
        e.layout.hdp = None;
        e.layout.nbio_v7_2 = Some(banks);
        // No read cache to invalidate before any ring read.
        e.io.no_read_cache = true;
        e.io.regs.insert(data, 0x0002_02f0);
    });
    enable(&shared, true).unwrap();
    let wrong = with(&shared, |e| {
        let writes: Vec<_> =
            e.io.writes
                .iter()
                .filter(|w| [index, data].contains(&w.0))
                .copied()
                .collect();
        writes != vec![(index, port), (index, port), (data, 0x0000_02f0)]
            || e.io.writes.iter().any(|w| w.0 == NBIO + 0x1d2 * 4)
    });
    if wrong {
        return TestResult::Fail("IH doorbell range missed NBIO 7.2's port pair");
    }
    let mut eop = handle.subscribe(source::GFX_EOP).unwrap();
    with(&shared, |e| e.io.push(iv(source::GFX_EOP, 0, 9)));
    if handle.drain() != Ok(1)
        || eop.try_next().unwrap().map(|i| i.src_data[0]) != Some(9)
        || with(&shared, |e| {
            e.io.writes.iter().any(|w| w.0 == HDP + 0xd1 * 4)
        })
    {
        return TestResult::Fail("Raphael IH invalidated an HDP read cache it does not have");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-raphael",
    raphael_ih_doorbell_and_reads_follow_nbio_7_2
);

/// A disabled ring re-armed after a reset programs its same memory again:
/// an old subscription ends `Revoked` (and its drop leaves the new owner of
/// its source alone), a new one is accepted, the engine starts from rptr 0.
fn ih_navi22_rearm_reprograms_the_same_ring() -> TestResult {
    let (pool, shared, handle) = fixture();
    let mut old = handle.subscribe(source::GFX_EOP).unwrap();
    enable(&shared, true).unwrap();
    let (ring, free) = (with(&shared, |e| e.memory.address()), pool.available());
    with(&shared, |e| e.disable()).unwrap();
    shared.hub.close(Closed::Disabled);
    run(shared.rearm());
    if with(&shared, |e| e.state != State::Prepared || e.rptr != 0)
        || old.try_next() != Err(Closed::Revoked)
    {
        return TestResult::Fail("re-arm kept the ring or the old subscriber");
    }
    let Ok(mut new) = handle.subscribe(source::GFX_EOP) else {
        return TestResult::Fail("re-armed hub refused a subscriber");
    };
    if enable(&shared, true).is_err()
        || with(&shared, |e| {
            e.state != State::Enabled || e.memory.address() != ring
        })
        || pool.available() != free
    {
        return TestResult::Fail("re-armed ring not programmed in place");
    }
    drop(old);
    if new.try_next() != Ok(None) {
        return TestResult::Fail("the old subscription's drop took the new one's slot");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_rearm_reprograms_the_same_ring
);

/// An s0ix suspend and resume (`navi10_ih_hw_fini`, `navi10_ih_hw_init`)
/// keep the hub open: a subscription made before the suspend sees nothing
/// while the ring is down, and receives the first event after the same
/// ring is programmed again from rptr 0. A resume without a suspend, or a
/// second suspend, is refused.
fn ih_navi22_s0ix_cycle_keeps_its_subscribers() -> TestResult {
    let (pool, shared, handle) = fixture();
    let mut eop = handle.subscribe(source::GFX_EOP).unwrap();
    enable(&shared, true).unwrap();
    let (ring, free) = (with(&shared, |e| e.memory.address()), pool.available());
    if run(shared.resume_ring()) != Err(Error::Busy) || run(shared.suspend_ring()).is_err() {
        return TestResult::Fail("resume before suspend, or the suspend");
    }
    if run(shared.suspend_ring()) != Err(Error::Busy)
        || with(&shared, |e| e.state != State::Disabled)
        || eop.try_next() != Ok(None)
    {
        return TestResult::Fail("a second suspend, or the subscription ended");
    }
    if run(shared.resume_ring()).is_err()
        || with(&shared, |e| e.state != State::Prepared || e.rptr != 0)
        || enable(&shared, true).is_err()
        || with(&shared, |e| {
            e.state != State::Enabled || e.memory.address() != ring
        })
        || pool.available() != free
    {
        return TestResult::Fail("the resumed ring not programmed in place");
    }
    with(&shared, |e| e.io.push(iv(source::GFX_EOP, 0, 7)));
    if handle.drain() != Ok(1) || eop.try_next().unwrap().map(|i| i.src_data[0]) != Some(7) {
        return TestResult::Fail("the old subscription missed the first event after resume");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-navi22",
    ih_navi22_s0ix_cycle_keeps_its_subscribers
);
