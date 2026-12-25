// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi31 SDMA kernel-ring fixtures: a register/memory model that
//! executes WRITE/INDIRECT/FENCE packets when its BAR2 doorbell is rung,
//! so start + ring test + IB test run end to end without silicon.
use super::*;
use alloc::{collections::BTreeMap, rc::Rc};
use core::{cell::RefCell, future::Future};
use narf_kernel_test::{kernel_test_in, TestResult};

const GC0: u64 = 0x10000;
const GC1: u64 = 0x20000;
const NBIO: u64 = 0x30000;
const PORT: u64 = 0x31000;
const BAR2: u64 = 0x2_0000_0000;
const MC: u64 = 0x8_0000_0000;

fn run<T>(f: impl Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(f)
}
fn pool() -> Pool {
    let map = MmioRegion {
        phys: narf_memory::PhysAddr::new(MC),
        virt: 0x10_0000,
        len: 1 << 20,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    // SAFETY: the model performs every access; bookkeeping-only mapping.
    unsafe { Pool::from_owned_range(map, MC) }.unwrap()
}

#[derive(Default)]
struct FakeState {
    regs: BTreeMap<u64, u32>,
    writes: Vec<(u64, u32)>,
    memory: BTreeMap<u64, u32>,
    doorbells: Vec<(u32, u64)>,
    /// (doorbell index, ring virt, queue GPU address, processed dwords)
    rings: Vec<(u32, u64, u64, u64)>,
    port_index: u32,
    targets: BTreeMap<u32, u32>,
}
#[derive(Clone, Default)]
struct Fake(Rc<RefCell<FakeState>>);
impl Fake {
    fn reg(&self, address: u64) -> u32 {
        *self.0.borrow().regs.get(&address).unwrap_or(&0)
    }
    fn word(&self, gpu_address: u64) -> u32 {
        let state = self.0.borrow();
        for &(_, virt, base, _) in &state.rings {
            if (base..base + QUEUE_BYTES).contains(&gpu_address) {
                return *state
                    .memory
                    .get(&(virt + (gpu_address - base)))
                    .unwrap_or(&0);
            }
        }
        0
    }
}
impl FakeState {
    fn mem(&self, virt: u64) -> u32 {
        *self.memory.get(&virt).unwrap_or(&0)
    }
    fn store_gpu(&mut self, address: u64, value: u32) {
        for &(_, virt, base, _) in &self.rings.clone() {
            if (base..base + QUEUE_BYTES).contains(&address) {
                self.memory.insert(virt + (address - base), value);
                return;
            }
        }
        panic!("SDMA write outside its queue storage: {address:#x}");
    }
    /// Execute packets in `words` (WRITE/INDIRECT/FENCE/TRAP/NOP).
    fn execute(&mut self, words: &[u32]) {
        let mut i = 0;
        while i < words.len() {
            match words[i] & 0xff {
                0 => i += 1, // NOP
                2 => {
                    // WRITE_LINEAR, one dword.
                    let address = u64::from(words[i + 1]) | u64::from(words[i + 2]) << 32;
                    self.store_gpu(address, words[i + 4]);
                    i += 5;
                }
                4 => {
                    // INDIRECT: fetch the IB from queue memory.
                    let address = u64::from(words[i + 1]) | u64::from(words[i + 2]) << 32;
                    let dwords = words[i + 3] as usize;
                    let ib: Vec<u32> = (0..dwords)
                        .map(|d| {
                            let at = address + d as u64 * 4;
                            self.rings
                                .iter()
                                .find(|&&(_, _, base, _)| (base..base + QUEUE_BYTES).contains(&at))
                                .map(|&(_, virt, base, _)| self.mem(virt + (at - base)))
                                .unwrap_or(0)
                        })
                        .collect();
                    self.execute(&ib);
                    i += 6;
                }
                5 => {
                    // FENCE.
                    let address = u64::from(words[i + 1]) | u64::from(words[i + 2]) << 32;
                    self.store_gpu(address, words[i + 3]);
                    i += 4;
                }
                6 => i += 2, // TRAP
                op => panic!("unmodelled SDMA packet op {op}"),
            }
        }
    }
}
impl Io for Fake {
    fn read(&mut self, address: u64) -> u32 {
        let state = self.0.borrow();
        if address == PORT {
            state.port_index
        } else if address == PORT + 4 {
            *state.targets.get(&state.port_index).unwrap_or(&0)
        } else {
            *state.regs.get(&address).unwrap_or(&0)
        }
    }
    fn write(&mut self, address: u64, value: u32) {
        let mut state = self.0.borrow_mut();
        state.writes.push((address, value));
        if address == PORT {
            state.port_index = value;
        } else if address == PORT + 4 {
            let index = state.port_index;
            state.targets.insert(index, value);
        } else {
            state.regs.insert(address, value);
        }
    }
    fn read_memory(&mut self, map: MmioRegion, offset: u64) -> u32 {
        self.0.borrow().mem(map.virt + offset)
    }
    fn write_memory(&mut self, map: MmioRegion, offset: u64, value: u32) {
        self.0.borrow_mut().memory.insert(map.virt + offset, value);
    }
    fn doorbell(&mut self, index: u32, value: u64) {
        let mut state = self.0.borrow_mut();
        state.doorbells.push((index, value));
        let ring = state
            .rings
            .iter_mut()
            .find(|r| r.0 == index)
            .expect("doorbell for an unmodelled ring");
        let (virt, from) = (ring.1, ring.3);
        let to = value / 4;
        ring.3 = to;
        let words: Vec<u32> = (from..to)
            .map(|dw| state.mem(virt + (dw % RING_DW) * 4))
            .collect();
        state.execute(&words);
    }
    fn wait_poll_limit(&self) -> Option<u32> {
        Some(1000)
    }
}

fn engine(instances: usize) -> (Pool, Engine<Fake>, Fake) {
    let pool = pool();
    let fake = Fake::default();
    fake.0
        .borrow_mut()
        .regs
        .insert(NBIO + u64::from(REMAP_HDP_FLUSH) * 4, 0x7f000);
    // Live F32 control bits PSP firmware left behind; the executor's
    // RMW must preserve them while clearing HALT/TH1_RESET.
    for i in 0..2u64 {
        fake.0.borrow_mut().regs.insert(
            GC1 + u64::from(SDMA6_F32_CNTL_REL) + i * 0x20 * 4,
            0x0808_4001 | (1 << 13),
        );
    }
    let mut queues = Vec::new();
    for i in 0..instances {
        let q = Queue::new(&pool, [doorbell::SDMA0, doorbell::SDMA1][i]).unwrap();
        fake.0
            .borrow_mut()
            .rings
            .push((q.doorbell, q.map().virt, q.address(0), 0));
        queues.push(q);
    }
    let engine = Engine {
        io: fake.clone(),
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        layout: Layout {
            gc: [GC0, GC1],
            nbio: NBIO,
            port: PORT,
            sdma_range: 0x500efb,
            instances,
        },
        doorbell_bus: BAR2,
        queues,
        state: State::Prepared,
        proof: Proof::default(),
    };
    (pool, engine, fake)
}

fn sdma_navi31_queues_start_both_instances_through_bar2() -> TestResult {
    let (pool, mut e, fake) = engine(2);
    if run(e.start()).is_err() || run(e.test_ib()).is_err() || e.state != State::Verified {
        return TestResult::Fail("Navi31 SDMA bring-up failed");
    }
    // Aperture + self-ring at the BAR2 bus address.
    if fake.reg(NBIO + u64::from(DOORBELL_APER_EN) * 4) & 1 != 1
        || fake.reg(NBIO + u64::from(SELFRING_BASE_LOW) * 4) != BAR2 as u32
        || fake.reg(NBIO + u64::from(SELFRING_BASE_HIGH) * 4) != (BAR2 >> 32) as u32
        || fake.reg(NBIO + u64::from(SELFRING_CNTL) * 4) != 0b11
    {
        return TestResult::Fail("doorbell aperture/self-ring programming");
    }
    // One range claim: instance 0's index, size 20 * 2 instances, via
    // the port pair, selector restored to its previous value (0).
    let state = fake.0.borrow();
    if state.targets.get(&(0x500efb * 4)) != Some(&((0x200 << 2) | (40 << 16)))
        || state.port_index != 0
    {
        return TestResult::Fail("SDMA doorbell range claim");
    }
    drop(state);
    for i in 0..2usize {
        let q = &e.queues[i];
        let base = GC0 + i as u64 * 0x600 * 4;
        let index = [0x200, 0x214][i];
        // DOORBELL_OFFSET (0xab) / DOORBELL ENABLE (0x92, bit 28).
        if fake.reg(base + 0xab * 4) != index << 2
            || fake.reg(base + 0x92 * 4) != 1 << 28
            || fake.reg(base + u64::from(SDMA0_CNTL) * 4)
                != SDMA_CTXEMPTY_INT_ENABLE | SDMA_TRAP_ENABLE
            || fake.reg(GC1 + u64::from(SDMA6_F32_CNTL_REL) + i as u64 * 0x20 * 4) != 0x0808_4000
            || fake.word(q.address(SCRATCH)) != 0xdead_beef
            || fake.word(q.address(FENCE)) != 1
        {
            return TestResult::Fail("SDMA queue register/execution encoding");
        }
    }
    if fake.0.borrow().doorbells != [(0x200, 64), (0x214, 64), (0x200, 128), (0x214, 128)] {
        return TestResult::Fail("BAR2 doorbell sequence");
    }
    if e.proof
        != (Proof {
            instances: 2,
            ring: [true, true],
            ib_fence: [1, 1],
        })
    {
        return TestResult::Fail("SDMA proof");
    }
    // Replay is refused without touching the device.
    let writes = fake.0.borrow().writes.len();
    if run(e.start()) != Err(Error::Busy)
        || run(e.test_ib()) != Err(Error::Busy)
        || fake.0.borrow().writes.len() != writes
    {
        return TestResult::Fail("SDMA queues replayed");
    }
    drop(e);
    if pool.available() != (1 << 20) - 2 * QUEUE_BYTES {
        return TestResult::Fail("live SDMA rings recycled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/sdma-navi31-queues",
    sdma_navi31_queues_start_both_instances_through_bar2
);

fn sdma_navi31_queues_single_instance_range_size() -> TestResult {
    let (_pool, mut e, fake) = engine(1);
    if run(e.start()).is_err() || e.proof.instances != 1 || !e.proof.ring[0] || e.proof.ring[1] {
        return TestResult::Fail("single-instance SDMA start");
    }
    // Size is 20 * num_instances: one instance claims 20, not 40.
    if fake.0.borrow().targets.get(&(0x500efb * 4)) != Some(&((0x200 << 2) | (20 << 16))) {
        return TestResult::Fail("single-instance doorbell range size");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/sdma-navi31-queues",
    sdma_navi31_queues_single_instance_range_size
);

fn sdma_navi31_queues_unremapped_hdp_fails_closed() -> TestResult {
    let (_pool, mut e, fake) = engine(1);
    // Without the HDP remap the flush write would land elsewhere; the
    // stage must refuse before enabling any aperture or ring.
    fake.0
        .borrow_mut()
        .regs
        .insert(NBIO + u64::from(REMAP_HDP_FLUSH) * 4, 0);
    if run(e.start()) != Err(Error::Invalid) || e.state != State::Failed {
        return TestResult::Fail("unremapped HDP did not fail closed");
    }
    if fake.reg(NBIO + u64::from(DOORBELL_APER_EN) * 4) & 1 != 0
        || !fake.0.borrow().doorbells.is_empty()
    {
        return TestResult::Fail("aperture enabled despite unremapped HDP");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/sdma-navi31-queues",
    sdma_navi31_queues_unremapped_hdp_fails_closed
);
