// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::{collections::BTreeMap, vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};
const OSS: u64 = 0x10000;
const GC: u64 = 0x30000;
const NBIO: u64 = 0x60000;
const ADDRESS: u64 = 0x8_0020_0000;
struct Fake {
    regs: BTreeMap<u64, u32>,
    data: Vec<u32>,
    writes: Vec<(u64, u32)>,
    dirty: bool,
    flushed: bool,
    refuse: Option<u64>,
    overflow_on_copy: bool,
    copies: usize,
    sticky: bool,
    hardware_status: bool,
}
impl Io for Fake {
    fn read(&mut self, at: u64) -> u32 {
        let value = *self.regs.get(&at).unwrap_or(&0);
        if self.hardware_status && [OSS + WPTR[0] * 4, OSS + WPTR[1] * 4].contains(&at) {
            // Empty/overflow hints do not belong to the writable OFFSET.
            value | 0xc0000
        } else {
            value
        }
    }
    fn write(&mut self, at: u64, value: u32) {
        self.writes.push((at, value));
        if self.refuse == Some(at) {
            return;
        }
        if at == 0x7f000 {
            self.dirty = false;
            self.flushed = true;
            return;
        }
        assert!(!self.dirty, "published IH addresses before VRAM flush");
        // WPTR_OVERFLOW_CLEAR clears ring0's latched RB_OVERFLOW.
        if at == OSS + 0x80 * 4 && value & OVERFLOW_CLEAR != 0 && !self.sticky {
            *self.regs.entry(OSS + 0x84 * 4).or_default() &= !1;
        }
        match (at - OSS) / 4 {
            0x80..=0x87 | 0x8c..=0x93 | 0xc1 | 0xda | 0xd5 | 0xf1 | 0x185 | 0x186 => {}
            _ => panic!("wrong native IH6 register {at:x}"),
        }
        let value = if self.hardware_status && [OSS + CNTL[0] * 4, OSS + CNTL[1] * 4].contains(&at)
        {
            value & !CONTROL_COMMANDS
        } else {
            value
        };
        self.regs.insert(at, value);
    }
    fn memory_read(&mut self, _: MmioRegion, at: u64) -> u32 {
        assert!(self.flushed, "read IH vectors without visibility barrier");
        self.copies += 1;
        if self.overflow_on_copy {
            *self.regs.entry(OSS + 0x84 * 4).or_default() |= 1;
        }
        self.data[(at / 4) as usize]
    }
    fn memory_write(&mut self, _: MmioRegion, at: u64, value: u32) {
        self.dirty = true;
        self.data[(at / 4) as usize] = value;
    }
}
fn fixture() -> (Pool, Engine<Fake>) {
    let map = MmioRegion {
        phys: narf_memory::PhysAddr::new(0x90200000),
        virt: 0,
        len: BYTES,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    // SAFETY: model intercepts all MMIO; the pool is allocation bookkeeping only.
    let pool = unsafe { Pool::from_owned_range(map, ADDRESS) }.unwrap();
    let e = Engine {
        io: Fake {
            regs: BTreeMap::from([
                (OSS + 0x185 * 4, 5),
                (OSS + 0xc1 * 4, 0x12345678),
                (GC + 0x1678 * 4, 0x800),
                (GC + 0x1679 * 4, 0xbff),
                (NBIO + 0x12d * 4, 0x7f000),
            ]),
            data: vec![u32::MAX; BYTES as usize / 4],
            writes: Vec::new(),
            dirty: false,
            flushed: false,
            refuse: None,
            overflow_on_copy: false,
            copies: 0,
            sticky: false,
            hardware_status: false,
        },
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        layout: Layout {
            ring_count: 2,
            oss: OSS,
            nbio: NBIO,
        },
        memory: pool.reserve(BYTES).unwrap(),
        state: State::Prepared,
        rptr: [0; 2],
        consumed: [0; 2],
        host_interrupts: false,
        overflows: 0,
    };
    (pool, e)
}
fn words(sequence: u32) -> [u32; 8] {
    [
        0x8c03b50a,
        sequence,
        0x80001234,
        0x0056abcd,
        0x10203040,
        u32::MAX,
        3,
        4,
    ]
}
fn push(e: &mut Engine<Fake>, ring: usize, sequence: u32) {
    let reg = OSS + [0x84, 0x90][ring] * 4;
    let offset = e.io.regs[&reg];
    let start = (OFFSETS[ring] + u64::from(offset)) as usize / 4;
    e.io.data[start..start + 8].copy_from_slice(&words(sequence));
    e.io.regs.insert(reg, (offset + 32) & (SIZES[ring] - 1));
    e.io.flushed = false;
}

fn ih_phoenix_decodes_native_fields_and_initializes_two_owned_rings() -> TestResult {
    let v = Vector::decode(words(0x89abcdef));
    assert_eq!(
        v,
        Vector {
            client: 0x0a,
            source: 0xb5,
            ring: 3,
            vmid: 12,
            vmid_source: true,
            timestamp: 0x123489abcdef,
            timestamp_source: true,
            pasid: 0xabcd,
            node: 0x56,
            data: [0x10203040, u32::MAX, 3, 4]
        }
    );
    let (pool, mut e) = fixture();
    let report = e.initialize(0x8_0000_0000..0xc_0000_0000).unwrap();
    assert_eq!(report.ring_addresses, [ADDRESS, ADDRESS + 256 * 1024]);
    assert_eq!(report.ring_bytes, [256 * 1024, 16 * 1024]);
    assert!(!report.host_interrupts);
    assert_eq!(report.consumed, [0, 0]);
    let r = &e.io.regs;
    for (at, want) in [
        (0x80, 0x40110121),
        (0x8c, 0x40100219),
        (0x81, 0x08002000),
        (0x82, 0),
        (0x8d, 0x08002400),
        (0x8e, 0),
        (0x83, 0),
        (0x8f, 0),
        (0x84, 0),
        (0x90, 0),
        (0x85, 8),
        (0x86, 0x00244000),
        (0x87, 0),
        (0x93, 0),
        (0x185, 5),
        (0x186, 0x1000a),
        (0xc1, 0x12345668),
        (0xda, 0x40000),
        (0xd5, 0x8),
        (0xf1, 3),
    ] {
        assert_eq!(r[&(OSS + at * 4)], want, "register {at:x}");
    }
    assert!(e.io.data.iter().all(|w| *w == 0));
    assert!(e.drain().unwrap().is_empty());
    let writes = e.io.writes.len();
    assert_eq!(e.initialize(0x8_0000_0000..0xc_0000_0000), Err(Error::Busy));
    assert_eq!(e.io.writes.len(), writes);
    drop(e);
    assert_eq!(pool.available(), 0, "published IH backing freed");
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-phoenix",
    ih_phoenix_decodes_native_fields_and_initializes_two_owned_rings
);

fn ih_phoenix_drains_both_rings_fairly_with_wrap_and_complete_vectors() -> TestResult {
    let (_pool, mut e) = fixture();
    e.initialize(0x8_0000_0000..0xc_0000_0000).unwrap();
    for ring in 0..2 {
        e.rptr[ring] = SIZES[ring] - 32;
        e.io.regs.insert(OSS + [0x83, 0x8f][ring] * 4, e.rptr[ring]);
        e.io.regs.insert(OSS + [0x84, 0x90][ring] * 4, e.rptr[ring]);
        for seq in 0..20 {
            push(&mut e, ring, seq);
        }
    }
    let first = e.drain().unwrap();
    assert!(first.pending);
    assert_eq!(first.events().count(), 32);
    for (index, event) in first.events().enumerate() {
        assert_eq!(event.ih_ring, (index / 16) as u8);
        assert_eq!(event.vector, Vector::decode(words((index % 16) as u32)));
    }
    let second = e.drain().unwrap();
    assert!(!second.pending);
    assert_eq!(second.events().count(), 8);
    for (index, event) in second.events().enumerate() {
        assert_eq!(event.ih_ring, (index / 4) as u8);
        assert_eq!(event.vector, Vector::decode(words((index % 4) as u32 + 16)));
    }
    assert_eq!(e.consumed, [20, 20]);
    assert_eq!(e.rptr, [608, 608]);
    assert!(e.drain().unwrap().is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-phoenix",
    ih_phoenix_drains_both_rings_fairly_with_wrap_and_complete_vectors
);

fn ih_phoenix_overflow_invalid_pointer_and_lost_ownership_fail_closed() -> TestResult {
    for case in 0..4 {
        let (_pool, mut e) = fixture();
        e.initialize(0x8_0000_0000..0xc_0000_0000).unwrap();
        push(&mut e, 0, 1);
        let error = match case {
            0 => {
                e.io.regs.insert(OSS + 0x90 * 4, 1);
                Error::Overflow(1)
            }
            1 => {
                e.io.regs.insert(OSS + 0x84 * 4, 4);
                Error::Protocol
            }
            2 => {
                e.io.regs.insert(OSS + 0x90 * 4, 16384);
                Error::Protocol
            }
            _ => {
                e.io.regs.insert(OSS + 0x83 * 4, 32);
                Error::Protocol
            }
        };
        assert_eq!(e.drain().unwrap_err(), error);
        assert_eq!(e.state, State::Failed(error));
        assert_eq!(e.consumed, [0, 0]);
        assert_eq!(e.rptr, [0, 0]);
        assert_eq!(e.io.regs[&(OSS + 0x80 * 4)] & 0x20001, 0);
        assert_eq!(e.io.regs[&(OSS + 0x8c * 4)] & 1, 0);
        let writes = e.io.writes.len();
        assert_eq!(e.drain().unwrap_err(), Error::Busy);
        assert_eq!(e.io.writes.len(), writes);
        // The reset that brings a failed ring back starts by disabling it.
        assert_eq!(e.disable(), Ok(()));
        assert_eq!(e.state, State::Prepared);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-phoenix",
    ih_phoenix_overflow_invalid_pointer_and_lost_ownership_fail_closed
);

/// `ih_v6_0_get_wptr` recovers every overflow: one whose clear does not take
/// is recovered again by the next drain and never ends the ring.
fn ih_phoenix_overflow_that_does_not_clear_keeps_the_ring() -> TestResult {
    let (_pool, mut e) = fixture();
    e.initialize(0x8_0000_0000..0xc_0000_0000).unwrap();
    push(&mut e, 0, 1);
    e.io.sticky = true;
    e.io.regs.insert(OSS + 0x84 * 4, 33);
    for round in 1..=20 {
        assert!(e.drain().unwrap().lost);
        assert_eq!((e.state, e.overflows), (State::Ready, round));
    }
    e.io.sticky = false;
    assert!(e.drain().unwrap().lost);
    assert!(!e.drain().unwrap().lost);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-phoenix",
    ih_phoenix_overflow_that_does_not_clear_keeps_the_ring
);

fn ih_phoenix_ring0_overflow_resumes_after_wptr_like_linux_and_reports_loss() -> TestResult {
    let (_pool, mut e) = fixture();
    e.initialize(0x8_0000_0000..0xc_0000_0000).unwrap();
    // The writer wrapped past the reader: WPTR is at 96 with RB_OVERFLOW,
    // and the oldest surviving vector is the one after it.
    for seq in 0..3 {
        push(&mut e, 0, seq);
    }
    let survivor = 128 / 4;
    e.io.data[survivor..survivor + 8].copy_from_slice(&words(77));
    e.io.regs.insert(OSS + 0x84 * 4, 96 | 1);
    push(&mut e, 1, 5);
    e.io.writes.clear();
    let cntl = e.io.regs[&(OSS + 0x80 * 4)];
    let batch = e.drain().unwrap();
    assert!(batch.lost && batch.pending);
    // `clear_overflow` pulses WPTR_OVERFLOW_CLEAR 0 -> 1 -> 0: the
    // command bit is self-clearing, so the first and last writes carry
    // it clear and only the middle write sets it.
    let control = cntl & !CONTROL_COMMANDS;
    assert_eq!(e.io.writes[0], (OSS + 0x80 * 4, control));
    assert_eq!(e.io.writes[1], (OSS + 0x80 * 4, control | OVERFLOW_CLEAR));
    assert_eq!(e.io.writes[2], (OSS + 0x80 * 4, control));
    assert_eq!(e.io.regs[&(OSS + 0x84 * 4)], 96);
    let events: Vec<_> = batch.events().collect();
    assert_eq!(events.len(), 17);
    assert_eq!(events[0].vector, Vector::decode(words(77)));
    assert_eq!(events[16].ih_ring, 1);
    assert_eq!(e.rptr, [128 + 16 * 32, 32]);
    assert_eq!(e.io.regs[&(OSS + 0x83 * 4)], 128 + 16 * 32);
    assert_eq!(e.overflows, 1);
    // The backlog drains normally.
    let next = e.drain().unwrap();
    assert!(!next.lost && next.pending);
    assert_eq!(e.state, State::Ready);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-phoenix",
    ih_phoenix_ring0_overflow_resumes_after_wptr_like_linux_and_reports_loss
);

fn ih_phoenix_overflow_racing_the_copy_discards_every_such_batch() -> TestResult {
    let (_pool, mut e) = fixture();
    e.initialize(0x8_0000_0000..0xc_0000_0000).unwrap();
    push(&mut e, 0, 1);
    push(&mut e, 1, 2);
    e.io.overflow_on_copy = true;
    for round in 1..=20 {
        let batch = e.drain().unwrap();
        // Possibly torn vectors are never handed out; ring1 stays unread.
        assert!(batch.lost && batch.pending && batch.is_empty());
        assert_eq!(e.consumed, [0, 0]);
        assert_eq!(e.rptr[1], 0);
        assert_eq!(e.io.regs[&(OSS + 0x8f * 4)], 0);
        assert_eq!((e.state, e.overflows), (State::Ready, round));
    }
    // The ring serves again once the writer no longer laps the copy.
    e.io.overflow_on_copy = false;
    assert!(!e.drain().unwrap().is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-phoenix",
    ih_phoenix_overflow_racing_the_copy_discards_every_such_batch
);

fn ih_phoenix_refuses_inherited_hardware_before_any_write() -> TestResult {
    for (at, value) in [(0x80, 1), (0x80, 0x20000), (0x8c, 1)] {
        let (pool, mut e) = fixture();
        e.io.regs.insert(OSS + at * 4, value);
        assert_eq!(e.initialize(0x8_0000_0000..0xc_0000_0000), Err(Error::Busy));
        assert!(e.io.writes.is_empty());
        assert!(e.io.data.iter().all(|w| *w == u32::MAX));
        drop(e);
        assert_eq!(pool.available(), BYTES);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-phoenix",
    ih_phoenix_refuses_inherited_hardware_before_any_write
);

fn ih_phoenix_publication_and_revocation_retain_backing_without_unauthorized_io() -> TestResult {
    let (pool, mut e) = fixture();
    e.io.refuse = Some(OSS + 0x81 * 4);
    assert!(matches!(e.initialize(0x8_0000_0000..0xc_0000_0000),
        Err(Error::Readback { address, mask: u32::MAX, observed: 0, .. })
            if address == OSS + BASE[0] * 4));
    drop(e);
    assert_eq!(pool.available(), 0);
    let (pool, mut e) = fixture();
    e.initialize(0x8_0000_0000..0xc_0000_0000).unwrap();
    push(&mut e, 1, 2);
    e.authority.revoke();
    let writes = e.io.writes.len();
    assert_eq!(e.drain().unwrap_err(), Error::Revoked);
    assert_eq!(writes, e.io.writes.len());
    assert_eq!(e.io.copies, 0);
    drop(e);
    assert_eq!(pool.available(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-phoenix",
    ih_phoenix_publication_and_revocation_retain_backing_without_unauthorized_io
);

/// `force_update_wptr_for_self_int`: arming sets the timeout and the
/// enable bit and clears ring1's used-interrupt threshold; disarming
/// leaves the timeout and clears the enable. A ring1 vector staged
/// while armed drains normally.
fn ih_phoenix_self_interrupt_arms_and_disarms() -> TestResult {
    let (_pool, mut e) = fixture();
    e.initialize(0x8_0000_0000..0xc_0000_0000).unwrap();
    if set_self_interrupt(&mut e.io, e.layout, true).is_err() {
        return TestResult::Fail("self-interrupt arm failed");
    }
    if e.io.regs[&(OSS + 0xc1 * 4)] & 0x11f != 0x108 || e.io.regs[&(OSS + 0x8c * 4)] & 0xf000 != 0 {
        return TestResult::Fail("self-interrupt arm registers");
    }
    push(&mut e, 1, 9);
    let batch = e.drain().unwrap();
    if batch.events().count() != 1 || batch.events().next().unwrap().ih_ring != 1 {
        return TestResult::Fail("ring1 vector did not drain while armed");
    }
    if set_self_interrupt(&mut e.io, e.layout, false).is_err()
        || e.io.regs[&(OSS + 0xc1 * 4)] & 0x11f != 8
    {
        return TestResult::Fail("self-interrupt disarm registers");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-phoenix",
    ih_phoenix_self_interrupt_arms_and_disarms
);

fn ih_phoenix_layout_resolves_only_phoenix() -> TestResult {
    use crate::amdgpu_discovery as d;
    let gpu = || {
        let mut gpu = crate::amdgpu_navi22_boot::tests::gpu();
        gpu.chip = crate::amdgpu::__test_chip_info_for_pci_id(
            crate::amdgpu::AMD_VENDOR,
            crate::amdgpu::PHOENIX1,
        )
        .unwrap();
        let template = gpu.ip_blocks[0];
        let ip = |id, v: (u8, u8, u8), base: u32| {
            let mut block = template;
            block.hw_id = id;
            (block.major, block.minor, block.revision) = v;
            block.num_bases = 1;
            block.base_addrs[0] = base;
            block
        };
        let mut nbif = ip(d::HW_ID_NBIF, (7, 7, 1), 0);
        nbif.num_bases = 3;
        nbif.base_addrs[2] = 0x3000;
        gpu.ip_blocks = vec![
            ip(d::HW_ID_OSSSYS, (6, 0, 0), 0x14000),
            ip(d::HW_ID_GC, (11, 0, 1), 0x4000),
            nbif,
        ];
        gpu
    };
    let layout = match Layout::resolve(&gpu()) {
        Ok(layout) => layout,
        Err(_) => return TestResult::Fail("Phoenix IH layout refused"),
    };
    if layout.oss != 0x14000 * 4 {
        return TestResult::Fail("Phoenix IH banks");
    }
    // Captured HawkPoint discovery: OSSSYS 6.0.1 retains the same ring
    // layout and base index; unsupported revisions remain refused.
    for revision in [0, 1] {
        let mut gpu = gpu();
        gpu.ip_blocks[0].revision = revision;
        assert_eq!(Layout::resolve(&gpu).unwrap().oss, 0x14000 * 4);
    }
    let mut oss602 = gpu();
    oss602.ip_blocks[0].revision = 2;
    assert!(Layout::resolve(&oss602).is_err());
    let mut oss61 = gpu();
    oss61.ip_blocks[0].minor = 1;
    assert!(Layout::resolve(&oss61).is_err());
    let mut oss7 = gpu();
    oss7.ip_blocks[0].major = 7;
    let mut gc110 = gpu();
    gc110.ip_blocks[1].revision = 0;
    for (bad, why) in [
        (oss7, "IH6 layout admitted OSSSYS 7.0"),
        (gc110, "IH6 layout admitted GC 11.0.0"),
    ] {
        if Layout::resolve(&bad).is_ok() {
            return TestResult::Fail(why);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-phoenix",
    ih_phoenix_layout_resolves_only_phoenix
);

/// Strix Point resolves the same IH layout with GC 11.5.0 and the
/// 0x167c/0x167d FB aperture registers; a Strix DID reporting GC 11.0.1
/// is refused.
fn ih_phoenix_layout_resolves_strix() -> TestResult {
    use crate::amdgpu_discovery as d;
    let gpu = || {
        let mut gpu = crate::amdgpu_navi22_boot::tests::gpu();
        gpu.chip = crate::amdgpu::__test_chip_info_for_pci_id(
            crate::amdgpu::AMD_VENDOR,
            crate::amdgpu::STRIX_POINT,
        )
        .unwrap();
        let template = gpu.ip_blocks[0];
        let ip = |id, v: (u8, u8, u8), base: u32| {
            let mut block = template;
            block.hw_id = id;
            (block.major, block.minor, block.revision) = v;
            block.num_bases = 1;
            block.base_addrs[0] = base;
            block
        };
        let mut nbif = ip(d::HW_ID_NBIF, (7, 7, 1), 0);
        nbif.num_bases = 3;
        nbif.base_addrs[2] = 0x3000;
        gpu.ip_blocks = vec![
            ip(d::HW_ID_OSSSYS, (6, 0, 0), 0x14000),
            ip(d::HW_ID_GC, (11, 5, 0), 0x4000),
            nbif,
        ];
        gpu
    };
    let layout = match Layout::resolve(&gpu()) {
        Ok(layout) => layout,
        Err(_) => return TestResult::Fail("Strix IH layout refused"),
    };
    if layout.oss != 0x14000 * 4 || layout.ring_count != 1 {
        return TestResult::Fail("Strix IH banks or APU ring selection");
    }
    let mut gc110 = gpu();
    (gc110.ip_blocks[1].minor, gc110.ip_blocks[1].revision) = (0, 1);
    if Layout::resolve(&gc110).is_ok() {
        return TestResult::Fail("IH6 layout admitted GC 11.0.1 on Strix");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/ih-phoenix", ih_phoenix_layout_resolves_strix);

fn phoenix_apu_uses_only_ring_zero() -> TestResult {
    let (_pool, mut e) = fixture();
    e.layout.ring_count = 1;
    if e.initialize(0x8_0000_0000..0xc_0000_0000).is_err()
        || e.report().ring_bytes[1] != 0
        || e.io.regs[&(OSS + CNTL[1] * 4)] & CNTL_RB_ENABLE != 0
        || e.io.writes.iter().any(|(at, _)| {
            *at == OSS + RING1_CLIENT_CFG_INDEX * 4 || *at == OSS + RING1_CLIENT_CFG_DATA * 4
        })
    {
        return TestResult::Fail("APU routed interrupts to an unused second ring");
    }
    // A stale ring1 WPTR must never be read, validated or consumed on the APU.
    e.io.regs.insert(OSS + WPTR[1] * 4, u32::MAX);
    push(&mut e, 0, 7);
    let batch = e.drain().unwrap();
    if batch.events().count() != 1 || batch.pending || batch.lost || e.consumed != [1, 0] {
        return TestResult::Fail("APU drain depended on disabled ring1");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/ih-phoenix", phoenix_apu_uses_only_ring_zero);

fn ih_phoenix_accepts_live_wptr_status_and_self_clearing_commands() -> TestResult {
    let (_pool, mut e) = fixture();
    e.layout.ring_count = 1;
    e.io.hardware_status = true;
    if e.initialize(0x8_0000_0000..0xc_0000_0000).is_err() {
        return TestResult::Fail(
            "IH treated hardware status or command pulse as stored configuration",
        );
    }
    if e.io.read(OSS + WPTR[0] * 4) != 0xc0000 || !e.drain().unwrap().is_empty() {
        return TestResult::Fail("empty ring status interpreted as a pointer");
    }
    push(&mut e, 0, 7);
    if e.drain().unwrap().events().count() != 1 {
        return TestResult::Fail("status flags prevented native IV consumption");
    }
    // Real pointer/configuration failures remain actionable, with the address.
    let (_pool, mut e) = fixture();
    e.io.hardware_status = true;
    e.io.refuse = Some(OSS + WPTR[0] * 4);
    e.io.regs.insert(OSS + WPTR[0] * 4, 32);
    if !matches!(e.initialize(0x8_0000_0000..0xc_0000_0000),
        Err(Error::Readback { address, mask: POINTER_OFFSET, observed: 0xc0020, .. })
            if address == OSS + WPTR[0] * 4)
    {
        return TestResult::Fail("nonzero pointer accepted or readback detail lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-phoenix",
    ih_phoenix_accepts_live_wptr_status_and_self_clearing_commands
);

/// An s0ix cycle (`ih_v6_0_irq_disable`, `ih_v6_0_irq_init`): the ring stops
/// with both pointers at 0, and starts again in the same memory from offset 0.
fn ih_phoenix_s0ix_cycle_restarts_the_ring_from_zero() -> TestResult {
    let framebuffer = 0x8_0000_0000..0xc_0000_0000;
    let (_pool, mut e) = fixture();
    e.layout.ring_count = 1;
    e.initialize(framebuffer.clone()).unwrap();
    let before = e.io.regs.clone();
    for seq in 0..3 {
        push(&mut e, 0, seq);
    }
    assert_eq!(e.drain().unwrap().events().count(), 3);
    assert_eq!(e.rptr[0], 96);
    // A ring that runs has nothing to resume.
    let writes = e.io.writes.len();
    assert_eq!(e.resume(framebuffer.clone()), Ok(()));
    assert_eq!(e.io.writes.len(), writes);

    e.suspend().unwrap();
    let at = |index: u64| OSS + index * 4;
    assert_eq!(
        e.io.regs[&at(CNTL[0])] & (CNTL_RB_ENABLE | CNTL_ENABLE_INTR),
        0
    );
    assert_eq!((e.io.regs[&at(RPTR[0])], e.io.regs[&at(WPTR[0])]), (0, 0));
    assert_eq!((e.rptr[0], e.state), (0, State::Prepared));
    assert_eq!(e.drain().unwrap_err(), Error::Busy);
    let off = e.io.writes[writes..]
        .iter()
        .position(|&(a, v)| a == at(CNTL[0]) && v & CNTL_RB_ENABLE == 0);
    let zeroed = e.io.writes[writes..]
        .iter()
        .position(|&(a, _)| a == at(RPTR[0]));
    assert!(
        off.is_some() && off < zeroed,
        "pointers moved on a live ring"
    );

    e.resume(framebuffer).unwrap();
    assert_eq!(e.state, State::Ready);
    assert_eq!(e.io.regs, before);
    push(&mut e, 0, 9);
    let batch = e.drain().unwrap();
    assert_eq!(
        batch.events().next().map(|event| event.vector),
        Some(Vector::decode(words(9)))
    );
    assert_eq!(e.consumed[0], 4);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/ih-phoenix",
    ih_phoenix_s0ix_cycle_restarts_the_ring_from_zero
);
