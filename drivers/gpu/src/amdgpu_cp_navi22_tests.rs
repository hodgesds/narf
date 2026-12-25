// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Register/memory model of GC 10.3 CP, MEC/KIQ and SDMA 5.2 shared by the
//! Navi22 queue owner tests, plus the GFX ring owner tests. The model decodes
//! the public PM4/SDMA packet ABIs independently of the encoders and only
//! executes work an engine could actually see: flushed memory, an enabled
//! doorbell aperture and range, an unhalted engine and a matching doorbell.
use super::*;
use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    future::Future,
    sync::atomic::AtomicU32,
    task::{Context, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};

pub(crate) const GC0: u64 = 0x1260 * 4;
pub(crate) const GC2: u64 = 0x18000 * 4;
pub(crate) const GC1: u64 = 0xa000 * 4;
pub(crate) const NBIO: u64 = 0xd20 * 4;
pub(crate) const HDP: u64 = 0xf20 * 4;
pub(crate) const OSS: u64 = 0x10a0 * 4;
pub(crate) const MC: u64 = 0x8_0040_0000;
const PHYS: u64 = 0x9000_0000;
pub(crate) const BAR2: u64 = 0xf000_0000;

pub(crate) fn layout() -> Layout {
    Layout {
        profile: &crate::amdgpu_rdna2::NAVI22,
        sdma_high: None,
        gc: [GC0, GC1],
        nbio: NBIO,
        hdp: core::num::NonZeroU64::new(HDP),
        oss: OSS,
    }
}
pub(crate) fn pool(len: u64) -> Pool {
    let map = MmioRegion {
        phys: narf_memory::PhysAddr::new(PHYS),
        virt: 0,
        len,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    // SAFETY: the model performs every access; bookkeeping-only mapping.
    unsafe { Pool::from_owned_range(map, MC) }.unwrap()
}
pub(crate) fn doorbells() -> Doorbells {
    Doorbells::from_region(MmioRegion {
        phys: narf_memory::PhysAddr::new(BAR2),
        virt: 0,
        len: DOORBELL_BYTES,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    })
}
pub(crate) fn run<T>(f: impl Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(f)
}
pub(crate) fn r(reg: Reg) -> u64 {
    layout().reg(reg)
}
pub(crate) fn sdma(i: u32, reg: Reg) -> u64 {
    if i < 2 {
        layout().sdma(i, reg)
    } else {
        GC2 + u64::from(reg.1 + (i - 2) * 0x400) * 4
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Mapped {
    pub me: u32,
    pub pipe: u32,
    pub queue: u32,
    pub doorbell: u32,
    pub mqd: u64,
    pub wptr: u64,
    pub rptr: u64,
}
pub(crate) struct Model {
    pub regs: BTreeMap<u64, u32>,
    pub writes: Vec<(u64, u32)>,
    /// Every register read, in order (BAR5 byte offsets).
    pub reads: Vec<u64>,
    pub mem: BTreeMap<u64, u32>,
    pub doorbells: Vec<(u32, u64)>,
    dirty: bool,
    stale: bool,
    /// HDP 5.2.1 (Raphael): no read cache, so CPU reads need no invalidate.
    pub no_read_cache: bool,
    /// Hardware already remaps the VGT/SPI UMD aliases.
    pub cam_remapped: bool,
    pub cam: Vec<u32>,
    /// Engines that ignore doorbells: 0 gfx, 1 KIQ, 2 compute, 3-6 SDMA,
    /// 7 gfx ring 1 (ME0 pipe 1).
    pub stalled: [bool; 8],
    pub drop_ib_writes: bool,
    pub drop_fences: bool,
    /// An active HQD that never acknowledges DEQUEUE_REQUEST.
    pub stuck_hqd: bool,
    pub context: BTreeMap<u32, u32>,
    pub clear_states: u32,
    pub resources: Vec<u64>,
    pub mapped: Vec<Mapped>,
    /// UNMAP_QUEUES (RESET_QUEUES) packets the KIQ executed.
    pub unmapped: u32,
    /// CP_VMID_RESET values the KIQ wrote.
    pub vmid_resets: Vec<u32>,
    pub traps: u32,
    pub sdma_count: u32,
    rptr: [u64; 8],
    pub progress: Arc<AtomicU32>,
    pub revoke: Option<(u64, u32, Cap<BusDeviceCap, Write>)>,
    /// User VMIDs: 4 KiB VA page -> MC page (the GMC10 walk is modelled in
    /// the vm owner's tests; here only its result).
    pub vms: BTreeMap<u8, BTreeMap<u64, u64>>,
    /// (invalidation engine, VMID) per completed ring-side TLB flush.
    pub flushes: Vec<(u32, u8)>,
    /// (ring engine, VMID) per executed client IB.
    pub user_ibs: Vec<(usize, u8)>,
    pub cache_syncs: Vec<usize>,
    pub gds_limits: Vec<u32>,
}
/// GCVM PTB / invalidation registers used by ring-side VM flushes.
const PTB_LO: u64 = GC0 + 0x1667 * 4;
const INV_REQ: u64 = GC0 + 0x161f * 4;
const INV_ACK: u64 = GC0 + 0x1631 * 4;
fn mc(map: MmioRegion, offset: u64) -> u64 {
    map.phys.raw() - PHYS + MC + offset
}
impl Model {
    pub(crate) fn new() -> Self {
        let mut regs = BTreeMap::new();
        regs.insert(r(RLC_RLCS_BOOTLOAD_STATUS), 1 << 31);
        regs.insert(r(CP_ME_CNTL), 0x1500_0000);
        regs.insert(r(CP_MEC_CNTL), 0x5000_0000);
        regs.insert(NBIO + 0x12d * 4, 0x7f000);
        for i in 0..2 {
            regs.insert(sdma(i, SDMA0_F32_CNTL), 1);
            regs.insert(sdma(i, SDMA0_UTCL1_PAGE), 0x000f_f000);
        }
        Self {
            regs,
            writes: Vec::new(),
            reads: Vec::new(),
            mem: BTreeMap::new(),
            doorbells: Vec::new(),
            dirty: false,
            stale: false,
            no_read_cache: false,
            cam_remapped: false,
            cam: Vec::new(),
            stalled: [false; 8],
            drop_ib_writes: false,
            drop_fences: false,
            stuck_hqd: false,
            context: BTreeMap::new(),
            clear_states: 0,
            resources: Vec::new(),
            mapped: Vec::new(),
            unmapped: 0,
            vmid_resets: Vec::new(),
            traps: 0,
            sdma_count: 2,
            rptr: [0; 8],
            progress: Arc::new(AtomicU32::new(0)),
            revoke: None,
            vms: BTreeMap::new(),
            cache_syncs: Vec::new(),
            gds_limits: Vec::new(),
            flushes: Vec::new(),
            user_ibs: Vec::new(),
        }
    }
    /// Translate an engine access made under `vmid`. A user VMID must have
    /// been flushed on a ring with the page-table base the test installed
    /// in `vms` (`PTB` key u64::MAX), and the page must be mapped.
    fn gpu(&self, vmid: u8, va: u64) -> u64 {
        if vmid == 0 {
            return va;
        }
        let vm = self.vms.get(&vmid).expect("IB under an unknown VMID");
        let ptb = u64::from(self.reg(PTB_LO + u64::from(vmid) * 8))
            | (u64::from(self.reg(PTB_LO + u64::from(vmid) * 8 + 4)) << 32);
        assert_eq!(Some(&ptb), vm.get(&u64::MAX), "stale page-table base");
        assert!(
            self.flushes.iter().any(|&(_, v)| v == vmid),
            "user VMID used before a ring TLB flush"
        );
        let page = vm.get(&(va & !0xfff)).expect("GPU page fault in the model");
        page + (va & 0xfff)
    }
    /// Register write performed by an engine; an invalidation request
    /// acknowledges its per-VMID bits on the same engine.
    fn engine_wreg(&mut self, dword: u32, value: u32) {
        let address = u64::from(dword) * 4;
        self.regs.insert(address, value);
        if address == NBIO + 0x106 * 4 {
            // NBIO2.3's request/done handshake, independent of VM ACKs.
            assert!(matches!(value, 1 | 4 | 0x400 | 0x800));
            self.regs.insert(NBIO + 0x107 * 4, value);
        }
        if address == HDP + 0xd1 * 4 {
            assert_eq!(value, 1);
            self.stale = false;
        }
        if (INV_REQ..INV_REQ + 18 * 4).contains(&address) {
            let eng = ((address - INV_REQ) / 4) as u32;
            assert_eq!(value & 0xf8_0000, 0xf8_0000, "legacy L1/L2 invalidation");
            self.regs
                .insert(INV_ACK + u64::from(eng) * 4, value & 0xffff);
            for vmid in 0..16u8 {
                if value & (1 << vmid) != 0 {
                    self.flushes.push((eng, vmid));
                }
            }
        }
    }
    pub(crate) fn reg(&self, address: u64) -> u32 {
        *self.regs.get(&address).unwrap_or(&0)
    }
    /// HQD registers are banked by GRBM me/pipe/queue, SH_MEM by VMID.
    fn key(&self, address: u64) -> u64 {
        let select = u64::from(self.reg(r(GRBM_GFX_CNTL)));
        if (r(CP_MQD_BASE_ADDR)..=r(CP_HQD_PQ_WPTR_HI)).contains(&address) {
            address | ((select & 0x70f) << 40)
        } else if address == r(SH_MEM_CONFIG) || address == r(SH_MEM_BASES) {
            address | ((select & 0xf0) << 40)
        } else {
            address
        }
    }
    pub(crate) fn hqd(&self, me: u32, pipe: u32, queue: u32, reg: Reg) -> u32 {
        let select = u64::from(pipe | (me << 2) | (queue << 8));
        *self.regs.get(&(r(reg) | (select << 40))).unwrap_or(&0)
    }
    pub(crate) fn sh_mem(&self, vmid: u32, reg: Reg) -> u32 {
        *self
            .regs
            .get(&(r(reg) | (u64::from(vmid << 4) << 40)))
            .unwrap_or(&0)
    }
    pub(crate) fn word(&self, address: u64) -> u32 {
        *self.mem.get(&address).unwrap_or(&0)
    }
    fn put(&mut self, address: u64, value: u32) {
        assert_eq!(address % 4, 0);
        self.mem.insert(address, value);
        self.stale = true;
    }
    fn cam_target(&self, address: u64) -> u64 {
        let dword = (address / 4) as u32;
        if self.cam_remapped && address == r(VGT_ESGS_RING_SIZE_UMD) {
            return r(VGT_ESGS_RING_SIZE);
        }
        for entry in &self.cam {
            if entry & 0xffff == dword {
                return u64::from(entry >> 16) * 4;
            }
        }
        address
    }
    fn ring(&self, base: u64, size_dw: u64, from: u64, to: u64) -> Vec<u32> {
        (from..to)
            .map(|i| self.word(base + (i % size_dw) * 4))
            .collect()
    }
    /// PM4 type-3 decoder. `engine`: 0 gfx, 1 KIQ, 2 compute.
    fn pm4(&mut self, words: &[u32], engine: usize, ib: bool, vmid: u8) {
        let mut i = 0;
        while i < words.len() {
            let h = words[i];
            assert_eq!(h >> 30, 3, "non type-3 PM4 header");
            let op = (h >> 8) & 0xff;
            let n = (h >> 16) & 0x3fff;
            if op == 0x10 && n == 0x3fff {
                i += 1;
                continue;
            }
            let body = &words[i + 1..i + 2 + n as usize];
            match op {
                0x10 => {}
                0x58 => {
                    assert!(!ib);
                    assert_eq!(n, 6);
                    assert_eq!(body, [0, u32::MAX, 0xffffff, 0, 0, 10, 0xc3b1]);
                    self.cache_syncs.push(engine);
                }
                0x68 => {
                    assert!(!ib);
                    assert_eq!(engine, 2);
                    assert_eq!(n, 1);
                    assert_eq!(body[0], 0x20e8);
                    self.gds_limits.push(body[1]);
                }
                0x79 => {
                    assert_eq!(n, 1);
                    let reg = 0xc000 + body[0];
                    self.regs.insert(u64::from(reg) * 4, body[1]);
                }
                0x37 if engine == 1 && body[0] == 1 << 16 => {
                    // gfx_v10_0_ring_emit_wreg on the KIQ. CP_VMID_RESET
                    // dequeues the named gfx queues (their MQDs read
                    // inactive) and reads back 0 once done.
                    self.engine_wreg(body[1], body[3]);
                    if u64::from(body[1]) * 4 == r(CP_VMID_RESET) {
                        self.vmid_resets.push(body[3]);
                        let pipe0 = (body[3] >> 16) & 0xff;
                        let pipe1 = (body[3] >> 24) & 0xff;
                        for q in self.mapped.clone() {
                            let named = if q.pipe == 0 { pipe0 } else { pipe1 };
                            if q.me == 0 && named & (1 << q.queue) != 0 {
                                self.put(q.mqd + 130 * 4, 0);
                                self.mapped.retain(|m| m.doorbell != q.doorbell);
                                self.rptr[if q.pipe == 0 { 0 } else { 7 }] = 0;
                            }
                        }
                        self.regs.insert(r(CP_VMID_RESET), 0);
                    }
                }
                0x37 if body[0] & 0xf00 == 0 => {
                    // WRITE_DATA to a register: ENGINE_SEL(1) on gfx only.
                    let want = if engine == 0 {
                        (1 << 30) | (1 << 20)
                    } else {
                        1 << 20
                    };
                    assert_eq!(body[0], want, "register WRITE_DATA engine/confirm");
                    assert!(!ib, "register write from a client IB");
                    self.engine_wreg(body[1], body[3]);
                }
                0x37 => {
                    assert_eq!(body[0], (5 << 8) | (1 << 20));
                    if !(ib && self.drop_ib_writes) {
                        let address = u64::from(body[1]) | (u64::from(body[2]) << 32);
                        let address = self.gpu(vmid, address);
                        self.put(address, body[3]);
                    }
                }
                0x3c => {
                    let (space, op) = ((body[0] >> 4) & 3, (body[0] >> 6) & 3);
                    assert_eq!(body[0] & 0xf, 3, "WAIT_REG_MEM equal");
                    assert_eq!(
                        (body[0] >> 8) & 1,
                        u32::from(engine == 0),
                        "PFP on gfx only"
                    );
                    match (space, op) {
                        (1, 0) => {
                            let address = u64::from(body[1]) | (u64::from(body[2]) << 32);
                            assert_eq!(
                                self.word(address) & body[4],
                                body[3],
                                "pipeline sync would hang"
                            );
                        }
                        (0, 0) => {
                            assert_eq!(
                                self.reg(u64::from(body[1]) * 4) & body[4],
                                body[3],
                                "register wait would hang"
                            );
                        }
                        (0, 1) => {
                            self.engine_wreg(body[1], body[3]);
                            assert_eq!(
                                self.reg(u64::from(body[2]) * 4) & body[4],
                                body[4],
                                "no register write-wait acknowledgement"
                            );
                        }
                        _ => panic!("unexpected WAIT_REG_MEM form"),
                    }
                }
                0x42 => assert_eq!(engine, 0, "PFP_SYNC_ME on a compute queue"),
                0x90 => assert_eq!(engine, 0, "FRAME_CONTROL on a compute queue"),
                0x8b => {
                    // gfx_v10_0_ring_emit_sb: one zero body dword, kernel ring.
                    assert_eq!(engine, 0, "SWITCH_BUFFER on a compute queue");
                    assert!(!ib, "SWITCH_BUFFER inside a client IB");
                    assert_eq!((n, body[0]), (0, 0), "SWITCH_BUFFER form");
                }
                0x49 => {
                    assert_eq!(n, 6);
                    assert_eq!(body[0], 0x0660_3514);
                    assert_eq!(body[1], (1 << 29) | (2 << 24));
                    if !self.drop_fences {
                        let address = u64::from(body[2]) | (u64::from(body[3]) << 32);
                        self.put(address, body[4]);
                    }
                }
                0x3f => {
                    assert!(!ib, "chained IB");
                    let compute = body[2] & (1 << 23) != 0;
                    assert_eq!(compute, engine == 2, "IB VALID bit per ring type");
                    let ib_vmid = ((body[2] >> 24) & 0xf) as u8;
                    let address = u64::from(body[0]) | (u64::from(body[1]) << 32);
                    let dwords = body[2] & 0xfffff;
                    let ib_words: Vec<u32> = (0..u64::from(dwords))
                        .map(|k| self.word(self.gpu(ib_vmid, address + k * 4)))
                        .collect();
                    if ib_vmid != 0 {
                        self.user_ibs.push((engine, ib_vmid));
                    }
                    self.pm4(&ib_words, engine, true, ib_vmid);
                }
                0x4a | 0x28 | 0x12 | 0x11 | 0x69 => {
                    assert_eq!(engine, 0, "graphics state on a compute queue");
                    if op == 0x69 {
                        for (k, &v) in body[1..].iter().enumerate() {
                            self.context.insert(0xa000 + body[0] + k as u32, v);
                        }
                    }
                    if op == 0x12 {
                        self.clear_states += 1;
                    }
                }
                0xa0 => {
                    assert_eq!(engine, 1, "SET_RESOURCES outside KIQ");
                    self.resources
                        .push(u64::from(body[1]) | (u64::from(body[2]) << 32));
                }
                0xa2 => {
                    assert_eq!(engine, 1, "MAP_QUEUES outside KIQ");
                    assert_eq!(body[0] & 0x0000_00f0, 0, "QUEUE_SEL/VMID");
                    assert_eq!(body[0] >> 29, 1, "NUM_QUEUES");
                    // ENGINE_SEL: 0 compute, 4 gfx (gfx10_kiq_map_queues).
                    let engine_sel = (body[0] >> 26) & 7;
                    assert!(engine_sel == 0 || engine_sel == 4, "ENGINE_SEL");
                    if engine_sel == 4 {
                        assert_ne!(body[0] & (1 << 18), 0, "gfx ME0 is ME field 1");
                    }
                    let mqd = u64::from(body[2]) | (u64::from(body[3]) << 32);
                    if engine_sel == 0 {
                        let select = ((body[0] >> 16) & 3)
                            | (u32::from(body[0] & (1 << 18) != 0) + 1) << 2
                            | ((body[0] >> 13) & 7) << 8;
                        self.regs
                            .insert(r(CP_HQD_ACTIVE) | u64::from(select) << 40, 1);
                    }
                    // v10 compute and gfx MQDs both keep the rptr report
                    // address at dwords 139/140.
                    let rptr = u64::from(self.word(mqd + 139 * 4))
                        | (u64::from(self.word(mqd + 140 * 4)) << 32);
                    self.mapped.push(Mapped {
                        me: if engine_sel == 4 {
                            0
                        } else if body[0] & (1 << 18) != 0 {
                            2
                        } else {
                            1
                        },
                        pipe: (body[0] >> 16) & 3,
                        queue: (body[0] >> 13) & 7,
                        doorbell: body[1] >> 2,
                        mqd,
                        wptr: u64::from(body[4]) | (u64::from(body[5]) << 32),
                        rptr,
                    });
                }
                0xa3 => {
                    // gfx10_kiq_unmap_queues: by doorbell, one queue, no
                    // preemption fence. RESET_QUEUES dequeues the HQD and
                    // its read pointer restarts.
                    assert_eq!(engine, 1, "UNMAP_QUEUES outside KIQ");
                    assert_eq!((n, body[0] & 0xf), (4, 1), "UNMAP_QUEUES RESET_QUEUES form");
                    assert_eq!(body[0] & 0xf0, 0, "QUEUE_SEL by doorbell");
                    assert_eq!(body[0] >> 29, 1, "NUM_QUEUES");
                    let doorbell = body[1] >> 2;
                    let at = self
                        .mapped
                        .iter()
                        .position(|q| q.doorbell == doorbell)
                        .expect("UNMAP_QUEUES of an unmapped queue");
                    let q = self.mapped.remove(at);
                    let select = q.pipe | q.me << 2 | q.queue << 8;
                    self.regs
                        .insert(r(CP_HQD_ACTIVE) | u64::from(select) << 40, 0);
                    self.rptr[if q.me == 0 {
                        if q.pipe == 0 {
                            0
                        } else {
                            7
                        }
                    } else {
                        2
                    }] = 0;
                    self.unmapped += 1;
                }
                _ => panic!("unexpected PM4 opcode {op:#x}"),
            }
            i += 2 + n as usize;
        }
    }
    fn sdma_packets(&mut self, words: &[u32], ib: bool, vmid: u8, instance: usize) {
        let mut i = 0;
        while i < words.len() {
            let h = words[i];
            i += match h & 0xff {
                0 => 1 + ((h >> 16) & 0x3fff) as usize,
                1 => {
                    assert_eq!(h, 1, "SDMA5 COPY_LINEAR header");
                    let count = u64::from(words[i + 1]) + 1;
                    assert_eq!(count % 4, 0);
                    assert_eq!(words[i + 2], 0);
                    let from = u64::from(words[i + 3]) | (u64::from(words[i + 4]) << 32);
                    let to = u64::from(words[i + 5]) | (u64::from(words[i + 6]) << 32);
                    for offset in (0..count).step_by(4) {
                        let value = self.word(self.gpu(vmid, from + offset));
                        self.put(self.gpu(vmid, to + offset), value);
                    }
                    7
                }
                11 => {
                    assert_eq!(h, 11, "SDMA5 CONST_FILL header");
                    let at = u64::from(words[i + 1]) | (u64::from(words[i + 2]) << 32);
                    let bytes = u64::from(words[i + 4]) + 1;
                    assert_eq!(bytes % 4, 0);
                    for offset in (0..bytes).step_by(4) {
                        self.put(self.gpu(vmid, at + offset), words[i + 3]);
                    }
                    5
                }
                2 => {
                    assert_eq!(h, 2);
                    let count = words[i + 3] as usize + 1;
                    if !(ib && self.drop_ib_writes) {
                        let address = u64::from(words[i + 1]) | (u64::from(words[i + 2]) << 32);
                        for k in 0..count {
                            let at = self.gpu(vmid, address + k as u64 * 4);
                            self.put(at, words[i + 4 + k]);
                        }
                    }
                    4 + count
                }
                5 => {
                    assert_eq!(h, 0x30005);
                    if !self.drop_fences {
                        let address = u64::from(words[i + 1]) | (u64::from(words[i + 2]) << 32);
                        self.put(address, words[i + 3]);
                    }
                    4
                }
                6 => {
                    self.traps += 1;
                    2
                }
                4 => {
                    assert!(!ib);
                    assert_eq!(i % 8, 2, "SDMA IB packet must end on an 8-dword boundary");
                    let ib_vmid = ((h >> 16) & 0xf) as u8;
                    let address = u64::from(words[i + 1]) | (u64::from(words[i + 2]) << 32);
                    assert_eq!(address % 32, 0);
                    let ib_words: Vec<u32> = (0..u64::from(words[i + 3]))
                        .map(|k| self.word(self.gpu(ib_vmid, address + k * 4)))
                        .collect();
                    if ib_vmid != 0 {
                        self.user_ibs.push((3 + instance, ib_vmid));
                    }
                    self.sdma_packets(&ib_words, true, ib_vmid, instance);
                    6
                }
                14 => {
                    assert_eq!(h, 14 | (0xf << 28), "SRBM_WRITE byte enables");
                    assert!(!ib, "register write from a client IB");
                    self.engine_wreg(words[i + 1], words[i + 2]);
                    3
                }
                8 if (h >> 8) & 0xff == 4 => {
                    // VM_INVALIDATION on GFX engine (h >> 16) & 0x1f.
                    assert_eq!(h >> 24, 0x1f, "MMHUB engine unused");
                    let eng = (h >> 16) & 0x1f;
                    self.engine_wreg((INV_REQ / 4) as u32 + eng, words[i + 1]);
                    let ack = self.reg(INV_ACK + u64::from(eng) * 4);
                    assert_eq!(
                        ack & words[i + 3] & 0xffff,
                        words[i + 3] & 0xffff,
                        "no invalidate ack"
                    );
                    4
                }
                8 => {
                    assert_eq!((h >> 28) & 7, 3, "POLL_REGMEM equal");
                    if h & (1 << 26) != 0 {
                        assert!(instance < 2);
                        assert_eq!(h, 0x3400_0008);
                        assert_eq!(u64::from(words[i + 1]), NBIO + 0x107 * 4);
                        assert_eq!(u64::from(words[i + 2]), NBIO + 0x106 * 4);
                        assert_eq!(words[i + 3], 0x400 << instance);
                        assert_eq!(words[i + 4], words[i + 3]);
                        assert_eq!(words[i + 5], 0x0fff_000a);
                        self.engine_wreg(words[i + 2] / 4, words[i + 3]);
                        assert_eq!(self.reg(u64::from(words[i + 1])), words[i + 3]);
                    } else {
                        assert!(h & (1 << 31) != 0, "register POLL_REGMEM unexpected");
                        let address = u64::from(words[i + 1]) | (u64::from(words[i + 2]) << 32);
                        assert_eq!(
                            self.word(address) & words[i + 4],
                            words[i + 3],
                            "pipeline sync would hang"
                        );
                    }
                    6
                }
                17 => {
                    assert!(!ib);
                    assert_eq!(&words[i..i + 5], [17, 0, 0xc3a1_0000, 0, 0]);
                    self.cache_syncs.push(3 + instance);
                    5
                }
                op => panic!("unexpected SDMA opcode {op}"),
            };
        }
    }
    fn apertures(&self, index: u32) -> bool {
        self.reg(NBIO + 0xc0 * 4) & 1 != 0 && u64::from(index) * 4 + 8 <= DOORBELL_BYTES
    }
    fn ring_doorbell(&mut self, index: u32, value: u64) {
        assert!(!self.dirty, "doorbell before HDP flush");
        let shadow = |m: &Self, address: u64| {
            u64::from(m.word(address)) | (u64::from(m.word(address + 4)) << 32)
        };
        if !self.apertures(index) {
            return;
        }
        // Gfx rings mapped by the KIQ (ENGINE_SEL 4): the HQD state is the
        // MQD; the doorbell range registers are global.
        if let Some(q) = self
            .mapped
            .iter()
            .copied()
            .find(|q| q.me == 0 && q.doorbell == index)
        {
            let field = |m: &Self, i: u64| m.word(q.mqd + i * 4);
            let control = field(self, 143);
            if control & (1 << 30) == 0
                || (control & 0x0fff_fffc) >> 2 != index
                || !(self.reg(r(CP_RB_DOORBELL_RANGE_LOWER))
                    ..=self.reg(r(CP_RB_DOORBELL_RANGE_UPPER)))
                    .contains(&(index << 2))
                || field(self, 130) != 1
                || self.reg(r(CP_ME_CNTL)) & 0x1500_0000 != 0
            {
                return;
            }
            let wptr_address = u64::from(field(self, 141)) | (u64::from(field(self, 142)) << 32);
            assert_eq!(wptr_address, q.wptr, "MAP_QUEUES wptr vs MQD poll address");
            assert_eq!(shadow(self, wptr_address), value, "gfx wptr shadow");
            let slot = if q.pipe == 0 { 0 } else { 7 };
            if self.stalled[slot] {
                return;
            }
            let base = (u64::from(field(self, 136)) | (u64::from(field(self, 137)) << 32)) << 8;
            let size = 2u64 << (field(self, 145) & 0x3f);
            let words = self.ring(base, size, self.rptr[slot], value);
            self.pm4(&words, 0, false, 0);
            self.rptr[slot] = value;
            self.put(q.rptr, value as u32);
            return;
        }
        // MEC queues: KIQ through its HQD registers, KCQs through MAP_QUEUES.
        let mec = self.reg(r(CP_MEC_CNTL)) == 0
            && self.reg(r(CP_PQ_STATUS)) & 2 != 0
            && (self.reg(r(CP_MEC_DOORBELL_RANGE_LOWER))
                ..=self.reg(r(CP_MEC_DOORBELL_RANGE_UPPER)))
                .contains(&(index << 2));
        let kiq = |reg| self.hqd(2, 1, 0, reg);
        let kiq_control = kiq(CP_HQD_PQ_DOORBELL_CONTROL);
        if mec
            && kiq(CP_HQD_ACTIVE) == 1
            && kiq_control & (1 << 30) != 0
            && (kiq_control & 0x0fff_fffc) >> 2 == index
        {
            let base =
                (u64::from(kiq(CP_HQD_PQ_BASE)) | (u64::from(kiq(CP_HQD_PQ_BASE_HI)) << 32)) << 8;
            let size = 2u64 << (kiq(CP_HQD_PQ_CONTROL) & 0x3f);
            let rptr_address = u64::from(kiq(CP_HQD_PQ_RPTR_REPORT_ADDR))
                | (u64::from(kiq(CP_HQD_PQ_RPTR_REPORT_ADDR_HI)) << 32);
            let wptr_address = u64::from(kiq(CP_HQD_PQ_WPTR_POLL_ADDR))
                | (u64::from(kiq(CP_HQD_PQ_WPTR_POLL_ADDR_HI)) << 32);
            assert_eq!(shadow(self, wptr_address), value, "KIQ wptr shadow");
            if self.stalled[1] {
                return;
            }
            let words = self.ring(base, size, self.rptr[1], value);
            self.pm4(&words, 1, false, 0);
            self.rptr[1] = value;
            self.put(rptr_address, value as u32);
            return;
        }
        if let Some(q) = self
            .mapped
            .iter()
            .copied()
            .find(|q| q.me != 0 && q.doorbell == index)
        {
            if !mec {
                return;
            }
            let field = |m: &Self, i: u64| m.word(q.mqd + i * 4);
            assert_eq!(field(self, 143) & (1 << 30), 1 << 30, "MQD doorbell enable");
            assert_eq!((field(self, 143) & 0x0fff_fffc) >> 2, index);
            assert_eq!(shadow(self, q.wptr), value, "compute wptr shadow");
            if self.stalled[2] {
                return;
            }
            let base = (u64::from(field(self, 136)) | (u64::from(field(self, 137)) << 32)) << 8;
            let size = 2u64 << (field(self, 145) & 0x3f);
            let words = self.ring(base, size, self.rptr[2], value);
            self.pm4(&words, 2, false, 0);
            self.rptr[2] = value;
            self.put(q.rptr, value as u32);
            return;
        }
        for i in 0..self.sdma_count {
            let x = |m: &Self, reg| m.reg(sdma(i, reg));
            let range = self.reg(NBIO + u64::from([0x1d0u32, 0x1d1, 0x1d6, 0x1d7][i as usize]) * 4);
            let offset = (range & 0xffc) >> 2;
            if x(self, SDMA0_GFX_DOORBELL) & (1 << 28) == 0
                || (x(self, SDMA0_GFX_DOORBELL_OFFSET) & 0x0fff_fffc) >> 2 != index
                || !(offset..offset + ((range >> 16) & 0x1f)).contains(&index)
                || x(self, SDMA0_GFX_RB_CNTL) & 1 == 0
                || x(self, SDMA0_F32_CNTL) & 1 != 0
            {
                continue;
            }
            assert_eq!(value % 4, 0, "SDMA pointers are bytes");
            let wptr_address = u64::from(x(self, SDMA0_GFX_RB_WPTR_POLL_ADDR_LO))
                | (u64::from(x(self, SDMA0_GFX_RB_WPTR_POLL_ADDR_HI)) << 32);
            assert_eq!(shadow(self, wptr_address), value, "SDMA wptr shadow");
            if self.stalled[3 + i as usize] {
                return;
            }
            let cntl = x(self, SDMA0_GFX_RB_CNTL);
            let base = (u64::from(x(self, SDMA0_GFX_RB_BASE))
                | (u64::from(x(self, SDMA0_GFX_RB_BASE_HI)) << 32))
                << 8;
            let size = 1u64 << ((cntl >> 1) & 0x1f);
            let from = self.rptr[3 + i as usize];
            let words = self.ring(base, size, from / 4, value / 4);
            self.sdma_packets(&words, false, 0, i as usize);
            self.rptr[3 + i as usize] = value;
            for (reg, v) in [
                (SDMA0_GFX_RB_RPTR, value as u32),
                (SDMA0_GFX_RB_RPTR_HI, (value >> 32) as u32),
            ] {
                self.regs.insert(sdma(i, reg), v);
            }
            if cntl & (1 << 12) != 0 {
                let address = u64::from(x(self, SDMA0_GFX_RB_RPTR_ADDR_LO))
                    | (u64::from(x(self, SDMA0_GFX_RB_RPTR_ADDR_HI)) << 32);
                self.put(address, value as u32);
                self.put(address + 4, (value >> 32) as u32);
            }
            return;
        }
    }
}
impl Io for Model {
    fn wait_poll_limit(&self) -> Option<u32> {
        // The model executes submitted packets synchronously at the
        // doorbell/commit write, so a fence or register wait samples its
        // completion on the first poll after submission. A wait still
        // incomplete after sixteen samples is a designed non-completion
        // (a stalled engine, dropped fences) whose outcome is the
        // timeout — reached by count instead of burning the wall-clock
        // deadline under the spin executor (#879).
        Some(16)
    }
    fn read(&mut self, address: u64) -> u32 {
        self.reads.push(address);
        let address = self.key(self.cam_target(address));
        *self.regs.get(&address).unwrap_or(&0)
    }
    fn write(&mut self, address: u64, value: u32) {
        self.writes.push((address, value));
        if address == 0x7f000 {
            self.dirty = false;
        }
        if address == HDP + 0xd1 * 4 {
            self.stale = false;
        }
        if address == r(GRBM_CAM_DATA) {
            assert_eq!(self.reg(r(GRBM_CAM_DATA_UPPER)), 0);
            self.cam.push(value);
        }
        if address == r(GRBM_SOFT_RESET) {
            self.progress.fetch_add(1, Ordering::SeqCst);
        }
        let key = self.key(self.cam_target(address));
        self.regs.insert(key, value);
        // The RLC acknowledges a safe-mode request by clearing CMD.
        if address == r(RLC_SAFE_MODE) {
            self.regs.insert(key, value & !1);
        }
        if address == r(CP_HQD_DEQUEUE_REQUEST) && value == 1 && !self.stuck_hqd {
            let active = self.key(r(CP_HQD_ACTIVE));
            self.regs.insert(active, 0);
        }
        if let Some((reg, want, cap)) = self.revoke {
            if reg == address && value == want {
                cap.revoke();
            }
        }
    }
    fn read_memory(&mut self, map: MmioRegion, offset: u64) -> u32 {
        assert!(
            self.no_read_cache || !self.stale,
            "CPU read without HDP invalidate"
        );
        self.word(mc(map, offset))
    }
    fn write_memory(&mut self, map: MmioRegion, offset: u64, value: u32) {
        assert!(offset + 4 <= map.len, "write outside reservation");
        self.dirty = true;
        self.mem.insert(mc(map, offset), value);
    }
    fn doorbell(&mut self, index: u32, value: u64) {
        self.doorbells.push((index, value));
        self.progress.fetch_add(1 << 16, Ordering::SeqCst);
        self.ring_doorbell(index, value);
    }
}
pub(crate) fn hw(model: Model) -> Hw<Model> {
    Hw {
        io: model,
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        layout: layout(),
    }
}
/// Model state after the cold-boot doorbell stage.
pub(crate) fn enabled() -> Model {
    let mut model = Model::new();
    enable_doorbells(&mut model, layout(), BAR2).unwrap();
    model.writes.clear();
    model
}
/// Poll until `progress` reaches `goal`, then drop the future.
pub(crate) fn cancel_at<F: Future>(future: F, progress: &AtomicU32, goal: u32) -> bool {
    let mut future = core::pin::pin!(future);
    let deadline = narf_time::Deadline::after_ms(500);
    loop {
        if future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
        {
            return false;
        }
        if progress.load(Ordering::SeqCst) >= goal {
            return true;
        }
        if deadline.expired() {
            return false;
        }
        run(delay(100));
    }
}

fn gfx(model: Model) -> (Pool, GfxEngine<Model>) {
    let pool = pool(1 << 20);
    let queue = Queue::new(&pool, Kind::Cp, doorbell::GFX_RING0, fence::Engine::Gfx).unwrap();
    let pipe1 = Queue::new(&pool, Kind::Cp, doorbell::GFX_RING1, fence::Engine::Gfx).unwrap();
    (
        pool,
        GfxEngine {
            hw: hw(model),
            queue,
            pipe1,
            state: GfxState::Prepared,
            proof: GfxProof::default(),
            golden: false,
            mqd_backup: None,
        },
    )
}

impl GfxEngine<Model> {
    /// The boot's GfxRing stage against the model: `prepare_queues`, the
    /// KIQ's MAP_QUEUES packets (ENGINE_SEL 4) decoded by the model's KIQ,
    /// then `start_mapped`.
    pub(crate) async fn start(&mut self) -> Result<(), Error> {
        let maps = self.prepare_queues()?;
        let words: Vec<u32> = maps
            .iter()
            .flat_map(|m| pm4::map_queues_engine(0, m.pipe, 0, m.doorbell, m.mqd, m.wptr, 4))
            .collect();
        self.hw.io.pm4(&words, 1, false, 0);
        self.start_mapped().await
    }
    /// gfx_v10_0_reset_kgq against the model: the gfx owner's halves around
    /// the KIQ's CP_VMID_RESET sequence and MAP_QUEUES, decoded by the
    /// model's KIQ as the coordinator's KIQ owner would send them.
    pub(crate) async fn reset_kgq(&mut self, vmid: u8) -> Result<(), Error> {
        let map = self.begin_reset()?;
        let reset = pm4::gfx_vmid_reset(self.hw.layout.dword(CP_VMID_RESET), vmid, &map);
        self.hw.io.pm4(&reset, 1, false, 0);
        self.restore_queue()?;
        let words = pm4::map_queues_engine(0, map.pipe, 0, map.doorbell, map.mqd, map.wptr, 4);
        self.hw.io.pm4(&words, 1, false, 0);
        self.end_reset().await
    }
}

/// Boot-test GPU descriptor with the live Navi22 discovery bases.
pub(crate) fn navi22_gpu() -> AmdGpu {
    use crate::amdgpu_discovery as d;
    let mut gpu = crate::amdgpu_navi22_boot::tests::gpu();
    for b in gpu.ip_blocks.iter_mut() {
        let bases: &[u32] = match b.hw_id {
            d::HW_ID_GC => &[0x1260, 0xa000, 0x1c000],
            d::HW_ID_NBIF => &[0, 0x14, 0xd20],
            d::HW_ID_HDP => &[0xf20],
            d::HW_ID_OSSSYS => &[0x10a0],
            _ => &[],
        };
        b.base_addrs[..bases.len()].copy_from_slice(bases);
    }
    gpu
}
fn cp_navi22_layout_uses_discovery_banks_and_rejects_aliases() -> TestResult {
    let gpu = navi22_gpu();
    if Layout::resolve(&gpu) != Ok(layout()) {
        return TestResult::Fail("live discovery bases not resolved");
    }
    if layout().dword(SCRATCH_REG0) - 0xc000 != 0x40
        || layout().sdma(1, SDMA0_GFX_RB_CNTL) != GC0 + 0x680 * 4
        || layout().dword(CAM_REMAP[0].0) != 0xc24e
        || layout().dword(CAM_REMAP[0].1) != 0x2223
    {
        return TestResult::Fail("SOC15 absolute offsets");
    }
    for case in 0..5 {
        let mut bad = navi22_gpu();
        match case {
            0 => bad.ip_blocks[0].revision = 0,
            1 => bad.ip_blocks[3].minor = 0,
            2 => bad.ip_blocks[0].base_addrs[1] = 0x1000, // UCONFIG aliasing
            3 => bad.regs.len = 0x40000,
            _ => bad.ip_blocks[0].num_bases = 1,
        }
        if Layout::resolve(&bad).is_ok() {
            return TestResult::Fail("unsupported CP layout accepted");
        }
    }
    let mut model = Model::new();
    enable_doorbells(&mut model, layout(), 0x1_2345_6000).unwrap();
    if model.reg(NBIO + 0xc0 * 4) != 1
        || model.reg(NBIO + 0xf4 * 4) != 0x2345_6000
        || model.reg(NBIO + 0xf3 * 4) != 1
        || model.reg(NBIO + 0xf5 * 4) != 3
    {
        return TestResult::Fail("NBIF doorbell apertures");
    }
    // nv_common_hw_fini: both apertures off, the base left as it was.
    model.regs.insert(NBIO + 0xc0 * 4, 0x3);
    disable_doorbells(&mut model, layout()).unwrap();
    if model.reg(NBIO + 0xc0 * 4) != 0x2
        || model.reg(NBIO + 0xf5 * 4) != 0
        || model.reg(NBIO + 0xf4 * 4) != 0x2345_6000
    {
        return TestResult::Fail("NBIF doorbell apertures not disabled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-navi22",
    cp_navi22_layout_uses_discovery_banks_and_rejects_aliases
);

/// The TDR sampler holds no GFXOFF reference (Linux's fence timeout takes
/// none): a progress sample may touch only HDP, outside GC, and memory.
fn cp_navi22_progress_sample_touches_no_gc_register() -> TestResult {
    let (_pool, mut e) = gfx(enabled());
    let (reads, writes) = (e.hw.io.reads.len(), e.hw.io.writes.len());
    if progress(&mut e.hw, &e.queue).is_err() {
        return TestResult::Fail("progress sample failed");
    }
    let invalidate = HDP + 0xd1 * 4;
    if e.hw.io.reads[reads..].iter().any(|&a| a != invalidate)
        || e.hw.io.writes[writes..]
            .iter()
            .any(|&(a, v)| (a, v) != (invalidate, 1))
        || e.hw.io.writes.len() == writes
    {
        return TestResult::Fail("progress sample touched a register other than HDP invalidate");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-navi22",
    cp_navi22_progress_sample_touches_no_gc_register
);

fn cp_navi22_gfx_configure_programs_golden_cam_and_constants() -> TestResult {
    for remapped in [false, true] {
        let mut model = enabled();
        model.cam_remapped = remapped;
        model.regs.insert(r(GOLDEN[4].0), 0xffff_fff0); // CPF_GCR_CNTL RMW
        model.regs.insert(r(RLC_SRM_CNTL), 0x10);
        model.regs.insert(r(CP_INT_CNTL_RING0), u32::MAX >> 1);
        let (_pool, mut e) = gfx(model);
        if run(e.configure()).is_err() || e.state != GfxState::Configured {
            return TestResult::Fail("gfx configure failed");
        }
        let m = &e.hw.io;
        let csib = e.queue.address(MQD);
        let csb = crate::amdgpu_clearstate_gfx10::csb(0xa000, 0).unwrap();
        if m.reg(r(GOLDEN[4].0)) != (0xffff_fff0 & !0x7ffff) | 0xc000
            || m.reg(r(GOLDEN[5].0)) != 0x280
            || m.reg(r(GOLDEN[41].0)) != 0x20
            || m.reg(r(GRBM_CNTL)) & 0xff != 0xff
            || m.reg(r(GRBM_GFX_INDEX)) != 0xe000_0000
            || m.reg(r(GRBM_GFX_CNTL)) != 0
            || m.sh_mem(0, SH_MEM_CONFIG) != 0xc00c
            || m.sh_mem(0, SH_MEM_BASES) != 0
            || m.sh_mem(3, SH_MEM_BASES) != 0x2000_1000
            || m.sh_mem(9, SH_MEM_BASES) != 0x6000_6000
            || m.reg(r(SPI_GDBG_TRAP_CONFIG)) != 0xff00_8000
            || m.reg(r(RLC_CSIB_ADDR_LO)) != csib as u32
            || m.reg(r(RLC_CSIB_ADDR_HI)) != (csib >> 32) as u32
            || m.reg(r(RLC_CSIB_LENGTH)) != 949
            || m.reg(r(RLC_SPM_MC_CNTL)) != 0xf
            || m.reg(r(RLC_SRM_CNTL)) != 0x13
            || m.reg(r(CP_INT_CNTL_RING0)) != (u32::MAX >> 1) & !0x3c_0000
            || (0..949).any(|i| m.word(csib + i * 4) != csb[i as usize])
            || e.proof.cam_remapped != remapped
            || e.proof.csb_dwords != 949
        {
            return TestResult::Fail("gfx golden/constants/RLC CSB programming");
        }
        let expected_cam = if remapped {
            Vec::new()
        } else {
            CAM_REMAP
                .iter()
                .map(|&(u, t)| layout().dword(u) | (layout().dword(t) << 16))
                .collect()
        };
        if m.cam != expected_cam
            || m.writes
                .iter()
                .any(|&(a, _)| a == r(CP_ME_CNTL) || a == r(CP_RB0_CNTL))
            || !m.doorbells.is_empty()
        {
            return TestResult::Fail("GRBM CAM remap or premature CP start");
        }
        // GDS/GWS/OA cleared for VMIDs 1..15, never VMID0.
        let gds = |a: u64| m.writes.iter().any(|&(w, v)| w == a && v == 0);
        if !gds(r(GDS_OA_VMID0) + 15 * 4) || gds(r(GDS_OA_VMID0)) || !gds(r(GDS_VMID0_SIZE) + 2 * 4)
        {
            return TestResult::Fail("GDS VMID partitioning");
        }
        let count = e.hw.io.writes.len();
        if run(e.configure()) != Err(Error::Busy) || e.hw.io.writes.len() != count {
            return TestResult::Fail("gfx configure replayed");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-navi22",
    cp_navi22_gfx_configure_programs_golden_cam_and_constants
);

/// Linux's default gfx queue path (`amdgpu_async_gfx_ring` = 1) for GC 10.3's
/// two gfx rings: a v10 gfx MQD per ring (`gfx_v10_0_gfx_mqd_init`), the
/// doorbell range set from ring 0 only, KIQ MAP_QUEUES with ENGINE_SEL 4,
/// then CLEAR_STATE on ring 1 and a ring test of each ring. The direct
/// CP_RB0/RB1 and CP_RB_DOORBELL_CONTROL registers are never programmed.
fn cp_navi22_gfx_mqds_map_through_kiq_and_start_both_rings() -> TestResult {
    use crate::amdgpu_cp_navi22::gfx_mqd_dw as dw;
    let (_pool, mut e) = gfx(enabled());
    if run(e.configure()).is_err() || run(e.start()).is_err() {
        return TestResult::Fail("gfx start failed");
    }
    let m = &e.hw.io;
    let gfx: Vec<_> = m.mapped.iter().filter(|q| q.me == 0).copied().collect();
    if gfx.len() != 2 {
        return TestResult::Fail("KIQ did not map both gfx queues");
    }
    for (pipe, q, priority) in [(0u32, &e.queue, 0u32), (1, &e.pipe1, 1)] {
        let mapped = gfx[pipe as usize];
        let mqd = q.address(GFX_MQD);
        let f = |i: usize| m.word(mqd + i as u64 * 4);
        let (base, rptr, wptr) = (q.address(0) >> 8, q.address(RPTR), q.address(WPTR));
        if mapped.pipe != pipe
            || mapped.queue != 0
            || mapped.doorbell != q.doorbell
            || mapped.mqd != mqd
            || mapped.wptr != wptr
            || f(dw::MQD_BASE_ADDR) != mqd as u32
            || f(dw::MQD_BASE_ADDR_HI) != (mqd >> 32) as u32
            || f(dw::MQD_CONTROL) & 0x0300_010f != 0x100
            || f(dw::HQD_ACTIVE) != 1
            || f(dw::HQD_VMID) != 0
            || f(dw::HQD_QUEUE_PRIORITY) & 0xf != priority
            || f(dw::HQD_QUANTUM) & 1 != 1
            || f(dw::HQD_BASE) != base as u32
            || f(dw::HQD_BASE_HI) != (base >> 32) as u32
            || f(dw::HQD_RPTR_ADDR) != rptr as u32
            || f(dw::RB_WPTR_POLL_ADDR_LO) != wptr as u32
            || f(dw::HQD_CNTL) & 0x3f3f != RB_BUFSZ | ((RB_BUFSZ - 2) << 8)
            || f(dw::RB_DOORBELL_CONTROL) & 0x4fff_fffc != (1 << 30) | (q.doorbell << 2)
        {
            return TestResult::Fail("gfx MQD differs from gfx_v10_0_gfx_mqd_init");
        }
    }
    // The global range covers both rings: lower from ring 0.
    if m.reg(r(CP_RB_DOORBELL_RANGE_LOWER)) != (doorbell::GFX_RING0 << 2) & 0xffc
        || m.reg(r(CP_RB_DOORBELL_RANGE_UPPER)) != 0xffc
        || !((doorbell::GFX_RING0 << 2)..=0xffc).contains(&(doorbell::GFX_RING1 << 2))
    {
        return TestResult::Fail("gfx doorbell range");
    }
    let direct = [
        CP_RB_DOORBELL_CONTROL,
        CP_RB0_CNTL,
        CP_RB0_BASE,
        CP_RB_ACTIVE,
    ];
    if m.writes
        .iter()
        .any(|&(a, _)| direct.iter().any(|&reg| r(reg) == a))
    {
        return TestResult::Fail("async gfx path programmed the direct CP_RB registers");
    }
    if m.clear_states != 2 || m.rptr[0] == 0 || m.rptr[7] == 0 || !e.proof.ring {
        return TestResult::Fail("both gfx rings must run CLEAR_STATE and their ring tests");
    }
    if m.reg(r(GRBM_GFX_CNTL)) & 0xfff != 0 {
        return TestResult::Fail("GRBM selection not restored");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-navi22",
    cp_navi22_gfx_mqds_map_through_kiq_and_start_both_rings
);

fn cp_navi22_gfx_ring_clear_state_ring_and_ib_tests() -> TestResult {
    let (pool, mut e) = gfx(enabled());
    let available = pool.available();
    // gfx_v10_0_hw_init order: golden settings (before SDMA), then cp_resume.
    if e.golden().is_err() || e.golden() != Err(Error::Busy) {
        return TestResult::Fail("golden settings not applied exactly once");
    }
    if run(e.configure()).is_err() || run(e.start()).is_err() || run(e.test_ib()).is_err() {
        return TestResult::Fail("gfx bring-up failed");
    }
    let m = &e.hw.io;
    let golden_writes = m
        .writes
        .iter()
        .filter(|&&(a, _)| a == r(GOLDEN[5].0))
        .count();
    if golden_writes != 1 {
        return TestResult::Fail("configure re-applied golden settings after SDMA");
    }
    // gfx_v10_3_set_power_brake_sequence, after the ring is up.
    let brake = [
        (GRBM_GFX_INDEX, 0xe000_0000),
        (GC_CAC_IND_INDEX, 0x1),
        (GC_CAC_IND_DATA, 0x00f9_c801),
        (GC_THROTTLE_CTRL, 0xa024),
        (DIDT_IND_INDEX, 0x1a),
        (DIDT_IND_DATA, 0x4),
    ]
    .map(|(reg, value)| (r(reg), value));
    let ring = m
        .writes
        .iter()
        .position(|&(a, _)| a == r(CP_ME_CNTL))
        .unwrap();
    if !m.writes[ring..].windows(6).any(|w| w == brake) {
        return TestResult::Fail("GC 10.3 power-brake sequence missing or misordered");
    }
    // Async gfx path: ring state lives in the MQDs (checked in
    // cp_navi22_gfx_mqds_map_through_kiq_and_start_both_rings).
    for (reg, value) in [
        (CP_RB_DOORBELL_RANGE_LOWER, 0x458),
        (CP_RB_DOORBELL_RANGE_UPPER, 0xffc),
        (CP_MAX_CONTEXT, 7),
        (CP_DEVICE_ID, 1),
        (CP_ME_CNTL, 0),
        (SCRATCH_REG0, 0xdead_beef),
    ] {
        if m.reg(r(reg)) != value {
            return TestResult::Fail("gfx ring register encoding");
        }
    }
    let order = |a: Reg| m.writes.iter().position(|&(w, _)| w == r(a)).unwrap();
    // The doorbell range is set (kgq_init_queue) before the CP is unhalted.
    if order(CP_RB_DOORBELL_RANGE_LOWER) > order(CP_ME_CNTL)
        || m.clear_states != 2
        || m.context.get(&0xa00d) != Some(&0x4000_4000)
        || m.context.get(&0xa0d7) != Some(&0)
        || m.context.len() != 922
        // Ring 0 CSB, ring 1 CLEAR_STATE, ring tests 0 then 1, ring 0 IB test.
        || m.doorbells
            != [
                (0x116, 1024),
                (0x118, 256),
                (0x116, 1280),
                (0x118, 512),
                (0x116, 1536),
            ]
        || m.word(e.queue.address(SCRATCH)) != 0xdead_beef
        || m.word(e.queue.address(FENCE)) != 1
        || m.word(e.queue.address(RPTR)) != 1536
        || e.state != GfxState::Verified
        || e.proof
            != (GfxProof {
                cam_remapped: false,
                csb_dwords: 949,
                ring: true,
                ib_fence: 1,
            })
    {
        return TestResult::Fail("gfx clear-state/ring/IB execution");
    }
    let count = m.writes.len();
    if run(e.start()) != Err(Error::Busy)
        || run(e.test_ib()) != Err(Error::Busy)
        || e.hw.io.writes.len() != count
    {
        return TestResult::Fail("gfx ring replayed");
    }
    drop(e);
    if pool.available() != available {
        return TestResult::Fail("live gfx ring memory recycled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-navi22",
    cp_navi22_gfx_ring_clear_state_ring_and_ib_tests
);

fn cp_navi22_gfx_failures_are_bounded_and_terminal() -> TestResult {
    for case in 0..7 {
        let mut model = enabled();
        let expected = match case {
            0 => {
                model.regs.insert(r(GRBM_CNTL), u32::MAX);
                Error::DeviceGone
            }
            1 => {
                model.regs.insert(r(RLC_RLCS_BOOTLOAD_STATUS), 0);
                Error::Timeout
            }
            2 => {
                model.stalled[0] = true;
                Error::Timeout
            }
            3 => {
                model.drop_ib_writes = true;
                Error::DataMismatch
            }
            4 => {
                model.drop_fences = true;
                Error::Timeout
            }
            5 => {
                // Doorbell aperture closed: the CP never sees the ring.
                model.regs.insert(NBIO + 0xc0 * 4, 0);
                Error::Timeout
            }
            _ => Error::Revoked,
        };
        let (pool, mut e) = gfx(model);
        if case == 6 {
            // Revoked mid-start: on the async path's doorbell-range write.
            e.hw.io.revoke = Some((r(CP_RB_DOORBELL_RANGE_LOWER), 0x458, e.hw.authority));
        }
        let result = match run(e.configure()) {
            Err(error) => Err(error),
            Ok(()) => match run(e.start()) {
                Err(error) => Err(error),
                Ok(()) => run(e.test_ib()),
            },
        };
        if result != Err(expected) || e.state != GfxState::Failed {
            return TestResult::Fail("gfx failure not reported or not terminal");
        }
        if case == 0 && !e.hw.io.writes.is_empty() {
            return TestResult::Fail("removed device written");
        }
        let count = e.hw.io.writes.len();
        if run(e.start()) != Err(Error::Busy) || e.hw.io.writes.len() != count {
            return TestResult::Fail("failed gfx owner replayed");
        }
        let published = case != 0;
        drop(e);
        if (pool.available() == 1 << 20) == published {
            return TestResult::Fail("gfx failure recycled or leaked storage");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-navi22",
    cp_navi22_gfx_failures_are_bounded_and_terminal
);

fn cp_navi22_gfx_cancellation_retains_ring_and_blocks_replay() -> TestResult {
    let mut model = enabled();
    model.stalled[0] = true;
    let progress = model.progress.clone();
    let (pool, mut e) = gfx(model);
    if run(e.configure()).is_err() {
        return TestResult::Fail("gfx configure failed");
    }
    // Clear-state doorbells (ring 0 CSB, ring 1 CLEAR_STATE) have been rung;
    // cancel during the stalled ring-0 test.
    if !cancel_at(e.start(), &progress, 2 << 16) {
        return TestResult::Fail("gfx start did not reach its ring test");
    }
    let count = e.hw.io.writes.len();
    if e.state != GfxState::Starting
        || run(e.start()) != Err(Error::Busy)
        || run(e.test_ib()) != Err(Error::Busy)
        || e.hw.io.writes.len() != count
    {
        return TestResult::Fail("cancelled gfx start replayed");
    }
    drop(e);
    // Both published gfx rings (pipe 0 and pipe 1) stay reserved.
    if pool.available() != (1 << 20) - 2 * QUEUE_BYTES {
        return TestResult::Fail("cancelled gfx ring recycled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-navi22",
    cp_navi22_gfx_cancellation_retains_ring_and_blocks_replay
);

fn cp_navi22_queue_padding_matches_linux_nop_rules() -> TestResult {
    let pool = pool(1 << 20);
    let mut model = Model::new();
    let mut cp = Queue::new(&pool, Kind::Cp, 0, fence::Engine::Gfx).unwrap();
    let mut dma = Queue::new(&pool, Kind::Sdma, 0, fence::Engine::Sdma0).unwrap();
    cp.emit(&mut model, &[1; 255]).unwrap();
    cp.pad(&mut model);
    cp.emit(&mut model, &[1; 3]).unwrap();
    cp.pad(&mut model);
    dma.emit(&mut model, &[1; 5]).unwrap();
    dma.pad(&mut model);
    let oversized = cp.emit(&mut model, &[0; RING_DW as usize]).is_ok();
    let w = |q: &Queue, i: u64| model.word(q.address(i * 4));
    if cp.wptr != 512
        || w(&cp, 255) != pm4::NOP
        || w(&cp, 259) != packet3(PACKET3_NOP, 251)
        || (260..512).any(|i| w(&cp, i) != pm4::NOP)
        || dma.wptr != 16
        || (5..16).any(|i| w(&dma, i) != 0)
        || dma.hw_wptr() != 64
        || oversized
    {
        return TestResult::Fail("ring padding/pointer units");
    }
    // Ring wrap: writes continue at offset 0 with a monotonic pointer.
    cp.wptr = RING_DW - 1;
    cp.emit(&mut model, &[7, 8]).unwrap();
    let w = |q: &Queue, i: u64| model.word(q.address(i * 4));
    if w(&cp, RING_DW - 1) != 7 || w(&cp, 0) != 8 || cp.wptr != RING_DW + 1 {
        return TestResult::Fail("ring wrap");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-navi22",
    cp_navi22_queue_padding_matches_linux_nop_rules
);

fn cp_navi22_owner_constructors_reserve_without_io() -> TestResult {
    let gpu = navi22_gpu();
    let pool = pool(1 << 20);
    let authority =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // SAFETY: bookkeeping-only constructors; the descriptor's BAR5 and the
    // doorbell page are never dereferenced by these tests.
    let owners = unsafe {
        (
            Gfx::new(&gpu, authority, &pool, doorbells()),
            crate::amdgpu_kiq_navi22::Compute::new(&gpu, authority, &pool, doorbells()),
            crate::amdgpu_sdma_navi22_queues::Sdma::new(&gpu, authority, &pool, doorbells()),
        )
    };
    let (Ok(gfx), Ok(compute), Ok(sdma)) = owners else {
        return TestResult::Fail("queue owner construction failed");
    };
    if gfx.state() != GfxState::Prepared
        || compute.state() != crate::amdgpu_kiq_navi22::State::Prepared
        || sdma.state() != crate::amdgpu_sdma_navi22_queues::State::Prepared
        // gfx rings 0 and 1, KIQ + compute, SDMA0/1.
        || pool.available() != (1 << 20) - 6 * QUEUE_BYTES
        || doorbells().bus_address() != BAR2
    {
        return TestResult::Fail("queue owners performed I/O or misreserved");
    }
    drop((gfx, compute, sdma));
    let unbased = crate::amdgpu_navi22_boot::tests::gpu();
    // SAFETY: unsupported layout must be rejected before any reservation.
    let rejected = unsafe { Gfx::new(&unbased, authority, &pool, doorbells()) }.is_err();
    if pool.available() != 1 << 20 || !rejected {
        return TestResult::Fail("unpublished queue storage leaked or bad layout accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-navi22",
    cp_navi22_owner_constructors_reserve_without_io
);

fn cp_navi22_fence_interrupts_arm_eop_and_both_sdma_traps() -> TestResult {
    let mut model = enabled();
    for (reg, value) in [
        (r(CP_INT_CNTL_RING0), 0x0000_0001),
        (r(CP_ME1_PIPE0_INT_CNTL), 0),
        (sdma(0, SDMA0_CNTL), 0x22),
        (sdma(1, SDMA0_CNTL), 0x22),
    ] {
        model.regs.insert(reg, value);
    }
    if enable_fence_irqs(&mut model, layout()).is_err() {
        return TestResult::Fail("fence interrupt enable failed");
    }
    let expected = [
        (r(CP_INT_CNTL_RING0), 0x05c0_0001),
        (r(CP_ME1_PIPE0_INT_CNTL), 0x0580_0000),
        (sdma(0, SDMA0_CNTL), 0x23),
        (sdma(1, SDMA0_CNTL), 0x23),
    ];
    if model.writes != expected {
        return TestResult::Fail("wrong EOP/trap enable writes or clobbered neighbouring bits");
    }
    let mut model = enabled();
    model.regs.insert(r(CP_INT_CNTL_RING0), u32::MAX);
    if enable_fence_irqs(&mut model, layout()).is_ok() || !model.writes.is_empty() {
        return TestResult::Fail("absent device received interrupt enables");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    cp_navi22_fence_interrupts_arm_eop_and_both_sdma_traps
);

pub(crate) fn rdna2_gpu(profile: &crate::amdgpu_rdna2::Profile, did: u16) -> AmdGpu {
    let mut gpu = navi22_gpu();
    gpu.chip = crate::amdgpu::__test_chip_info_for_pci_id(0x1002, did).unwrap();
    for block in &mut gpu.ip_blocks {
        if block.hw_id == ip::HW_ID_GC {
            (block.major, block.minor, block.revision) = profile.gc_version;
        } else if block.hw_id == ip::HW_ID_SDMA0 {
            (block.major, block.minor, block.revision) = profile.sdma_version;
        }
    }
    gpu
}

fn rdna2_cp_layout_and_constructors_require_exact_asic_before_allocation() -> TestResult {
    for profile in crate::amdgpu_rdna2::PROFILES {
        for &did in profile.pci_ids {
            let gpu = rdna2_gpu(profile, did);
            let resolved = Layout::resolve_rdna2(&gpu).unwrap();
            if resolved
                != (Layout {
                    profile,
                    ..layout()
                })
            {
                return TestResult::Fail("RDNA2 CP resolved wrong profile or register banks");
            }
            if did != crate::amdgpu::NAVI22 && Layout::resolve(&gpu).is_ok() {
                return TestResult::Fail("shared CP widened native Navi22 startup");
            }
            let pool = pool(1 << 20);
            let authority = Cap::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)");
            authority.revoke();
            // SAFETY: inert mappings; constructors perform no I/O and revoked
            // authority prevents the attempted golden programming from touching MMIO.
            let mut owner = unsafe { Gfx::new_rdna2(&gpu, authority, &pool, doorbells()) }.unwrap();
            // SAFETY: revoked authority guarantees no device access.
            if unsafe { owner.golden() } != Err(Error::Revoked) || owner.state() != GfxState::Failed
            {
                return TestResult::Fail("RDNA2 GFX golden setup bypassed live authority");
            }
            drop(owner);
            if pool.available() != 1 << 20 {
                return TestResult::Fail("unpublished RDNA2 GFX storage leaked");
            }
        }
        for id in [
            ip::HW_ID_GC,
            ip::HW_ID_SDMA0,
            ip::HW_ID_NBIF,
            ip::HW_ID_HDP,
            ip::HW_ID_OSSSYS,
        ] {
            for change in 0..4 {
                let mut bad = rdna2_gpu(profile, profile.pci_ids[0]);
                let index = bad.ip_blocks.iter().position(|b| b.hw_id == id).unwrap();
                match change {
                    0 => bad.ip_blocks[index].major = 0xff,
                    1 => bad.ip_blocks.push(bad.ip_blocks[index]),
                    2 => bad.ip_blocks[index].num_bases = 0,
                    _ => {
                        bad.ip_blocks.remove(index);
                    }
                }
                if Layout::resolve_rdna2(&bad).is_ok() {
                    return TestResult::Fail("RDNA2 CP accepted foreign/missing/duplicate banks");
                }
            }
        }
        for revision in 0..4 {
            let mut gpu = rdna2_gpu(profile, profile.pci_ids[0]);
            gpu.ip_blocks
                .iter_mut()
                .find(|b| b.hw_id == ip::HW_ID_OSSSYS)
                .unwrap()
                .revision = revision;
            if Layout::resolve_rdna2(&gpu).is_err() {
                return TestResult::Fail("compatible OSSSYS5.0 revision refused");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_cp_layout_and_constructors_require_exact_asic_before_allocation
);

fn rdna2_gfx_golden_sequences_preserve_masks_and_run_ring_ib_proofs() -> TestResult {
    for profile in crate::amdgpu_rdna2::PROFILES {
        let gpu = rdna2_gpu(profile, profile.pci_ids[0]);
        let resolved = Layout::resolve_rdna2(&gpu).unwrap();
        let mut model = enabled();
        let mut values = BTreeMap::new();
        let mut expected = Vec::new();
        for row in crate::amdgpu_rdna2::golden::for_gc(profile.gc_version).unwrap() {
            let address = resolved.reg(Reg(row.base_index, row.offset));
            let initial = *model.regs.entry(address).or_insert(0xa5a5_5a5a);
            let old = *values.entry(address).or_insert(initial);
            // soc15_program_register_sequence masks the OR operand as well.
            let new = (old & !row.and_mask) | (row.or_mask & row.and_mask);
            values.insert(address, new);
            expected.push((address, new));
        }
        let (_pool, mut engine) = gfx(model);
        engine.hw.layout = resolved;
        engine.golden().unwrap();
        if engine.hw.io.writes != expected || engine.golden() != Err(Error::Busy) {
            return TestResult::Fail("RDNA2 golden order/masks differ or sequence replayed");
        }
        run(engine.configure()).unwrap();
        run(engine.start()).unwrap();
        run(engine.test_ib()).unwrap();
        if engine.state != GfxState::Verified || engine.hw.io.clear_states != 2 {
            return TestResult::Fail("RDNA2 GFX clear-state/ring/IB proof failed");
        }
    }
    // Rembrandt (10, 3, 3) and Raphael (10, 3, 6) are real APU tables, not
    // guesses: `for_gc` dispatches them to their own golden sequences, and
    // they resolve through `Layout::resolve_rembrandt` / `resolve_raphael`,
    // never through the discrete `resolve_rdna2` path above — so they stay
    // out of this denylist and are pinned here instead.
    for version in [(10, 3, 1), (10, 3, 7), (11, 0, 1), (12, 0, 1)] {
        if crate::amdgpu_rdna2::golden::for_gc(version).is_some() {
            return TestResult::Fail("golden sequence guessed for another architecture/APU");
        }
    }
    if crate::amdgpu_rdna2::golden::for_gc((10, 3, 3))
        != Some(crate::amdgpu_rdna2::golden::REMBRANDT)
        || crate::amdgpu_rdna2::golden::for_gc((10, 3, 6))
            != Some(crate::amdgpu_rdna2::golden::RAPHAEL)
    {
        return TestResult::Fail("APU golden sequence missing for Rembrandt or Raphael");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_gfx_golden_sequences_preserve_masks_and_run_ring_ib_proofs
);

/// Raphael's CP discovery: Navi22's banks (NBIO segments 0..2 are where
/// Raphael's are) under GC 10.3.6, SDMA 5.2.6, NBIO 7.2.1 with segments 3..5,
/// HDP 5.2.1 and OSSSYS 5.2.1.
pub(crate) fn raphael_cp_gpu() -> AmdGpu {
    use crate::amdgpu_discovery as d;
    let mut gpu = navi22_gpu();
    gpu.chip = crate::amdgpu::__test_chip_info_for_pci_id(0x1002, crate::amdgpu::RAPHAEL).unwrap();
    for b in gpu.ip_blocks.iter_mut() {
        let version = match b.hw_id {
            d::HW_ID_GC => (10, 3, 6),
            d::HW_ID_SDMA0 => (5, 2, 6),
            d::HW_ID_HDP => (5, 2, 1),
            d::HW_ID_OSSSYS => (5, 2, 1),
            d::HW_ID_NBIF => {
                b.num_bases = 6;
                b.base_addrs[3..6].copy_from_slice(&[0x10400, 0x241_b000, 0x404_0000]);
                (7, 2, 1)
            }
            _ => continue,
        };
        (b.major, b.minor, b.revision) = version;
    }
    gpu
}

/// IP versions reported by the physical 1002:164e on boot 0010. Each
/// engine fixture supplies its own register bank addresses and required IPs.
pub(crate) fn use_raphael_desktop_ips(gpu: &mut AmdGpu) {
    use crate::amdgpu_discovery as d;
    for b in &mut gpu.ip_blocks {
        (b.major, b.minor, b.revision) = match b.hw_id {
            d::HW_ID_NBIF => (7, 3, 0),
            d::HW_ID_MMHUB | d::HW_ID_ATHUB => (2, 4, 1),
            d::HW_ID_OSSSYS => (5, 2, 1),
            d::HW_ID_HDP => (5, 2, 0),
            d::HW_ID_SMUIO => (13, 0, 10),
            _ => continue,
        };
    }
}

/// Raphael's CP layout keeps Navi22's GC, NBIO segment-2 and OSSSYS banks, has
/// no HDP read cache and carries the NBIO 7.2 banks; HDP 5.0, NBIO 2.3 and a
/// discrete GPU are refused, and the discrete layout refuses Raphael.
fn raphael_cp_layout_takes_only_raphaels_blocks() -> TestResult {
    let gpu = raphael_cp_gpu();
    let expected = Layout {
        profile: &crate::amdgpu_rdna2::RAPHAEL,
        hdp: None,
        ..layout()
    };
    if Layout::resolve_raphael(&gpu) != Ok(expected)
        || expected.hdp_invalidate().is_some()
        || expected.liveness() != NBIO + 0xc3 * 4
        || layout().liveness() != layout().hdp_invalidate().unwrap()
    {
        return TestResult::Fail("Raphael CP layout or its HDP registers");
    }
    let mut desktop = raphael_cp_gpu();
    use_raphael_desktop_ips(&mut desktop);
    if Layout::resolve_raphael(&desktop).map(|l| l.hdp_invalidate()) != Ok(None) {
        return TestResult::Fail("native Raphael CP emitted an HDP read-cache invalidate");
    }
    let swap = |id, v: (u8, u8, u8)| {
        let mut g = raphael_cp_gpu();
        for b in g.ip_blocks.iter_mut().filter(|b| b.hw_id == id) {
            (b.major, b.minor, b.revision) = v;
        }
        g
    };
    let mut navi22 = raphael_cp_gpu();
    navi22.chip =
        crate::amdgpu::__test_chip_info_for_pci_id(0x1002, crate::amdgpu::NAVI22).unwrap();
    for (bad, why) in [
        (swap(ip::HW_ID_HDP, (5, 0, 0)), "Raphael CP took HDP 5.0"),
        (swap(ip::HW_ID_NBIF, (2, 3, 0)), "Raphael CP took NBIO 2.3"),
        (
            swap(ip::HW_ID_SDMA0, (5, 2, 2)),
            "Raphael CP took Navi22's SDMA",
        ),
        (navi22, "Raphael CP took a discrete GPU"),
    ] {
        if Layout::resolve_raphael(&bad).is_ok() {
            return TestResult::Fail(why);
        }
    }
    if Layout::resolve_rdna2(&gpu).is_ok() {
        return TestResult::Fail("the discrete CP layout took Raphael");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-raphael",
    raphael_cp_layout_takes_only_raphaels_blocks
);

/// GFX bring-up on Raphael's layout: the 10.3.6 golden sequence, then no CAM
/// probe or setup (the APU group reports the CAM remapped), and ring and IB
/// proofs whose frames carry no HDP invalidate.
fn raphael_gfx_golden_cam_and_frames_follow_the_apu_group() -> TestResult {
    let resolved = Layout::resolve_raphael(&raphael_cp_gpu()).unwrap();
    let (_pool, mut engine) = gfx(enabled());
    engine.hw.layout = resolved;
    engine.hw.io.no_read_cache = true;
    engine.golden().unwrap();
    let golden = engine.hw.io.writes.len();
    if golden != crate::amdgpu_rdna2::golden::RAPHAEL.len() {
        return TestResult::Fail("Raphael golden sequence");
    }
    run(engine.configure()).unwrap();
    let cam = [
        VGT_ESGS_RING_SIZE,
        VGT_ESGS_RING_SIZE_UMD,
        GRBM_CAM_INDEX,
        GRBM_CAM_DATA,
    ]
    .map(|r| resolved.reg(r));
    if engine.hw.io.writes[golden..]
        .iter()
        .any(|w| cam.contains(&w.0))
        || engine.hw.io.reads.iter().any(|r| cam.contains(r))
        || !engine.proof.cam_remapped
    {
        return TestResult::Fail("Raphael probed or programmed the GRBM CAM");
    }
    run(engine.start()).unwrap();
    run(engine.test_ib()).unwrap();
    // Navi22's run invalidates HDP's read cache before the CPU samples an
    // engine write; Raphael's HDP 5.2.1 has none to invalidate. (The ring and
    // IB tests put no HDP packet in their frames; client jobs do.)
    let hdp = HDP + 0xd1 * 4;
    let (_navi22_pool, mut navi22) = gfx(enabled());
    navi22.golden().unwrap();
    run(navi22.configure()).unwrap();
    run(navi22.start()).unwrap();
    run(navi22.test_ib()).unwrap();
    if engine.state != GfxState::Verified
        || engine.hw.io.writes.iter().any(|w| w.0 == hdp)
        || !navi22.hw.io.writes.iter().any(|w| w.0 == hdp)
    {
        return TestResult::Fail("Raphael GFX proof failed or invalidated an HDP it lacks");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-raphael",
    raphael_gfx_golden_cam_and_frames_follow_the_apu_group
);

/// gfx_v10_0_ring_soft_recovery: SQ_CMD kill (CMD 3), broadcast (MODE 1) and
/// CHECK_VMID with the job's VMID, inside RLC safe mode (requested with
/// message 1, acknowledged, left with message 0) while the RLC runs; with
/// the RLC stopped, SQ_CMD alone (amdgpu_gfx_rlc_enter_safe_mode's check).
fn raphael_soft_recovery_kills_one_vmid_in_safe_mode() -> TestResult {
    if sq_kill(5) != 0x5000_0093 || sq_kill(0x1f) != 0xf000_0093 {
        return TestResult::Fail("SQ_CMD fields");
    }
    let resolved = Layout::resolve_raphael(&raphael_cp_gpu()).unwrap();
    let (_pool, mut engine) = gfx(enabled());
    engine.hw.layout = resolved;
    engine.hw.io.no_read_cache = true;
    engine.golden().unwrap();
    run(engine.configure()).unwrap();
    run(engine.start()).unwrap();
    run(engine.test_ib()).unwrap();
    let (safe, sq) = (resolved.reg(RLC_SAFE_MODE), resolved.reg(SQ_CMD));
    let kill = |engine: &mut GfxEngine<Model>, rlc: u32, vmid: u8| {
        engine.hw.io.regs.insert(resolved.reg(RLC_CNTL), rlc);
        let from = engine.hw.io.writes.len();
        run(engine.kill_waves(vmid)).map(|()| engine.hw.io.writes[from..].to_vec())
    };
    if kill(&mut engine, 1, 5) != Ok(alloc::vec![(safe, 0x3), (sq, 0x5000_0093), (safe, 0x1)])
        || kill(&mut engine, 0, 2) != Ok(alloc::vec![(sq, sq_kill(2))])
    {
        return TestResult::Fail("soft recovery outside RLC safe mode");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-raphael",
    raphael_soft_recovery_kills_one_vmid_in_safe_mode
);

/// gfx_v10_0_reset_kgq on a hung GFX ring 0: CP_VMID_RESET for the job's
/// VMID and pipe 0's queue 0, the MQD inactive, the register clear; the MQD
/// restored from its map-time backup with an empty ring, MAP_QUEUES and the
/// ring test. The stalled job never runs; force completion shows the ring's
/// last sequence, ring 1 is untouched, and ring 0 executes again.
fn raphael_gfx_queue_reset_restores_ring_0() -> TestResult {
    if pm4::gfx_vmid_reset(
        0x1e53,
        5,
        &GfxQueueMap {
            pipe: 0,
            doorbell: 0,
            mqd: 0x1000,
            wptr: 0,
        },
    )[..5]
        != [
            packet3(PACKET3_WRITE_DATA, 3),
            0x1_0000,
            0x1e53,
            0,
            1 << 5 | 1 << 16,
        ]
    {
        return TestResult::Fail("CP_VMID_RESET write");
    }
    let resolved = Layout::resolve_raphael(&raphael_cp_gpu()).unwrap();
    let (_pool, mut e) = gfx(enabled());
    e.hw.layout = resolved;
    e.hw.io.no_read_cache = true;
    e.golden().unwrap();
    run(e.configure()).unwrap();
    run(e.start()).unwrap();
    run(e.test_ib()).unwrap();
    let mqd = |e: &GfxEngine<Model>| -> Vec<u32> {
        (0..512u64)
            .map(|i| e.hw.io.word(e.queue.address(GFX_MQD + i * 4)))
            .collect()
    };
    let backup = mqd(&e);
    if e.mqd_backup.as_deref() != Some(&backup[..]) {
        return TestResult::Fail("gfx MQD backup differs from the mapped MQD");
    }
    let fence = e.hw.io.word(e.queue.address(FENCE));
    e.hw.io.stalled[0] = true;
    let seq = e.queue.next_seq();
    let (hw, queue) = (&mut e.hw, &mut e.queue);
    hw.access(|io, l| {
        queue.emit(io, &pm4::release_mem(queue.address(FENCE), seq))?;
        queue.commit(io, l);
        Ok(())
    })
    .unwrap();
    e.hw.io.stalled[0] = false;
    let pipe1 =
        e.hw.io
            .mapped
            .iter()
            .filter(|q| q.me == 0 && q.pipe == 1)
            .count();
    if run(e.reset_kgq(5)).is_err() || e.state != GfxState::Verified {
        return TestResult::Fail("gfx queue reset failed");
    }
    let m = &e.hw.io;
    if m.vmid_resets != [1 << 5 | 1 << 16]
        || m.reg(resolved.reg(CP_VMID_RESET)) != 0
        || m.mapped.iter().filter(|q| q.me == 0 && q.pipe == 0).count() != 1
        || m.mapped.iter().filter(|q| q.me == 0 && q.pipe == 1).count() != pipe1
        || mqd(&e) != backup
        || m.word(e.queue.address(FENCE)) != fence
    {
        return TestResult::Fail("gfx reset kept the hung queue's state or ran its job");
    }
    if e.force_complete().is_err()
        || e.hw.io.word(e.queue.address(FENCE)) != seq
        || e.hw.io.word(e.queue.address(VM_FENCE)) != seq
        || run(ring_test(&mut e.hw, &mut e.queue)).is_err()
    {
        return TestResult::Fail("forced fences or the reset ring's execution");
    }
    // A claimed ring is not claimed twice; a failed KIQ step leaves it dead.
    if e.begin_reset().is_err() || e.begin_reset().is_ok() {
        return TestResult::Fail("a claimed ring was claimed again");
    }
    e.fail_reset();
    if e.state != GfxState::Failed || run(e.end_reset()).is_ok() {
        return TestResult::Fail("a failed reset left ring 0 usable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-raphael",
    raphael_gfx_queue_reset_restores_ring_0
);

/// `port_update`: the address through the port index, read back, data read,
/// then the new value written back whether or not it changed.
fn raphael_port_update_follows_amdgpu_device_pcie_port_wreg() -> TestResult {
    let banks = crate::amdgpu_nbio_v7_2::Banks::resolve(&raphael_cp_gpu()).unwrap();
    let (index, data) = banks.port_pair();
    let reg = crate::amdgpu_nbio_v7_2::GDC0_SDMA0_DOORBELL_RANGE;
    let address = banks.port_address(reg).unwrap();
    let mut model = Model::new();
    model.regs.insert(data, 0x0002_0040);
    if port_update(&mut model, banks, reg, |v| v).is_err()
        || model.writes != alloc::vec![(index, address), (index, address), (data, 0x0002_0040)]
    {
        return TestResult::Fail("NBIO 7.2 port update sequence");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-raphael",
    raphael_port_update_follows_amdgpu_device_pcie_port_wreg
);

/// Re-armed after a reset (a fresh model), Raphael's GFX owner brings the
/// same two rings up again: golden settings, configure, start and the IB
/// test rerun on the reservations it already holds, the sequence from zero
/// and the MQD backup retaken.
fn raphael_gfx_rearm_reuses_its_rings() -> TestResult {
    let reset = || {
        let mut model = enabled();
        model.no_read_cache = true;
        model
    };
    let up = |e: &mut GfxEngine<Model>| {
        e.golden().is_ok()
            && run(e.configure()).is_ok()
            && run(e.start()).is_ok()
            && run(e.test_ib()).is_ok()
            && e.state == GfxState::Verified
    };
    let (pool, mut e) = gfx(reset());
    e.hw.layout = Layout::resolve_raphael(&raphael_cp_gpu()).unwrap();
    if !up(&mut e) {
        return TestResult::Fail("first GFX bring-up");
    }
    let (seq, free, rings) = (
        e.queue.seq,
        pool.available(),
        [e.queue.address(0), e.pipe1.address(0)],
    );
    let backup = e.mqd_backup.clone();
    // SAFETY: the model is replaced below, as a device reset would.
    unsafe { e.rearm() };
    if e.state != GfxState::Prepared
        || (e.queue.seq, e.queue.wptr, e.pipe1.wptr) != (0, 0, 0)
        || e.golden
        || e.mqd_backup.is_some()
    {
        return TestResult::Fail("re-arm kept the last run's state");
    }
    e.hw.io = reset();
    if !up(&mut e) {
        return TestResult::Fail("re-armed GFX bring-up");
    }
    if e.queue.seq != seq
        || e.mqd_backup != backup
        || [e.queue.address(0), e.pipe1.address(0)] != rings
        || pool.available() != free
    {
        return TestResult::Fail("re-armed GFX left its rings or reserved more");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/cp-raphael", raphael_gfx_rearm_reuses_its_rings);

/// gfx_v10_cntl_pg on GC 10.3.6: in RLC safe mode, RLC_PG_CNTL's GFX power
/// gating bit set with the 200 us CGPG hysteresis, or cleared alone; the
/// register's other bits kept. Refused before the rings are verified.
fn raphael_gfx_power_gating_follows_gfx_v10_cntl_pg() -> TestResult {
    let resolved = Layout::resolve_raphael(&raphael_cp_gpu()).unwrap();
    let (_pool, mut engine) = gfx(enabled());
    engine.hw.layout = resolved;
    engine.hw.io.no_read_cache = true;
    if run(engine.set_power_gating(true)) != Err(Error::Busy) {
        return TestResult::Fail("power gating before the rings were verified");
    }
    engine.golden().unwrap();
    run(engine.configure()).unwrap();
    run(engine.start()).unwrap();
    run(engine.test_ib()).unwrap();
    let (safe, cntl, delay) = (
        resolved.reg(RLC_SAFE_MODE),
        resolved.reg(RLC_PG_CNTL),
        resolved.reg(RLC_PG_DELAY_3),
    );
    engine.hw.io.regs.insert(resolved.reg(RLC_CNTL), 1);
    engine.hw.io.regs.insert(cntl, 0x10);
    let writes = |engine: &mut GfxEngine<Model>, enable: bool| {
        let from = engine.hw.io.writes.len();
        run(engine.set_power_gating(enable)).map(|()| engine.hw.io.writes[from..].to_vec())
    };
    if writes(&mut engine, true)
        != Ok(alloc::vec![
            (safe, 0x3),
            (cntl, 0x11),
            (delay, 0x4e20),
            (safe, 0x1)
        ])
    {
        return TestResult::Fail("power gating enable sequence");
    }
    if writes(&mut engine, false) != Ok(alloc::vec![(safe, 0x3), (cntl, 0x10), (safe, 0x1)]) {
        return TestResult::Fail("power gating disable sequence");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-raphael",
    raphael_gfx_power_gating_follows_gfx_v10_cntl_pg
);

/// gfx_v10_0_rlc_stop, the s0ix suspend's RLC halt: only RLC_ENABLE_F32
/// cleared, and refused before the rings were verified.
fn raphael_rlc_stop_follows_gfx_v10_0_rlc_stop() -> TestResult {
    let resolved = Layout::resolve_raphael(&raphael_cp_gpu()).unwrap();
    let (_pool, mut engine) = gfx(enabled());
    engine.hw.layout = resolved;
    engine.hw.io.no_read_cache = true;
    if engine.stop_rlc() != Err(Error::Busy) {
        return TestResult::Fail("an RLC stop before the rings were verified");
    }
    engine.golden().unwrap();
    run(engine.configure()).unwrap();
    run(engine.start()).unwrap();
    run(engine.test_ib()).unwrap();
    let cntl = resolved.reg(RLC_CNTL);
    engine.hw.io.regs.insert(cntl, 0x0000_0f01);
    let from = engine.hw.io.writes.len();
    if engine.stop_rlc().is_err() || engine.hw.io.writes[from..] != [(cntl, 0x0000_0f00)] {
        return TestResult::Fail("RLC_CNTL not written with RLC_ENABLE_F32 alone cleared");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/cp-raphael",
    raphael_rlc_stop_follows_gfx_v10_0_rlc_stop
);
