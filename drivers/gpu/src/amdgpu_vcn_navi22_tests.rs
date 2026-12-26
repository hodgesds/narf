// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Register/memory model of two VCN 3.0 instances and JPEG 3.0. The model
//! boots a VCPU only for the programmed TMR window with every tile powered
//! and its reset released, decodes the public VCN decode (PACKET0 to the
//! internal command registers), encode and JRBC ring ABIs independently of
//! the encoders, and executes work only after an HDP flush, inside an open
//! NBIF aperture and the MMSCH doorbell range of the right instance. Its
//! encoder walks each IB's packages over the length VCN_ENC_CMD_IB names;
//! a package that does not parse wedges the instance's VCPU.
use super::*;
use alloc::{collections::BTreeMap, rc::Rc, sync::Arc, vec::Vec};
use core::{
    cell::RefCell,
    future::Future,
    sync::atomic::AtomicU32,
    task::{Context, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};

/// Host IP discovery: UVD/VCN 3.0.0 0x7800 0x7E00, 3.0.64 0x7B00 0x12000.
const VCN: [[u64; 2]; 2] = [[0x7800 * 4, 0x7e00 * 4], [0x7b00 * 4, 0x12000 * 4]];
const GC: u64 = 0x1260 * 4;
const NBIO: u64 = 0xd20 * 4;
const HDP: u64 = 0xf20 * 4;
const PHYS: u64 = 0xa000_0000;
const MC: u64 = 0x8_0080_0000;
const TMR: [u64; 2] = [0x8_0010_1000, 0x8_0018_0000];
const FW_BYTES: u32 = 0x8_1234;
const GB_ADDR: u32 = 0x0000_0444;
const FAST: Timing = Timing {
    retries: 10,
    polls: 3,
    poll_us: 200,
    reset_us: 100,
};

fn v(i: usize, r: Reg) -> u64 {
    VCN[i][r.0 as usize] + u64::from(r.1) * 4
}
fn layout(instances: u8) -> Layout {
    Layout {
        vcn: [
            (instances & 1 != 0).then_some(VCN[0]),
            (instances & 2 != 0).then_some(VCN[1]),
        ],
        gc: GC,
        nbio: NBIO,
        hdp: core::num::NonZeroU64::new(HDP),
        vcn_version: (3, 0, 0),
    }
}
fn pool(len: u64) -> Pool {
    let map = MmioRegion {
        phys: narf_memory::PhysAddr::new(PHYS),
        virt: 0,
        len,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    // SAFETY: the model performs every access; bookkeeping-only mapping.
    unsafe { Pool::from_owned_range(map, MC) }.unwrap()
}
fn run<T>(f: impl Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(f)
}
fn firmware(instances: u8) -> crate::amdgpu_psp_ring::MediaFirmware {
    crate::amdgpu_psp_ring::MediaFirmware {
        vcn: (instances & 1 != 0).then_some(TMR[0]),
        dmcub: Some(0x8_0020_0000),
        vcn1: (instances & 2 != 0).then_some(TMR[1]),
    }
}

/// Decoded firmware-visible work, in execution order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Work {
    /// Decoder message: instance, msg[1] (size), msg[2], msg[3] (type), handle.
    Message(usize, [u32; 4]),
    /// Encoder session op on (instance, ring).
    Session(usize, usize, u32),
}
struct Model {
    regs: BTreeMap<u64, u32>,
    writes: Vec<(u64, u32)>,
    mem: BTreeMap<u64, u32>,
    doorbells: Vec<(u32, u32)>,
    dirty: bool,
    stale: bool,
    /// VCPU reset releases that do not boot, per instance.
    boot_failures: [u32; 2],
    releases: [u32; 2],
    never_boot: [bool; 2],
    pgfsm_stuck: bool,
    status_requires_power: bool,
    /// Rings that ignore doorbells: dec0, enc0.0, enc0.1, dec1, enc1.0, enc1.1, jpeg.
    stalled: [bool; 7],
    drop_fences: bool,
    /// Encode rings that run (rptr advances) but never write their fence,
    /// per instance: an IB test that times out after a passing ring test.
    drop_enc_fence: [[bool; 2]; 2],
    gone: bool,
    gone_on_vcpu: bool,
    work: Vec<Work>,
    traps: u32,
    rptr: [u32; 7],
    /// Decoder internal registers per instance: data0, data1, ctx, ib lo/hi.
    internal: [[u32; 5]; 2],
    progress: Arc<AtomicU32>,
    revoke: Option<(u64, u32, Cap<BusDeviceCap, Write>)>,
    /// DPG register lists PSP wrote into each instance's SRAM.
    sram: Rc<RefCell<BTreeMap<usize, Vec<u32>>>>,
    /// DPG_PAUSE requests that are never acknowledged.
    pause_stuck: bool,
    /// The instance keeps reporting UVD_POWER_STATUS 2 after the DPG
    /// unpause, as the RX 6750 XT's VCN0 does (POWER_STATUS 0x906) while its
    /// encode rings hold IB-test commands they never ran.
    power_held: [bool; 2],
    /// The VCPU never returned from an encode IB whose packages did not
    /// parse: no ring of the instance runs again and it stays powered up.
    wedged: [bool; 2],
    /// GFX is in GFXOFF: GC registers read as zero and every read counts
    /// in `gc_reads_off`.
    gfx_off: bool,
    gc_reads_off: u32,
}
fn mc(map: MmioRegion, offset: u64) -> u64 {
    map.phys.raw() - PHYS + MC + offset
}
impl Model {
    fn new() -> Self {
        let mut regs = BTreeMap::new();
        regs.insert(NBIO + u64::from(NBIO_DOORBELL_APER_EN) * 4, 1);
        regs.insert(NBIO + u64::from(NBIO_CONFIG_MEMSIZE) * 4, 12288);
        regs.insert(GC + u64::from(GB_ADDR_CONFIG) * 4, GB_ADDR);
        for i in [0, 1] {
            // Tiles gated at reset, gates closed, LMI clean.
            regs.insert(v(i, PGFSM_STATUS), 0xaaaa_aaaa);
            regs.insert(v(i, CGC_GATE), CGC_GATE_ALL);
            regs.insert(v(i, CGC_CTRL), 0x1fc0_0000);
            regs.insert(v(i, POWER_STATUS), 0x101);
            regs.insert(v(i, VCPU_CNTL), VCPU_BLK_RST);
            regs.insert(v(i, RB_ARB_CTRL), RB_ARB_VCPU_DIS);
            regs.insert(v(i, LMI_STATUS), 0x24f);
            regs.insert(v(i, LMI_CTRL2), LMI_CTRL2_STALL_ARB_UMC);
            regs.insert(v(i, SOFT_RESET), SOFT_RESET_LMI | SOFT_RESET_LMI_UMC);
        }
        regs.insert(v(0, JPEG_POWER_STATUS), 0x11);
        regs.insert(v(0, JMI_CNTL), 1);
        Self {
            regs,
            writes: Vec::new(),
            mem: BTreeMap::new(),
            doorbells: Vec::new(),
            dirty: false,
            stale: false,
            boot_failures: [0; 2],
            releases: [0; 2],
            never_boot: [false; 2],
            pgfsm_stuck: false,
            status_requires_power: false,
            stalled: [false; 7],
            drop_fences: false,
            drop_enc_fence: [[false; 2]; 2],
            gone: false,
            gone_on_vcpu: false,
            work: Vec::new(),
            traps: 0,
            rptr: [0; 7],
            internal: [[0; 5]; 2],
            progress: Arc::new(AtomicU32::new(0)),
            revoke: None,
            sram: Rc::new(RefCell::new(BTreeMap::new())),
            pause_stuck: false,
            power_held: [false; 2],
            wedged: [false; 2],
            gfx_off: false,
            gc_reads_off: 0,
        }
    }
    fn reg(&self, address: u64) -> u32 {
        *self.regs.get(&address).unwrap_or(&0)
    }
    fn word(&self, address: u64) -> u32 {
        *self.mem.get(&address).unwrap_or(&0)
    }
    fn put(&mut self, address: u64, value: u32) {
        assert_eq!(address % 4, 0);
        self.mem.insert(address, value);
        self.stale = true;
    }
    fn pair(&self, low: u64, high: u64) -> u64 {
        u64::from(self.reg(low)) | (u64::from(self.reg(high)) << 32)
    }
    fn booted(&self, i: usize) -> bool {
        if self.dpg(i) {
            return self.dpg_booted(i);
        }
        self.reg(v(i, STATUS)) & VCPU_REPORT_BOOTED != 0
    }
    fn dpg(&self, i: usize) -> bool {
        self.reg(v(i, POWER_STATUS)) & POWER_PG_MODE != 0
    }
    fn paused(&self, i: usize) -> bool {
        self.reg(v(i, DPG_PAUSE)) & DPG_PAUSE_ACK != 0
    }
    /// The last value the SRAM list gives `r`, by the VCN-internal offset
    /// Linux's SOC15_DPG_MODE_OFFSET yields for a BASE_IDX 1 register of
    /// either instance: video registers from 0x80, always-on below.
    fn dpg_reg(&self, i: usize, r: Reg) -> Option<u32> {
        assert_eq!(r.0, 1);
        let internal = if r.1 >= 0x80 {
            r.1 - 0x80
        } else {
            0xc000 + r.1
        };
        let lists = self.sram.borrow();
        let words = lists.get(&i)?;
        words
            .chunks_exact(2)
            .rev()
            .find(|pair| pair[0] == internal)
            .map(|pair| pair[1])
    }
    fn dpg_shared(&self, i: usize) -> u64 {
        let low = self.dpg_reg(i, LMI_VCPU_NC0_BAR_LOW).unwrap_or(0);
        let high = self.dpg_reg(i, LMI_VCPU_NC0_BAR_HIGH).unwrap_or(0);
        u64::from(low) | (u64::from(high) << 32)
    }
    /// A DPG VCPU runs once PSP holds a released, clocked VCPU with the
    /// firmware and stack windows left to PSP and the context and fw_shared
    /// windows in VRAM, and dynamic power gating is on.
    fn dpg_booted(&self, i: usize) -> bool {
        let r = |reg| self.dpg_reg(i, reg);
        let power = POWER_PG_MODE | POWER_PG_EN;
        !self.never_boot[i]
            && self.reg(v(i, POWER_STATUS)) & power == power
            && r(VCPU_CNTL) == Some(VCPU_CNTL_DPG)
            && [
                LMI_VCPU_CACHE_BAR_LOW,
                LMI_VCPU_CACHE_BAR_HIGH,
                VCPU_CACHE_SIZE0,
                LMI_VCPU_CACHE1_BAR_LOW,
            ]
            .iter()
            .all(|&reg| r(reg) == Some(0))
            && r(VCPU_CACHE_SIZE1) == Some(STACK_SIZE)
            && r(VCPU_CACHE_SIZE2) == Some(CONTEXT_SIZE)
            && r(LMI_VCPU_CACHE2_BAR_LOW).is_some_and(|a| a != 0 && a % 4096 == 0)
            && self.dpg_shared(i) % 4096 == 0
            && self.dpg_shared(i) != 0
            && r(VCPU_NONCACHE_SIZE0) == Some(SHARED_SIZE)
            && r(GFX10_ADDR_CONFIG) == Some(GB_ADDR)
            && r(RB_ARB_CTRL) == Some(0)
            && r(LMI_CTRL2) == Some(0)
            && r(MASTINT_EN) == Some(MASTINT_VCPU_EN)
    }
    /// PGFSM: config 1 powers a tile on (status 0), 2 off (status 2).
    fn pgfsm(&mut self, i: usize, config: u32) {
        if self.pgfsm_stuck {
            return;
        }
        let mut status = self.reg(v(i, PGFSM_STATUS));
        for tile in 0..16 {
            let shift = tile * 2;
            match (config >> shift) & 3 {
                1 => status &= !(3 << shift),
                2 => status = (status & !(3 << shift)) | (2 << shift),
                _ => {}
            }
        }
        self.regs.insert(v(i, PGFSM_STATUS), status);
        // UVDM off: the VCPU loses its state, a wedged one included.
        if status & 3 == 2 {
            self.wedged[i] = false;
        }
    }
    fn vcpu(&mut self, i: usize, old: u32, new: u32) {
        if new & VCPU_BLK_RST != 0 {
            self.wedged[i] = false;
            let status = self.reg(v(i, STATUS)) & !VCPU_REPORT_BOOTED;
            self.regs.insert(v(i, STATUS), status);
            return;
        }
        if old & VCPU_BLK_RST == 0 || new & VCPU_CLK_EN == 0 {
            return;
        }
        let window = self.pair(v(i, LMI_VCPU_CACHE_BAR_LOW), v(i, LMI_VCPU_CACHE_BAR_HIGH));
        let size = self.reg(v(i, VCPU_CACHE_SIZE0));
        // Every tile on, or (AMD_PG_SUPPORT_VCN) the core tiles alone.
        let tiles = self.reg(v(i, PGFSM_STATUS)) & PGFSM_STATUS_MASK;
        let powered = tiles == 0 || tiles == PGFSM_VCN_PG_ON_STATUS;
        if window != TMR[i] || size != (FW_BYTES + 4 + 4095) & !4095 || !powered {
            return;
        }
        self.releases[i] += 1;
        if !self.never_boot[i] && self.releases[i] > self.boot_failures[i] {
            let status = self.reg(v(i, STATUS)) | VCPU_REPORT_BOOTED;
            self.regs.insert(v(i, STATUS), status);
        }
    }
    fn range(&self, i: usize, index: u32) -> bool {
        let range = self.reg(NBIO + u64::from(NBIO_MMSCH_DOORBELL_RANGE[i]) * 4);
        let offset = (range & 0xffc) >> 2;
        self.reg(NBIO + u64::from(NBIO_DOORBELL_APER_EN) * 4) & 1 != 0
            && (offset..offset + ((range >> 16) & 0x1f)).contains(&index)
    }
    fn ring(&self, base: u64, from: u32, to: u32) -> Vec<u32> {
        let mut words = Vec::new();
        let mut at = from;
        while at != to {
            words.push(self.word(base + u64::from(at) * 4));
            at = (at + 1) % RING_DW;
        }
        words
    }
    fn dec(&mut self, i: usize, words: &[u32], ib: bool) {
        assert_eq!(words.len() % 2, 0, "odd decode packet stream");
        for pair in words.chunks_exact(2) {
            let (h, value) = (pair[0], pair[1]);
            assert_eq!(h & !0xffff, 0, "decode stream is PACKET0 count 0");
            let s = &mut self.internal[i];
            match h {
                cmd::INTERNAL_DATA0 => s[0] = value,
                cmd::INTERNAL_DATA1 => s[1] = value,
                cmd::INTERNAL_CONTEXT_ID => s[2] = value,
                cmd::INTERNAL_IB_VMID => assert_eq!(value, 0, "kernel IB outside VMID0"),
                cmd::INTERNAL_IB_BAR_LOW => s[3] = value,
                cmd::INTERNAL_IB_BAR_HIGH => s[4] = value,
                cmd::INTERNAL_NOP => {}
                cmd::INTERNAL_SCRATCH9 => {
                    self.regs.insert(v(i, SCRATCH9), value);
                }
                cmd::INTERNAL_IB_SIZE => {
                    assert!(!ib, "chained decode IB");
                    assert_eq!(value, 16);
                    let address = u64::from(s[3]) | (u64::from(s[4]) << 32);
                    let ib_words: Vec<u32> = (0..16).map(|k| self.word(address + k * 4)).collect();
                    self.dec(i, &ib_words, true);
                }
                cmd::INTERNAL_CMD if value & cmd::DEC_KMD != 0 => {
                    match (value & !cmd::DEC_KMD) >> 1 {
                        cmd::DEC_PACKET_START | cmd::DEC_PACKET_END => {}
                        cmd::DEC_FENCE => {
                            let address = u64::from(s[0]) | (u64::from(s[1]) << 32);
                            let seq = s[2];
                            if !self.drop_fences {
                                self.put(address, seq);
                            }
                        }
                        cmd::DEC_TRAP => self.traps += 1,
                        other => panic!("unexpected decode KMD command {other:#x}"),
                    }
                }
                cmd::INTERNAL_CMD => {
                    assert!(ib && value == 0, "message outside an IB");
                    let msg = u64::from(s[0]) | (u64::from(s[1]) << 32);
                    assert_eq!(msg % 4096, 0, "message not page aligned");
                    assert_eq!(self.word(msg), 0x28);
                    let header = [1, 2, 3, 4].map(|k| self.word(msg + k * 4));
                    self.work.push(Work::Message(i, header));
                }
                other => panic!("unexpected decode register {other:#x}"),
            }
        }
    }
    /// The encoder firmware's IB walk: packages of `[size in bytes, type,
    /// payload]` until the `dwords` the VCN_ENC_CMD_IB names are consumed.
    /// A package that claims no size, is not whole dwords or runs past the
    /// IB never advances the walk: the VCPU does not return from the IB.
    /// Returns the session op, or None for such a wedge.
    fn enc_ib(&self, address: u64, dwords: u32) -> Option<u32> {
        let mut at = 0;
        let mut op = None;
        while at < dwords {
            let size = self.word(address + u64::from(at) * 4);
            if size == 0 || size % 4 != 0 || at + size / 4 > dwords {
                return None;
            }
            let package: Vec<u32> = (0..size / 4)
                .map(|n| self.word(address + u64::from(at + n) * 4))
                .collect();
            match package.get(1).copied() {
                Some(1) => {
                    assert_eq!(package.len(), 6, "session info size");
                    assert_eq!(package[2], 1, "session handle 1");
                    let session = (u64::from(package[3]) << 32) | u64::from(package[4]);
                    assert_eq!(session % 4096, 0, "session buffer not page aligned");
                }
                Some(2) => assert_eq!(package, [0x14, 2, 0x1c, 0, 0], "task info"),
                Some(code @ (0x0800_0001 | 0x0800_0002)) => {
                    assert_eq!(package.len(), 2, "op size");
                    op = Some(code);
                }
                other => panic!("unexpected encode package {other:?}"),
            }
            at += size / 4;
        }
        Some(op.expect("encode IB without an op"))
    }
    /// Run encode ring commands; `Err(k)`: the VCPU wedged in the IB at
    /// command word `k` and consumed nothing from there on.
    fn enc(&mut self, i: usize, j: usize, words: &[u32]) -> Result<(), usize> {
        let mut k = 0;
        while k < words.len() {
            k += match words[k] {
                cmd::ENC_NOP | cmd::ENC_END => 1,
                cmd::ENC_IB => {
                    assert_eq!(words[k + 1], 0, "kernel IB outside VMID0");
                    let address = u64::from(words[k + 2]) | (u64::from(words[k + 3]) << 32);
                    let Some(op) = self.enc_ib(address, words[k + 4]) else {
                        return Err(k);
                    };
                    self.work.push(Work::Session(i, j, op));
                    5
                }
                cmd::ENC_FENCE => {
                    let address = u64::from(words[k + 1]) | (u64::from(words[k + 2]) << 32);
                    if !self.drop_fences && !self.drop_enc_fence[i][j] {
                        self.put(address, words[k + 3]);
                    }
                    4
                }
                cmd::ENC_TRAP => {
                    self.traps += 1;
                    1
                }
                other => panic!("unexpected encode command {other:#x}"),
            };
        }
        Ok(())
    }
    fn jpeg(&mut self, words: &[u32]) {
        for pair in words.chunks_exact(2) {
            match pair[0] {
                cmd::JPEG_NOP => {}
                h if h == cmd::packet0(cmd::JPEG_INTERNAL_PITCH) => {
                    self.regs.insert(v(0, JPEG_PITCH), pair[1]);
                }
                other => panic!("unexpected JRBC packet {other:#x}"),
            }
        }
    }
    fn ring_doorbell(&mut self, index: u32, value: u32) {
        assert!(!self.dirty, "doorbell before HDP flush");
        assert!(value < RING_DW);
        for i in [0, 1] {
            if !self.range(i, index) {
                continue;
            }
            if index == doorbell::dec(i as u32) {
                let slot = 3 * i;
                self.regs.insert(v(i, RBC_RB_WPTR), value);
                if !self.booted(i) || self.stalled[slot] || self.wedged[i] {
                    return;
                }
                if self.dpg(i) {
                    assert_eq!(self.reg(v(i, SCRATCH2)), value, "DPG wptr in SCRATCH2");
                    let shared = self.dpg_shared(i);
                    assert_eq!(
                        self.word(shared + shared::RB_WPTR),
                        value,
                        "fw_shared rb.wptr"
                    );
                }
                let base = self.pair(v(i, LMI_RBC_RB_BAR_LOW), v(i, LMI_RBC_RB_BAR_HIGH));
                assert_eq!(
                    self.word(base + WPTR[0] - DEC_RING),
                    value,
                    "dec wptr shadow"
                );
                let words = self.ring(base, self.rptr[slot], value);
                self.dec(i, &words, false);
                self.rptr[slot] = value;
                self.regs.insert(v(i, RBC_RB_RPTR), value);
                if self.dpg(i) {
                    // The firmware keeps fw_shared rb.rptr, which the DPG
                    // pause restores into UVD_RBC_RB_RPTR.
                    let shared = self.dpg_shared(i);
                    self.put(shared + shared::RB_RPTR, value);
                }
                return;
            }
            for j in [0, 1] {
                if index != doorbell::enc(i as u32, j as u32) {
                    continue;
                }
                let slot = 3 * i + 1 + j;
                self.regs.insert(v(i, RB_WPTR[j]), value);
                // DPG keeps no encode ring state outside a pause.
                if !self.booted(i)
                    || self.stalled[slot]
                    || self.wedged[i]
                    || (self.dpg(i) && !self.paused(i))
                {
                    return;
                }
                assert_eq!(self.reg(v(i, RB_SIZE[j])), RING_DW);
                let base = self.pair(v(i, RB_BASE_LO[j]), v(i, RB_BASE_HI[j]));
                let words = self.ring(base, self.rptr[slot], value);
                let rptr = match self.enc(i, j, &words) {
                    Ok(()) => value,
                    // The read pointer stays on the IB the VCPU never left.
                    Err(k) => {
                        self.wedged[i] = true;
                        (self.rptr[slot] + k as u32) % RING_DW
                    }
                };
                self.rptr[slot] = rptr;
                self.regs.insert(v(i, RB_RPTR[j]), rptr);
                return;
            }
            if i == 0 && index == doorbell::JPEG {
                let powered = self.reg(v(0, PGFSM_STATUS)) & PGFSM_UVDJ_STATUS == 0;
                if !powered
                    || self.reg(v(0, JRBC_RB_CNTL)) != 2
                    || self.reg(v(0, JMI_CNTL)) & 1 != 0
                    || self.stalled[6]
                {
                    return;
                }
                let base = self.pair(v(0, LMI_JRBC_RB_BAR_LOW), v(0, LMI_JRBC_RB_BAR_HIGH));
                let words = self.ring(base, self.rptr[6], value);
                self.jpeg(&words);
                self.rptr[6] = value;
                self.regs.insert(v(0, JRBC_RB_RPTR), value);
                return;
            }
        }
    }
}
impl Io for Model {
    fn wait_poll_limit(&self) -> Option<u32> {
        // The model executes ring work synchronously at the doorbell
        // write, so a fence or register wait samples its completion on
        // the first poll after submission. A wait still incomplete
        // after sixteen samples is a designed non-completion (a stalled
        // ring) whose outcome is the timeout — reached by count instead
        // of burning the wall-clock deadline under the spin executor
        // (#879).
        Some(16)
    }
    fn read(&mut self, address: u64) -> u32 {
        if self.gone_on_vcpu && (0..2).any(|i| address == v(i, VCPU_CNTL)) {
            self.gone = true;
        }
        if self.gone {
            return u32::MAX;
        }
        if self.gfx_off && address == GC + u64::from(GB_ADDR_CONFIG) * 4 {
            self.gc_reads_off += 1;
            return 0;
        }
        for i in [0, 1] {
            let power = self.reg(v(i, POWER_STATUS));
            if address == v(i, POWER_STATUS) && power & POWER_PG_MODE != 0 {
                // Powered up (2) while paused and not stalled, or while the
                // VCPU is wedged; else 1.
                let up = self.power_held[i]
                    || self.wedged[i]
                    || (self.paused(i) && power & POWER_STALL_DPG == 0);
                return (power & !POWER_STATUS_MASK) | if up { 2 } else { 1 };
            }
        }
        if self.status_requires_power
            && (0..2).any(|i| {
                address == v(i, STATUS) && self.reg(v(i, PGFSM_STATUS)) & PGFSM_STATUS_MASK != 0
            })
        {
            return u32::MAX;
        }
        self.reg(address)
    }
    fn write(&mut self, address: u64, value: u32) {
        self.writes.push((address, value));
        if address == 0x7f000 {
            self.dirty = false;
        }
        if address == HDP + 0xd1 * 4 {
            self.stale = false;
        }
        let old = self.reg(address);
        self.regs.insert(address, value);
        for i in [0, 1] {
            // A written read pointer is where the engine fetches next.
            if address == v(i, RBC_RB_RPTR) {
                self.rptr[3 * i] = value % RING_DW;
            }
            for j in [0, 1] {
                if address == v(i, RB_RPTR[j]) {
                    self.rptr[3 * i + 1 + j] = value % RING_DW;
                }
            }
            if i == 0 && address == v(0, JRBC_RB_RPTR) {
                self.rptr[6] = value % RING_DW;
            }
            if address == v(i, PGFSM_CONFIG) {
                self.pgfsm(i, value);
            }
            if address == v(i, VCPU_CNTL) {
                self.progress.fetch_add(1, Ordering::SeqCst);
                self.vcpu(i, old, value);
            }
            if address == v(i, DPG_PAUSE) {
                let ack = value & DPG_PAUSE_REQ != 0 && !self.pause_stuck;
                let value = (value & !DPG_PAUSE_ACK) | if ack { DPG_PAUSE_ACK } else { 0 };
                self.regs.insert(address, value);
            }
        }
        if let Some((reg, want, cap)) = self.revoke {
            if reg == address && value == want {
                cap.revoke();
            }
        }
    }
    fn read_memory(&mut self, map: MmioRegion, offset: u64) -> u32 {
        if self.gone {
            return u32::MAX;
        }
        assert!(!self.stale, "CPU read without HDP invalidate");
        self.word(mc(map, offset))
    }
    fn write_memory(&mut self, map: MmioRegion, offset: u64, value: u32) {
        assert!(offset + 4 <= map.len, "write outside reservation");
        self.dirty = true;
        self.mem.insert(mc(map, offset), value);
    }
    fn zero_memory(&mut self, map: MmioRegion, offset: u64, len: u64) {
        assert!(offset + len <= map.len, "zero outside reservation");
        self.dirty = true;
        let (start, end) = (mc(map, offset), mc(map, offset + len));
        self.mem.retain(|&k, _| !(start..end).contains(&k));
    }
    fn doorbell(&mut self, index: u32, value: u32) {
        self.doorbells.push((index, value));
        self.progress.fetch_add(1 << 16, Ordering::SeqCst);
        self.ring_doorbell(index, value);
    }
}

/// PSP writing DPG register lists into the model's SRAM.
struct FakePsp {
    sram: Rc<RefCell<BTreeMap<usize, Vec<u32>>>>,
    loads: Vec<usize>,
    refuse: bool,
}
impl FakePsp {
    fn new(model: &Model) -> Self {
        Self {
            sram: model.sram.clone(),
            loads: Vec::new(),
            refuse: false,
        }
    }
}
impl SramLoader for FakePsp {
    async fn load_sram(&mut self, instance: usize, words: &[u32]) -> Result<(), Error> {
        self.loads.push(instance);
        if self.refuse {
            return Err(Error::Sram(crate::amdgpu_psp_ring::Error::Rejected(0xa)));
        }
        assert!(words.len() <= DPG_SRAM_DW && words.len() % 2 == 0);
        self.sram.borrow_mut().insert(instance, words.to_vec());
        Ok(())
    }
}
/// The static path never asks PSP for a DPG register list.
struct NoSram;
impl SramLoader for NoSram {
    async fn load_sram(&mut self, _: usize, _: &[u32]) -> Result<(), Error> {
        panic!("static start loaded a DPG register list")
    }
}
fn engine(model: Model, instances: u8) -> (Pool, Engine<Model>) {
    engine_on(model, layout(instances))
}
/// The owner `with_layout` builds on `layout`: JPEG with instance 0, where
/// the VCN has one.
fn engine_on(model: Model, layout: Layout) -> (Pool, Engine<Model>) {
    let instances = u8::from(layout.vcn[0].is_some()) | u8::from(layout.vcn[1].is_some()) << 1;
    let pool = pool(4 << 20);
    let vcn = [0, 1].map(|i| (instances & (1 << i) != 0).then(|| Instance::new(&pool, i).unwrap()));
    let jpeg = (instances & 1 != 0 && layout.has_jpeg()).then(|| Jpeg::new(&pool).unwrap());
    (
        pool,
        Engine {
            runtime: idle::Runtime::new(),
            enc_count: 2,
            hw: Hw {
                io: model,
                authority: Cap::bootstrap_with(&crate::creator::creator())
                    .expect("creator-gated mint (#1538)"),
                layout,
            },
            vcn,
            jpeg_state: if jpeg.is_some() {
                JpegState::Prepared
            } else {
                JpegState::Absent
            },
            jpeg,
            firmware_bytes: FW_BYTES,
            timing: FAST,
            mode: StartMode::Static,
            pg: StaticPg::NAVI22,
            cg: Mgcg::NAVI22,
            paused: [false; 2],
            state: State::Prepared,
            proof: Proof {
                instances,
                ..Proof::default()
            },
            nbio_v7_2: None,
        },
    )
}
fn owned(instances: u8) -> u64 {
    let jpeg = if instances & 1 != 0 { JPEG_BYTES } else { 0 };
    u64::from(instances.count_ones()) * ((INSTANCE_BYTES + 4095) & !4095) + jpeg
}

/// Navi24 (Beige Goby, VCN 3.0.33) decodes only, and has no JPEG owner:
/// Linux's discovery adds `vcn_v3_0` alone for it. Nothing reaches UVDJ's
/// PGFSM field, the JPEG registers or the JPEG doorbell, and no JPEG ring or
/// interrupt source is offered.
fn vcn_navi24_decode_only() -> TestResult {
    let navi24 = Layout {
        vcn_version: (3, 0, 33),
        ..layout(1)
    };
    let (_pool, mut e) = engine_on(Model::new(), navi24);
    e.enc_count = 0;
    if e.jpeg.is_some() || e.jpeg_state != JpegState::Absent {
        return TestResult::Fail("Navi24 reserved a JPEG owner");
    }
    if run(e.start(firmware(1), None, &mut NoSram)).is_err()
        || run(e.start_jpeg()) != Err(Error::Busy)
        || run(e.test_ib()).is_err()
        || e.proof.dec_ring != [true, false]
        || e.proof.dec_ib != [2, 0]
        || e.proof.enc_ring != [[false; 2]; 2]
        || e.proof.enc_ib != [[0; 2]; 2]
        || e.proof.jpeg_ring
    {
        return TestResult::Fail("decode-only VCN proofs, or a JPEG start");
    }
    let jpeg_regs = [
        JPEG_CGC_CTRL,
        JPEG_CGC_GATE,
        JPEG_POWER_STATUS,
        JRBC_RB_CNTL,
        JMI_CNTL,
    ];
    let m = &e.hw.io;
    if m.writes.iter().any(|&(a, x)| {
        jpeg_regs.iter().any(|&r| a == v(0, r))
            || (a == v(0, PGFSM_CONFIG) && x & PGFSM_UVDJ_STATUS != 0)
    }) || m
        .doorbells
        .iter()
        .any(|&(index, _)| index == doorbell::JPEG)
    {
        return TestResult::Fail("Navi24 touched the JPEG engine");
    }
    let sources = interrupt_sources(Status {
        state: e.state,
        jpeg: e.jpeg_state,
        proof: e.proof,
    });
    if sources.contains(&crate::amdgpu_ih_navi22::source::JPEG_DEC)
        || !sources.contains(&crate::amdgpu_ih_navi22::source::VCN0_DEC)
    {
        return TestResult::Fail("Navi24's interrupt routes");
    }
    // Every VCN 3.x that Linux pairs with jpeg_v3_0, with and without the
    // capability bits in the revision.
    for (version, jpeg) in [
        ((3, 0, 0), true),
        ((3, 0, 64), true),
        ((3, 0, 192), true),
        ((3, 0, 2), true),
        ((3, 0, 16), true),
        ((3, 1, 1), true),
        ((3, 1, 2), true),
        ((3, 0, 33), false),
    ] {
        if (Layout {
            vcn_version: version,
            ..layout(1)
        })
        .has_jpeg()
            != jpeg
        {
            return TestResult::Fail("the VCN versions that carry a JPEG engine");
        }
    }
    for regs in [RB_BASE_LO, RB_BASE_HI, RB_SIZE, RB_RPTR, RB_WPTR] {
        if regs
            .iter()
            .any(|r| e.hw.io.writes.iter().any(|(addr, _)| *addr == v(0, *r)))
        {
            return TestResult::Fail("Navi24 touched absent encoder registers");
        }
    }
    if e.hw
        .io
        .doorbells
        .iter()
        .any(|(index, _)| *index == doorbell::enc(0, 0) || *index == doorbell::enc(0, 1))
    {
        return TestResult::Fail("Navi24 rang absent encoder doorbell");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/vcn-navi22", vcn_navi24_decode_only);
fn cancel_at<F: Future>(future: F, progress: &AtomicU32, goal: u32) -> bool {
    let mut future = core::pin::pin!(future);
    let deadline = narf_time::Deadline::after_ms(1000);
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
    }
}

fn vcn_navi22_powers_tiles_before_reading_vcpu_status() -> TestResult {
    let mut model = Model::new();
    model.status_requires_power = true;
    let (_pool, mut e) = engine(model, 3);
    if run(e.start(firmware(3), None, &mut NoSram)).is_err() || e.state != State::Running {
        return TestResult::Fail("gated UVD_STATUS mistaken for device removal");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_powers_tiles_before_reading_vcpu_status
);

fn vcn_navi22_all_ones_vcpu_control_preserves_linux_masked_updates() -> TestResult {
    let mut model = Model::new();
    for i in [0, 1] {
        model.regs.insert(v(i, VCPU_CNTL), u32::MAX);
    }
    let (_pool, mut e) = engine(model, 3);
    if run(e.start(firmware(3), None, &mut NoSram)).is_err() || e.state != State::Running {
        return TestResult::Fail("all-ones VCPU control rejected on a live GPU");
    }
    for i in [0, 1] {
        let writes: Vec<_> =
            e.hw.io
                .writes
                .iter()
                .filter(|&&(a, _)| a == v(i, VCPU_CNTL))
                .collect();
        // WREG32_P(VCPU_CNTL, CLK_EN, ~CLK_EN), then clear BLK_RST.
        if writes.len() != 2
            || writes[0].1 != u32::MAX
            || writes[1].1 != u32::MAX & !VCPU_BLK_RST
            || e.proof.booted[i] != 1
            || !e.proof.dec_ring[i]
            || !e.proof.enc_ring[i].iter().all(|tested| *tested)
        {
            return TestResult::Fail(
                "VCPU masked writes changed unrelated bits or skipped ring tests",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_all_ones_vcpu_control_preserves_linux_masked_updates
);

fn vcn_navi22_all_ones_vcpu_control_checks_independent_device_presence() -> TestResult {
    let mut model = Model::new();
    model.gone_on_vcpu = true;
    let (_pool, mut e) = engine(model, 1);
    if run(e.start(firmware(1), None, &mut NoSram)) != Err(Error::DeviceGone)
        || e.state != State::Failed
        || e.hw.io.writes.iter().any(|&(a, _)| a == v(0, VCPU_CNTL))
    {
        return TestResult::Fail(
            "VCPU control written after independent banks reported device loss",
        );
    }
    // A gated GC bank is not evidence of removal. Linux's working GPU
    // returned all ones for both GB_ADDR_CONFIG and UVD_VCPU_CNTL.
    let mut model = Model::new();
    model
        .regs
        .insert(GC + u64::from(GB_ADDR_CONFIG) * 4, u32::MAX);
    model.regs.insert(v(0, VCPU_CNTL), u32::MAX);
    if update_vcpu(&mut model, layout(1), 0, VCPU_CLK_EN, VCPU_CLK_EN).is_err()
        || model.writes != [(v(0, VCPU_CNTL), u32::MAX)]
    {
        return TestResult::Fail("gated GC mistaken for removal during VCPU masked update");
    }
    // A live memory-size register is insufficient when the aperture is absent or closed.
    for aperture in [0, u32::MAX] {
        let mut model = Model::new();
        model.regs.insert(v(0, VCPU_CNTL), u32::MAX);
        model
            .regs
            .insert(layout(1).nbio(NBIO_DOORBELL_APER_EN), aperture);
        let want = if aperture == 0 {
            Error::Invalid
        } else {
            Error::DeviceGone
        };
        if update_vcpu(&mut model, layout(1), 0, VCPU_CLK_EN, VCPU_CLK_EN) != Err(want)
            || !model.writes.is_empty()
        {
            return TestResult::Fail("VCPU control written without a live NBIO aperture");
        }
    }
    for size in [0, u32::MAX] {
        let mut model = Model::new();
        model.regs.insert(v(0, VCPU_CNTL), u32::MAX);
        model.regs.insert(layout(1).nbio(NBIO_CONFIG_MEMSIZE), size);
        let want = if size == 0 {
            Error::Invalid
        } else {
            Error::DeviceGone
        };
        if update_vcpu(&mut model, layout(1), 0, VCPU_CLK_EN, VCPU_CLK_EN) != Err(want)
            || !model.writes.is_empty()
        {
            return TestResult::Fail("VCPU control written without NBIO memory-size presence");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_all_ones_vcpu_control_checks_independent_device_presence
);

fn vcn_navi22_resolves_both_discovered_instances() -> TestResult {
    let mut gpu = crate::amdgpu_gfx_navi22::tests::gpu();
    gpu.regs.len = 1 << 20;
    gpu.ip_blocks.retain(|b| b.hw_id != ip::HW_ID_VCN);
    let base = |id, version: (u8, u8, u8), instance, bases: &[u32]| {
        let mut addrs = [0; ip::MAX_BASE_ADDRS];
        addrs[..bases.len()].copy_from_slice(bases);
        ip::IpBlock {
            hw_id: id,
            instance,
            major: version.0,
            minor: version.1,
            revision: version.2,
            sub_revision: 0,
            variant: 0,
            base_addrs: addrs,
            num_bases: bases.len() as u8,
        }
    };
    gpu.ip_blocks.retain(|b| b.hw_id != ip::HW_ID_GC);
    gpu.ip_blocks.extend([
        base(
            ip::HW_ID_GC,
            (10, 3, 2),
            0,
            &[0x1260, 0xa000, 0x1c000, 0x2402c00],
        ),
        base(
            ip::HW_ID_NBIF,
            (3, 3, 1),
            0,
            &[0, 0x14, 0xd20, 0x10400, 0x241b000],
        ),
        base(ip::HW_ID_HDP, (5, 0, 3), 0, &[0xf20, 0x240a400]),
        base(ip::HW_ID_VCN, (3, 0, 0), 0, &[0x7800, 0x7e00, 0x2403000]),
        base(ip::HW_ID_VCN, (3, 0, 64), 1, &[0x7b00, 0x12000, 0x2445000]),
    ]);
    if Layout::resolve(&gpu, 3) != Ok(layout(3))
        || Layout::resolve(&gpu, 2).map(|l| l.vcn) != Ok([None, Some(VCN[1])])
        || Layout::resolve(&gpu, 4).is_ok()
    {
        return TestResult::Fail("VCN instance banks differ from discovery");
    }
    // SOC15_REG_OFFSET(VCN, 1, mmUVD_STATUS) = 0x12000 + 0x80.
    if layout(3).reg(1, STATUS) != (0x12000 + 0x80) * 4
        || layout(3).reg(0, JRBC_RB_WPTR) != (0x7800 + 0x100) * 4
        || layout(3).nbio(NBIO_MMSCH_DOORBELL_RANGE[1]) != (0xd20 + 0x1d8) * 4
    {
        return TestResult::Fail("VCN/JPEG/NBIO register address");
    }
    gpu.ip_blocks.pop();
    if Layout::resolve(&gpu, 3).is_ok() {
        return TestResult::Fail("missing VCN instance 1 accepted");
    }
    if doorbell::dec(0) != 0x310
        || doorbell::enc(0, 1) != 0x313
        || doorbell::dec(1) != 0x318
        || doorbell::enc(1, 0) != 0x31a
        || doorbell::JPEG != 0x311
    {
        return TestResult::Fail("VCN doorbell assignment");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_resolves_both_discovered_instances
);

/// Build a minimal discovery blob whose harvest table lists `entries`.
fn discovery_blob(entries: &[(u16, u8)], offset: u16, corrupt: bool) -> Vec<u8> {
    let mut blob = alloc::vec![0u8; 1024];
    blob[..4].copy_from_slice(&ip::BINARY_SIGNATURE.to_le_bytes());
    let table = 512usize;
    blob[table..table + 4].copy_from_slice(&ip::HARVEST_TABLE_SIGNATURE.to_le_bytes());
    for (k, &(id, instance)) in entries.iter().enumerate() {
        let at = table + 8 + k * 4;
        blob[at..at + 2].copy_from_slice(&id.to_le_bytes());
        blob[at + 2] = instance;
    }
    let sum = blob[table..table + 136]
        .iter()
        .fold(0u16, |s, &b| s.wrapping_add(u16::from(b)));
    let entry = 12 + ip::TABLE_HARVEST_INFO * 8;
    let offset = if offset == 0 { 0 } else { table as u16 };
    blob[entry..entry + 2].copy_from_slice(&offset.to_le_bytes());
    let sum = if corrupt { sum ^ 1 } else { sum };
    blob[entry + 2..entry + 4].copy_from_slice(&sum.to_le_bytes());
    blob
}
fn vcn_navi22_harvest_table_and_revision_quirk() -> TestResult {
    let dmu = 4; // DMU_HWID
    for (entries, want) in [
        (&[][..], 0u8),
        (&[(ip::HW_ID_VCN, 1)][..], 2),
        (&[(dmu, 0), (ip::HW_ID_VCN, 0)][..], 1),
        (&[(ip::HW_ID_VCN, 0), (0, 0), (ip::HW_ID_VCN, 1)][..], 1),
    ] {
        if ip::parse_vcn_harvest(&discovery_blob(entries, 1, false)) != Ok(want) {
            return TestResult::Fail("harvest table VCN mask");
        }
    }
    if ip::parse_vcn_harvest(&discovery_blob(&[(ip::HW_ID_VCN, 0)], 0, false)) != Ok(0)
        || ip::parse_vcn_harvest(&discovery_blob(&[], 1, true))
            != Err(ip::DiscoveryError::BadHarvestTable)
        || ip::parse_vcn_harvest(&[0; 8]) != Err(ip::DiscoveryError::Truncated)
    {
        return TestResult::Fail("missing/corrupt harvest table handling");
    }
    if Harvest::navi22(0, 0xc0) != Harvest(0)
        || Harvest::navi22(0, 0xc1) != Harvest(2)
        || Harvest::navi22(1, 0xdf) != Harvest(3)
    {
        return TestResult::Fail("Navy Flounder VCN1 harvest quirk");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_harvest_table_and_revision_quirk
);

fn vcn_navi22_starts_both_instances_with_ring_and_ib_tests() -> TestResult {
    let (pool, mut e) = engine(Model::new(), 3);
    if run(e.start(firmware(3), None, &mut NoSram)).is_err() || e.state != State::Running {
        return TestResult::Fail("VCN start failed");
    }
    if run(e.start_jpeg()).is_err() || run(e.test_ib()).is_err() || e.state != State::Verified {
        return TestResult::Fail("VCN/JPEG ring or IB test failed");
    }
    let m = &e.hw.io;
    for i in [0, 1] {
        let inst = e.vcn[i].as_ref().unwrap();
        let base = inst.address(0);
        let index = doorbell::dec(i as u32);
        for (reg, value) in [
            // JPEG's UVDJ power-up is the last PGFSM command on instance 0.
            (
                PGFSM_CONFIG,
                if i == 0 { PGFSM_UVDJ_ON } else { PGFSM_ALL_ON },
            ),
            (POWER_STATUS, 0),
            (STATUS, VCPU_REPORT_BOOTED),
            (CGC_GATE, 0),
            (CGC_CTRL, 0x105),
            (SUVD_CGC_GATE, SUVD_CGC_GATE_ALL),
            (SUVD_CGC_GATE2, 0x1f),
            (SUVD_CGC_CTRL, 0),
            (VCPU_CNTL, VCPU_CLK_EN),
            (MASTINT_EN, MASTINT_VCPU_EN),
            (LMI_CTRL2, 0),
            (SOFT_RESET, 0),
            (LMI_CTRL, LMI_CTRL_SET),
            (MPC_CNTL, 0x10),
            (MPC_SET_MUXA0, 0x040c_2040),
            (MPC_SET_MUXB0, 0x040c_2040),
            (MPC_SET_MUX, 0x88),
            (LMI_VCPU_CACHE_BAR_LOW, TMR[i] as u32),
            (LMI_VCPU_CACHE_BAR_HIGH, 8),
            (VCPU_CACHE_OFFSET0, 0),
            (VCPU_CACHE_SIZE0, 0x8_2000),
            (LMI_VCPU_CACHE1_BAR_LOW, base as u32),
            (VCPU_CACHE_SIZE1, 0x2_0000),
            (LMI_VCPU_CACHE2_BAR_LOW, (base + 0x2_0000) as u32),
            (VCPU_CACHE_SIZE2, 0x8_0000),
            (LMI_VCPU_NC0_BAR_LOW, (base + 0xa_0000) as u32),
            (VCPU_NONCACHE_SIZE0, 4096),
            (GFX10_ADDR_CONFIG, GB_ADDR),
            (RB_ARB_CTRL, 0),
            (LMI_RBC_RB_VMID, 0),
            (RBC_RB_CNTL, 0x1101_010c),
            (LMI_RBC_RB_BAR_LOW, inst.address(DEC_RING) as u32),
            (RB_BASE_LO[0], inst.address(ENC_RING[0]) as u32),
            (RB_BASE_LO[1], inst.address(ENC_RING[1]) as u32),
            (RB_SIZE[0], 1024),
            (RB_SIZE[1], 1024),
            (SCRATCH9, 0xdead_beef),
        ] {
            if m.reg(v(i, reg)) != value {
                return TestResult::Fail("VCN start register programming");
            }
        }
        let range = m.reg(NBIO + u64::from(NBIO_MMSCH_DOORBELL_RANGE[i]) * 4);
        let shared = mc(inst.memory.mapping(), SHARED);
        if range != ((index << 2) & 0xffc) | (8 << 16)
            || m.word(shared) != 0xb40
            || m.word(shared + shared::QUEUE_MODES) != 0
            || m.word(mc(inst.memory.mapping(), FENCE[0])) != 2
            || m.word(mc(inst.memory.mapping(), FENCE[1])) != 2
            || m.word(mc(inst.memory.mapping(), FENCE[2])) != 2
        {
            return TestResult::Fail("VCN doorbell range, fw_shared or fences");
        }
    }
    let messages: Vec<Work> = m
        .work
        .iter()
        .copied()
        .filter(|w| matches!(w, Work::Message(..)))
        .collect();
    let sessions = m
        .work
        .iter()
        .filter(|w| matches!(w, Work::Session(..)))
        .count();
    let create = Work::Message(0, [0x38, 1, 0, 1]);
    if messages
        != [
            create,
            Work::Message(0, [0x18, 0, 2, 1]),
            Work::Message(1, [0x38, 1, 0, 1]),
            Work::Message(1, [0x18, 0, 2, 1]),
        ]
        || sessions != 8
        || !m.work.contains(&Work::Session(1, 1, 0x0800_0002))
        || m.traps != 12
    {
        return TestResult::Fail("decode messages / encode sessions / traps");
    }
    // Ring tests then IB pairs: dec(16) enc0 enc1 per instance, JPEG, then
    // two decode commits (32 dwords each) and two per encode ring (64).
    let want_doorbells: Vec<(u32, u32)> = [
        (0x310, 16),
        (0x312, 64),
        (0x313, 64),
        (0x318, 16),
        (0x31a, 64),
        (0x31b, 64),
        (0x311, 16),
        (0x310, 48),
        (0x310, 80),
        (0x312, 128),
        (0x312, 192),
        (0x313, 128),
        (0x313, 192),
        (0x318, 48),
        (0x318, 80),
        (0x31a, 128),
        (0x31a, 192),
        (0x31b, 128),
        (0x31b, 192),
    ]
    .into();
    if m.doorbells != want_doorbells
        || m.reg(v(0, JPEG_PITCH)) != 0xabad_cafe
        || m.reg(v(0, JRBC_RB_CNTL)) != 2
        || m.reg(v(0, JRBC_RB_SIZE)) != 1024
        || m.reg(v(0, JPEG_POWER_STATUS)) != 0
        || m.reg(v(0, JPEG_CGC_CTRL)) != 0x83
        || m.reg(v(0, JPEG_DEC_GFX10_ADDR_CONFIG)) != GB_ADDR
        || m.reg(v(0, JPEG_SYS_INT_EN)) != 2
    {
        return TestResult::Fail("doorbell sequence or JPEG programming");
    }
    let proof = e.proof;
    if proof.booted != [1, 1]
        || proof.dec_ring != [true; 2]
        || proof.enc_ring != [[true; 2]; 2]
        || proof.dec_ib != [2, 2]
        || proof.enc_ib != [[2, 2]; 2]
        || !proof.jpeg_ring
        || e.jpeg_state != JpegState::Verified
    {
        return TestResult::Fail("VCN proof");
    }
    let count = e.hw.io.writes.len();
    if run(e.start(firmware(3), None, &mut NoSram)) != Err(Error::Busy)
        || run(e.start_jpeg()) != Err(Error::Busy)
        || run(e.test_ib()) != Err(Error::Busy)
        || e.hw.io.writes.len() != count
    {
        return TestResult::Fail("VCN bring-up replayed");
    }
    drop(e);
    if pool.available() != (4 << 20) - owned(3) {
        return TestResult::Fail("live VCN memory recycled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_starts_both_instances_with_ring_and_ib_tests
);

fn vcn_navi22_boot_retry_loop_is_bounded() -> TestResult {
    let mut model = Model::new();
    model.boot_failures = [0, 3];
    let (_pool, mut e) = engine(model, 3);
    if run(e.start(firmware(3), None, &mut NoSram)).is_err() || e.proof.booted != [1, 4] {
        return TestResult::Fail("VCPU reset retries not mirrored");
    }
    // CLK_EN under the inherited reset, then three Linux reset retries.
    let toggles =
        e.hw.io
            .writes
            .iter()
            .filter(|&&(a, value)| a == v(1, VCPU_CNTL) && value & VCPU_BLK_RST != 0)
            .count();
    if toggles != 4 {
        return TestResult::Fail("wrong VCPU reset count");
    }
    let mut model = Model::new();
    model.never_boot = [true, false];
    let (pool, mut e) = engine(model, 3);
    let start = narf_time::Deadline::after_ms(5000);
    if run(e.start(firmware(3), None, &mut NoSram)) != Err(Error::BootFailed(0))
        || e.state != State::Failed
        || start.expired()
        || e.hw.io.releases[0] != 11
        || !e.hw.io.doorbells.is_empty()
        || e.hw.io.writes.iter().any(|&(a, _)| a == v(1, PGFSM_CONFIG))
    {
        return TestResult::Fail("dead VCPU not bounded or later instance touched");
    }
    let count = e.hw.io.writes.len();
    if run(e.test_ib()) != Err(Error::Busy) || e.hw.io.writes.len() != count {
        return TestResult::Fail("failed VCN tested");
    }
    drop(e);
    if pool.available() != (4 << 20) - ((INSTANCE_BYTES + 4095) & !4095) {
        return TestResult::Fail("published VCPU memory recycled after boot failure");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_boot_retry_loop_is_bounded
);

fn vcn_navi22_refuses_missing_firmware_and_power_gating() -> TestResult {
    let gated = crate::amdgpu_smu_navi22::PowerStatus {
        allowed: 1 << 22,
        enabled: 1 << 22,
        gfx_min_mhz: 500,
        gfx_max_mhz: 2600,
    };
    for (images, power, want) in [
        (firmware(1), None, Error::Invalid),
        (firmware(3), Some(gated), Error::PowerGated),
    ] {
        let (_pool, mut e) = engine(Model::new(), 3);
        if run(e.start(images, power, &mut NoSram)) != Err(want)
            || !e.hw.io.writes.is_empty()
            || e.state != State::Failed
        {
            return TestResult::Fail("VCN started without firmware/power prerequisites");
        }
    }
    let ungated = crate::amdgpu_smu_navi22::PowerStatus {
        enabled: 0x3_0300_0002,
        ..gated
    };
    // VCN0 harvested: only instance 1 runs and JPEG does not exist.
    let (_pool, mut e) = engine(Model::new(), 2);
    if run(e.start(firmware(2), Some(ungated), &mut NoSram)).is_err()
        || run(e.test_ib()).is_err()
        || e.jpeg_state != JpegState::Absent
        || run(e.start_jpeg()) != Err(Error::Busy)
        || e.hw.io.writes.iter().any(|&(a, _)| a == v(0, PGFSM_CONFIG))
        || e.proof.dec_ib != [0, 2]
    {
        return TestResult::Fail("harvested VCN0 layout");
    }
    // CC_UVD_HARVESTING.UVD_DISABLE: JPEG early_init reports no block.
    let mut model = Model::new();
    model.regs.insert(v(0, CC_UVD_HARVESTING), CC_UVD_DISABLE);
    let (_pool, mut e) = engine(model, 1);
    if run(e.start_jpeg()).is_err()
        || e.jpeg_state != JpegState::Absent
        || !e.hw.io.writes.is_empty()
    {
        return TestResult::Fail("fused-off JPEG programmed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_refuses_missing_firmware_and_power_gating
);

fn vcn_navi22_failures_are_terminal_and_bounded() -> TestResult {
    for case in 0..6 {
        let mut model = Model::new();
        let want = match case {
            0 => {
                model.pgfsm_stuck = true;
                Error::Timeout
            }
            1 => {
                model.stalled[0] = true;
                Error::Timeout
            }
            2 => {
                model.stalled[4] = true;
                Error::Timeout
            }
            3 => {
                model.drop_fences = true;
                Error::Timeout
            }
            4 => {
                // NBIF aperture closed: refused before the VCPU BO is touched.
                model
                    .regs
                    .insert(NBIO + u64::from(NBIO_DOORBELL_APER_EN) * 4, 0);
                Error::Invalid
            }
            _ => {
                model.stalled[6] = true;
                Error::Timeout
            }
        };
        let (_pool, mut e) = engine(model, 3);
        let result = match run(e.start(firmware(3), None, &mut NoSram)) {
            Err(error) => Err(error),
            Ok(()) if case == 5 => run(e.start_jpeg()),
            Ok(()) => run(e.test_ib()),
        };
        let failed = if case == 5 {
            e.jpeg_state == JpegState::Failed
        } else {
            e.state == State::Failed
        };
        if result != Err(want) || !failed {
            return TestResult::Fail("VCN failure not terminal");
        }
        if case == 2 && (e.proof.dec_ring != [true, true] || e.proof.enc_ring[1] != [false; 2]) {
            return TestResult::Fail("VCN1 encode stall misattributed");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_failures_are_terminal_and_bounded
);

fn vcn_navi22_cancellation_revocation_and_device_loss() -> TestResult {
    // Cancel inside the boot loop of instance 1.
    let mut model = Model::new();
    model.never_boot = [false, true];
    let progress = model.progress.clone();
    let (pool, mut e) = engine(model, 3);
    // Instance 0: CLK_EN, BLK_RST release (2), then instance 1's two.
    if !cancel_at(e.start(firmware(3), None, &mut NoSram), &progress, 4) {
        return TestResult::Fail("VCN1 boot not reached");
    }
    let count = e.hw.io.writes.len();
    if e.state != State::Starting(1)
        || run(e.start(firmware(3), None, &mut NoSram)) != Err(Error::Busy)
        || run(e.test_ib()) != Err(Error::Busy)
        || e.hw.io.writes.len() != count
    {
        return TestResult::Fail("cancelled VCN start replayed");
    }
    drop(e);
    if pool.available() != (4 << 20) - 2 * ((INSTANCE_BYTES + 4095) & !4095) {
        return TestResult::Fail("cancelled VCN memory recycled");
    }
    // Authority revoked by the write that releases VCPU reset.
    let mut model = Model::new();
    let authority: Cap<BusDeviceCap, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    model.revoke = Some((v(0, VCPU_CNTL), VCPU_CLK_EN, authority));
    let (_pool, mut e) = engine(model, 3);
    e.hw.authority = authority;
    let count = |e: &Engine<Model>| e.hw.io.writes.len();
    let result = run(e.start(firmware(3), None, &mut NoSram));
    let after = count(&e);
    if result != Err(Error::Revoked) || e.state != State::Failed {
        return TestResult::Fail("revoked VCN authority not reported");
    }
    if run(e.start(firmware(3), None, &mut NoSram)) != Err(Error::Busy) || count(&e) != after {
        return TestResult::Fail("revoked VCN retried");
    }
    // Surprise removal after a successful start.
    let (_pool, mut e) = engine(Model::new(), 3);
    run(e.start(firmware(3), None, &mut NoSram)).unwrap();
    e.hw.io.gone = true;
    if run(e.test_ib()) != Err(Error::DeviceGone) || e.state != State::Failed {
        return TestResult::Fail("VCN device loss not reported");
    }
    let mut model = Model::new();
    model.gone = true;
    let (_pool, mut e) = engine(model, 1);
    if run(e.start(firmware(1), None, &mut NoSram)) != Err(Error::DeviceGone)
        || e.hw.io.writes.iter().any(|&(a, _)| a == v(0, PGFSM_CONFIG))
    {
        return TestResult::Fail("removed VCN programmed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_cancellation_revocation_and_device_loss
);

fn vcn_navi22_stop_quiesces_without_power_gating() -> TestResult {
    let (_pool, mut e) = engine(Model::new(), 3);
    if run(e.stop()) != Err(Error::Busy) || !e.hw.io.writes.is_empty() {
        return TestResult::Fail("unstarted VCN stopped");
    }
    run(e.start(firmware(3), None, &mut NoSram)).unwrap();
    run(e.start_jpeg()).unwrap();
    run(e.test_ib()).unwrap();
    if run(e.stop()).is_err() || e.state != State::Stopped || e.jpeg_state != JpegState::Stopped {
        return TestResult::Fail("VCN stop failed");
    }
    let m = &e.hw.io;
    for i in [0, 1] {
        for (reg, value) in [
            (STATUS, 0),
            (VCPU_CNTL, VCPU_BLK_RST),
            (RB_ARB_CTRL, RB_ARB_VCPU_DIS),
            (LMI_CTRL2, LMI_CTRL2_STALL_ARB_UMC),
            (SOFT_RESET, SOFT_RESET_LMI | SOFT_RESET_LMI_UMC),
            (CGC_CTRL, 0x105 | CGC_CTRL_MODES),
            (SUVD_CGC_CTRL, SUVD_CGC_CTRL_MODES),
            // JPEG's UVDJ power-down (AMD_PG_SUPPORT_JPEG, as the Navi22
            // flags carry it) is the last PGFSM command on instance 0.
            (
                PGFSM_CONFIG,
                if i == 0 { PGFSM_UVDJ_OFF } else { PGFSM_ALL_ON },
            ),
        ] {
            if m.reg(v(i, reg)) != value {
                return TestResult::Fail("VCN stop register sequence");
            }
        }
    }
    if m.reg(v(0, JMI_CNTL)) != 1
        || m.reg(v(0, JPEG_CGC_GATE)) != 0x1f
        || m.reg(v(0, JPEG_POWER_STATUS)) != 1
        || m.reg(v(0, PGFSM_STATUS)) & PGFSM_UVDJ_STATUS != PGFSM_UVDJ_OFF
        || m.writes
            .iter()
            .filter(|&&(a, _)| a == v(0, PGFSM_CONFIG))
            .count()
            != 3
    {
        return TestResult::Fail("JPEG stop or power gating re-enabled");
    }
    // A busy VCPU never reaches idle: the stop wait is bounded.
    let (_pool, mut e) = engine(Model::new(), 1);
    run(e.start(firmware(1), None, &mut NoSram)).unwrap();
    e.hw.io.regs.insert(v(0, STATUS), 0x5);
    if run(e.stop()) != Err(Error::Timeout) || e.state != State::Failed {
        return TestResult::Fail("busy VCN stop unbounded");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_stop_quiesces_without_power_gating
);

fn vcn_navi22_routes_traps_to_instance_fences() -> TestResult {
    use crate::amdgpu_ih_navi22::{source, Iv};
    let iv = |from: crate::amdgpu_ih_navi22::Source| Iv {
        client: from.client,
        src: from.src,
        ring_id: 0,
        vmid: 0,
        vmid_src: false,
        timestamp: 0,
        timestamp_src: false,
        pasid: 0,
        node_id: 0,
        src_data: [0; 4],
    };
    if fence_engine(&iv(source::VCN0_DEC)) != Some(fence::Engine::Vcn0)
        || fence_engine(&iv(source::VCN0_ENC[1])) != Some(fence::Engine::Vcn0)
        || fence_engine(&iv(source::VCN1_ENC[0])) != Some(fence::Engine::Vcn1)
        || fence_engine(&iv(source::JPEG_DEC)) != Some(fence::Engine::Jpeg)
        || fence_engine(&iv(source::SDMA0_TRAP)).is_some()
        || source::VCN0_DEC.client != 0x10
        || source::VCN1_DEC.client != 0x0e
    {
        return TestResult::Fail("VCN trap decode");
    }
    let mut status = Status {
        state: State::Verified,
        jpeg: JpegState::Absent,
        proof: Proof::default(),
    };
    status.proof.dec_ring = [false, true];
    let sources = interrupt_sources(status);
    if sources != [source::VCN1_DEC, source::VCN1_ENC[0], source::VCN1_ENC[1]] {
        return TestResult::Fail("VCN interrupt sources for harvested VCN0");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_routes_traps_to_instance_fences
);

/// Client jobs on the verified media rings (instance 0, VCN1 harvested as on
/// the RX 6750 XT): each frame is `encode_media`'s Linux order under the
/// user VMID, committed with an HDP flush before the doorbell, continuing the
/// kernel fence sequence; the VM flushes once per generation; a third job
/// waits for the first (`amdgpu_sched_hw_submission`); JPEG runs from a
/// kernel copy at VMID 0.
fn vcn_navi22_client_jobs_frame_flush_and_throttle() -> TestResult {
    use crate::amdgpu_navi22_submit::{encode_media, Ib, MediaFrame, MediaRing, VmRef};
    let (pool, mut e) = engine(Model::new(), 1);
    if run(e.start(firmware(1), None, &mut NoSram)).is_err()
        || run(e.start_jpeg()).is_err()
        || run(e.test_ib()).is_err()
    {
        return TestResult::Fail("media bring-up");
    }
    // The model executes kernel frames only; client frames are recorded.
    e.hw.io.stalled = [true; 7];
    let mut jpeg_ibs = pool.reserve(JPEG_IB_SLOT * 2).unwrap();
    jpeg_ibs.publish();
    let client = Client {
        hub: submit::MediaHub::mmhub_v2_0(0x1a000),
        oss: 0x10a0,
        instances: 1,
        jpeg_ibs: Some(jpeg_ibs),
    };
    // The MMHUB grant: flush (and remap the PASID) or reuse.
    let vm = |flush| VmRef {
        vmid: 3,
        page_table_base: 0x1_2345_6001,
        pasid: 0x42,
        flush,
        map_pasid: flush,
    };
    let ibs = [Ib {
        va: 0x7000_0010_0000,
        dwords: 16,
        flags: 0,
    }];
    let (base, map, seq0) = {
        let i = e.vcn[0].as_ref().unwrap();
        (i.address(0), i.memory.mapping(), i.dec.seq)
    };
    let mut frames = Vec::new();
    for flush in [true, false] {
        let from = e.vcn[0].as_ref().unwrap().dec.wptr;
        let Ok(seq) = e.submit_client(&client, MediaRing::Dec, vm(flush), &ibs, &[]) else {
            return TestResult::Fail("decode client job refused");
        };
        let to = e.vcn[0].as_ref().unwrap().dec.wptr;
        frames.push((seq, e.hw.io.ring(mc(map, DEC_RING), from, to), to));
    }
    for (k, (seq, words, to)) in frames.iter().enumerate() {
        let want = encode_media(&MediaFrame {
            ring: MediaRing::Dec,
            hub: submit::MediaHub::mmhub_v2_0(0x1a000),
            hdp: Some((HDP / 4) as u32),
            engine: 0,
            flush: (k == 0).then_some(vm(true)),
            pasid_map: (k == 0).then_some((0x10a0 + 0x10 + 3, 0x42)),
            vmid: 3,
            ibs: &ibs,
            fence: base + FENCE[0],
            seq: *seq,
            ring_base: base + DEC_RING,
        });
        let pad = &words[want.len().min(words.len())..];
        if *seq != seq0 + 1 + k as u32
            || words[..want.len().min(words.len())] != want[..]
            || to % 16 != 0
            || pad
                .chunks(2)
                .any(|p| p != [cmd::packet0(cmd::INTERNAL_NOP), 0])
        {
            return TestResult::Fail("decode client frame/sequence");
        }
    }
    // amdgpu_ib_schedule's HDP flush and invalidate ride in every frame as
    // WRITE_REGs: the remapped HDP_MEM_FLUSH_CNTL and this layout's
    // HDP_READ_CACHE_INVALIDATE.
    let wreg = |byte: u32, value: u32| {
        [
            cmd::packet0(cmd::INTERNAL_DATA0),
            byte,
            cmd::packet0(cmd::INTERNAL_DATA1),
            value,
            cmd::packet0(cmd::INTERNAL_CMD),
            cmd::DEC_KMD | (4 << 1),
        ]
    };
    let (hdp_flush, hdp_invalidate) = (wreg(0x7f000, 0), wreg((HDP + 0xd1 * 4) as u32, 1));
    if frames.iter().any(|(_, words, _)| {
        !words.windows(6).any(|w| w == hdp_flush) || !words.windows(6).any(|w| w == hdp_invalidate)
    }) {
        return TestResult::Fail("decode client frame without the HDP flush/invalidate");
    }
    let m = &e.hw.io;
    let last = frames[1].2;
    if m.doorbells.last() != Some(&(doorbell::dec(0), last)) || m.word(mc(map, WPTR[0])) != last {
        return TestResult::Fail("decode commit: shadow wptr and doorbell");
    }
    // Two outstanding: the third waits for the first fence.
    let third = e.submit_client(&client, MediaRing::Dec, vm(true), &ibs, &[]);
    if third != Err(Error::Busy) || e.vcn[0].as_ref().unwrap().dec.seq != seq0 + 2 {
        return TestResult::Fail("third outstanding decode job not throttled");
    }
    e.hw.io.put(mc(map, FENCE[0]), seq0 + 1);
    let from = e.vcn[0].as_ref().unwrap().dec.wptr;
    if e.submit_client(&client, MediaRing::Dec, vm(true), &ibs, &[]) != Ok(seq0 + 3) {
        return TestResult::Fail("decode job after the throttle fence");
    }
    let to = e.vcn[0].as_ref().unwrap().dec.wptr;
    // A flushing grant: insert_start then the semaphore wait.
    let words = e.hw.io.ring(mc(map, DEC_RING), from, to);
    if words.get(4..6) != Some(&[cmd::packet0(cmd::INTERNAL_DATA0), (0x1a000 + 0x6d1) << 2][..]) {
        return TestResult::Fail("new VM generation not flushed");
    }
    // Encode ring 0: MMHUB engine 1, frame starts with the semaphore wait.
    let enc_from = e.vcn[0].as_ref().unwrap().enc[0].wptr;
    if e.submit_client(&client, MediaRing::Enc(0), vm(true), &ibs, &[])
        .is_err()
    {
        return TestResult::Fail("encode client job refused");
    }
    let enc_to = e.vcn[0].as_ref().unwrap().enc[0].wptr;
    let words = e.hw.io.ring(mc(map, ENC_RING[0]), enc_from, enc_to);
    if words.get(..4) != Some(&[0xc, (0x1a000 + 0x6d1 + 1) << 2, 1, 1][..]) || enc_to % 64 != 0 {
        return TestResult::Fail("encode client frame");
    }
    // JPEG: the copy lands in slot seq % 2 and the frame fetches it at VMID 0.
    let copy = alloc::vec![0x6000_0000, 0, 0x4000, 7];
    let user = [Ib {
        va: 0x7000_0030_0000,
        dwords: 4,
        flags: 0,
    }];
    let (jbase, jmap, jfrom) = {
        let j = e.jpeg.as_ref().unwrap();
        (j.memory.address(), j.memory.mapping(), j.ring.wptr)
    };
    let mismatch = [alloc::vec![0x6000_0000, 0]];
    if e.submit_client(&client, MediaRing::Jpeg, vm(true), &user, &mismatch) != Err(Error::Invalid)
    {
        return TestResult::Fail("JPEG copy/IB mismatch accepted");
    }
    let Ok(seq) = e.submit_client(
        &client,
        MediaRing::Jpeg,
        vm(true),
        &user,
        core::slice::from_ref(&copy),
    ) else {
        return TestResult::Fail("JPEG client job refused");
    };
    let pool_ibs = client.jpeg_ibs.as_ref().unwrap();
    let at = u64::from(seq % 2) * JPEG_IB_SLOT;
    let jto = e.jpeg.as_ref().unwrap().ring.wptr;
    let words = e.hw.io.ring(mc(jmap, 0), jfrom, jto);
    let stored: Vec<u32> = (0..4)
        .map(|k| e.hw.io.word(mc(pool_ibs.mapping(), at + k * 4)))
        .collect();
    let (ib_low, ib_high) = (
        (pool_ibs.address() + at) as u32,
        ((pool_ibs.address() + at) >> 32) as u32,
    );
    // Frame: start(4) + flush + start(4), then the IB packet group.
    let ib_group = words
        .iter()
        .position(|&w| w == 0x4149)
        .map(|p| &words[p..p + 12]);
    if seq != 1
        || stored != copy
        || ib_group
            != Some(
                &[
                    0x4149,
                    3 << 3,
                    0x40cf,
                    0,
                    0x40d1,
                    0x333,
                    0x40e8,
                    ib_low,
                    0x40e9,
                    ib_high,
                    0x4082,
                    4,
                ][..],
            )
        || !words.contains(&((jbase + JPEG_FENCE) as u32))
    {
        return TestResult::Fail("JPEG client frame / kernel copy");
    }
    // A JPEG job beyond the kernel slot is refused before any ring write.
    let huge = [Ib {
        va: 0x7000_0030_0000,
        dwords: (JPEG_IB_SLOT / 4 + 2) as u32,
        flags: 0,
    }];
    let big = [alloc::vec![0u32; huge[0].dwords as usize]];
    if e.submit_client(&client, MediaRing::Jpeg, vm(true), &huge, &big) != Err(Error::Invalid)
        || e.jpeg.as_ref().unwrap().ring.wptr != jto
    {
        return TestResult::Fail("oversize JPEG job reached the ring");
    }
    // Kernel-VMID and empty jobs never reach validation's far side.
    if e.submit_client(
        &client,
        MediaRing::Dec,
        VmRef {
            vmid: 0,
            ..vm(true)
        },
        &ibs,
        &[],
    ) != Err(Error::Invalid)
        || e.submit_client(&client, MediaRing::Dec, vm(true), &[], &[]) != Err(Error::Invalid)
    {
        return TestResult::Fail("VMID 0 or empty media job accepted");
    }
    // All-ones is a valid sequence on every media fence. JPEG retains zero
    // at wrap so its two seq % 2 IB slots continue alternating.
    for ring in [
        MediaRing::Dec,
        MediaRing::Enc(0),
        MediaRing::Enc(1),
        MediaRing::Jpeg,
    ] {
        let (_, map, _, at) = e.client_ring(ring).unwrap();
        e.hw.io.put(mc(map, at), u32::MAX);
        if e.client_fences(ring).map(|f| f.0) != Ok(u32::MAX) {
            return TestResult::Fail("media all-ones fence mistaken for device loss");
        }
    }
    e.jpeg.as_mut().unwrap().ring.seq = u32::MAX;
    let copied = alloc::vec![0x6000_0000, 0, 0x4000, 7];
    if e.submit_client(&client, MediaRing::Jpeg, vm(true), &user, &[copied]) != Ok(0) {
        return TestResult::Fail("JPEG wrap lost alternating kernel IB slots");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_client_jobs_frame_flush_and_throttle
);

/// Linux arms drm_sched's `video_timeout` when a media job starts on its
/// ring, and `amdgpu_job_timedout` compares the ring's emitted and signalled
/// sequences. A client media job wakes the hang detector, and each client
/// ring is sampled on its own: its last sequence and its fence writeback.
/// A ring that failed its IB test takes no job and is not sampled.
fn vcn_navi22_client_jobs_are_sampled_for_the_job_timeout() -> TestResult {
    use crate::amdgpu_navi22_submit::{Ib, MediaRing, VmRef};
    use crate::amdgpu_navi22_tdr::Progress;
    let mut model = Model::new();
    model.drop_enc_fence[0][1] = true;
    let (pool, mut e) = engine(model, 1);
    if run(e.start(firmware(1), None, &mut NoSram)).is_err() || run(e.start_jpeg()).is_err() {
        return TestResult::Fail("media bring-up");
    }
    if run(e.test_ib()) != Err(Error::Timeout)
        || e.state != State::Verified
        || e.client_ready(MediaRing::Enc(1))
    {
        return TestResult::Fail("encode ring 1 should fail its IB test alone");
    }
    // Client frames are recorded, not executed: the job never completes.
    e.hw.io.stalled = [true; 7];
    let mut jpeg_ibs = pool.reserve(JPEG_IB_SLOT * 2).unwrap();
    jpeg_ibs.publish();
    let client = Client {
        hub: submit::MediaHub::mmhub_v2_0(0x1a000),
        oss: 0x10a0,
        instances: 1,
        jpeg_ibs: Some(jpeg_ibs),
    };
    let vm = VmRef {
        vmid: 3,
        page_table_base: 0x1_2345_6001,
        pasid: 0x42,
        flush: true,
        map_pasid: true,
    };
    let ibs = [Ib {
        va: 0x7000_0010_0000,
        dwords: 16,
        flags: 0,
    }];
    let _ = crate::amdgpu_navi22_tdr::__take_job_emitted();
    let Ok(seq) = e.submit_client(&client, MediaRing::Dec, vm, &ibs, &[]) else {
        return TestResult::Fail("decode client job refused");
    };
    if !crate::amdgpu_navi22_tdr::__take_job_emitted() {
        return TestResult::Fail("a media job did not arm the job timeout");
    }
    let progress = |ring: MediaRing, emitted, signaled| Progress {
        engine: if ring == MediaRing::Jpeg {
            fence::Engine::Jpeg
        } else {
            fence::Engine::Vcn0
        },
        media: Some(ring),
        emitted,
        signaled,
    };
    let Ok(samples) = e.client_progress(0xf) else {
        return TestResult::Fail("client ring sample refused");
    };
    if samples
        != [
            progress(MediaRing::Dec, seq, seq - 1),
            progress(MediaRing::Enc(0), 2, 2),
            progress(MediaRing::Jpeg, 0, 0),
        ]
    {
        return TestResult::Fail("client media rings are not sampled for the job timeout");
    }
    if e.client_progress(1 << MediaRing::Dec.index()) != Ok(alloc::vec![samples[0]]) {
        return TestResult::Fail("a ring outside the client set was sampled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22/job-timeout",
    vcn_navi22_client_jobs_are_sampled_for_the_job_timeout
);

/// A ring that never finishes is reported with what Linux's VCN 3.0 dump
/// reads (`vcn_reg_list_3_0`, `amdgpu_vcn_dump_ip_state`: power and PGFSM
/// state, the DPG LMA window and pause, the VCPU context id and its last
/// GPCOM command and data, every ring's base, size and pointers), the LMI
/// and VCPU control state, the fw_shared queue modes and decode pointers
/// the firmware works from, and the command at the stuck read pointer.
/// That separates a firmware wedged inside a command from one that never
/// fetched the ring.
fn vcn_navi22_ring_timeout_snapshot_reads_linux_vcn3_dump() -> TestResult {
    let (_pool, mut e, mut psp) = dpg_engine(1);
    if run(e.start(firmware(1), None, &mut psp)).is_err() {
        return TestResult::Fail("DPG start");
    }
    // Encode ring 0 passed its ring test, then stops fetching.
    e.hw.io.stalled[1] = true;
    if run(e.test_ib()) != Err(Error::Timeout) {
        return TestResult::Fail("the stalled encode IB test passed");
    }
    let Ok(s) = e.ring_snapshot(0, 1) else {
        return TestResult::Fail("snapshot refused");
    };
    let inst = e.vcn[0].as_ref().unwrap();
    let ring0 = inst.address(ENC_RING[0]);
    let ib = inst.address(IBS[2]);
    let value = |name: &str| {
        TIMEOUT_REGS
            .iter()
            .position(|(n, _)| *n == name)
            .map(|k| s.regs[k])
    };
    for name in [
        "POWER_STATUS",
        "STATUS",
        "CONTEXT_ID",
        "CONTEXT_ID2",
        "GPCOM_VCPU_DATA0",
        "GPCOM_VCPU_DATA1",
        "GPCOM_VCPU_CMD",
        "RB_BASE_HI",
        "RB_BASE_LO",
        "RB_BASE_HI2",
        "RB_BASE_LO2",
        "RB_RPTR",
        "RB_WPTR",
        "RB_RPTR2",
        "RB_WPTR2",
        "RB_SIZE",
        "RB_SIZE2",
        "PGFSM_CONFIG",
        "PGFSM_STATUS",
        "DPG_LMA_CTL",
        "DPG_LMA_DATA",
        "DPG_LMA_MASK",
        "DPG_PAUSE",
        "RBC_RB_RPTR",
        "RBC_RB_WPTR",
        "VCPU_CNTL",
        "SOFT_RESET",
        "LMI_CTRL2",
        "LMI_STATUS",
    ] {
        if value(name).is_none() {
            return TestResult::Fail("the timeout report lacks a VCN 3.0 dump register");
        }
    }
    if (s.rptr, s.wptr, s.observed, s.shadow) != (0x40, 0xc0, 0, 0xc0)
        || value("RB_BASE_LO") != Some(ring0 as u32)
        || value("RB_SIZE") != Some(RING_DW)
        || value("RB_RPTR2") != Some(0xc0)
        || value("RBC_RB_RPTR") != Some(0x50)
    {
        return TestResult::Fail("timeout snapshot registers");
    }
    // fw_shared: no ring reset pending, the decode pointers the firmware
    // restores from; then the VCN_ENC_CMD_IB the encoder sits on.
    if s.shared != [0, 0x50, 0x50] {
        return TestResult::Fail("timeout snapshot fw_shared modes and decode pointers");
    }
    if s.at_rptr != [cmd::ENC_IB, 0, ib as u32, (ib >> 32) as u32, 13] {
        return TestResult::Fail("timeout snapshot of the command at the read pointer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22/timeout-report",
    vcn_navi22_ring_timeout_snapshot_reads_linux_vcn3_dump
);

fn dpg_engine(instances: u8) -> (Pool, Engine<Model>, FakePsp) {
    let model = Model::new();
    let psp = FakePsp::new(&model);
    let (pool, mut e) = engine(model, instances);
    e.mode = StartMode::Dpg;
    (pool, e, psp)
}

struct RuntimePm {
    psp: FakePsp,
    commands: Vec<([bool; 2], bool)>,
    /// `amdgpu_dpm_enable_jpeg` requests, in order.
    jpeg: Vec<bool>,
    gated: bool,
    stall: Option<bool>,
    fail: bool,
}
impl SramLoader for RuntimePm {
    async fn load_sram(&mut self, i: usize, words: &[u32]) -> Result<(), Error> {
        self.psp.load_sram(i, words).await
    }
}
impl idle::Control for RuntimePm {
    async fn power(&mut self, instances: [bool; 2], on: bool) -> Result<bool, Error> {
        self.commands.push((instances, on));
        if self.stall == Some(on) {
            core::future::pending::<()>().await;
        }
        if self.fail {
            return Err(Error::Power(crate::amdgpu_smu_navi22::Error::Rejected(
                0xfd,
            )));
        }
        Ok(self.gated)
    }
    async fn power_jpeg(&mut self, on: bool) -> Result<bool, Error> {
        self.jpeg.push(on);
        Ok(self.gated)
    }
}
fn runtime_engine(mode: StartMode, gated: bool) -> (Pool, Engine<Model>, RuntimePm) {
    let (pool, mut e, psp) = dpg_engine(3);
    e.mode = mode;
    let mut pm = RuntimePm {
        psp,
        commands: Vec::new(),
        jpeg: Vec::new(),
        gated,
        stall: None,
        fail: false,
    };
    run(e.start(firmware(3), None, &mut pm)).unwrap();
    run(e.start_jpeg()).unwrap();
    run(e.test_ib()).unwrap();
    (pool, e, pm)
}
/// A media client over the model's MMHUB, and one 16-dword client IB under
/// a flushing MMHUB grant.
fn media_client(pool: &Pool) -> Client {
    let mut jpeg_ibs = pool.reserve(JPEG_IB_SLOT * 2).unwrap();
    jpeg_ibs.publish();
    Client {
        hub: submit::MediaHub::mmhub_v2_0(0x1a000),
        oss: 0x10a0,
        instances: 1,
        jpeg_ibs: Some(jpeg_ibs),
    }
}
fn client_job() -> (
    crate::amdgpu_navi22_submit::VmRef,
    [crate::amdgpu_navi22_submit::Ib; 1],
) {
    (
        crate::amdgpu_navi22_submit::VmRef {
            vmid: 3,
            page_table_base: 0x1_2345_6001,
            pasid: 0x42,
            flush: true,
            map_pasid: true,
        },
        [crate::amdgpu_navi22_submit::Ib {
            va: 0x7000_0010_0000,
            dwords: 16,
            flags: 0,
        }],
    )
}

/// `amdgpu_job_timedout` on a VCN 3.0 ring resets the instance alone
/// (`amdgpu_vcn_ring_reset` -> `amdgpu_vcn_reset_engine`): `vcn_v3_0_reset`
/// stops it (`vcn_v3_0_stop`, PowerDownVcn), enables clock gating and, with
/// `AMD_PG_SUPPORT_VCN` (the DPG configuration), static power gating (every
/// tile off), then starts it (PowerUpVcn, `vcn_v3_0_start`); the decode and
/// encode rings are ring-tested and every outstanding fence of the instance
/// is force-completed with `-ECANCELED`. The instance's rings keep serving
/// clients. The static start restores each encode ring's pointers to the
/// ring's write pointer, as `vcn_v3_0_start` does, so nothing already run
/// runs again.
fn vcn3_timed_out_job_resets_the_instance_like_amdgpu_vcn_reset_engine() -> TestResult {
    use crate::amdgpu_navi22_submit::MediaRing;
    for mode in [StartMode::Dpg, StartMode::Static] {
        let (pool, mut e, mut pm) = runtime_engine(mode, true);
        let client = media_client(&pool);
        let (vm, ibs) = client_job();
        let sessions = |m: &Model| {
            m.work
                .iter()
                .filter(|w| matches!(w, Work::Session(0, ..)))
                .count()
        };
        let ran = sessions(&e.hw.io);
        // VCN0's VCPU stops: no ring of the instance runs any more.
        e.hw.io.wedged[0] = true;
        let dec = e.submit_client(&client, MediaRing::Dec, vm, &ibs, &[]);
        let enc = e.submit_client(&client, MediaRing::Enc(0), vm, &ibs, &[]);
        if dec != Ok(3) || enc != Ok(3) {
            return TestResult::Fail("client jobs refused before the hang");
        }
        pm.commands.clear();
        let writes = e.hw.io.writes.len();
        let mut cancelled = Vec::new();
        if run(e.reset_instance(&mut pm, 0, |c| cancelled.extend_from_slice(c))).is_err() {
            return TestResult::Fail("the VCN engine reset failed");
        }
        let m = &e.hw.io;
        if m.wedged[0] || pm.commands != [([true, false], false), ([true, false], true)] {
            return TestResult::Fail("the reset did not power VCN0 down and up again");
        }
        // vcn_v3_0_enable_static_power_gating powers every tile off (DPG).
        let off = m.writes[writes..]
            .iter()
            .any(|&w| w == (v(0, PGFSM_CONFIG), 0x2a2a_aaaa));
        if (mode == StartMode::Dpg) != off {
            return TestResult::Fail("static power gating in the reset");
        }
        if cancelled != [(MediaRing::Dec, 2, 3), (MediaRing::Enc(0), 2, 3)] {
            return TestResult::Fail("the reset did not report the outstanding client work");
        }
        let inst = e.vcn[0].as_ref().unwrap();
        let map = inst.memory.mapping();
        let fences = FENCE.map(|at| m.word(mc(map, at)));
        if fences != [3, 3, 2] {
            return TestResult::Fail("the reset did not force-complete the instance's fences");
        }
        // Ring tests ran on the restarted rings, and nothing ran twice.
        let rptr = [
            m.reg(v(0, RBC_RB_RPTR)),
            m.reg(v(0, RB_RPTR[0])),
            m.reg(v(0, RB_RPTR[1])),
        ];
        if rptr != [inst.dec.wptr, inst.enc[0].wptr, inst.enc[1].wptr]
            || m.reg(v(0, SCRATCH9)) != 0xdead_beef
            || sessions(m) != ran
        {
            return TestResult::Fail("ring tests after the reset, or stale commands re-ran");
        }
        if e.state != State::Verified
            || e.runtime.phase != idle::Phase::Awake
            || MediaRing::ALL.iter().any(|&r| !e.client_ready(r))
            || (mode == StartMode::Dpg && !e.paused[0])
        {
            return TestResult::Fail("the media rings are not offered after the reset");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22/engine-reset",
    vcn3_timed_out_job_resets_the_instance_like_amdgpu_vcn_reset_engine
);

/// An instance that does not come back from `vcn_v3_0_reset` fails its
/// ring test: the reset fails (Linux then sets `-ETIME` and recovers the
/// GPU), nothing is force-completed and the engine is no longer usable.
fn vcn3_engine_reset_that_does_not_restart_fails() -> TestResult {
    use crate::amdgpu_navi22_submit::MediaRing;
    let (pool, mut e, mut pm) = runtime_engine(StartMode::Dpg, true);
    let client = media_client(&pool);
    let (vm, ibs) = client_job();
    e.hw.io.wedged[0] = true;
    if e.submit_client(&client, MediaRing::Dec, vm, &ibs, &[]) != Ok(3) {
        return TestResult::Fail("client job refused before the hang");
    }
    e.hw.io.never_boot[0] = true;
    let mut called = false;
    if run(e.reset_instance(&mut pm, 0, |_| called = true)) != Err(Error::Timeout)
        || called
        || e.state != State::Failed
    {
        return TestResult::Fail("a reset whose ring test failed did not fail");
    }
    let inst = e.vcn[0].as_ref().unwrap();
    if e.hw.io.word(mc(inst.memory.mapping(), FENCE[0])) != 2 {
        return TestResult::Fail("a failed reset force-completed fences");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22/engine-reset",
    vcn3_engine_reset_that_does_not_restart_fails
);

fn vcn3_idle_resume_preserves_context_fences_and_jpeg() -> TestResult {
    for mode in [StartMode::Dpg, StartMode::Static] {
        for gated in [false, true] {
            let (_pool, mut e, mut pm) = runtime_engine(mode, gated);
            let marker = e.vcn[0].as_ref().unwrap().address(SHARED + 0x80);
            e.hw.io.put(marker, 0x1234_5678);
            let before = e.vcn[0].as_ref().unwrap();
            let seq = [before.dec.seq, before.enc[0].seq, before.enc[1].seq];
            assert!(!run(e.idle(&mut pm, 0)).unwrap());
            assert!(!run(e.idle(&mut pm, 999_999_999)).unwrap());
            assert!(pm.commands.is_empty());
            assert!(run(e.idle(&mut pm, 1_000_000_000)).unwrap());
            assert_eq!(e.runtime.phase, idle::Phase::Asleep);
            assert_eq!(e.paused, [false; 2]);
            assert_eq!(e.jpeg_state, JpegState::Verified);
            assert_eq!(pm.commands, [([true, true], false)]);
            run(e.begin_use(&mut pm, MediaRing::Enc(0), 2_000_000_000)).unwrap();
            assert_eq!(e.runtime.phase, idle::Phase::Awake);
            assert_eq!(e.hw.io.word(marker), 0x1234_5678);
            let after = e.vcn[0].as_ref().unwrap();
            assert_eq!([after.dec.seq, after.enc[0].seq, after.enc[1].seq], seq);
            assert_eq!(pm.commands.len(), if gated { 2 } else { 1 });
            if gated {
                assert_eq!(pm.commands[1], ([true, true], true));
            }
            if mode == StartMode::Dpg {
                assert!(e.paused[0]);
            }
            run(e.test_enc_ib(0, 0)).unwrap();
            assert_ne!(e.vcn[0].as_ref().unwrap().enc[0].seq, seq[1]);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn3_idle_resume_preserves_context_fences_and_jpeg
);

fn vcn3_idle_uses_physical_fences_and_releases_only_idle_encode_pause() -> TestResult {
    let (_pool, mut e, mut pm) = runtime_engine(StartMode::Dpg, true);
    let inst = e.vcn[0].as_mut().unwrap();
    inst.enc[0].seq += 1;
    let enc_seq = inst.enc[0].seq;
    let enc_at = inst.address(FENCE[1]);
    assert!(!run(e.idle(&mut pm, 0)).unwrap());
    assert!(!run(e.idle(&mut pm, 1_000_000_000)).unwrap());
    assert!(e.paused[0] && pm.commands.is_empty());
    e.hw.io.put(enc_at, enc_seq);
    let inst = e.vcn[0].as_mut().unwrap();
    inst.dec.seq += 1;
    let dec_seq = inst.dec.seq;
    let dec_at = inst.address(FENCE[0]);
    assert!(!run(e.idle(&mut pm, 1_000_000_000)).unwrap());
    assert!(!e.paused[0] && pm.commands.is_empty());
    e.hw.io.put(dec_at, dec_seq);
    assert!(run(e.idle(&mut pm, 1_000_000_000)).unwrap());
    assert_eq!(pm.commands, [([true, true], false)]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn3_idle_uses_physical_fences_and_releases_only_idle_encode_pause
);

fn vcn3_cancelled_idle_or_resume_never_replays_power_transitions() -> TestResult {
    for on in [false, true] {
        let (_pool, mut e, mut pm) = runtime_engine(StartMode::Dpg, true);
        run(e.idle(&mut pm, 0)).unwrap();
        if on {
            assert!(run(e.idle(&mut pm, 1_000_000_000)).unwrap());
        }
        pm.stall = Some(on);
        if on {
            let mut f = alloc::boxed::Box::pin(e.begin_use(&mut pm, MediaRing::Dec, 2_000_000_000));
            assert!(f
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending());
        } else {
            let mut f = alloc::boxed::Box::pin(e.idle(&mut pm, 1_000_000_000));
            assert!(f
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending());
        }
        let writes = e.hw.io.writes.len();
        let commands = pm.commands.len();
        assert_eq!(run(e.stop()), Err(Error::DeviceGone));
        assert_eq!(
            run(e.begin_use(&mut pm, MediaRing::Dec, 3_000_000_000)),
            Err(Error::DeviceGone)
        );
        assert_eq!(e.state, State::Failed);
        assert_eq!(e.hw.io.writes.len(), writes);
        assert_eq!(pm.commands.len(), commands);
    }
    let (_pool, mut e, mut pm) = runtime_engine(StartMode::Dpg, true);
    run(e.idle(&mut pm, 0)).unwrap();
    pm.fail = true;
    assert!(run(e.idle(&mut pm, 1_000_000_000)).is_err());
    assert_eq!(e.state, State::Failed);
    // Hardware must be quiet before PMFW can cut power.
    let (_pool, mut e, mut pm) = runtime_engine(StartMode::Static, true);
    run(e.idle(&mut pm, 0)).unwrap();
    e.hw.io.regs.insert(v(0, STATUS), 0x5);
    assert_eq!(run(e.idle(&mut pm, 1_000_000_000)), Err(Error::Timeout));
    assert!(pm.commands.is_empty());
    assert_eq!(e.state, State::Failed);
    // A lost power feature or a rejected PSP restore cannot reopen clients.
    for lost_feature in [true, false] {
        let (_pool, mut e, mut pm) = runtime_engine(StartMode::Dpg, true);
        run(e.idle(&mut pm, 0)).unwrap();
        assert!(run(e.idle(&mut pm, 1_000_000_000)).unwrap());
        if lost_feature {
            pm.gated = false;
        } else {
            pm.psp.refuse = true;
        }
        assert!(run(e.begin_use(&mut pm, MediaRing::Dec, 2_000_000_000)).is_err());
        assert_eq!(e.state, State::Failed);
        assert_eq!(e.runtime.phase, idle::Phase::Failed);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn3_cancelled_idle_or_resume_never_replays_power_transitions
);
fn vcn_navi22_dpg_offsets_follow_soc15_dpg_mode_offset() -> TestResult {
    let l = layout(3);
    // Video registers of either instance share internal offsets from 0;
    // always-on registers (below 0x80) map into 0x30000 bytes.
    for i in [0, 1] {
        if dpg_offset(l.reg(i, VCPU_CNTL)) != 0xd6
            || dpg_offset(l.reg(i, CGC_CTRL)) != 0x0a
            || dpg_offset(l.reg(i, LMI_VCPU_CACHE_BAR_LOW)) != 0x3bc
            || dpg_offset(l.reg(i, GFX10_ADDR_CONFIG)) != 0xc04a
            || dpg_offset(l.reg(i, POWER_STATUS)) != 0xc004
        {
            return TestResult::Fail("DPG internal offset");
        }
    }
    // Outside every VCN range the SOC offset passes through.
    if dpg_offset(0x10_0000 + 0x40) != 0x10 {
        return TestResult::Fail("DPG offset outside VCN ranges");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_dpg_offsets_follow_soc15_dpg_mode_offset
);

fn vcn_navi22_dpg_start_programs_the_vcpu_through_psp() -> TestResult {
    let (_pool, mut e, mut psp) = dpg_engine(3);
    if run(e.start(firmware(3), None, &mut psp)).is_err() || e.state != State::Running {
        return TestResult::Fail("DPG start failed");
    }
    if psp.loads != [0, 1] || e.paused != [true, true] {
        return TestResult::Fail("one SRAM load and an encode pause per instance");
    }
    {
        let m = &e.hw.io;
        // PSP owns the VCPU and cache windows: no direct write, and no
        // static PGFSM power-up or VCPU boot poll.
        let direct = [
            VCPU_CNTL,
            LMI_VCPU_CACHE_BAR_LOW,
            VCPU_CACHE_SIZE0,
            LMI_VCPU_NC0_BAR_LOW,
            PGFSM_CONFIG,
            CGC_GATE,
        ];
        if m.writes
            .iter()
            .any(|&(a, _)| (0..2).any(|i| direct.iter().any(|&r| a == v(i, r))))
        {
            return TestResult::Fail("DPG start wrote a PSP-owned register directly");
        }
        for i in [0, 1] {
            let inst = e.vcn[i].as_ref().unwrap();
            let words = m.sram.borrow()[&i].clone();
            // Clock gating first, the PSP size-check NOP last; the VCPU is
            // held in reset until the list releases it.
            if words.len() != 70
                || words[..2] != [0x0a, CGC_CTRL_DYN]
                || words[8..10] != [0xd6, VCPU_CNTL_DPG | VCPU_BLK_RST]
                || words[64..66] != [0xd6, VCPU_CNTL_DPG]
                || words[68..] != [0xd6, VCPU_CNTL_DPG]
                || m.dpg_reg(i, LMI_CTRL) != Some(LMI_CTRL_DPG)
                || m.dpg_reg(i, LMI_VCPU_CACHE2_BAR_LOW) != Some(inst.address(CONTEXT) as u32)
                || m.dpg_shared(i) != inst.address(SHARED)
                || m.dpg_reg(i, REG_XX_MASK) != Some(0x10)
                || m.dpg_reg(i, RBC_XX_IB_REG_CHECK) != Some(3)
            {
                return TestResult::Fail("DPG register list");
            }
            let power = m.reg(v(i, POWER_STATUS));
            let shared = mc(inst.memory.mapping(), SHARED);
            if power & (POWER_PG_MODE | POWER_PG_EN | POWER_STALL_DPG)
                != POWER_PG_MODE | POWER_PG_EN
                || m.reg(v(i, RBC_RB_CNTL)) != RBC_RB_CNTL_IDLE
                || m.reg(v(i, LMI_RBC_RB_BAR_LOW)) != inst.address(DEC_RING) as u32
                || m.reg(v(i, RB_BASE_LO[1])) != inst.address(ENC_RING[1]) as u32
                || m.reg(v(i, RB_SIZE[0])) != RING_DW
                || m.reg(v(i, SCRATCH9)) != 0xdead_beef
                || m.word(shared + shared::QUEUE_MODES) != 0
                || m.word(shared + shared::RB_WPTR) != inst.dec.wptr
                || m.reg(v(i, SCRATCH2)) != inst.dec.wptr
            {
                return TestResult::Fail("DPG power, ring or fw_shared state");
            }
        }
    }
    if run(e.test_ib()).is_err() || e.state != State::Verified {
        return TestResult::Fail("DPG IB tests");
    }
    if e.proof.dec_ring != [true; 2] || e.proof.enc_ring != [[true; 2]; 2] {
        return TestResult::Fail("DPG ring proof");
    }
    if run(e.stop()).is_err() || e.state != State::Stopped || e.paused != [false; 2] {
        return TestResult::Fail("DPG stop failed");
    }
    for i in [0, 1] {
        let power = e.hw.io.reg(v(i, POWER_STATUS));
        if power & POWER_PG_MODE != 0 || e.hw.io.reg(v(i, DPG_PAUSE)) & DPG_PAUSE_REQ != 0 {
            return TestResult::Fail("DPG stop left dynamic power gating or the pause");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_dpg_start_programs_the_vcpu_through_psp
);

fn vcn_navi22_dpg_failures_are_terminal() -> TestResult {
    // PSP refuses the list: nothing reaches a ring.
    let (_pool, mut e, mut psp) = dpg_engine(1);
    psp.refuse = true;
    if run(e.start(firmware(1), None, &mut psp))
        != Err(Error::Sram(crate::amdgpu_psp_ring::Error::Rejected(0xa)))
        || e.state != State::Failed
        || !e.hw.io.doorbells.is_empty()
    {
        return TestResult::Fail("refused SRAM load");
    }
    // A VCPU that never runs fails the decode ring test, bounded.
    let (_pool, mut e, mut psp) = dpg_engine(1);
    e.hw.io.never_boot[0] = true;
    if run(e.start(firmware(1), None, &mut psp)) != Err(Error::Timeout)
        || e.state != State::Failed
        || e.paused[0]
    {
        return TestResult::Fail("DPG VCPU that never ran");
    }
    // An unacknowledged pause leaves the encode rings unprogrammed.
    let (_pool, mut e, mut psp) = dpg_engine(1);
    e.hw.io.pause_stuck = true;
    if run(e.start(firmware(1), None, &mut psp)) != Err(Error::Timeout)
        || e.state != State::Failed
        || !e.proof.dec_ring[0]
        || e.proof.enc_ring[0] != [false; 2]
        || e.hw.io.reg(v(0, RB_SIZE[0])) != 0
    {
        return TestResult::Fail("unacknowledged DPG pause");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_dpg_failures_are_terminal
);

/// `amdgpu_vcn_enc_get_create_msg` / `_destroy_msg` write 13 dwords of
/// packages (session info, task info, op) into a 16-dword IB and submit
/// `ib->length_dw`, 13: `vcn_v2_0_enc_ring_emit_ib` names exactly the
/// packages. An IB that names 16 makes the firmware walk a zero-sized
/// package after the op. That is the RX 6750 XT's VCN0 at boot: both encode
/// rings passed their ring tests, then never left their first IB-test IB
/// (RPTR 0x40, WPTR 0xc0, fence 0, POWER_STATUS 2) and the VCPU stopped
/// serving its decode ring as well.
fn vcn_navi22_encode_ib_names_only_its_packages() -> TestResult {
    let (_pool, mut e, mut psp) = dpg_engine(1);
    if run(e.start(firmware(1), None, &mut psp)).is_err() || e.state != State::Running {
        return TestResult::Fail("DPG start");
    }
    let result = run(e.test_ib());
    let m = &e.hw.io;
    let rptr = [m.reg(v(0, RB_RPTR[0])), m.reg(v(0, RB_RPTR[1]))];
    if m.wedged[0] || rptr != [0xc0, 0xc0] {
        return TestResult::Fail(
            "the encode IB test wedged VCN0 in its first IB (RPTR 0x40, WPTR 0xc0, fence 0)",
        );
    }
    if result.is_err() || e.state != State::Verified || e.proof.enc_ib[0] != [2, 2] {
        return TestResult::Fail("encode IB tests");
    }
    let inst = e.vcn[0].as_ref().unwrap();
    let map = inst.memory.mapping();
    for (j, &ring) in ENC_RING.iter().enumerate() {
        // Two submissions after the ring test, each VCN_ENC_CMD_IB first.
        for (at, ib) in [(0x40, IBS[2]), (0x80, IBS[3])] {
            let start = mc(map, ring) + at * 4;
            let packet: Vec<u32> = (0..5).map(|k| m.word(start + k * 4)).collect();
            let address = inst.address(ib);
            if packet != [cmd::ENC_IB, 0, address as u32, (address >> 32) as u32, 13] {
                return TestResult::Fail("VCN_ENC_CMD_IB does not name the 13 package dwords");
            }
        }
        for op in [0x0800_0001, 0x0800_0002] {
            if !m.work.contains(&Work::Session(0, j, op)) {
                return TestResult::Fail("encode session initialize/close");
            }
        }
    }
    // The VCPU still serves decode after the encode IB tests.
    if run(e.test_dec_ring(0)).is_err() {
        return TestResult::Fail("VCN0 decode stopped after the encode IB tests");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22/enc-ib",
    vcn_navi22_encode_ib_names_only_its_packages
);

/// Every idle gate attempt that reaches the engine stop and the PMFW
/// power-off is traced with its duration and outcome, and reported at debug
/// level unless it failed (err) or took over 100 ms (warning): the gate runs
/// about a second after the last media use, holding the platform owner.
fn vcn3_idle_gate_attempts_are_traced_with_their_duration() -> TestResult {
    let (_pool, mut e, mut pm) = runtime_engine(StartMode::Dpg, true);
    run(e.idle(&mut pm, 0)).unwrap();
    if !run(e.idle(&mut pm, 1_000_000_000)).unwrap() {
        return TestResult::Fail("idle engines did not gate");
    }
    let Some(gated) = idle::last_gate() else {
        return TestResult::Fail("gate attempt not traced");
    };
    if gated.result != Ok(true) || gated.elapsed_ns >= 100_000_000 {
        return TestResult::Fail("gate trace outcome or duration");
    }
    let (_pool, mut e, mut pm) = runtime_engine(StartMode::Dpg, true);
    run(e.idle(&mut pm, 0)).unwrap();
    pm.fail = true;
    if run(e.idle(&mut pm, 1_000_000_000)).is_ok() {
        return TestResult::Fail("failed power-off reported success");
    }
    if idle::last_gate().is_none_or(|t| t.result.is_ok()) {
        return TestResult::Fail("failed gate attempt not traced");
    }
    let quick = idle::GateTrace {
        elapsed_ns: 2_000_000,
        result: Ok(true),
    };
    let slow = idle::GateTrace {
        elapsed_ns: 150_000_000,
        ..quick
    };
    let failed = idle::GateTrace {
        result: Err(Error::Timeout),
        ..quick
    };
    if idle::gate_level(&quick) != 7
        || idle::gate_level(&slow) != 4
        || idle::gate_level(&failed) != 3
    {
        return TestResult::Fail("gate report level");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22/idle-gate",
    vcn3_idle_gate_attempts_are_traced_with_their_duration
);

/// Linux `amdgpu_vcn_idle_work_handler` runs VCN_IDLE_TIMEOUT (1 s) after a
/// ring's last use and re-queues itself a second later while fences are
/// outstanding; a ring whose IB test failed is not ready
/// (`ring->sched.ready = false` in `amdgpu_ib_ring_tests`), takes no work
/// and does not keep the engine awake.
fn vcn3_idle_gates_past_a_failed_ring_and_rechecks_each_second() -> TestResult {
    // VCN0 encode ring 0 passes its ring test but its IB fence never lands.
    let mut model = Model::new();
    model.drop_enc_fence[0][0] = true;
    let psp = FakePsp::new(&model);
    let (_pool, mut e) = engine(model, 3);
    e.mode = StartMode::Dpg;
    let mut pm = RuntimePm {
        psp,
        commands: Vec::new(),
        jpeg: Vec::new(),
        gated: true,
        stall: None,
        fail: false,
    };
    if run(e.start(firmware(3), None, &mut pm)).is_err() {
        return TestResult::Fail("start");
    }
    let _ = run(e.start_jpeg());
    if run(e.test_ib()) != Err(Error::Timeout) {
        return TestResult::Fail("the encode IB test without a fence passed");
    }
    if run(e.idle(&mut pm, 0)) != Ok(false) {
        return TestResult::Fail("gated before VCN_IDLE_TIMEOUT");
    }
    if run(e.idle(&mut pm, 1_000_000_000)) != Ok(true)
        || e.runtime.phase != idle::Phase::Asleep
        || pm.commands != [([true, true], false)]
    {
        return TestResult::Fail("a ring that failed its IB test kept VCN from gating");
    }
    // A busy ring: the idle work looks again a second later, not every
    // 100 ms.
    let (_pool, mut e, mut pm) = runtime_engine(StartMode::Dpg, true);
    e.vcn[0].as_mut().unwrap().dec.seq += 1;
    if run(e.idle(&mut pm, 0)) != Ok(false) || e.idle_recheck(300_000_000) != Some(700_000_000) {
        return TestResult::Fail("idle work does not run VCN_IDLE_TIMEOUT after the last use");
    }
    if run(e.idle(&mut pm, 1_000_000_000)) != Ok(false)
        || e.idle_recheck(1_000_000_000) != Some(1_000_000_000)
    {
        return TestResult::Fail("busy VCN is re-checked sooner than VCN_IDLE_TIMEOUT");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22/idle-cadence",
    vcn3_idle_gates_past_a_failed_ring_and_rechecks_each_second
);

/// Linux `vcn_v3_0_stop_dpg_mode` ignores every SOC15_WAIT_ON_RREG result:
/// a ring that does not drain or a power status that never reads 1 is
/// warned about, DPG is left and `vcn_v3_0_stop` powers VCN down anyway.
/// This is the RX 6750 XT at its first idle gate: both VCN0 encode rings
/// passed their ring tests, never ran their IB tests (RPTR 0x40, WPTR 0xc0)
/// and keep the instance reporting power status 2.
fn vcn3_dpg_gate_powers_down_past_register_wait_timeouts() -> TestResult {
    let model = Model::new();
    let psp = FakePsp::new(&model);
    let (_pool, mut e) = engine(model, 3);
    e.mode = StartMode::Dpg;
    let mut pm = RuntimePm {
        psp,
        commands: Vec::new(),
        jpeg: Vec::new(),
        gated: true,
        stall: None,
        fail: false,
    };
    if run(e.start(firmware(3), None, &mut pm)).is_err() {
        return TestResult::Fail("start");
    }
    let _ = run(e.start_jpeg());
    // Encode rings 0.0 and 0.1 stop consuming after their ring tests.
    e.hw.io.stalled[1] = true;
    e.hw.io.stalled[2] = true;
    if run(e.test_ib()) != Err(Error::Timeout) || e.state != State::Verified {
        return TestResult::Fail("decode did not serve past the stuck encode IB tests");
    }
    e.hw.io.power_held[0] = true;
    if run(e.idle(&mut pm, 0)) != Ok(false) {
        return TestResult::Fail("gated before VCN_IDLE_TIMEOUT");
    }
    if run(e.idle(&mut pm, 1_000_000_000)) != Ok(true)
        || e.runtime.phase != idle::Phase::Asleep
        || pm.commands != [([true, true], false)]
    {
        return TestResult::Fail("a register wait timeout in the DPG stop kept VCN from gating");
    }
    if e.hw.io.reg(v(0, POWER_STATUS)) & POWER_PG_MODE != 0 {
        return TestResult::Fail("the DPG stop did not leave dynamic power gating");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22/dpg-stop",
    vcn3_dpg_gate_powers_down_past_register_wait_timeouts
);

/// Linux's `amdgpu_vcn_idle_work_handler` ignores `set_pg_state`'s result:
/// a VCN that cannot gate never stops graphics. A failed gate closes video
/// to clients; device loss is the TDR's and the fence sampler's to find.
fn vcn3_failed_gate_closes_video_not_graphics() -> TestResult {
    let before = crate::amdgpu_navi22_cs::abandoned();
    for error in [
        Error::Timeout,
        Error::DeviceGone,
        Error::Power(crate::amdgpu_smu_navi22::Error::Rejected(0xfd)),
    ] {
        idle::gate_failed(&crate::amdgpu_navi22_boot::Error::Media(error));
    }
    if crate::amdgpu_navi22_cs::abandoned() != before {
        return TestResult::Fail("a failed VCN idle gate abandoned every client submission");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22/gate-failure",
    vcn3_failed_gate_closes_video_not_graphics
);

/// Raphael's VCN: its one VCN 3.1.2 instance, NBIO 7.2 and no HDP read cache.
/// `vcn_v3_0`/`jpeg_v3_0` key their 3.1.x rules on that version:
/// `smu_interface_type` 2 in the firmware-shared block, and no
/// `CC_UVD_HARVESTING` read before JPEG. Navi22's VCN 3.0 keeps neither.
fn raphael_vcn_layout_and_3_1_x_rules() -> TestResult {
    let gpu = || {
        let mut gpu = crate::amdgpu_cp_navi22::tests::raphael_cp_gpu();
        let mut b = gpu.ip_blocks[0];
        b.hw_id = ip::HW_ID_VCN;
        b.instance = 0;
        (b.major, b.minor, b.revision) = (3, 1, 2);
        b.num_bases = 2;
        b.base_addrs[0] = (VCN[0][0] / 4) as u32;
        b.base_addrs[1] = (VCN[0][1] / 4) as u32;
        gpu.ip_blocks.push(b);
        gpu
    };
    let Ok((l, banks)) = Layout::resolve_raphael(&gpu(), 1) else {
        return TestResult::Fail("Raphael VCN layout refused");
    };
    if l.vcn != [Some(VCN[0]), None]
        || (l.gc, l.nbio) != (GC, NBIO)
        || l.hdp.is_some()
        || banks.version != (7, 2, 1)
        || l.vcn_version != (3, 1, 2)
        || l.smu_interface_type() != Some(2)
        || l.jpeg_reads_harvesting()
        || l.liveness() != NBIO + 0xc3 * 4
    {
        return TestResult::Fail("Raphael VCN banks or 3.1.2 rules");
    }
    let mut desktop = gpu();
    crate::amdgpu_cp_navi22::tests::use_raphael_desktop_ips(&mut desktop);
    if Layout::resolve_raphael(&desktop, 1).map(|(l, _)| l.hdp_invalidate()) != Ok(None) {
        return TestResult::Fail("native Raphael VCN emitted an HDP read-cache invalidate");
    }
    let navi22 = layout(1);
    if navi22.smu_interface_type().is_some()
        || !navi22.jpeg_reads_harvesting()
        || navi22.liveness() != HDP + 0xd1 * 4
    {
        return TestResult::Fail("Navi22 VCN took a 3.1.x rule");
    }
    let mut vcn30 = gpu();
    vcn30.ip_blocks.last_mut().unwrap().minor = 0;
    if Layout::resolve_raphael(&gpu(), 3).is_ok()
        || Layout::resolve_raphael(&vcn30, 1).is_ok()
        || Layout::resolve(&gpu(), 1).is_ok()
    {
        return TestResult::Fail(
            "Raphael VCN admitted another shape, or the discrete layout took it",
        );
    }
    // Raphael's media clients flush through mmhub_v2_3's registers, on
    // MMHUB base index 1, and take OSSSYS 5.2.1's IH LUT (navi10_ih keeps
    // osssys_5_0_0's offsets). The discrete MMHUB 2.1 is not Raphael's.
    let with_mmhub = |mmhub: (u8, u8, u8)| {
        let mut gpu = gpu();
        let mut b = gpu.ip_blocks[0];
        b.hw_id = ip::HW_ID_MMHUB;
        b.instance = 0;
        (b.major, b.minor, b.revision) = mmhub;
        b.num_bases = 2;
        b.base_addrs[0] = 0x1a000;
        b.base_addrs[1] = 0x1b000;
        gpu.ip_blocks.push(b);
        gpu
    };
    let p = pool(1 << 20);
    if Client::new(&with_mmhub((2, 3, 0)), &p, 1, true).map(|c| c.hub)
        != Some(submit::MediaHub::mmhub_v2_3(0x1b000))
        || Client::new(&with_mmhub((2, 1, 0)), &p, 1, true).is_some()
    {
        return TestResult::Fail("Raphael media clients took the wrong MMHUB");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-raphael",
    raphael_vcn_layout_and_3_1_x_rules
);

/// Raphael's media under `amdgpu.pg_mask`. nv.c's GC 10.3.6 `pg_flags` start
/// VCN in DPG. Without `AMD_PG_SUPPORT_VCN_DPG` the static path runs, and
/// with `AMD_PG_SUPPORT_VCN` it powers only UVDM, UVDU and UVDLM on (UVD_PG_EN
/// set) and, at stop, raises the tiles-off indicator before powering every
/// tile off. `AMD_PG_SUPPORT_JPEG` powers UVDJ on at the JPEG start and off
/// at its stop. With `pg_mask=0` every tile is powered on and stays on, and
/// UVDJ is never commanded.
fn raphael_media_follows_pg_mask() -> TestResult {
    use crate::amdgpu_navi22_gating::{pg, RAPHAEL_PG};
    let all = StaticPg {
        vcn: true,
        jpeg_on: true,
        jpeg_off: true,
    };
    let no_jpeg = StaticPg {
        jpeg_on: false,
        jpeg_off: false,
        ..all
    };
    if RAPHAEL_PG != pg::GFX_PG | pg::VCN | pg::VCN_DPG | pg::JPEG
        || (StartMode::linux(RAPHAEL_PG), StaticPg::linux(RAPHAEL_PG)) != (StartMode::Dpg, all)
        || StartMode::linux(RAPHAEL_PG & !pg::VCN_DPG) != StartMode::Static
        || StaticPg::linux(RAPHAEL_PG & !pg::JPEG) != no_jpeg
        || StaticPg::linux(0)
            != (StaticPg {
                vcn: false,
                ..no_jpeg
            })
    {
        return TestResult::Fail("pg_flags to the media owner's policy");
    }
    let configs = |m: &Model| -> Vec<u32> {
        m.writes
            .iter()
            .filter(|&&(a, _)| a == v(0, PGFSM_CONFIG))
            .map(|&(_, value)| value)
            .collect()
    };
    let cycle = |e: &mut Engine<Model>| {
        run(e.start(firmware(1), None, &mut NoSram)).is_ok()
            && run(e.start_jpeg()).is_ok()
            && run(e.test_ib()).is_ok()
    };
    let (_pool, mut e) = engine(Model::new(), 1);
    e.pg = StaticPg::linux(RAPHAEL_PG & !pg::VCN_DPG);
    if !cycle(&mut e)
        || configs(&e.hw.io) != [PGFSM_VCN_PG_ON, PGFSM_UVDJ_ON]
        || e.hw.io.reg(v(0, POWER_STATUS)) != POWER_PG_EN | POWER_UVDM_UVDU_ON
    {
        return TestResult::Fail("static power-up with AMD_PG_SUPPORT_VCN");
    }
    let from = e.hw.io.writes.len();
    if run(e.stop()).is_err() {
        return TestResult::Fail("static stop with AMD_PG_SUPPORT_VCN");
    }
    let m = &e.hw.io;
    let at = |want: (u64, u32)| m.writes[from..].iter().position(|&w| w == want);
    let (indicator, off) = (
        at((v(0, POWER_STATUS), POWER_PG_EN | POWER_TILES_OFF)),
        at((v(0, PGFSM_CONFIG), PGFSM_ALL_OFF)),
    );
    if configs(m)[2..] != [PGFSM_UVDJ_OFF, PGFSM_ALL_OFF]
        || !matches!((indicator, off), (Some(a), Some(b)) if a < b)
        || m.reg(v(0, PGFSM_STATUS)) & PGFSM_STATUS_MASK != PGFSM_ALL_OFF
        || m.reg(v(0, PGFSM_STATUS)) & PGFSM_UVDJ_STATUS != PGFSM_UVDJ_OFF
    {
        return TestResult::Fail("static power-down with AMD_PG_SUPPORT_VCN and JPEG");
    }
    // pg_mask=0: UVDJ is never commanded, so it must already be on.
    let mut model = Model::new();
    model
        .regs
        .insert(v(0, PGFSM_STATUS), 0xaaaa_aaaa & !PGFSM_UVDJ_STATUS);
    let (_pool, mut e) = engine(model, 1);
    e.pg = StaticPg::linux(0);
    if !cycle(&mut e)
        || run(e.stop()).is_err()
        || configs(&e.hw.io) != [PGFSM_ALL_ON]
        || e.hw.io.reg(v(0, POWER_STATUS)) != 0
        || e.hw.io.reg(v(0, PGFSM_STATUS)) & PGFSM_STATUS_MASK != 0
    {
        return TestResult::Fail("pg_mask=0 power gated a media tile");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/vcn-raphael", raphael_media_follows_pg_mask);

/// Raphael's media clock gating under `amdgpu.cg_mask`. nv.c's GC 10.3.6
/// `cg_flags` carry VCN_MGCG and JPEG_MGCG. Without VCN_MGCG:
/// - the static start clears UVD_CGC_CTRL's DYN_CLOCK_MODE;
/// - the static stop leaves it as read (`vcn_v3_0_enable_clock_gating`
///   ORs in 0);
/// - the DPG register list writes it clear.
///
/// Without JPEG_MGCG the JPEG start leaves JPEG_CGC_CTRL's DYN_CLOCK_MODE
/// as read: Linux's clear masks with the field's shift, which is 0.
fn raphael_media_clock_gating_follows_cg_mask() -> TestResult {
    use crate::amdgpu_navi22_gating::{cg, RAPHAEL_CG};
    let off = Mgcg {
        vcn: false,
        jpeg: false,
    };
    if Mgcg::linux(RAPHAEL_CG) != Mgcg::NAVI22
        || Mgcg::linux(RAPHAEL_CG & !cg::VCN_MGCG)
            != (Mgcg {
                vcn: false,
                ..Mgcg::NAVI22
            })
        || Mgcg::linux(RAPHAEL_CG & !cg::JPEG_MGCG)
            != (Mgcg {
                jpeg: false,
                ..Mgcg::NAVI22
            })
        || Mgcg::linux(RAPHAEL_CG & u64::from(0u32)) != off
    {
        return TestResult::Fail("cg_flags to the media owner's clock gating");
    }
    let mut model = Model::new();
    model
        .regs
        .insert(v(0, CGC_CTRL), 0x1fc0_0000 | CGC_DYN_CLOCK_MODE);
    model
        .regs
        .insert(v(0, JPEG_CGC_CTRL), JPEG_CGC_DYN_CLOCK_MODE);
    let (_pool, mut e) = engine(model, 1);
    e.cg = off;
    if run(e.start(firmware(1), None, &mut NoSram)).is_err()
        || run(e.start_jpeg()).is_err()
        || run(e.test_ib()).is_err()
        || e.hw.io.reg(v(0, CGC_CTRL)) != CGC_CTRL_DYN & !CGC_DYN_CLOCK_MODE
        || e.hw.io.reg(v(0, JPEG_CGC_CTRL)) != JPEG_CGC_CTRL_DYN
    {
        return TestResult::Fail("static and JPEG starts without MGCG");
    }
    let dyn_set = e.hw.io.reg(v(0, CGC_CTRL)) | CGC_DYN_CLOCK_MODE;
    e.hw.io.regs.insert(v(0, CGC_CTRL), dyn_set);
    if run(e.stop()).is_err() || e.hw.io.reg(v(0, CGC_CTRL)) != CGC_CTRL_DYN | CGC_CTRL_MODES {
        return TestResult::Fail("the static stop without VCN_MGCG cleared DYN_CLOCK_MODE");
    }
    let list = |mgcg| dpg_list(layout(1), 0, 0x8_0000_0000, GB_ADDR, mgcg);
    let (on, without) = (list(true), list(false));
    if on[..2] != [0x0a, CGC_CTRL_DYN]
        || without[..2] != [0x0a, CGC_CTRL_DYN & !CGC_DYN_CLOCK_MODE]
        || on[2..] != without[2..]
    {
        return TestResult::Fail("DPG clock gating without VCN_MGCG");
    }
    let (_pool, mut e, mut psp) = dpg_engine(1);
    e.cg = off;
    if run(e.start(firmware(1), None, &mut psp)).is_err()
        || e.hw.io.sram.borrow()[&0][..2] != without[..2]
    {
        return TestResult::Fail("the DPG start ignored the owner's clock gating");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-raphael",
    raphael_media_clock_gating_follows_cg_mask
);

/// A media ring's VM flush names its hub's registers: on MMHUB 2.0/2.1
/// (Navi22) CONTEXT0 PTB 0x72b and ENG0 SEM/REQ/ACK 0x6d1/0x6e3/0x6f5 with
/// strides 2 and 1; on MMHUB 2.3 (Raphael) 0x940 and 0xa00/0xa01/0xa02 with
/// strides 8 (`gmc_v10_0_emit_flush_gpu_tlb` over `adev->vmhub`).
fn media_flush_follows_the_hub_registers() -> TestResult {
    use crate::amdgpu_navi22_submit::{encode_media, Ib, MediaFrame, MediaRing, VmRef};
    let ibs = [Ib {
        va: 0x7000_0010_0000,
        dwords: 16,
        flags: 0,
    }];
    let (vmid, engine, base) = (5u32, 3u32, 0x1b000u32);
    let frame = |hub| {
        encode_media(&MediaFrame {
            ring: MediaRing::Dec,
            hub,
            hdp: None,
            engine,
            flush: Some(VmRef {
                vmid: vmid as u8,
                page_table_base: 0x1_2345_6001,
                pasid: 0x42,
                flush: true,
                map_pasid: false,
            }),
            pasid_map: None,
            vmid: vmid as u8,
            ibs: &ibs,
            fence: 0x4000,
            seq: 1,
            ring_base: 0x8000,
        })
    };
    // vcn_v2_0_dec_ring_emit_wreg/reg_wait carry the register as `reg << 2`.
    let names = |words: &[u32], regs: [u32; 5]| regs.iter().all(|r| words.contains(&(r << 2)));
    let mm20 = [
        base + 0x6d1 + engine,
        base + 0x72b + 2 * vmid,
        base + 0x72c + 2 * vmid,
        base + 0x6e3 + engine,
        base + 0x6f5 + engine,
    ];
    let mm23 = [
        base + 0xa00 + 8 * engine,
        base + 0x940 + 8 * vmid,
        base + 0x941 + 8 * vmid,
        base + 0xa01 + 8 * engine,
        base + 0xa02 + 8 * engine,
    ];
    let navi22 = frame(submit::MediaHub::mmhub_v2_0(base));
    let raphael = frame(submit::MediaHub::mmhub_v2_3(base));
    if !names(&navi22, mm20)
        || !names(&raphael, mm23)
        || mm20.iter().any(|r| raphael.contains(&(r << 2)))
    {
        return TestResult::Fail("media flush named another hub's registers");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-raphael",
    media_flush_follows_the_hub_registers
);

/// Re-armed after a reset (a fresh model), VCN and JPEG start and pass their
/// tests again on the instance and JPEG buffers they already hold, every
/// sequence from zero.
fn vcn_navi22_rearm_restarts_the_same_rings() -> TestResult {
    let up = |e: &mut Engine<Model>| {
        run(e.start(firmware(1), None, &mut NoSram)).is_ok()
            && run(e.start_jpeg()).is_ok()
            && run(e.test_ib()).is_ok()
    };
    let seqs = |e: &Engine<Model>| {
        let vcn = e.vcn[0].as_ref().unwrap();
        let jpeg = e.jpeg.as_ref().unwrap();
        [vcn.dec.seq, vcn.enc[0].seq, vcn.enc[1].seq, jpeg.ring.seq]
    };
    let (pool, mut e) = engine(Model::new(), 1);
    if !up(&mut e) {
        return TestResult::Fail("first media bring-up");
    }
    let (states, before, free) = ((e.state, e.jpeg_state), seqs(&e), pool.available());
    // SAFETY: the model is replaced below, as a device reset would.
    unsafe { e.rearm() };
    if (e.state, e.jpeg_state) != (State::Prepared, JpegState::Prepared) || seqs(&e) != [0; 4] {
        return TestResult::Fail("re-arm kept the last run's state");
    }
    e.hw.io = Model::new();
    if !up(&mut e)
        || (e.state, e.jpeg_state) != states
        || seqs(&e) != before
        || pool.available() != free
    {
        return TestResult::Fail("re-armed media differs or reserved more");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_rearm_restarts_the_same_rings
);

/// `vcn_v3_0_suspend`, then a resume: the VCPU BO saved after the stop goes
/// back at the next start even onto memory the reset lost, so a firmware
/// session survives. A start with nothing saved zeroes what the memory kept.
fn vcn_navi22_suspend_carries_the_vcpu_bo_to_the_next_start() -> TestResult {
    const SESSION_WORD: u64 = CONTEXT + 0x100; // linux: n/a (test session word)
    const SESSION: u32 = 0x5e55_1011; // linux: n/a (test pattern)
    let up = |e: &mut Engine<Model>| {
        run(e.start(firmware(1), None, &mut NoSram)).is_ok()
            && run(e.start_jpeg()).is_ok()
            && run(e.test_ib()).is_ok()
    };
    let (_pool, mut e) = engine(Model::new(), 1);
    if run(e.suspend()) != Err(Error::Busy) {
        return TestResult::Fail("an unstarted owner saved its BO");
    }
    if !up(&mut e) {
        return TestResult::Fail("first media bring-up");
    }
    let map = e.vcn[0].as_ref().unwrap().memory.mapping();
    // State the firmware keeps for an open session.
    e.hw.io.mem.insert(mc(map, SESSION_WORD), SESSION);
    let saved = |e: &Engine<Model>| e.vcn[0].as_ref().unwrap().saved.as_ref().map(|s| s.len());
    if run(e.suspend()).is_err()
        || e.state != State::Stopped
        || saved(&e) != Some((VCPU_BYTES / 4) as usize)
    {
        return TestResult::Fail("suspend did not stop and save the VCPU BO");
    }
    // SAFETY: the model is replaced below, as the S3 power-off would.
    unsafe { e.rearm() };
    // The model lost its memory: only the saved copy has the session.
    e.hw.io = Model::new();
    if !up(&mut e)
        || e.hw.io.word(mc(map, SESSION_WORD)) != SESSION
        || e.hw.io.word(mc(map, SHARED + shared::PRESENT_FLAG_0)) != shared::PRESENT
        || !e.sessions_restored()
        || saved(&e).is_some()
    {
        return TestResult::Fail("the saved VCPU BO did not come back once");
    }
    // SAFETY: as above.
    unsafe { e.rearm() };
    e.hw.io = Model::new();
    e.hw.io.mem.insert(mc(map, SESSION_WORD), SESSION);
    if !up(&mut e) || e.hw.io.word(mc(map, SESSION_WORD)) != 0 || e.sessions_restored() {
        return TestResult::Fail("a start with nothing saved kept the old context");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    vcn_navi22_suspend_carries_the_vcpu_bo_to_the_next_start
);

/// `amdgpu_jpeg_idle_work_handler` / `amdgpu_jpeg_ring_begin_use` on JPEG
/// 3.0, which Navi22, Raphael and Rembrandt share: one second after the
/// ring's last use, with its fences signalled, `jpeg_v3_0_stop` (JMI soft
/// reset, clock gating, anti-hang, UVDJ off with `AMD_PG_SUPPORT_JPEG`)
/// then PowerDownJpeg; the next JPEG use sends PowerUpJpeg, then
/// `jpeg_v3_0_start` restarts the ring at zero with its fence sequence kept.
/// VCN and JPEG gate independently, and a gated JPEG takes no job before
/// its `begin_use`.
fn jpeg3_idle_gates_and_begin_use_ungates() -> TestResult {
    let (pool, mut e, mut pm) = runtime_engine(StartMode::Dpg, true);
    let seq = e.jpeg.as_ref().unwrap().ring.seq;
    if run(e.idle(&mut pm, 0)).is_err()
        || run(e.idle(&mut pm, 999_999_999)).is_err()
        || !pm.jpeg.is_empty()
        || e.runtime.jpeg.phase != idle::Phase::Awake
    {
        return TestResult::Fail("JPEG gated before JPEG_IDLE_TIMEOUT");
    }
    let from = e.hw.io.writes.len();
    if run(e.idle(&mut pm, 1_000_000_000)) != Ok(true)
        || e.runtime.jpeg.phase != idle::Phase::Asleep
        || pm.jpeg != [false]
        || e.jpeg_state != JpegState::Verified
    {
        return TestResult::Fail("idle JPEG not gated with PowerDownJpeg");
    }
    let m = &e.hw.io;
    let at = |want: (u64, u32)| m.writes[from..].iter().position(|&w| w == want);
    if m.reg(v(0, JMI_CNTL)) & JMI_SOFT_RESET == 0
        || m.reg(v(0, JPEG_CGC_GATE)) != JPEG_CGC_GATE_ALL
        || m.reg(v(0, JPEG_POWER_STATUS)) & JPEG_POWER_STATUS_MASK == 0
        || at((v(0, PGFSM_CONFIG), PGFSM_UVDJ_OFF)).is_none()
        || m.reg(v(0, PGFSM_STATUS)) & PGFSM_UVDJ_STATUS != PGFSM_UVDJ_OFF
    {
        return TestResult::Fail("jpeg_v3_0_stop register sequence");
    }
    // Asleep: the ring takes no job, and the idle work has nothing to do.
    // (The model records client frames instead of running them.)
    e.hw.io.stalled[6] = true;
    let client = media_client(&pool);
    let (vm, _) = client_job();
    // One JPEG IB whose validated copy is its four dwords.
    let user = [Ib {
        va: 0x7000_0030_0000,
        dwords: 4,
        flags: 0,
    }];
    let copied = alloc::vec![0x6000_0000, 0, 0x4000, 7];
    if e.submit_client(
        &client,
        MediaRing::Jpeg,
        vm,
        &user,
        core::slice::from_ref(&copied),
    ) != Err(Error::Busy)
        || e.idle_recheck(1_500_000_000).is_some()
    {
        return TestResult::Fail("a gated JPEG accepted a job or kept its idle work");
    }
    e.hw.io.regs.insert(v(0, JRBC_RB_WPTR), 0);
    if run(e.begin_use(&mut pm, MediaRing::Jpeg, 2_000_000_000)).is_err()
        || e.runtime.jpeg.phase != idle::Phase::Awake
        || e.runtime.phase != idle::Phase::Asleep
        || pm.jpeg != [false, true]
        || pm.commands.len() != 1
    {
        return TestResult::Fail("JPEG begin_use did not ungate JPEG alone");
    }
    let m = &e.hw.io;
    let ring = &e.jpeg.as_ref().unwrap().ring;
    if m.reg(v(0, PGFSM_STATUS)) & PGFSM_UVDJ_STATUS != 0
        || m.reg(v(0, JMI_CNTL)) & JMI_SOFT_RESET != 0
        || m.reg(v(0, JPEG_CGC_GATE)) != 0
        || m.reg(v(0, JRBC_RB_CNTL)) != 2
        || m.reg(v(0, JRBC_RB_SIZE)) != RING_DW
        || ring.wptr != 0
        || ring.seq != seq
    {
        return TestResult::Fail("jpeg_v3_0_start after the idle gate");
    }
    if e.idle_recheck(2_400_000_000) != Some(600_000_000)
        || e.submit_client(&client, MediaRing::Jpeg, vm, &user, &[copied])
            != Ok(seq.wrapping_add(1))
    {
        return TestResult::Fail("ungated JPEG idle work or job");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    jpeg3_idle_gates_and_begin_use_ungates
);

/// `amdgpu_jpeg_ring_begin_use` runs `jpeg_v3_0_start` at any time after
/// boot, including while GFX is in GFXOFF: like Linux it programs the
/// JPEG tiling from `adev->gfx.config.gb_addr_config`, the boot sample,
/// and reads no GC register. Before #4006 made GFXOFF the default the live
/// read was harmless; with GC power-gated it returns nothing valid.
fn jpeg3_begin_use_during_gfxoff_reads_no_gc_register() -> TestResult {
    let (_pool, mut e, mut pm) = runtime_engine(StartMode::Dpg, true);
    if e.hw.io.reg(v(0, JPEG_DEC_GFX10_ADDR_CONFIG)) != GB_ADDR
        || run(e.idle(&mut pm, 0)).is_err()
        || run(e.idle(&mut pm, 1_000_000_000)) != Ok(true)
        || e.runtime.jpeg.phase != idle::Phase::Asleep
    {
        return TestResult::Fail("JPEG not gated by its idle work");
    }
    // Scribble the programmed tiling so the restart must write it again.
    for reg in [JPEG_DEC_GFX10_ADDR_CONFIG, JPEG_ENC_GFX10_ADDR_CONFIG] {
        e.hw.io.regs.insert(v(0, reg), 0);
    }
    e.hw.io.gfx_off = true;
    e.hw.io.regs.insert(v(0, JRBC_RB_WPTR), 0);
    if run(e.begin_use(&mut pm, MediaRing::Jpeg, 2_000_000_000)).is_err()
        || e.runtime.jpeg.phase != idle::Phase::Awake
    {
        return TestResult::Fail("JPEG begin_use failed with GFX off");
    }
    let m = &e.hw.io;
    if m.gc_reads_off != 0 {
        return TestResult::Fail("jpeg_v3_0_start read GB_ADDR_CONFIG with GFX off");
    }
    if m.reg(v(0, JPEG_DEC_GFX10_ADDR_CONFIG)) != GB_ADDR
        || m.reg(v(0, JPEG_ENC_GFX10_ADDR_CONFIG)) != GB_ADDR
    {
        return TestResult::Fail("JPEG tiling is not the boot GB_ADDR_CONFIG");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    jpeg3_begin_use_during_gfxoff_reads_no_gc_register
);

/// A JPEG fence still outstanding keeps JPEG up and the idle work looks
/// again a timeout later (`schedule_delayed_work(JPEG_IDLE_TIMEOUT)`). A
/// gate that cannot finish withdraws JPEG alone: Linux ignores the
/// result, and VCN keeps serving.
fn jpeg3_idle_waits_for_fences_and_isolates_a_failed_gate() -> TestResult {
    let (_pool, mut e, mut pm) = runtime_engine(StartMode::Dpg, true);
    e.jpeg.as_mut().unwrap().ring.seq += 1;
    if run(e.idle(&mut pm, 0)).is_err()
        || run(e.idle(&mut pm, 1_000_000_000)) != Ok(true)
        || e.runtime.jpeg.phase != idle::Phase::Awake
        || !pm.jpeg.is_empty()
        || e.idle_recheck(1_000_000_000) != Some(1_000_000_000)
    {
        return TestResult::Fail("JPEG gated with a fence outstanding");
    }
    e.jpeg.as_mut().unwrap().ring.seq -= 1;
    e.hw.io.pgfsm_stuck = true;
    if run(e.idle(&mut pm, 2_000_000_000)) != Ok(false)
        || e.jpeg_state != JpegState::Failed
        || e.client_ready(MediaRing::Jpeg)
        || !pm.jpeg.is_empty()
        || e.state != State::Verified
    {
        return TestResult::Fail("a failed JPEG gate was not withdrawn alone");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vcn-navi22",
    jpeg3_idle_waits_for_fences_and_isolates_a_failed_gate
);
