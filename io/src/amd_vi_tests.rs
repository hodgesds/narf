// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD-Vi backend smokes (`io/iommu/amdvi`).
//!
//! Synthetic IVRS tables, Linux bit-for-bit DTE / command encodings, and
//! the bring-up / attach / detach / event-log paths driven against
//! [`RegModel`], a software register block that consumes the real command
//! ring and performs `COMPLETION_WAIT` stores. The model proves ordering
//! and encodings only — not any AMD-Vi silicon behaviour.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::amd_vi::ivrs::{self, IvrsInfo};
use crate::amd_vi::*;
use crate::iommu::{self, Bdf, IommuHw};

// ── Synthetic IVRS ────────────────────────────────────────────────

fn ivrs_header(body_len: usize) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(b"IVRS");
    t.extend_from_slice(&((48 + body_len) as u32).to_le_bytes());
    t.resize(36, 0);
    t.extend_from_slice(&0x0020_3043u32.to_le_bytes()); // IVinfo
    t.resize(48, 0);
    t
}

fn ivhd(ty: u8, flags: u8, mmio: u64, entries: &[u8]) -> Vec<u8> {
    let hdr = ivrs::ivhd_header_size(ty);
    let mut b = Vec::new();
    b.push(ty);
    b.push(flags);
    b.extend_from_slice(&((hdr + entries.len()) as u16).to_le_bytes());
    b.extend_from_slice(&0x0002u16.to_le_bytes()); // IOMMU devid 00:00.2
    b.extend_from_slice(&0x0040u16.to_le_bytes()); // cap ptr
    b.extend_from_slice(&mmio.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes()); // segment 0
    b.extend_from_slice(&0u16.to_le_bytes()); // info
    b.extend_from_slice(&0u32.to_le_bytes()); // efr attr
    if hdr == 40 {
        b.extend_from_slice(&FEATURE_IA.to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes());
    }
    b.extend_from_slice(entries);
    b
}

fn e4(ty: u8, devid: u16, flags: u8) -> [u8; 4] {
    let d = devid.to_le_bytes();
    [ty, d[0], d[1], flags]
}

fn e8(ty: u8, devid: u16, flags: u8, ext: u32) -> [u8; 8] {
    let d = devid.to_le_bytes();
    let x = ext.to_le_bytes();
    [ty, d[0], d[1], flags, x[0], x[1], x[2], x[3]]
}

fn ivmd(ty: u8, flags: u8, devid: u16, aux: u16, start: u64, len: u64) -> Vec<u8> {
    let mut b = alloc::vec![ty, flags];
    b.extend_from_slice(&32u16.to_le_bytes());
    b.extend_from_slice(&devid.to_le_bytes());
    b.extend_from_slice(&aux.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&[0; 6]);
    b.extend_from_slice(&start.to_le_bytes());
    b.extend_from_slice(&len.to_le_bytes());
    b
}

const MMIO: u64 = 0xfd20_0000;
/// mt7921-style endpoint 01:00.0.
const WIFI: u16 = 0x0100;
/// Device behind a bridge aliased to 02:00.0.
const ALIASED: u16 = 0x0308;
const ALIAS_TARGET: u16 = 0x0200;

fn synthetic_ivrs() -> Vec<u8> {
    let mut entries = Vec::new();
    entries.extend_from_slice(&e4(ivrs::IVHD_DEV_SELECT, 0x0000, 0));
    entries.extend_from_slice(&e4(ivrs::IVHD_DEV_SELECT_RANGE_START, 0x0008, 0));
    entries.extend_from_slice(&e4(ivrs::IVHD_DEV_RANGE_END, 0x00ff, 0));
    entries.extend_from_slice(&e4(ivrs::IVHD_DEV_SELECT, WIFI, ivrs::ACPI_DEVFLAG_LINT0));
    entries.extend_from_slice(&e8(
        ivrs::IVHD_DEV_ALIAS_RANGE,
        0x0300,
        0,
        (ALIAS_TARGET as u32) << 8,
    ));
    entries.extend_from_slice(&e4(ivrs::IVHD_DEV_RANGE_END, 0x031f, 0));
    entries.extend_from_slice(&e8(ivrs::IVHD_DEV_EXT_SELECT, 0x0400, 0, 1 << 31));
    entries.extend_from_slice(&e8(
        ivrs::IVHD_DEV_SPECIAL,
        0,
        ivrs::ACPI_DEVFLAG_SYSMGT1,
        // handle 0x21, devid 00:14.0 (0x00a0), IOAPIC
        0x21 | (0x00a0 << 8) | ((ivrs::IVHD_SPECIAL_IOAPIC as u32) << 24),
    ));
    entries.extend_from_slice(&e8(
        ivrs::IVHD_DEV_SPECIAL,
        0,
        0,
        // HPET 0, devid 00:14.0
        (0x00a0 << 8) | ((ivrs::IVHD_SPECIAL_HPET as u32) << 24),
    ));
    let mut body = Vec::new();
    // Same IOMMU described twice: 10h then 40h — only 40h must be used.
    body.extend_from_slice(&ivhd(0x10, 0x3f, MMIO, &e4(ivrs::IVHD_DEV_ALL, 0, 0)));
    body.extend_from_slice(&ivhd(0x40, ivrs::IVHD_FLAG_PASSPW_EN, MMIO, &entries));
    body.extend_from_slice(&ivmd(
        ivrs::ACPI_IVMD_TYPE,
        ivrs::IVMD_FLAG_UNITY_MAP | ivrs::IVMD_FLAG_IR,
        WIFI,
        0,
        0x9d00_0800,
        0x1800,
    ));
    body.extend_from_slice(&ivmd(
        ivrs::ACPI_IVMD_TYPE_RANGE,
        ivrs::IVMD_FLAG_EXCL_RANGE,
        0x0300,
        0x0301,
        0x8000_0000,
        0x1000,
    ));
    let mut t = ivrs_header(body.len());
    t.extend_from_slice(&body);
    t
}

fn ivrs_parse_selects_highest_type_and_decodes_entries() -> TestResult {
    let info = match ivrs::parse(&synthetic_ivrs()) {
        Ok(i) => i,
        Err(_) => return TestResult::Fail("synthetic IVRS rejected"),
    };
    if info.ivhd_type != 0x40 || info.units.len() != 1 {
        return TestResult::Fail("IVHD 10h/40h duplicate not collapsed to 40h");
    }
    let u = &info.units[0];
    if u.mmio_phys != MMIO || u.flags != ivrs::IVHD_FLAG_PASSPW_EN || u.efr_reg != FEATURE_IA {
        return TestResult::Fail("IVHD header fields");
    }
    let covers = |id: u16| u.devices.iter().any(|d| d.first <= id && id <= d.last);
    if !covers(0) || !covers(0x80) || !covers(WIFI) || !covers(ALIASED) || !covers(0x0400) {
        return TestResult::Fail("device entry coverage");
    }
    if !covers(ALIAS_TARGET) || covers(0x0500) {
        return TestResult::Fail("alias target / uncovered requester");
    }
    if !u
        .aliases
        .iter()
        .any(|a| a.first == 0x0300 && a.last == 0x031f && a.alias == ALIAS_TARGET)
    {
        return TestResult::Fail("alias range");
    }
    if !u
        .devices
        .iter()
        .any(|d| d.first == 0x0400 && d.ext == 1 << 31)
    {
        return TestResult::Fail("extended select flags");
    }
    let ioapic = u
        .specials
        .iter()
        .find(|s| s.kind == ivrs::IVHD_SPECIAL_IOAPIC);
    let hpet = u
        .specials
        .iter()
        .find(|s| s.kind == ivrs::IVHD_SPECIAL_HPET);
    match (ioapic, hpet) {
        (Some(a), Some(h)) if a.handle == 0x21 && a.devid == 0x00a0 && h.devid == 0x00a0 => {}
        _ => return TestResult::Fail("special IOAPIC / HPET entries"),
    }
    if info.unity.len() != 2 {
        return TestResult::Fail("IVMD count");
    }
    let w = info.unity[0];
    // Linux: start = PAGE_ALIGN(0x9d000800), end = start + PAGE_ALIGN(0x1800).
    if (w.first, w.last, w.start, w.end, w.prot) != (WIFI, WIFI, 0x9d00_1000, 0x9d00_3000, 1) {
        return TestResult::Fail("IVMD unity decode");
    }
    let x = info.unity[1];
    if (x.first, x.last, x.prot) != (0x0300, 0x0301, 3) {
        return TestResult::Fail("IVMD exclusion range must be r/w unity");
    }
    TestResult::Pass
}
kernel_test_in!(
    "io/iommu/amdvi",
    ivrs_parse_selects_highest_type_and_decodes_entries
);

fn ivrs_parse_rejects_malformed() -> TestResult {
    let mut t = synthetic_ivrs();
    if ivrs::parse(&t[..40]) != Err(ivrs::IvrsError::Truncated) {
        return TestResult::Fail("short table accepted");
    }
    t[0] = b'X';
    if ivrs::parse(&t) != Err(ivrs::IvrsError::BadSignature) {
        return TestResult::Fail("bad signature accepted");
    }
    let mut t = synthetic_ivrs();
    // First IVHD length 0.
    t[50] = 0;
    t[51] = 0;
    if ivrs::parse(&t).is_ok() {
        return TestResult::Fail("zero-length IVHD accepted");
    }
    if ivrs::parse(&ivrs_header(0)) != Err(ivrs::IvrsError::NoUnits) {
        return TestResult::Fail("IVRS without IVHD accepted");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu/amdvi", ivrs_parse_rejects_malformed);

fn dte_encoding_matches_linux() -> TestResult {
    let root = 0x1234_5000u64;
    let d = dte_translated([0; 4], root, 4, 0x2a);
    // amd_iommu_set_dte_v1: V | TV | Mode(4) << 9 | root | IR | IW; domid.
    let want0 = 1 | 2 | (4 << 9) | root | (1 << 61) | (1 << 62);
    if d != [want0, 0x2a, 0, 0] {
        return TestResult::Fail("v1 DTE");
    }
    if dte_passthrough([0; 4]) != [1 | 2 | (1 << 61) | (1 << 62), 0, 0, 0] {
        return TestResult::Fail("identity DTE (set_dte_passthrough)");
    }
    if dte_blocked([0; 4]) != [1 | 2, 0, 0, 0] {
        return TestResult::Fail("blocking DTE");
    }
    // set_dev_entry_from_acpi: INITPASS bit 0xb8 = data[2] bit 56, LINT1
    // 0xbf = data[2] bit 63, SYSMGT1 0x68 = data[1] bit 40 (+ erratum 63 IW).
    let i = dte_initial(ivrs::ACPI_DEVFLAG_INITPASS | ivrs::ACPI_DEVFLAG_LINT1);
    if i != [0, 0, (1 << 56) | (1 << 63), 0] {
        return TestResult::Fail("IVHD interrupt-pass bits");
    }
    if dte_initial(ivrs::ACPI_DEVFLAG_SYSMGT1) != [1 << 62, 1 << 40, 0, 0] {
        return TestResult::Fail("erratum 63 (SysMgt=01b => IW)");
    }
    if dte_initial(ivrs::ACPI_DEVFLAG_SYSMGT1 | ivrs::ACPI_DEVFLAG_SYSMGT2) != [0, 3 << 40, 0, 0] {
        return TestResult::Fail("SysMgt=11b must not set IW");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu/amdvi", dte_encoding_matches_linux);

fn command_encodings_match_linux() -> TestResult {
    // build_completion_wait: lo(paddr) | STORE, hi(paddr) | type << 28, data.
    let cw = cmd_completion_wait(0x1_2345_6788, 0xdead_beef_0000_0007);
    if cw != [0x2345_6789, 0x1000_0001, 0x0000_0007, 0xdead_beef] {
        return TestResult::Fail("COMPLETION_WAIT");
    }
    if cmd_inv_dte(0x0308) != [0x0308, 0x2000_0000, 0, 0] {
        return TestResult::Fail("INVALIDATE_DEVTAB_ENTRY");
    }
    // One page: no S bit, PDE set.
    if cmd_inv_iommu_pages(7, 0x5000, 0x5fff) != [0, 0x3000_0007, 0x5002, 0] {
        return TestResult::Fail("INVALIDATE_IOMMU_PAGES 4K");
    }
    // 8 KiB at 0: S, no extra ones.
    if build_inv_address(0, 0x1fff) != 0x1 {
        return TestResult::Fail("8K size encoding");
    }
    // 16 KiB at 0x10000: S + bit 12.
    if build_inv_address(0x1_0000, 0x1_3fff) != 0x1_1001 {
        return TestResult::Fail("16K size encoding");
    }
    // Unaligned span 0x3000..=0x4fff covers 0..0x7fff (32K): bits 12,13.
    if build_inv_address(0x3000, 0x4fff) != 0x3001 {
        return TestResult::Fail("unaligned span encoding");
    }
    let all = cmd_inv_iommu_pages(9, 0, u64::MAX);
    if all != [0, 0x3000_0009, 0xffff_f003, 0x7fff_ffff] {
        return TestResult::Fail("INVALIDATE_IOMMU_PAGES all");
    }
    if cmd_inv_all() != [0, 0x8000_0000, 0, 0] {
        return TestResult::Fail("INVALIDATE_IOMMU_ALL");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu/amdvi", command_encodings_match_linux);

fn cmdline_polarity_is_translated_by_default() -> TestResult {
    // Translated by default (#4014): absent means per-domain, and
    // `iommu=pt` / `iommu.passthrough=1` is the passthrough opt-in;
    // the last recognised polarity token wins.
    let ok = iommu::per_domain_requested_in("quiet iommu.passthrough=0")
        && iommu::per_domain_requested_in("iommu.passthrough=off")
        && iommu::per_domain_requested_in("")
        && iommu::per_domain_requested_in("quiet")
        && !iommu::per_domain_requested_in("iommu.passthrough=1")
        && !iommu::per_domain_requested_in("iommu=pt amd_iommu=on")
        && !iommu::per_domain_requested_in("iommu=off")
        && iommu::per_domain_requested_in("iommu=pt iommu.passthrough=0")
        && !iommu::per_domain_requested_in("iommu.passthrough=0 iommu=pt");
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("iommu.passthrough parsing")
    }
}
kernel_test_in!("io/iommu/amdvi", cmdline_polarity_is_translated_by_default);

// ── Register model ────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Op {
    Write64(u64, u64),
    Write32(u64, u32),
    /// A command consumed from the ring.
    Cmd([u32; 4]),
}

struct ModelState {
    regs: IrqSafeSpinLock<alloc::collections::BTreeMap<u64, u64>>,
    log: IrqSafeSpinLock<Vec<Op>>,
}

/// Register block that executes queued commands on every tail write
/// while `CmdBufEn` is set.
#[derive(Clone)]
struct RegModel(Arc<ModelState>);

impl RegModel {
    fn new(efr: u64, control: u64) -> Self {
        let mut m = alloc::collections::BTreeMap::new();
        m.insert(MMIO_EXT_FEATURES, efr);
        m.insert(MMIO_CONTROL, control);
        Self(Arc::new(ModelState {
            regs: IrqSafeSpinLock::new(m),
            log: IrqSafeSpinLock::new(Vec::new()),
        }))
    }
    fn get(&self, off: u64) -> u64 {
        *self.0.regs.lock().get(&off).unwrap_or(&0)
    }
    fn set(&self, off: u64, v: u64) {
        self.0.regs.lock().insert(off, v);
    }
    fn log(&self) -> Vec<Op> {
        self.0.log.lock().clone()
    }
    fn cmds(&self) -> Vec<[u32; 4]> {
        self.log()
            .into_iter()
            .filter_map(|o| match o {
                Op::Cmd(c) => Some(c),
                _ => None,
            })
            .collect()
    }
    fn clear_log(&self) {
        self.0.log.lock().clear();
    }
    fn process(&self, tail: u32) {
        if self.get(MMIO_CONTROL) & (1 << CONTROL_CMDBUF_EN) == 0 {
            return;
        }
        let base = self.get(MMIO_CMD_BUF) & 0x000f_ffff_ffff_f000;
        let mut head = self.get(MMIO_CMD_HEAD) as u32;
        while head != tail {
            let p = narf_memory::PhysAddr::new(base + head as u64).kernel_ptr::<u32>();
            // SAFETY: the backend's command ring, in the direct map.
            let c: [u32; 4] =
                core::array::from_fn(|i| unsafe { core::ptr::read_volatile(p.add(i)) });
            self.0.log.lock().push(Op::Cmd(c));
            if c[1] >> 28 == CMD_COMPL_WAIT && c[0] & CMD_COMPL_WAIT_STORE != 0 {
                let addr = ((c[1] as u64 & 0xf_ffff) << 32) | (c[0] as u64 & !7);
                let data = ((c[3] as u64) << 32) | c[2] as u64;
                let s = narf_memory::PhysAddr::new(addr).kernel_mut_ptr::<u64>();
                // SAFETY: the backend's semaphore page.
                unsafe { core::ptr::write_volatile(s, data) };
            }
            head = (head + CMD_ENTRY_SIZE) % CMD_BUFFER_SIZE;
        }
        self.set(MMIO_CMD_HEAD, head as u64);
    }
}

impl AmdViRegs for RegModel {
    fn read64(&self, off: u64) -> u64 {
        self.get(off)
    }
    fn write64(&self, off: u64, val: u64) {
        self.0.log.lock().push(Op::Write64(off, val));
        if off == MMIO_STATUS {
            // W1C
            let s = self.get(off) & !val;
            self.set(off, s);
        } else {
            self.set(off, val);
        }
    }
    fn read32(&self, off: u64) -> u32 {
        self.get(off) as u32
    }
    fn write32(&self, off: u64, val: u32) {
        self.0.log.lock().push(Op::Write32(off, val));
        self.set(off, val as u64);
        if off == MMIO_CMD_TAIL {
            self.process(val);
        }
    }
}

fn bring_up_model(
    efr: u64,
    firmware_control: u64,
) -> Result<(AmdVi, RegModel, IvrsInfo), &'static str> {
    let info = ivrs::parse(&synthetic_ivrs()).map_err(|_| "ivrs")?;
    let model = RegModel::new(efr, firmware_control);
    let m2 = model.clone();
    let map = move |u: &ivrs::IvhdUnit| -> Option<Box<dyn AmdViRegs>> {
        (u.mmio_phys == MMIO).then(|| Box::new(m2.clone()) as Box<dyn AmdViRegs>)
    };
    match bring_up(&info, &map) {
        Ok(hw) => Ok((hw, model, info)),
        Err(BringUpError::NoMemory) => Err("frame allocator unavailable"),
        Err(_) => Err("bring_up failed against the model"),
    }
}

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err("frame allocator unavailable") => TestResult::Skip("frame allocator unavailable"),
        Err(e) => TestResult::Fail(e),
    }
}

fn control_writes(log: &[Op]) -> Vec<u64> {
    log.iter()
        .filter_map(|o| match o {
            Op::Write64(MMIO_CONTROL, v) => Some(*v),
            _ => None,
        })
        .collect()
}

fn position(log: &[Op], f: impl Fn(&Op) -> bool) -> Option<usize> {
    log.iter().position(f)
}

fn enable_sequence_against_register_model() -> TestResult {
    result((|| {
        // Firmware left the unit enabled with logging + HT tunnel on.
        let fw = (1 << CONTROL_IOMMU_EN) | (1 << CONTROL_EVT_LOG_EN) | (1 << CONTROL_HT_TUN_EN);
        let (hw, model, _) = bring_up_model(FEATURE_IA, fw)?;
        let log = model.log();
        let ctl = model.get(MMIO_CONTROL);
        let bit = |b: u32| ctl & (1 << b) != 0;
        if !(bit(CONTROL_IOMMU_EN)
            && bit(CONTROL_CMDBUF_EN)
            && bit(CONTROL_EVT_LOG_EN)
            && bit(CONTROL_COHERENT_EN)
            && bit(CONTROL_PASSPW_EN))
        {
            return Err("final control: IommuEn/CmdBufEn/EvtLogEn/Coherent/PassPW");
        }
        if bit(CONTROL_HT_TUN_EN) || bit(CONTROL_ISOC_EN) || bit(CONTROL_EVT_INT_EN) {
            return Err("HT tunnel / Isoc / event interrupt must follow IVHD flags (off)");
        }
        if (ctl >> CONTROL_INV_TIMEOUT) & CTRL_INV_TO_MASK != CTRL_INV_TO_1S {
            return Err("invalidation timeout not 1 s");
        }
        // iommu_disable first: the very first control write clears CmdBufEn,
        // and IommuEn is cleared before anything is programmed.
        let ctls = control_writes(&log);
        if ctls.is_empty() || ctls[0] & (1 << CONTROL_CMDBUF_EN) != 0 {
            return Err("sequence must start with iommu_disable");
        }
        let disabled = position(
            &log,
            |o| matches!(o, Op::Write64(MMIO_CONTROL, v) if v & 1 == 0),
        );
        let dev_tbl = position(&log, |o| matches!(o, Op::Write64(MMIO_DEV_TABLE, _)));
        let cmd_buf = position(&log, |o| matches!(o, Op::Write64(MMIO_CMD_BUF, _)));
        let enabled = disabled.and_then(|a| {
            position(
                &log[a..],
                |o| matches!(o, Op::Write64(MMIO_CONTROL, v) if v & 1 != 0),
            )
            .map(|i| a + i)
        });
        let inv_all = position(&log, |o| matches!(o, Op::Cmd(c) if *c == cmd_inv_all()));
        let evt_buf = position(&log, |o| matches!(o, Op::Write64(MMIO_EVT_BUF, _)));
        match (disabled, dev_tbl, cmd_buf, enabled, inv_all, evt_buf) {
            (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f))
                if a < b && b < c && c < d && d < e && e < f => {}
            _ => return Err("order: disable < devtbl < cmdbuf < IommuEn < INV_ALL < evtlog"),
        }
        let (cmd_phys, evt_phys, _) = hw.unit_rings(0).ok_or("unit")?;
        if model.get(MMIO_DEV_TABLE) != hw.dev_table_phys() | 0x1ff {
            return Err("device table base | size 0x1ff (2 MiB)");
        }
        if hw.dev_table_phys() & ((2 << 20) - 1) != 0 {
            return Err("device table not 2 MiB aligned");
        }
        if model.get(MMIO_CMD_BUF) != cmd_phys | MMIO_CMD_SIZE_512 {
            return Err("command buffer base | 512 entries");
        }
        if model.get(MMIO_EVT_BUF) != evt_phys | EVTLOG_LEN_MASK_DEF {
            return Err("event log base | 512 entries");
        }
        // Every DTE is identity; IVHD flags are folded in.
        for id in [0u16, WIFI, ALIASED, 0x0500, 0xffff] {
            if hw.read_dte(id)
                != dte_passthrough(dte_initial(if id == WIFI {
                    ivrs::ACPI_DEVFLAG_LINT0
                } else {
                    0
                }))
            {
                return Err("DTE not initialised to pass-through");
            }
        }
        Ok(())
    })())
}
kernel_test_in!("io/iommu/amdvi", enable_sequence_against_register_model);

fn flush_without_ia_invalidates_every_dte_and_domain() -> TestResult {
    result((|| {
        let (_hw, model, _) = bring_up_model(1 << 0, 0)?;
        let cmds = model.cmds();
        let dte = cmds
            .iter()
            .filter(|c| c[1] >> 28 == CMD_INV_DEV_ENTRY)
            .count();
        let pages = cmds
            .iter()
            .filter(|c| c[1] >> 28 == CMD_INV_IOMMU_PAGES)
            .count();
        if dte != 0x1_0000 || pages != 0x1_0000 {
            return Err("no FEATURE_IA: flush_dte_all + flush_tlb_all");
        }
        if cmds.contains(&cmd_inv_all()) {
            return Err("INVALIDATE_IOMMU_ALL without FEATURE_IA");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "io/iommu/amdvi",
    flush_without_ia_invalidates_every_dte_and_domain
);

fn is_cw(c: &[u32; 4]) -> bool {
    c[1] >> 28 == CMD_COMPL_WAIT
}

fn attach_detach_ordering() -> TestResult {
    result((|| {
        let (hw, model, _) = bring_up_model(FEATURE_IA, 0)?;
        model.clear_log();
        let root = 0x0055_5000;
        hw.attach(Bdf(WIFI), 3, root, 4).map_err(|_| "attach")?;
        let want = dte_translated(dte_initial(ivrs::ACPI_DEVFLAG_LINT0), root, 4, 3);
        if hw.read_dte(WIFI) != want {
            return Err("attached DTE");
        }
        let c = model.cmds();
        if c.len() != 2 || c[0] != cmd_inv_dte(WIFI) || !is_cw(&c[1]) {
            return Err("attach: INV_DEVTAB_ENTRY then COMPLETION_WAIT");
        }
        if hw.attach(Bdf(WIFI), 4, root, 4).is_ok() {
            return Err("second domain on one requester accepted");
        }
        if hw.attach(Bdf(0x0500), 3, root, 4).is_ok() {
            return Err("requester without IVHD coverage accepted");
        }
        model.clear_log();
        hw.flush_iotlb(3, 0x8000, 0x2000).map_err(|_| "flush")?;
        let c = model.cmds();
        if c.len() != 2 || c[0] != cmd_inv_iommu_pages(3, 0x8000, 0x9fff) || !is_cw(&c[1]) {
            return Err("flush_iotlb: INV_IOMMU_PAGES then COMPLETION_WAIT");
        }
        model.clear_log();
        hw.detach(Bdf(WIFI), 3).map_err(|_| "detach")?;
        if hw.read_dte(WIFI) != dte_blocked(dte_initial(ivrs::ACPI_DEVFLAG_LINT0)) {
            return Err("detached DTE must block");
        }
        let c = model.cmds();
        if c.len() != 3
            || c[0] != cmd_inv_dte(WIFI)
            || c[1] != cmd_inv_iommu_pages(3, 0, u64::MAX)
            || !is_cw(&c[2])
        {
            return Err("detach: INV_DEVTAB, INV_PAGES(all), COMPLETION_WAIT");
        }
        if hw.detach(Bdf(WIFI), 3).is_ok() {
            return Err("double detach accepted");
        }
        // Alias: both the requester and its alias are programmed + flushed.
        model.clear_log();
        hw.attach(Bdf(ALIASED), 9, root, 4)
            .map_err(|_| "alias attach")?;
        if hw.read_dte(ALIAS_TARGET)[1] & DTE_DOMID_MASK != 9
            || hw.read_dte(ALIASED)[1] & 0xffff != 9
        {
            return Err("alias DTE not cloned");
        }
        let c = model.cmds();
        if c.len() != 3 || c[0] != cmd_inv_dte(ALIASED) || c[1] != cmd_inv_dte(ALIAS_TARGET) {
            return Err("alias attach flushes");
        }
        // Sibling behind the same alias joins the same domain only.
        if hw.attach(Bdf(ALIASED + 1), 10, root, 4).is_ok() {
            return Err("alias sibling in a different domain accepted");
        }
        hw.attach(Bdf(ALIASED + 1), 9, root, 4)
            .map_err(|_| "alias sibling attach")?;
        hw.detach(Bdf(ALIASED), 9).map_err(|_| "alias detach")?;
        if hw.read_dte(ALIAS_TARGET)[0] & DTE_FLAG_IR == 0 {
            return Err("shared alias blocked while a sibling is attached");
        }
        hw.detach(Bdf(ALIASED + 1), 9)
            .map_err(|_| "sibling detach")?;
        if hw.read_dte(ALIAS_TARGET) != dte_blocked([0; 4]) {
            return Err("alias not blocked after last user");
        }
        Ok(())
    })())
}
kernel_test_in!("io/iommu/amdvi", attach_detach_ordering);

fn event_log_decode_and_page_fault_count() -> TestResult {
    result((|| {
        let (hw, model, _) = bring_up_model(FEATURE_IA, 0)?;
        let (_, evt, _) = hw.unit_rings(0).ok_or("unit")?;
        // IO_PAGE_FAULT: devid 01:00.0, domain 3, RW (write), addr.
        let e = [
            WIFI as u32,
            (3) | (0x020 << 16) | (2 << 28),
            0xdead_b000,
            0x1,
        ];
        let p = narf_memory::PhysAddr::new(evt).kernel_mut_ptr::<u32>();
        for (i, w) in e.iter().enumerate() {
            // SAFETY: the backend's event log.
            unsafe { core::ptr::write_volatile(p.add(i), *w) };
        }
        model.set(MMIO_EVT_TAIL, 16);
        model.set(MMIO_STATUS, MMIO_STATUS_EVT_OVERFLOW);
        if hw.poll_events() != 1 || hw.event_count(EVENT_TYPE_IO_FAULT) != 1 {
            return Err("IO_PAGE_FAULT not counted");
        }
        let ev = *hw.recent_events().last().ok_or("no event")?;
        if ev.devid != WIFI
            || ev.domid_or_pasid != 3
            || ev.address != 0x1_dead_b000
            || !ev.is_write()
        {
            return Err("event decode");
        }
        if model.get(MMIO_EVT_HEAD) != 16 {
            return Err("event head not advanced");
        }
        // SAFETY: as above.
        if unsafe { core::ptr::read_volatile(p) } != 0 {
            return Err("consumed entry not cleared (erratum 732)");
        }
        if hw.event_overflows() != 1 || model.get(MMIO_STATUS) & MMIO_STATUS_EVT_OVERFLOW != 0 {
            return Err("overflow not restarted");
        }
        // A zero (not yet written) entry is left for the next poll.
        model.set(MMIO_EVT_TAIL, 32);
        if hw.poll_events() != 0 || model.get(MMIO_EVT_HEAD) != 16 {
            return Err("zero entry consumed");
        }
        Ok(())
    })())
}
kernel_test_in!("io/iommu/amdvi", event_log_decode_and_page_fault_count);

fn per_domain_end_to_end_with_unity_map() -> TestResult {
    let r = (|| {
        let (hw, model, _) = bring_up_model(FEATURE_IA, 0)?;
        let hw: &'static AmdVi = Box::leak(Box::new(hw));
        iommu::__reset_for_test();
        iommu::enable_per_domain(hw).map_err(|_| "enable_per_domain")?;
        let domain = iommu::default_domain(Bdf(WIFI)).map_err(|_| "default domain")?;
        let (_, root) = domain.page_table_root().ok_or("no root")?;
        let dte = hw.read_dte(WIFI);
        if dte[0] & DTE_HOST_TRP != root || dte[1] & 0xffff != domain.domain_id() as u64 {
            return Err("default domain DTE");
        }
        // IVMD unity range 0x9d001000..0x9d003000 (read) mapped 1:1.
        match domain.translate(0x9d00_2000) {
            Some((0x9d00_2000, p)) if p.read() && !p.write() => {}
            _ => return Err("IVMD unity range not identity-mapped"),
        }
        let dev = crate::DmaDevice::coherent().with_iommu_domain(domain.clone());
        let buf = crate::alloc_coherent_for(&dev, 4096, narf_lib::id::DomainId::DRIVER_0, u64::MAX)
            .map_err(|_| "alloc_coherent_for")?;
        let iova = buf.dma_addr().raw();
        if domain.translate(iova).map(|t| t.0) != Some(buf.phys_addr().as_u64()) {
            return Err("IOVA does not translate to the buffer");
        }
        model.clear_log();
        drop(buf);
        let c = model.cmds();
        if c.len() != 2 || c[0] != cmd_inv_iommu_pages(domain.domain_id(), iova, iova + 0xfff) {
            return Err("unmap must INV_IOMMU_PAGES + COMPLETION_WAIT");
        }
        Ok(())
    })();
    iommu::__reset_for_test();
    result(r)
}
kernel_test_in!("io/iommu/amdvi", per_domain_end_to_end_with_unity_map);

// ── Interrupt remapping ───────────────────────────────────────────

#[cfg(target_arch = "x86_64")]
fn bring_up_ir_model(
    efr: u64,
    firmware_control: u64,
    x2apic: bool,
) -> Result<(AmdVi, RegModel), &'static str> {
    let info = ivrs::parse(&synthetic_ivrs()).map_err(|_| "ivrs")?;
    let model = RegModel::new(efr, firmware_control);
    let m2 = model.clone();
    let map = move |u: &ivrs::IvhdUnit| -> Option<Box<dyn AmdViRegs>> {
        (u.mmio_phys == MMIO).then(|| Box::new(m2.clone()) as Box<dyn AmdViRegs>)
    };
    match bring_up_ir(&info, &map, Some(x2apic)) {
        Ok(hw) => Ok((hw, model)),
        Err(BringUpError::NoMemory) => Err("frame allocator unavailable"),
        Err(_) => Err("bring_up_ir failed against the model"),
    }
}

/// Linux `init_device_table` + `alloc_irq_table` + `modify_irte`: `IV` in
/// every DTE from bring-up, one table per alias hooked into both DTEs,
/// `INVALIDATE_INTERRUPT_TABLE` for both after a write, the format bits
/// following the mode, and DTE rewrites keeping the interrupt fields.
#[cfg(target_arch = "x86_64")]
fn interrupt_remapping_against_register_model() -> TestResult {
    result((|| {
        // Legacy format: firmware's GAEn is turned off.
        let (hw, model) = bring_up_ir_model(FEATURE_IA, 1 << CONTROL_GA_EN, true)?;
        if hw.ir_mode() != IrMode::Legacy {
            return Err("no FEATURE_GA must mean legacy entries");
        }
        if model.get(MMIO_CONTROL) & ((1 << CONTROL_GA_EN) | (1 << CONTROL_XT_EN)) != 0 {
            return Err("GAEn / XTEn left on in legacy mode");
        }
        for devid in [0x0000, 0x0010, 0x0305, 0xffff] {
            if hw.read_dte(devid)[2] & DTE_IRQ_MASK != DTE_IRQ_REMAP_ENABLE {
                return Err("a DTE without IV (or with IntCtl) after bring-up");
            }
        }
        if hw.special_devid(ivrs::IVHD_SPECIAL_IOAPIC, 0x21) != Some(0x00a0)
            || hw.special_devid(ivrs::IVHD_SPECIAL_HPET, 0) != Some(0x00a0)
            || hw.unit_of(0x00a0).is_none()
        {
            return Err("IVHD special devices");
        }
        let (alias, at) = hw.irq_alloc(0x0305, 1, None).map_err(|_| "alloc")?;
        if alias != ALIAS_TARGET {
            return Err("table not keyed by the alias");
        }
        if at < 32 {
            return Err("a non-IOAPIC entry below the IOAPIC pin range");
        }
        let phys = hw.irq_table_phys(0x0305).ok_or("no table")?;
        if hw.irq_table_phys(ALIAS_TARGET) != Some(phys) {
            return Err("alias does not share the table");
        }
        let want = phys | DTE_IRQ_REMAP_INTCTL | DTE_IRQ_TABLE_LEN | DTE_IRQ_REMAP_ENABLE;
        for id in [0x0305, ALIAS_TARGET] {
            if hw.read_dte(id)[2] & DTE_IRQ_MASK != want {
                return Err("table not hooked into the DTE");
            }
        }
        let log = model.log();
        for id in [0x0305, ALIAS_TARGET] {
            if !log.contains(&Op::Cmd(cmd_inv_dte(id))) {
                return Err("no INVALIDATE_DEVTAB_ENTRY after hooking the table");
            }
        }
        let n = model.log().len();
        hw.irq_write(0x0305, at, 0x0041_0701).map_err(|_| "write")?;
        if hw.read_irte(0x0305, at) != Some(0x0041_0701) {
            return Err("entry not stored");
        }
        let tail = &model.log()[n..];
        let inv = |id| position(tail, |o| *o == Op::Cmd(cmd_inv_irt(id)));
        let wait = position(
            tail,
            |o| matches!(o, Op::Cmd(c) if c[1] >> 28 == CMD_COMPL_WAIT),
        );
        match (inv(0x0305), inv(ALIAS_TARGET), wait) {
            (Some(a), Some(b), Some(w)) if a < w && b < w => {}
            _ => return Err("INVALIDATE_INTERRUPT_TABLE for both, then completion wait"),
        }
        // An IOAPIC entry at its pin; a second claim on it fails.
        if hw.irq_alloc(0x00a0, 1, Some(5)) != Ok((0x00a0, 5)) {
            return Err("alloc at an index");
        }
        if hw.irq_alloc(0x00a0, 1, Some(5)) != Err(IrqAllocError::NoSpace) {
            return Err("an index handed out twice");
        }
        // A per-domain attach rewrites the DTE but keeps the interrupt
        // fields.
        let root = Block::new(0).map_err(|_| "frame allocator unavailable")?;
        hw.attach(Bdf(0x0305), 7, root.phys, 4)
            .map_err(|_| "attach")?;
        if hw.read_dte(0x0305)[2] & DTE_IRQ_MASK != want
            || hw.read_dte(0x0305)[0] & DTE_FLAG_TV == 0
        {
            return Err("attach dropped the interrupt fields");
        }
        let _ = hw.detach(Bdf(0x0305), 7);
        hw.irq_free(0x0305, at, 1);
        if hw.read_irte(0x0305, at) != Some(0) {
            return Err("free left the entry");
        }
        // The restoring kernel's disable turns the unit off; resume
        // re-enables a unit that lost its registers.
        hw.disable_units();
        if model.get(MMIO_CONTROL) & (1 << CONTROL_IOMMU_EN) != 0 {
            return Err("disable left the unit on");
        }
        model.set(MMIO_CONTROL, 0);
        hw.resume_units().map_err(|_| "resume")?;
        if model.get(MMIO_CONTROL) & (1 << CONTROL_IOMMU_EN) == 0 {
            return Err("resume did not re-enable the unit");
        }

        // 128-bit entries with x2APIC destinations.
        let efr = FEATURE_IA | FEATURE_GA | FEATURE_X2APIC;
        let (ga, model) = bring_up_ir_model(efr, 0, true)?;
        if ga.ir_mode() != (IrMode::Ga { xt: true }) {
            return Err("GA + X2APIC + x2APIC CPUs must mean 128-bit XT entries");
        }
        let ctl = model.get(MMIO_CONTROL);
        if ctl & (1 << CONTROL_GA_EN) == 0 || ctl & (1 << CONTROL_XT_EN) == 0 {
            return Err("GAEn / XTEn not set");
        }
        let (_, at) = ga.irq_alloc(WIFI, 2, None).map_err(|_| "GA alloc")?;
        let raw = (0x41u128 << 64) | (0x12u128 << 120) | (0x34_5678 << 8) | 1;
        ga.irq_write(WIFI, at + 1, raw).map_err(|_| "GA write")?;
        if ga.read_irte(WIFI, at + 1) != Some(raw) || at % 2 != 0 {
            return Err("128-bit entry not stored, or block unaligned");
        }
        drop(ga);
        // Without x2APIC CPUs the legacy format does.
        let (legacy, _) = bring_up_ir_model(efr, 0, false)?;
        if legacy.ir_mode() != IrMode::Legacy {
            return Err("xAPIC CPUs must mean legacy entries");
        }
        drop(legacy);
        // Without remapping, IV stays clear.
        let (off, _, _) = bring_up_model(FEATURE_IA, 0)?;
        if off.read_dte(0x0010)[2] & DTE_IRQ_MASK != 0 || off.irq_alloc(0x0010, 1, None).is_ok() {
            return Err("remapping state without remapping");
        }
        Ok(())
    })())
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("io/iommu/amdvi", interrupt_remapping_against_register_model);

// ── Event-log interrupt ───────────────────────────────────────────

/// Configuration space of the unit's own function (00:00.2 in the
/// synthetic IVRS): a 64-bit MSI capability at 0x50, nothing at any other
/// requester ID.
#[cfg(target_arch = "x86_64")]
struct UnitConfig(IrqSafeSpinLock<[u8; 256]>);

#[cfg(target_arch = "x86_64")]
impl UnitConfig {
    const DEVFN: u8 = 0x02;
    const MSI: u8 = 0x50;

    fn new() -> Self {
        let mut s = [0u8; 256];
        s[0x06] = 0x10; // status: capability list
        s[0x34] = Self::MSI;
        s[Self::MSI as usize] = 0x05; // MSI, last capability
        s[Self::MSI as usize + 2] = 0x80; // 64-bit, one vector, off
        Self(IrqSafeSpinLock::new(s))
    }

    fn get(&self, bus: u8, devfn: u8, off: u8, len: usize) -> u32 {
        if (bus, devfn) != (0, Self::DEVFN) {
            return u32::MAX;
        }
        let s = self.0.lock();
        (0..len).fold(0, |v, i| v | u32::from(s[off as usize + i]) << (8 * i))
    }

    fn put(&self, bus: u8, devfn: u8, off: u8, len: usize, val: u32) {
        if (bus, devfn) != (0, Self::DEVFN) {
            return;
        }
        let mut s = self.0.lock();
        for i in 0..len {
            s[off as usize + i] = (val >> (8 * i)) as u8;
        }
    }
}

#[cfg(target_arch = "x86_64")]
impl crate::pci_cfg::ConfigRead for UnitConfig {
    fn read8(&self, bus: u8, devfn: u8, off: u8) -> u8 {
        self.get(bus, devfn, off, 1) as u8
    }
}

#[cfg(target_arch = "x86_64")]
impl crate::pci_cfg::ConfigSpace for UnitConfig {
    fn read16(&self, bus: u8, devfn: u8, off: u8) -> u16 {
        self.get(bus, devfn, off, 2) as u16
    }
    fn read32(&self, bus: u8, devfn: u8, off: u8) -> u32 {
        self.get(bus, devfn, off, 4)
    }
    fn write16(&self, bus: u8, devfn: u8, off: u8, val: u16) {
        self.put(bus, devfn, off, 2, u32::from(val));
    }
    fn write32(&self, bus: u8, devfn: u8, off: u8, val: u32) {
        self.put(bus, devfn, off, 4, val);
    }
}

/// Linux `iommu_init_irq` / `amd_iommu_handle_irq`: the event-log
/// interrupt goes through the unit's MSI in compatibility format, or, for
/// a destination above 255 in XT mode, through the XT register with the
/// MSI off; the handler acknowledges `EVT_INT` and drains the log; resume
/// re-arms it; a wide destination without XT mode is refused.
#[cfg(target_arch = "x86_64")]
fn event_interrupt_against_register_model() -> TestResult {
    use crate::pci_cfg::ConfigSpace;
    const MSI: u8 = UnitConfig::MSI;
    const DEVFN: u8 = UnitConfig::DEVFN;
    result((|| {
        let cfg: &'static UnitConfig = Box::leak(Box::new(UnitConfig::new()));
        let (hw, model) = bring_up_ir_model(FEATURE_IA | FEATURE_GA | FEATURE_X2APIC, 0, true)?;
        if hw.ir_mode() != (IrMode::Ga { xt: true }) {
            return Err("the model is not in XT mode");
        }
        let control = || model.get(MMIO_CONTROL);
        let on = |bit: u32| control() & (1 << bit) != 0;

        // An 8-bit destination: the unit's MSI.
        if hw.set_event_interrupt(cfg, 0x45, 0x12) != 1 {
            return Err("the unit refused its MSI");
        }
        if !on(CONTROL_EVT_INT_EN) || on(CONTROL_INTCAPXT_EN) {
            return Err("MSI route: EVT_INT_EN off, or INTCAPXT_EN on");
        }
        if cfg.read16(0, DEVFN, MSI + 2) & 0x71 != 0x01
            || cfg.read32(0, DEVFN, MSI + 4) != 0xFEE1_2000
            || cfg.read32(0, DEVFN, MSI + 8) != 0
            || cfg.read16(0, DEVFN, MSI + 12) != 0x45
        {
            return Err("MSI capability: one vector enabled, address, data");
        }
        let msi = EventIrq {
            route: EventIrqRoute::Msi,
            vector: 0x45,
            dest: 0x12,
        };
        if hw.event_interrupt(0) != Some(msi) {
            return Err("the route is not recorded");
        }

        // An event as the unit logs it: the entry, the tail, EVT_INT.
        let (_, evt, _) = hw.unit_rings(0).ok_or("unit")?;
        let e = [WIFI as u32, 3 | (0x020 << 16) | (2 << 28), 0xdead_b000, 0x1];
        let p = narf_memory::PhysAddr::new(evt).kernel_mut_ptr::<u32>();
        for (i, w) in e.iter().enumerate() {
            // SAFETY: the backend's event log.
            unsafe { core::ptr::write_volatile(p.add(i), *w) };
        }
        model.set(MMIO_EVT_TAIL, 16);
        model.set(MMIO_STATUS, MMIO_STATUS_EVT_INT);
        if hw.handle_event_interrupt() != 1 || hw.event_count(EVENT_TYPE_IO_FAULT) != 1 {
            return Err("the handler did not drain the event");
        }
        if model.get(MMIO_STATUS) & MMIO_STATUS_EVT_INT != 0 {
            return Err("EVT_INT not acknowledged");
        }
        if hw.handle_event_interrupt() != 0 {
            return Err("the handler drained with nothing pending");
        }

        // A destination above 255: the XT register, the MSI off.
        let wide = 0x0102_0304;
        if intcapxt(0x46, wide) != (0x02_0304 << 8) | (0x46 << 32) | (0x01 << 56) {
            return Err("intcapxt layout");
        }
        if hw.set_event_interrupt(cfg, 0x46, wide) != 1 {
            return Err("XT mode refused a wide destination");
        }
        if model.get(MMIO_INTCAPXT_EVT) != intcapxt(0x46, wide)
            || !on(CONTROL_INTCAPXT_EN)
            || !on(CONTROL_EVT_INT_EN)
        {
            return Err("XT route: register, INTCAPXT_EN, EVT_INT_EN");
        }
        if cfg.read16(0, DEVFN, MSI + 2) & 1 != 0 {
            return Err("the MSI left on beside the XT route");
        }

        // Turned off with the unit; resume arms it again.
        hw.disable_units();
        if on(CONTROL_EVT_INT_EN) {
            return Err("disable left EVT_INT_EN on");
        }
        hw.resume_units().map_err(|_| "resume")?;
        if !on(CONTROL_EVT_INT_EN) || !on(CONTROL_INTCAPXT_EN) {
            return Err("resume did not arm the event interrupt again");
        }

        // Legacy entries: no x2APIC mode, so nothing reaches APIC 0x100.
        let (legacy, legacy_model) = bring_up_ir_model(FEATURE_IA, 0, true)?;
        if legacy.set_event_interrupt(cfg, 0x47, 0x100) != 0
            || legacy.event_interrupt(0).is_some()
            || legacy_model.get(MMIO_CONTROL) & (1 << CONTROL_EVT_INT_EN) != 0
        {
            return Err("a wide destination taken without XT mode");
        }
        Ok(())
    })())
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("io/iommu/amdvi", event_interrupt_against_register_model);

fn block_unattached_blocks_every_unowned_dte() -> TestResult {
    result((|| {
        let (hw, model, _) = bring_up_model(FEATURE_IA, 0)?;
        // One attached device must survive the sweep translated.
        let root = 0x0055_5000;
        hw.attach(Bdf(WIFI), 3, root, 4).map_err(|_| "attach")?;
        model.clear_log();
        hw.block_unattached().map_err(|_| "block_unattached")?;
        if hw.read_dte(WIFI) != dte_translated(dte_initial(ivrs::ACPI_DEVFLAG_LINT0), root, 4, 3) {
            return Err("attached DTE clobbered by block_unattached");
        }
        for id in [0u16, ALIASED, 0x0500, 0xffff] {
            if hw.read_dte(id) != dte_blocked(dte_initial(0)) {
                return Err("unattached DTE not blocking after block_unattached");
            }
        }
        let c = model.cmds();
        if c.len() != 2 || c[0] != cmd_inv_all() || !is_cw(&c[1]) {
            return Err("block_unattached: INVALIDATE_IOMMU_ALL then COMPLETION_WAIT");
        }
        // Identity DMA must not be re-opened under per-domain mode.
        if hw.attach_identity(Bdf(0x0500)).is_ok() {
            return Err("attach_identity accepted after block_unattached");
        }
        // Idempotent, and detach still blocks.
        hw.block_unattached()
            .map_err(|_| "block_unattached again")?;
        hw.detach(Bdf(WIFI), 3).map_err(|_| "detach")?;
        if hw.read_dte(WIFI) != dte_blocked(dte_initial(ivrs::ACPI_DEVFLAG_LINT0)) {
            return Err("detached DTE must block");
        }
        Ok(())
    })())
}
kernel_test_in!("io/iommu/amdvi", block_unattached_blocks_every_unowned_dte);
