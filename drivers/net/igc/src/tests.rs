// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/igc/. See LICENSES.md.

//! Tests execute the production register, descriptor and DMA ownership paths.
//! Literal register/descriptor expectations come from Intel's Linux driver at
//! ecd997b0189a, rather than calling the production encoding helpers.

use crate::{
    hardware::{self, Registers},
    igc::decode_link,
    packet::{rx_metadata, TxPlan},
    protocol::IgcError,
    queue::{Queue, RxWriteback},
};
use alloc::{collections::BTreeMap, vec, vec::Vec};
use core::{
    cell::{Cell, RefCell},
    ptr,
};
use narf_io::alloc_coherent;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_net::{Frame, L4CsumKind, TxMeta};

#[derive(Default)]
struct Model {
    regs: RefCell<BTreeMap<u64, u32>>,
    phy: RefCell<BTreeMap<u8, u16>>,
    mmd: RefCell<BTreeMap<(u16, u16), u16>>,
    writes: RefCell<Vec<(u64, u32)>>,
    delays: RefCell<Vec<(u64, bool)>>,
    /// Shadow-RAM words landed by SRWR writes, backing later EERD reads.
    shadow: RefCell<BTreeMap<u16, u16>>,
    mmd_dev: Cell<u16>,
    mmd_reg: Cell<u16>,
    stuck_master: Cell<bool>,
    stuck_queue: Cell<bool>,
    stuck_rx_disable: Cell<bool>,
    require_start_prerequisites: Cell<bool>,
    pci_master: Cell<bool>,
    stuck_nvm: Cell<bool>,
    mdic_error: Cell<bool>,
    bad_echo: Cell<bool>,
    rejected_register: Cell<Option<u64>>,
}
impl Model {
    fn new() -> Self {
        let m = Self::default();
        m.regs.borrow_mut().extend([
            (0x10, 0x200),
            (0xe14, 0x100),
            (0x5400, 0x33221102),
            (0x5404, 0x80005544),
        ]);
        m.phy.borrow_mut().extend([
            (1, 0x0024),
            (2, 0x67c9),
            (3, 0xdc10),
            (0, 0x0800),
            (4, 1),
            (9, 0),
        ]);
        m
    }
    fn value(&self, reg: u64) -> u32 {
        *self.regs.borrow().get(&reg).unwrap_or(&0)
    }
    fn phy_value(&self, reg: u8) -> u16 {
        if reg == 14 && self.mmd_dev.get() & 0x4000 != 0 {
            *self
                .mmd
                .borrow()
                .get(&(self.mmd_dev.get() & 31, self.mmd_reg.get()))
                .unwrap_or(&0)
        } else {
            *self.phy.borrow().get(&reg).unwrap_or(&0)
        }
    }
}
impl Registers for Model {
    fn read(&self, reg: u64) -> u32 {
        let value = self.value(reg);
        if reg == 0x5b50 {
            self.regs.borrow_mut().insert(reg, value | 1);
        }
        value
    }
    fn write(&self, reg: u64, mut value: u32) {
        self.writes.borrow_mut().push((reg, value));
        if self.rejected_register.get() == Some(reg) {
            return;
        }
        if reg == 0 && value & (1 << 26) != 0 {
            value &= !(1 << 26);
            self.regs
                .borrow_mut()
                .insert(0x10, if self.stuck_nvm.get() { 0 } else { 0x200 });
        }
        if reg == 0 && value & 4 != 0 {
            self.regs
                .borrow_mut()
                .insert(8, if self.stuck_master.get() { 0x80000 } else { 0 });
        }
        if reg & 0x3f == 0x28 && self.stuck_queue.get() {
            value &= !(1 << 25);
        }
        if self.stuck_rx_disable.get()
            && (0xc028..=0xc0e8).contains(&reg)
            && reg & 0x3f == 0x28
            && self.value(reg) & (1 << 25) != 0
            && value & (1 << 25) == 0
        {
            value |= 1 << 25;
        }
        if self.require_start_prerequisites.get()
            && ((0xe028..=0xe0e8).contains(&reg) || (0xc028..=0xc0e8).contains(&reg))
            && reg & 0x3f == 0x28
            && (!self.pci_master.get() || self.value(0x400) & 2 == 0 || self.value(0x100) & 2 == 0)
        {
            value &= !(1 << 25);
        }
        if reg == 0x12014 && !self.stuck_nvm.get() {
            // EERD: ADDR bits 15:2 select the word; a word landed in shadow
            // RAM by SRWR reads back, otherwise the deterministic pattern.
            let addr = ((value >> 2) & 0x3fff) as u16;
            if let Some(word) = self.shadow.borrow().get(&addr) {
                value = (u32::from(*word) << 16) | 2;
            } else {
                value = (((value >> 2) ^ 0x5aa5) << 16) | 2;
            }
        }
        if reg == 0x12018 && !self.stuck_nvm.get() {
            // SRWR: ADDR bits 15:2, DATA bits 31:16, START bit 0
            // (igc_regs.h:312, igc_defines.h:205-208). A completed write
            // lands in shadow RAM and sets DONE bit 1; a stuck NVM leaves
            // both untouched, so the poll times out.
            self.shadow
                .borrow_mut()
                .insert(((value >> 2) & 0x3fff) as u16, (value >> 16) as u16);
            value |= 2;
        }
        if reg == 0x20 {
            let index = ((value >> 16) & 31) as u8;
            if value & 0x04000000 != 0 {
                let data = value as u16;
                if index == 13 {
                    self.mmd_dev.set(data);
                } else if index == 14 {
                    if self.mmd_dev.get() & 0x4000 == 0 {
                        self.mmd_reg.set(data);
                    } else {
                        self.mmd
                            .borrow_mut()
                            .insert((self.mmd_dev.get() & 31, self.mmd_reg.get()), data);
                    }
                } else {
                    self.phy.borrow_mut().insert(index, data);
                }
            } else {
                value = (value & !0xffff) | u32::from(self.phy_value(index));
            }
            value |= 0x10000000;
            if self.mdic_error.get() {
                value |= 0x40000000;
            }
            if self.bad_echo.get() {
                value ^= 1 << 16;
            }
        }
        self.regs.borrow_mut().insert(reg, value);
    }
    fn wait(&self, _: u64, mut ready: impl FnMut() -> bool) -> bool {
        // Bounded deterministic model steps, never a hardware polling loop.
        for _ in 0..32 {
            if ready() {
                return true;
            }
        }
        false
    }
    fn delay(&self, us: u64) {
        let rejecting = self.value(0x5004) == 0
            && self.value(0x5008) & 0x50000 == 0x10000
            && self.value(0x100) & (2 | 4 | 0x20) == 2 | 0x20
            && (0..4).all(|q| self.value(0xc028 + q * 0x40) & (1 << 25) == 0);
        self.delays.borrow_mut().push((us, rejecting));
    }
}

macro_rules! check {
    ($condition:expr, $reason:literal) => {
        if !$condition {
            return TestResult::Fail($reason);
        }
    };
}

struct PcieConfigModel {
    value: Cell<u32>,
    writes: RefCell<Vec<(u16, u32)>>,
    stuck: Cell<bool>,
    gone_after_write: Cell<bool>,
}
impl PcieConfigModel {
    fn new(value: u32) -> Self {
        Self {
            value: Cell::new(value),
            writes: RefCell::new(Vec::new()),
            stuck: Cell::new(false),
            gone_after_write: Cell::new(false),
        }
    }
}
impl crate::igc::PcieConfig for PcieConfigModel {
    fn read(&self, offset: u16) -> Result<u32, IgcError> {
        assert_eq!(offset, 0x78);
        Ok(self.value.get())
    }
    fn write(&self, offset: u16, value: u32) -> Result<(), IgcError> {
        assert_eq!(offset, 0x78);
        self.writes.borrow_mut().push((offset, value));
        if self.gone_after_write.get() {
            self.value.set(u32::MAX);
        } else if !self.stuck.get() {
            // Device Status RW1C above Device Control: zero preserves it.
            let status = (self.value.get() & 0xffff_0000) & !(value & 0xffff_0000);
            self.value.set(status | (value & 0xffff));
        }
        Ok(())
    }
}

fn smoke_igc_dma_snooping_preserves_control_and_status() -> TestResult {
    let config = PcieConfigModel::new(0x001f_2810);
    check!(
        crate::igc::require_dma_snooping(&config, 0x70) == Ok((0x2810, 0x2010)),
        "No Snoop was not disabled with readback"
    );
    check!(
        config.value.get() == 0x001f_2010 && config.writes.borrow().as_slice() == [(0x78, 0x2010)],
        "unrelated controls changed or RW1C status was acknowledged"
    );
    check!(
        crate::igc::require_dma_snooping(&config, 0x70) == Ok((0x2010, 0x2010))
            && config.writes.borrow().len() == 1,
        "already-snooping endpoint was written unnecessarily"
    );
    // A later PCI state restore must not reintroduce non-snooping DMA.
    config.value.set(0x001f_38b0);
    check!(
        crate::igc::require_dma_snooping(&config, 0x70) == Ok((0x38b0, 0x30b0))
            && config.value.get() == 0x001f_30b0,
        "restored PCI controls were not preserved while disabling No Snoop"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_dma_snooping_preserves_control_and_status
);

fn smoke_igc_dma_snooping_rejects_unavailable_config() -> TestResult {
    let config = PcieConfigModel::new(0x001f_2810);
    for offset in [0, 0x3c, 0x71, 0xfc, u64::MAX] {
        check!(
            crate::igc::require_dma_snooping(&config, offset).is_err()
                && config.writes.borrow().is_empty(),
            "malformed PCIe capability was accessed"
        );
    }
    config.value.set(u32::MAX);
    check!(
        crate::igc::require_dma_snooping(&config, 0x70).is_err()
            && config.writes.borrow().is_empty(),
        "removed endpoint accepted or written"
    );
    config.value.set(0x001f_2810);
    config.stuck.set(true);
    check!(
        crate::igc::require_dma_snooping(&config, 0x70).is_err(),
        "No Snoop write refusal accepted"
    );
    config.gone_after_write.set(true);
    check!(
        crate::igc::require_dma_snooping(&config, 0x70).is_err(),
        "endpoint removal during readback accepted"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_dma_snooping_rejects_unavailable_config
);

fn smoke_igc_dma_snooping_revoked_before_ecam() -> TestResult {
    let cap = narf_capabilities::Cap::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)"); // Isolated test authority.
    cap.revoke();
    let addr = narf_bus::PcieAddr::new(0, 0, 0, 0);
    let device = narf_bus::BusDevice {
        addr: narf_bus::BusAddr::Pcie(addr),
        id: narf_bus::DeviceId {
            vendor: 0x8086,
            device: 0x15f3,
            class: 0x020000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: narf_bus::BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    };
    check!(
        crate::igc::configure_dma_snooping(&cap, &device).is_err(),
        "revoked configuration authority accepted"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_dma_snooping_revoked_before_ecam
);

fn smoke_igc_wait_does_not_repeat_acquisition() -> TestResult {
    let acquisitions = Cell::new(0);
    check!(
        hardware::wait_until(100_000, || {
            acquisitions.set(acquisitions.get() + 1);
            true
        }),
        "ready wait failed"
    );
    check!(
        acquisitions.get() == 1,
        "successful acquisition predicate evaluated again"
    );
    let polls = Cell::new(0);
    check!(
        hardware::wait_until(100_000, || {
            polls.set(polls.get() + 1);
            polls.get() >= 3
        }),
        "delayed wait failed"
    );
    check!(
        polls.get() == 3,
        "completion predicate repeated after ready"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_wait_does_not_repeat_acquisition
);

fn smoke_igc_reset_and_phy_protocol() -> TestResult {
    let m = Model::new();
    check!(hardware::reset(&m, 4).is_ok(), "reset failed");
    check!(hardware::setup_phy(&m, false).is_ok(), "PHY setup failed");
    check!(
        m.phy_value(4) == 0x1e1 && m.phy_value(9) == 0x200,
        "10/100/1000 advertisement wrong"
    );
    check!(
        m.mmd.borrow().get(&(7, 32)) == Some(&0x80),
        "2500 advertisement missing"
    );
    check!(
        m.phy_value(0) & 0x1e00 == 0x1200,
        "PHY not powered/restarted"
    );
    check!(
        m.value(0x5b5c) == 0 && m.value(0x5b50) == 0,
        "PHY semaphore leaked"
    );
    check!(
        hardware::read_mac(&m) == Ok([2, 0x11, 0x22, 0x33, 0x44, 0x55]),
        "MAC decode wrong"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_reset_and_phy_protocol);

fn smoke_igc_phy_failures_release_ownership() -> TestResult {
    for echo in [false, true] {
        let m = Model::new();
        m.mdic_error.set(!echo);
        m.bad_echo.set(echo);
        check!(
            hardware::setup_phy(&m, false).is_err(),
            "bad MDIC completion accepted"
        );
        check!(
            m.value(0x5b5c) == 0 && m.value(0x5b50) == 0,
            "error leaked PHY ownership"
        );
    }
    let m = Model::new();
    m.regs.borrow_mut().insert(0x5b5c, 0x20000);
    check!(
        hardware::setup_phy(&m, false).is_err(),
        "firmware-owned PHY accessed"
    );
    check!(
        !m.writes.borrow().iter().any(|(r, _)| *r == 0x20),
        "MDIC written without semaphore"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_phy_failures_release_ownership);

/// igc_setup_link / igc_phy_hw_reset: MANC.BLK_PHY_RST_ON_IDE means firmware
/// already owns a configured link, so probe proceeds without touching the PHY.
fn smoke_igc_phy_reset_block_leaves_firmware_link() -> TestResult {
    let m = Model::new();
    m.regs.borrow_mut().insert(0x5820, 0x40000);
    check!(
        hardware::setup_phy(&m, false).is_ok(),
        "firmware reset block failed probe"
    );
    check!(
        !m.writes
            .borrow()
            .iter()
            .any(|(r, v)| *r == 0x20 || (*r == 0 && v & (1 << 31) != 0)),
        "PHY reset or MDIC issued while firmware blocks PHY reset"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_phy_reset_block_leaves_firmware_link
);

/// Hardware regression: I225-V (8086:15f3) left PHPM at 0x44080 after the
/// CTRL.PHY_RST pulse, and probe failed with RegisterTimeout on 0x0E14 mask
/// 0x100. igc_phy_hw_reset only logs a PHY_RST_COMP timeout and continues to
/// igc_get_phy_id, which is the real PHY presence check.
fn smoke_igc_phy_reset_complete_timeout_is_not_fatal() -> TestResult {
    let m = Model::new();
    m.regs.borrow_mut().insert(0xe14, 0x44080);
    check!(hardware::reset(&m, 4).is_ok(), "MAC reset failed");
    m.writes.borrow_mut().clear();
    check!(
        hardware::setup_phy(&m, false).is_ok(),
        "PHY_RST_COMP timeout failed probe"
    );
    let writes = m.writes.borrow();
    let ctrl: Vec<u32> = writes
        .iter()
        .filter(|(r, _)| *r == 0)
        .map(|(_, v)| *v)
        .collect();
    check!(
        ctrl.len() >= 2 && ctrl[0] & (1 << 31) != 0 && ctrl[1] & (1 << 31) == 0,
        "CTRL.PHY_RST not pulsed"
    );
    let rst = writes
        .iter()
        .position(|(r, v)| *r == 0 && v & (1 << 31) != 0);
    let swfw = writes.iter().position(|(r, v)| *r == 0x5b5c && v & 2 != 0);
    let mdic = writes.iter().position(|(r, _)| *r == 0x20);
    check!(
        matches!((swfw, rst, mdic), (Some(a), Some(b), Some(c)) if a < b && b < c),
        "PHY reset not inside SW_FW_SYNC or PHY ID read skipped"
    );
    check!(
        m.value(0x5b5c) == 0 && m.value(0x5b50) == 0,
        "PHY semaphore leaked"
    );
    drop(writes);
    // A missing PHY is still rejected by the PHY ID read, as in Linux.
    let m = Model::new();
    m.regs.borrow_mut().insert(0xe14, 0x44080);
    m.phy.borrow_mut().extend([(2, 0), (3, 0)]);
    check!(
        hardware::setup_phy(&m, false).is_err(),
        "absent PHY accepted"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_phy_reset_complete_timeout_is_not_fatal
);

fn smoke_igc_gigabit_only_and_blank_nvm() -> TestResult {
    let m = Model::new();
    check!(
        hardware::setup_phy(&m, true).is_ok(),
        "gigabit PHY setup failed"
    );
    check!(
        m.mmd.borrow().get(&(7, 32)) == Some(&0),
        "1G-only part advertises 2.5G"
    );
    m.regs.borrow_mut().insert(0x5400, 0);
    m.regs.borrow_mut().insert(0x5404, 0);
    check!(hardware::read_mac(&m).is_err(), "blank NVM accepted");
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_gigabit_only_and_blank_nvm);

fn smoke_igc_reset_requires_dma_and_nvm_ack() -> TestResult {
    let m = Model::new();
    m.stuck_master.set(true);
    check!(
        hardware::reset(&m, 4).is_err(),
        "reset ignored active PCIe master"
    );
    check!(
        !m.writes
            .borrow()
            .iter()
            .any(|(r, v)| *r == 0 && v & (1 << 26) != 0),
        "reset issued before DMA fence"
    );
    let m = Model::new();
    m.stuck_nvm.set(true);
    check!(hardware::reset(&m, 4).is_err(), "NVM timeout accepted");
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_reset_requires_dma_and_nvm_ack);

fn smoke_igc_tctl_reserved_defaults_survive_prepare_and_stop() -> TestResult {
    let m = Model::new();
    // Real working Linux capture: TCTL=a503f0fa. Seed reserved reset values
    // plus stale collision/XOFF/enable state; every write must retain them.
    const RESERVED: u32 = 0xa4000000;
    m.regs
        .borrow_mut()
        .insert(0x400, RESERVED | 2 | (1 << 22) | 0x003ffff0);
    hardware::quiesce(&m, 1).unwrap();
    let rss = narf_net::rss::RssConfig::standard(1, 128);
    hardware::configure(&m, [2, 1, 2, 3, 4, 5], 1500, &rss);
    check!(
        m.value(0x400) == 0xa503f0f8,
        "preparation erased reserved defaults or retained XOFF/enable/collision state"
    );
    hardware::queue(&m, 0, 0x1000, 0x2000, 256).unwrap();
    hardware::activate_queues(&m, &[256], || Ok(())).unwrap();
    check!(
        m.value(0x400) == 0xa503f0fa,
        "activation changed TCTL defaults"
    );
    hardware::quiesce(&m, 1).unwrap();
    check!(
        m.value(0x400) == 0xa503f0f8
            && m.writes
                .borrow()
                .iter()
                .filter(|(reg, _)| *reg == 0x400)
                .all(|(_, value)| value & RESERVED == RESERVED),
        "shutdown or an intermediate write erased TCTL reserved defaults"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_tctl_reserved_defaults_survive_prepare_and_stop
);

fn smoke_igc_queue_enable_and_rss() -> TestResult {
    let m = Model::new();
    m.regs.borrow_mut().extend([(0xe0f8, 1), (0xe0fc, 0xdead)]);
    check!(
        hardware::queue(&m, 3, 0x112233440000, 0x556677880000, 256).is_ok(),
        "queue setup failed"
    );
    check!(
        m.value(0xe0c0) == 0x33440000 && m.value(0xe0c4) == 0x1122 && m.value(0xe0c8) == 4096,
        "TX ring DMA address/length wrong"
    );
    check!(
        m.value(0xc0d8) == 0 && m.value(0xc0cc) == 0x82000402,
        "RX descriptors published before activation or format wrong"
    );
    check!(
        m.value(0xe0f8) == 0 && m.value(0xe0fc) == 0,
        "inherited TX head writeback still suppresses descriptor DD"
    );
    let rss = narf_net::rss::RssConfig::standard(4, 128);
    hardware::configure(&m, [2, 1, 2, 3, 4, 5], 9216, &rss);
    check!(
        m.value(0x100) & 2 == 0 && m.value(0x400) & 2 == 0,
        "global DMA enabled during ring preparation"
    );
    check!(
        m.value(0x5000) == 0x2b00 && m.value(0xa000) == 0,
        "RX checksum/UTA configuration wrong"
    );
    check!(
        (0..3).all(|q| hardware::queue(&m, q, 0x1000, 0x2000, 256).is_ok())
            && hardware::activate_queues(&m, &[256; 4], || Ok(())).is_ok(),
        "queue activation not acknowledged"
    );
    check!(
        m.value(0x100) & 2 != 0 && m.value(0x400) & 2 != 0,
        "global DMA not enabled after queue configuration"
    );
    check!(
        m.value(0x5004) == 9238 && m.value(0x5818) == 0x00370002,
        "jumbo/RSS control wrong"
    );
    for word in 0..32 {
        check!(
            m.value(0x5c00 + word * 4) == 0x03020100,
            "RETA does not span four queues"
        );
    }
    m.stuck_queue.set(true);
    check!(
        hardware::queue(&m, 0, 0x1000, 0x2000, 256).is_ok()
            && hardware::activate_queues(&m, &[256], || Ok(())).is_err(),
        "missing QUEUE_ENABLE accepted"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_queue_enable_and_rss);

fn smoke_igc_activation_requires_live_engines_before_queue_ack() -> TestResult {
    let m = Model::new();
    m.require_start_prerequisites.set(true);
    for q in 0..4 {
        check!(
            hardware::queue(&m, q, 0x1000, 0x2000, 256).is_ok(),
            "ring preparation waited for a dormant queue"
        );
    }
    // Reproduce the physical 0xe028 timeout with mastering/global engines
    // parked: thresholds latch as 0x100108 while QUEUE_ENABLE stays clear.
    m.write(0xe028, 0x02100108);
    check!(m.value(0xe028) == 0x00100108, "dormant queue acknowledged");
    check!(
        hardware::poll(&m, 0xe028, 1 << 25, 1 << 25).is_err(),
        "old startup ordering did not reproduce its timeout"
    );
    hardware::queue(&m, 0, 0x1000, 0x2000, 256).unwrap();
    check!(
        hardware::activate_queues(&m, &[256; 4], || {
            // The real callback grants BME only after retained ring bases and
            // interrupt routes are installed. Engines/queues are still off.
            if m.value(0x400) & 2 != 0 || m.value(0xc018) != 0 {
                return Err(IgcError::Other("DMA started before mastering grant"));
            }
            m.pci_master.set(true);
            Ok(())
        })
        .is_ok(),
        "production activation still waits for queues before engine enable"
    );
    for q in 0..4 {
        let offset = q * 0x40;
        check!(
            m.value(0xe028 + offset) == 0x02000108
                && m.value(0xc028 + offset) == 0x02010808
                && m.value(0xc018 + offset) == 255,
            "activation lost queue thresholds, enable or RX descriptors"
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_activation_requires_live_engines_before_queue_ack
);

fn smoke_igc_activation_refusal_never_posts_receive_buffers() -> TestResult {
    for rejected in [None, Some(0x100), Some(0x400), Some(0xe068)] {
        let m = Model::new();
        for q in 0..2 {
            hardware::queue(&m, q, 0x1000, 0x2000, 256).unwrap();
        }
        m.rejected_register.set(rejected);
        check!(
            hardware::activate_queues(&m, &[256; 2], || {
                if rejected.is_none() {
                    Err(IgcError::Other("PCI DMA enable rejected"))
                } else {
                    Ok(())
                }
            })
            .is_err(),
            "mastering, global engine or queue refusal was accepted"
        );
        check!(
            m.value(0xc018) == 0 && m.value(0xc058) == 0,
            "partial activation published receive descriptors"
        );
    }
    let m = Model::new();
    let granted = Cell::new(false);
    check!(
        hardware::activate_queues(&m, &[256], || {
            granted.set(true);
            Ok(())
        })
        .is_err()
            && !granted.get(),
        "unprepared rings were granted mastering"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_activation_refusal_never_posts_receive_buffers
);

fn smoke_igc_rx_erratum_precedes_buffer_publication() -> TestResult {
    let m = Model::new();
    m.regs.borrow_mut().insert(0x5008, 0x40020);
    hardware::queue(&m, 0, 0x1000, 0x2000, 256).unwrap();
    hardware::activate_queues(&m, &[256], || Ok(())).unwrap();
    check!(
        m.value(0x5008) == 0x50020,
        "IPv6 erratum or unrelated RFCTL bits lost"
    );
    let writes = m.writes.borrow();
    let erratum = writes
        .iter()
        .position(|&(reg, v)| reg == 0x5008 && v & 0x10000 != 0)
        .unwrap();
    let publish = writes
        .iter()
        .position(|&(reg, v)| reg == 0xc018 && v != 0)
        .unwrap();
    check!(
        erratum < publish,
        "RX buffers published before parser erratum"
    );
    check!(
        !writes.iter().any(|&(reg, _)| reg == 0x5004) && m.delays.borrow().is_empty(),
        "management flush ran without management receive enabled"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc/init",
    smoke_igc_rx_erratum_precedes_buffer_publication
);

fn smoke_igc_management_fifo_flush_restores_queue_policy() -> TestResult {
    let m = Model::new();
    m.regs.borrow_mut().extend([
        (0x5820, 0x20000),
        (0x5008, 0x40020),
        (0x5004, 1522),
        (0x100, 0x04008024),
    ]);
    for q in 0..2 {
        hardware::queue(&m, q, 0x1000, 0x2000, 256).unwrap();
    }
    hardware::activate_queues(&m, &[256; 2], || Ok(())).unwrap();
    check!(
        m.delays.borrow().as_slice() == [(2000, true)],
        "FIFO flush did not reject all traffic for the bounded delay"
    );
    check!(
        m.value(0x5004) == 1522
            && m.value(0x5008) == 0x50020
            && m.value(0x100) == 0x04008026
            && (0..2)
                .all(|q| m.value(0xc028 + q * 0x40) == 0x02010808
                    && m.value(0xc018 + q * 0x40) == 255)
            && (2..4).all(|q| m.value(0xc028 + q * 0x40) == 0),
        "FIFO flush lost active queue configuration or enabled an unused queue"
    );
    let writes = m.writes.borrow();
    let restore = writes
        .iter()
        .rposition(|&(r, v)| r == 0x5008 && v == 0x50020)
        .unwrap();
    let publish = writes
        .iter()
        .position(|&(r, v)| r == 0xc018 && v != 0)
        .unwrap();
    check!(
        restore < publish,
        "RX tails posted during temporary FIFO rejection"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc/init",
    smoke_igc_management_fifo_flush_restores_queue_policy
);

fn smoke_igc_fifo_refusal_never_publishes_receive_buffers() -> TestResult {
    let m = Model::new();
    m.regs.borrow_mut().insert(0x5820, 0x20000);
    hardware::queue(&m, 0, 0x1000, 0x2000, 256).unwrap();
    m.rejected_register.set(Some(0x5008));
    check!(
        hardware::activate_queues(&m, &[256], || Ok(())).is_err(),
        "FIFO prerequisite refusal was accepted"
    );
    check!(
        (0..4).all(|q| m.value(0xc018 + q * 0x40) == 0)
            && !m.writes.borrow().iter().any(|&(r, _)| r == 0x5004),
        "FIFO refusal published buffers or changed length before queue drain"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc/init",
    smoke_igc_fifo_refusal_never_publishes_receive_buffers
);

fn smoke_igc_fifo_flush_tolerates_late_queue_disable() -> TestResult {
    // Linux igc_rx_fifo_flush_base logs "Queue disable timed out after
    // 10ms" and still flushes. Refusing instead would leave the interface
    // unregistered on a controller that is merely slow to acknowledge.
    let m = Model::new();
    m.regs
        .borrow_mut()
        .extend([(0x5820, 0x20000), (0x5004, 1522)]);
    hardware::queue(&m, 0, 0x1000, 0x2000, 256).unwrap();
    m.stuck_rx_disable.set(true);
    check!(
        hardware::activate_queues(&m, &[256], || Ok(())).is_ok(),
        "a late RX queue disable aborted activation"
    );
    // The model's flag also requires the queues to read disabled, which
    // is exactly what this controller has not yet acknowledged.
    check!(
        matches!(m.delays.borrow().as_slice(), [(2000, _)]),
        "the reject window was skipped after a late queue disable"
    );
    check!(
        m.value(0x5004) == 1522 && m.value(0xc018) == 255,
        "receive length was not restored or RX buffers were not published"
    );
    let writes = m.writes.borrow();
    let restored = writes.iter().rposition(|&(r, _)| r == 0x5004).unwrap();
    let published = writes
        .iter()
        .position(|&(r, v)| r == 0xc018 && v != 0)
        .unwrap();
    check!(
        restored < published,
        "RX tails posted while the reject policy was still in force"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc/init",
    smoke_igc_fifo_flush_tolerates_late_queue_disable
);

fn smoke_igc_queue_rejected_configuration_never_enables_dma() -> TestResult {
    // Each hardware refusal must stop before either queue is enabled.
    for rejected in [
        0xc000, 0xc004, 0xc008, 0xe000, 0xe004, 0xe008, 0xe038, 0xc00c,
    ] {
        let m = Model::new();
        m.regs.borrow_mut().insert(rejected, 0xdead_beef);
        m.rejected_register.set(Some(rejected));
        check!(
            hardware::queue(&m, 0, 0x112233440000, 0x556677880000, 256).is_err(),
            "rejected ring or completion format accepted"
        );
        check!(
            m.value(0xc028) & (1 << 25) == 0 && m.value(0xe028) & (1 << 25) == 0,
            "DMA queue enabled after configuration rejection"
        );
    }
    for (q, tx, count) in [(4, 0x1000, 256), (0, 0x1001, 256), (0, 0x1000, 65)] {
        let m = Model::new();
        check!(
            hardware::queue(&m, q, tx, 0x2000, count).is_err() && m.writes.borrow().is_empty(),
            "invalid ring geometry reached hardware"
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_queue_rejected_configuration_never_enables_dma
);

fn smoke_igc_negotiated_link_metadata() -> TestResult {
    for (status, speed) in [(3, 10), (0x43, 100), (0x83, 1000), (0x400083, 2500)] {
        let link = decode_link(status);
        check!(
            link.carrier
                && link.speed_mbps == Some(speed)
                && link.duplex == Some(narf_net::iface::LinkDuplex::Full),
            "link mode decode wrong"
        );
    }
    check!(
        !decode_link(0x400080).carrier && !decode_link(u32::MAX).carrier,
        "down/removed controller reports carrier"
    );
    check!(
        decode_link(0x82).duplex == Some(narf_net::iface::LinkDuplex::Half),
        "half duplex lost"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_negotiated_link_metadata);

fn smoke_igc_phy_copper_link_detection() -> TestResult {
    let m = Model::new();
    // Default model has BMSR = 0x0024 (link up + autoneg complete).
    check!(
        hardware::phy_has_link(&m),
        "phy link should be up with BMSR 0x0024"
    );

    // Clear link bit (0x0020 = autoneg complete, no link).
    m.phy.borrow_mut().insert(1, 0x0020);
    check!(
        !hardware::phy_has_link(&m),
        "phy link should be down without BMSR bit 2"
    );

    // MDIC error should report link down.
    m.phy.borrow_mut().insert(1, 0x0024);
    m.mdic_error.set(true);
    check!(
        !hardware::phy_has_link(&m),
        "mdic error should report link down"
    );
    m.mdic_error.set(false);

    // Verify latch-low behavior with a stateful model: first read returns latched-down (0x0020),
    // second read returns restored link (0x0024).
    struct LatchPhy(Model, core::cell::Cell<u32>);
    impl Registers for LatchPhy {
        fn read(&self, reg: u64) -> u32 {
            let v = self.0.read(reg);
            if reg == 0x20 && v & 0x04000000 == 0 {
                let count = self.1.get();
                self.1.set(count + 1);
                if count == 0 {
                    return (v & !0xffff) | 0x0020;
                } else {
                    return (v & !0xffff) | 0x0024;
                }
            }
            v
        }
        fn write(&self, reg: u64, value: u32) {
            self.0.write(reg, value);
        }
        fn wait(&self, us: u64, ready: impl FnMut() -> bool) -> bool {
            self.0.wait(us, ready)
        }
        fn delay(&self, us: u64) {
            self.0.delay(us);
        }
    }
    let latch = LatchPhy(Model::new(), core::cell::Cell::new(0));
    check!(
        hardware::phy_has_link(&latch),
        "latch-low double read should observe live link on 2nd read"
    );
    check!(
        latch.1.get() >= 2,
        "must perform at least two reads for latch-low BMSR"
    );

    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_phy_copper_link_detection);

fn tcp4(payload: usize) -> Vec<u8> {
    let mut b = vec![0; 54 + payload];
    b[..6].fill(0x22);
    b[6..12].fill(0x44);
    b[12..14].copy_from_slice(&[8, 0]);
    b[14] = 0x45;
    b[16..18].copy_from_slice(&((40 + payload) as u16).to_be_bytes());
    b[22] = 64;
    b[23] = 6;
    b[26..34].copy_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2]);
    b[34..38].copy_from_slice(&[0x04, 0xd2, 0, 80]);
    b[46] = 0x50;
    for (i, v) in b[54..].iter_mut().enumerate() {
        *v = i as u8;
    }
    b
}
fn dma_frame(bytes: &[u8]) -> Frame {
    let mut buffer = alloc_coherent(bytes.len(), DomainId::DRIVER_0).unwrap();
    buffer.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
    Frame::new(buffer, bytes.len() as u32)
}

fn smoke_igc_tso_context_and_checksum_seed() -> TestResult {
    let mut b = tcp4(3000);
    let plan = TxPlan::prepare(&mut b, TxMeta::with_tso(1460), 3, 1500).unwrap();
    let c = plan.context.unwrap();
    check!(
        c.vlan_macip_lens == 0x1c14
            && c.type_tucmd_mlhl == 0x20200c00
            && c.mss_l4len_idx == 0x05b41400,
        "TSO context encoding wrong"
    );
    check!(
        plan.info == ((3000 << 14) | 0x300) && plan.command == 0xa2300000,
        "TSO data encoding wrong"
    );
    check!(
        b[16..18] == [0, 0] && b[24..26] == [0, 0] && b[50..52] == [0xec, 0x3d],
        "TSO checksum seed/header wrong"
    );
    let mut b = tcp4(0);
    let p = TxPlan::prepare(&mut b, TxMeta::with_csum(L4CsumKind::Tcp), 0, 1500).unwrap();
    check!(
        p.context.is_some() && b[50..52] == [0xec, 0x51],
        "checksum-only context/length seed missing"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_tso_context_and_checksum_seed);

fn smoke_igc_rejects_invalid_offloads() -> TestResult {
    let mut b = tcp4(3000);
    check!(
        TxPlan::prepare(&mut b, TxMeta::with_tso(0), 0, 1500).is_err(),
        "zero MSS accepted"
    );
    check!(
        TxPlan::prepare(&mut b, TxMeta::with_tso(1500), 0, 1500).is_err(),
        "oversize MSS accepted"
    );
    b[20] = 0x20;
    check!(
        TxPlan::prepare(&mut b, TxMeta::with_tso(1460), 0, 1500).is_err(),
        "fragment TSO accepted"
    );
    let mut b = tcp4(0);
    check!(
        TxPlan::prepare(&mut b, TxMeta::with_csum(L4CsumKind::Udp), 0, 1500).is_err(),
        "wrong L4 type accepted"
    );
    b[46] = 0xf0;
    check!(
        TxPlan::prepare(&mut b, TxMeta::with_tso(1400), 0, 1500).is_err(),
        "truncated TCP header accepted"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_rejects_invalid_offloads);

fn smoke_igc_ipv6_udp_and_vlan_offloads() -> TestResult {
    let mut b = vec![0; 62];
    b[12..14].copy_from_slice(&[0x86, 0xdd]);
    b[14] = 0x60;
    b[18..20].copy_from_slice(&8u16.to_be_bytes());
    b[20] = 17;
    b[58..60].copy_from_slice(&8u16.to_be_bytes());
    let mut meta = TxMeta::with_csum(L4CsumKind::Udp);
    meta.vlan_tag = Some(123);
    let p = TxPlan::prepare(&mut b, meta, 1, 1500).unwrap();
    let c = p.context.unwrap();
    check!(
        c.vlan_macip_lens == 0x007b1c28
            && c.type_tucmd_mlhl == 0x20200000
            && c.mss_l4len_idx == 0x800,
        "IPv6 UDP/VLAN context wrong"
    );
    check!(
        p.command == 0x62300000 && p.info & 0x300 == 0x200 && b[60..62] == [0, 25],
        "IPv6 checksum/VLAN data wrong"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_ipv6_udp_and_vlan_offloads);

fn smoke_igc_rx_checksum_status_bits() -> TestResult {
    let good = rx_metadata(0x73, 0x12345678);
    check!(
        good.csum_l3 && good.csum_l4 && good.rx_hash == 0x12345678,
        "RX checksum/hash missing"
    );
    let bad = rx_metadata(0x60000073, 1);
    check!(!bad.csum_l3 && !bad.csum_l4, "bad checksums trusted");
    let ignored = rx_metadata(0x77, 1);
    check!(!ignored.csum_l3 && !ignored.csum_l4, "IXSM ignored");
    let old = rx_metadata(0x83, 1);
    check!(!old.csum_l4, "unrelated bit interpreted as L4 checksum");
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_rx_checksum_status_bits);

fn smoke_igc_tx_owned_until_final_completion() -> TestResult {
    let q = Queue::new().unwrap();
    let m = Model::new();
    let frame = dma_frame(&tcp4(8000));
    let base = frame.buf().dma_addr().raw();
    check!(
        q.post(&m, 2, frame, TxMeta::with_tso(1460), 1500).is_ok(),
        "TX enqueue failed"
    );
    let end = m.value(0xe098) as usize;
    check!(end == 3, "context/scatter descriptor count wrong");
    // Model the device by decoding each actual ring descriptor. The bus
    // address stays independent of CPU pointers and covers exactly the frame.
    let mut covered = 0;
    for slot in 1..end {
        // SAFETY: software test inspects posted descriptors, no real device uses q.
        let desc = unsafe {
            ptr::read_volatile(
                q.tx_ring
                    .cpu_ptr_at::<crate::igc::AdvTxDataDesc>((slot * 16) as u64),
            )
        };
        check!(
            desc.buffer_addr == base + covered as u64,
            "scatter DMA address discontinuity"
        );
        covered += (desc.cmd_type_len & 0xffff) as usize;
        check!(
            (desc.cmd_type_len & 0x09000000 != 0) == (slot == end - 1),
            "intermediate EOP/RS set"
        );
    }
    check!(
        covered == 8054 && q.reclaim() == 0,
        "uncompleted frame reclaimed"
    );
    let before = q.statistics();
    let snapshot = q.completion_snapshot();
    check!(
        snapshot.tx_end == Some(end - 1)
            && snapshot.tx_next == end
            && snapshot.tx_clean == 0
            && snapshot.tx_dma == q.tx_ring.dma_addr().raw()
            && snapshot.tx_cpu == q.tx_ring.cpu_ptr::<u8>() as usize
            && snapshot.tx_words[2] & 0x09000000 == 0x09000000
            && snapshot.tx_words[3] & 1 == 0
            && snapshot.rx_head == 0
            && snapshot.rx_words[2..] == [0, 0]
            && q.statistics() == before,
        "stalled descriptor snapshot changed ownership or selected the wrong slot"
    );
    // Completing a context/intermediate slot is insufficient.
    // SAFETY: the test is the sole DMA model writer of this queue.
    unsafe {
        ptr::write_volatile(q.tx_ring.cpu_mut_ptr_at::<u32>(28), 1);
    }
    check!(q.reclaim() == 0, "intermediate DD released whole packet");
    // SAFETY: device model writes the final completion dword.
    unsafe {
        ptr::write_volatile(
            q.tx_ring
                .cpu_mut_ptr_at::<u32>(((end - 1) * 16 + 12) as u64),
            1,
        );
    }
    check!(
        q.completion_snapshot().tx_words[3] & 1 != 0 && q.statistics()[4] == 1,
        "snapshot did not observe DD without reclaiming it"
    );
    check!(
        q.reclaim() == 1 && q.reclaim() == 0,
        "final completion ownership not reclaimed exactly once"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_tx_owned_until_final_completion);

fn smoke_igc_tx_watchdog_ignores_frames_posted_after_its_clock_sample() -> TestResult {
    // Physical I225 under load: q0 held one two-descriptor frame whose DD was
    // already set, head == tail, yet the watchdog declared a 5 s stall and
    // reset the controller. Its clock sample predated the frame's timestamp.
    let q = Queue::new().unwrap();
    let m = Model::new();
    let before = narf_time::now_cycles();
    check!(
        q.post(&m, 0, dma_frame(&tcp4(0)), TxMeta::plain(), 1500)
            .is_ok(),
        "TX enqueue failed"
    );
    let timeout = narf_time::ns_to_cycles(5_000_000_000);
    check!(
        !q.stalled(before, timeout) && !q.stalled(0, timeout),
        "a frame posted after the watchdog's clock sample was reported stalled"
    );
    check!(
        !q.stalled(narf_time::now_cycles(), timeout),
        "a fresh frame was reported stalled"
    );
    check!(
        q.stalled(
            narf_time::now_cycles()
                .saturating_add(timeout)
                .saturating_add(1),
            timeout
        ),
        "a frame pending past the timeout was not reported stalled"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_tx_watchdog_ignores_frames_posted_after_its_clock_sample
);

fn smoke_igc_tx_ring_full_and_wrap() -> TestResult {
    let q = Queue::new().unwrap();
    let m = Model::new();
    let b = tcp4(0);
    for _ in 0..255 {
        check!(
            q.post(&m, 0, dma_frame(&b), TxMeta::plain().with_more(true), 1500)
                .is_ok(),
            "ring filled early"
        );
    }
    check!(
        q.post(&m, 0, dma_frame(&b), TxMeta::plain(), 1500).is_err(),
        "sentinel overwritten"
    );
    check!(
        m.value(0xe018) == 255 && q.reclaim() == 0,
        "full ring/deferred doorbell wrong"
    );
    // SAFETY: test model owns all descriptor completion writes.
    unsafe {
        for slot in 0..255 {
            ptr::write_volatile(q.tx_ring.cpu_mut_ptr_at::<u32>((slot * 16 + 12) as u64), 1);
        }
    }
    check!(q.reclaim() == 255, "ordered completions not reclaimed");
    check!(
        q.post(&m, 0, dma_frame(&b), TxMeta::plain(), 1500).is_ok() && m.value(0xe018) == 0,
        "TX wrap failed"
    );
    // SAFETY: model's queues are unexposed; final retained packet may now be dropped.
    unsafe {
        q.reset_after_quiesce();
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_tx_ring_full_and_wrap);

fn inject(q: &Queue, slot: usize, bytes: &[u8], status: u32, hash: u32, vlan: u16) {
    // SAFETY: tests act as the sole DMA device. Resolve the programmed address
    // against the model's coherent identity DMA aperture only in this helper.
    let read = unsafe {
        ptr::read_volatile(
            q.rx_ring
                .cpu_ptr_at::<crate::queue::RxRead>((slot * 16) as u64),
        )
    };
    let cpu = narf_memory::PhysAddr::new(read.address).kernel_mut_ptr::<u8>();
    // SAFETY: descriptor points to its live 2048-byte model RX allocation.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), cpu, bytes.len());
        ptr::write_volatile(
            q.rx_ring.cpu_mut_ptr_at::<RxWriteback>((slot * 16) as u64),
            RxWriteback {
                info: 3,
                hash,
                status,
                length: bytes.len() as u16,
                vlan,
            },
        );
    }
}

fn smoke_igc_single_packet_completes_without_interrupt_timer() -> TestResult {
    for old_batching in [true, false] {
        let q = Queue::new().unwrap();
        let m = Model::new();
        hardware::queue(
            &m,
            0,
            q.tx_ring.dma_addr().raw(),
            q.rx_ring.dma_addr().raw(),
            256,
        )
        .unwrap();
        if old_batching {
            m.write(0xe028, 0x00100108);
            m.write(0xc028, 0x00040808);
        }
        hardware::activate_queues(&m, &[256], || Ok(())).unwrap();
        let packet = tcp4(0);
        q.post(&m, 0, dma_frame(&packet), TxMeta::plain(), 1500)
            .unwrap();
        check!(
            m.value(0xe018) == 1,
            "unexpected plain-frame descriptor count"
        );
        // Device model: fetching a descriptor advances head independently
        // of writeback. With no EITR timer, TX writes RS immediately only at
        // WTHRESH=0; otherwise it waits for a complete threshold batch. RX
        // zero is not an immediate mode; a single completion needs WTHRESH=1.
        // These independent literal rules follow the Intel/FreeBSD protocol.
        m.regs.borrow_mut().extend([(0xe010, 1), (0xc010, 1)]);
        let tx_threshold = (m.value(0xe028) >> 16) & 31;
        let rx_threshold = (m.value(0xc028) >> 16) & 31;
        // SAFETY: this queue is used only by this test's DMA model.
        let descriptor =
            unsafe { ptr::read_volatile(q.tx_ring.cpu_ptr::<crate::igc::AdvTxDataDesc>()) };
        check!(
            descriptor.cmd_type_len & 0x09000000 == 0x09000000,
            "EOP/RS missing"
        );
        if tx_threshold == 0 || tx_threshold == 1 {
            // SAFETY: model writes only the completed EOP's DD.
            unsafe {
                ptr::write_volatile(
                    q.tx_ring.cpu_mut_ptr_at::<u32>(12),
                    descriptor.olinfo_status | 1,
                );
            }
        }
        if rx_threshold == 1 {
            inject(&q, 0, &packet, 3, 0, 0);
        }
        let reclaimed = q.reclaim();
        let (received, drops) = q.receive(&m, 0, 1500, 1);
        if old_batching {
            check!(
                reclaimed == 0 && received.is_empty() && q.statistics()[4] == 1,
                "advanced hardware heads were mistaken for DMA ownership release"
            );
        } else {
            check!(
                reclaimed == 1
                    && received.len() == 1
                    && drops == 0
                    && received[0].payload() == packet,
                "single packet still needs another packet or an interrupt timer to complete"
            );
        }
        hardware::quiesce(&m, 1).unwrap();
        // SAFETY: the device model acknowledged complete DMA quiescence.
        unsafe {
            q.reset_after_quiesce();
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_single_packet_completes_without_interrupt_timer
);

fn smoke_igc_quiesced_evidence_distinguishes_payload_from_descriptor_writes() -> TestResult {
    let q = Queue::new().unwrap();
    let m = Model::new();
    q.post(&m, 0, dma_frame(&tcp4(0)), TxMeta::plain(), 1500)
        .unwrap();
    // Model payload DMA reaching a retained RX buffer with descriptor DD
    // withheld. A head advance alone must not make reclaim infer completion.
    // SAFETY: model exclusively owns this in-bounds unexposed RX slot.
    let descriptor =
        unsafe { ptr::read_volatile(q.rx_ring.cpu_ptr_at::<crate::queue::RxRead>(17 * 16)) };
    let payload = narf_memory::PhysAddr::new(descriptor.address).kernel_mut_ptr::<u32>();
    // SAFETY: model's programmed address names its retained RX allocation.
    unsafe {
        ptr::write_volatile(payload, 0x44332211);
    }
    m.regs.borrow_mut().extend([(0xe010, 1), (0xc010, 18)]);
    hardware::quiesce(&m, 1).unwrap();
    let before = q.statistics();
    // SAFETY: model acknowledged complete device-wide DMA drain above.
    let evidence = unsafe { q.quiesced_writeback_snapshot() };
    check!(
        evidence.tx_dd == 0
            && evidence.rx_dd == 0
            && evidence.rx_nonzero_prefixes == 1
            && evidence.rx_leased_skipped == 0
            && evidence.first_changed_rx == Some(17)
            && evidence.first_rx_words[0] == 0x44332211
            && q.statistics() == before
            && q.reclaim() == 0,
        "payload evidence was lost, mutated DMA, or inferred completion from hardware heads"
    );
    // SAFETY: same complete quiescence proof; no model DMA has resumed.
    unsafe {
        q.reset_after_quiesce();
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_quiesced_evidence_distinguishes_payload_from_descriptor_writes
);

#[cfg(target_arch = "x86_64")]
fn smoke_igc_dma_cpu_mapping_walk_matches_owned_pages() -> TestResult {
    let buffer = alloc_coherent(8192, DomainId::DRIVER_0).unwrap();
    let before = buffer.as_slice().to_vec();
    let snapshot = crate::queue::cpu_mapping_snapshot(&buffer).unwrap();
    let physical = buffer.phys_addr().raw();
    check!(
        snapshot.physical == physical
            && snapshot.translated == Some(physical)
            && snapshot.end_translated == Some(physical + 8191)
            && snapshot.pages_match,
        "CPU page-table walk disagrees with coherent buffer physical ownership"
    );
    check!(
        snapshot.root != 0
            && snapshot.leaf_flags.is_some()
            && snapshot.leaf_bytes.is_some()
            && snapshot.pat != 0
            && snapshot.pat_type == Some(6)
            && snapshot.mtrr_default.is_some()
            && buffer.as_slice() == before,
        "read-only DMA mapping audit lost WB/PAT evidence or changed memory"
    );
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_dma_cpu_mapping_walk_matches_owned_pages
);

fn smoke_igc_rx_scatter_vlan_and_metadata() -> TestResult {
    let q = Queue::new().unwrap();
    let m = Model::new();
    let bytes = tcp4(3000);
    inject(&q, 0, &bytes[..2048], 1, 0, 0);
    let (f, d) = q.receive(&m, 1, 9216, 1);
    check!(
        f.is_empty() && d == 0 && m.value(0xc058) == 0,
        "partial jumbo published or not rearmed"
    );
    inject(&q, 1, &bytes[2048..], 0x73, 0xdeadbeef, 0);
    let (f, d) = q.receive(&m, 1, 9216, 64);
    check!(
        f.len() == 1 && d == 0 && f[0].payload() == bytes && f[0].queue() == 1,
        "scatter jumbo corrupted"
    );
    check!(
        f[0].rx_meta().csum_l4 && f[0].rx_meta().rx_hash == 0xdeadbeef,
        "completion metadata misplaced"
    );
    let small = tcp4(0);
    inject(&q, 2, &small, 0x7b, 0x1234, 0x0123);
    let (f, d) = q.receive(&m, 1, 1500, 64);
    check!(
        f.len() == 1 && d == 0 && f[0].payload()[12..18] == [0x81, 0, 1, 0x23, 8, 0],
        "stripped VLAN not reconstructed"
    );
    check!(
        f[0].payload()[18..] == small[14..],
        "VLAN reinsertion damaged packet"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_rx_scatter_vlan_and_metadata);

fn smoke_igc_rx_errors_budget_and_wrap() -> TestResult {
    let q = Queue::new().unwrap();
    let m = Model::new();
    let b = tcp4(0);
    inject(&q, 0, &b, 0x80000001, 0, 0);
    inject(&q, 1, &b, 3, 0, 0);
    inject(&q, 2, &b, 3, 42, 0);
    let (frames, drops) = q.receive(&m, 0, 1500, 2);
    check!(
        frames.is_empty() && drops == 1 && m.value(0xc018) == 1,
        "bad partial packet/budget mishandled"
    );
    let (frames, drops) = q.receive(&m, 0, 1500, 1);
    check!(
        frames.len() == 1 && drops == 0 && frames[0].rx_meta().rx_hash == 42,
        "bad chain consumed next good packet"
    );
    for slot in 3..256 {
        inject(&q, slot, &b, 3, 0, 0);
    }
    let (frames, drops) = q.receive(&m, 0, 1500, 256);
    check!(
        frames.len() == 253 && drops == 0 && m.value(0xc018) == 255,
        "RX wrap tail wrong"
    );
    inject(&q, 0, &b, 3, 1, 0);
    let (frames, _) = q.receive(&m, 0, 1500, 1);
    check!(
        frames.len() == 1 && m.value(0xc018) == 0,
        "RX failed after wrap"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_rx_errors_budget_and_wrap);

fn smoke_igc_recovery_retains_dma_on_failure() -> TestResult {
    let queues = vec![Queue::new().unwrap()];
    let m = Model::new();
    check!(
        queues[0]
            .post(&m, 0, dma_frame(&tcp4(0)), TxMeta::plain(), 1500)
            .is_ok(),
        "enqueue failed"
    );
    m.stuck_master.set(true);
    check!(
        hardware::reset_queues(&m, &queues).is_err(),
        "stuck master reset succeeded"
    );
    // SAFETY: deterministic model observes the still-posted descriptor.
    let command = unsafe { ptr::read_volatile(queues[0].tx_ring.cpu_ptr_at::<u32>(8)) };
    check!(
        command == 0x2b300036 && queues[0].reclaim() == 0,
        "failed reset discarded live DMA ownership"
    );
    m.stuck_master.set(false);
    check!(
        hardware::reset_queues(&m, &queues).is_ok(),
        "reset retry failed"
    );
    // SAFETY: model checks the ring after acknowledged reset.
    let command = unsafe { ptr::read_volatile(queues[0].tx_ring.cpu_ptr_at::<u32>(8)) };
    check!(command == 0, "successful reset did not clear descriptors");
    check!(
        queues[0]
            .post(&m, 0, dma_frame(&tcp4(0)), TxMeta::plain(), 1500)
            .is_ok()
            && m.value(0xe018) == 1,
        "queue not reusable after reset"
    );
    // SAFETY: no physical device was attached to this model.
    unsafe {
        queues[0].reset_after_quiesce();
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_recovery_retains_dma_on_failure);

fn smoke_igc_phy_suspend_resume_sequence() -> TestResult {
    let m = Model::new();
    check!(hardware::setup_phy(&m, false).is_ok(), "PHY setup failed");
    check!(
        hardware::quiesce(&m, 4).is_ok() && hardware::power_down_phy(&m).is_ok(),
        "PHY suspend failed"
    );
    check!(
        m.phy_value(0) & 0x800 != 0 && m.value(0x5b5c) == 0,
        "suspend power/ownership incorrect"
    );
    check!(
        hardware::reset(&m, 4).is_ok() && hardware::setup_phy(&m, false).is_ok(),
        "PHY resume failed"
    );
    check!(
        m.phy_value(0) & 0x1e00 == 0x1200 && m.mmd.borrow().get(&(7, 32)) == Some(&0x80),
        "resume did not restore power/autoneg"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_phy_suspend_resume_sequence);

/// Normal QEMU has no I225. With --passthrough-device this tests the real
/// probe and device lifecycle; link/data traffic still needs a wired peer.
fn smoke_igc_live_controller_lifecycle() -> TestResult {
    let present = narf_bus::registry::devices()
        .iter()
        .any(|d| d.id.vendor == 0x8086 && crate::igc::SUPPORTED_DEVICE_IDS.contains(&d.id.device));
    if !present {
        return TestResult::Skip("no physical I225/I226 attached");
    }
    let Some(result) = crate::igc::with_controller(|c| {
        if !c.ready() || !hardware::valid_mac(c.mac()) {
            return TestResult::Fail("physical controller did not probe");
        }
        let name = crate::igc::igc_ifname();
        if name.is_empty() || !(1..=4).contains(&c.num_queues()) {
            return TestResult::Fail("physical queue/netdev publication failed");
        }
        if narf_net::iface::try_set_mtu(name, 9000).is_err()
            || c.mtu() != 9000
            || narf_net::iface::try_set_mtu(name, 9217) != Err(22)
            || narf_net::iface::lookup(name).unwrap().mtu != 9000
            || narf_net::iface::try_set_mtu(name, 1500).is_err()
        {
            return TestResult::Fail("physical MTU configuration failed");
        }
        let factory = c.mac();
        if narf_net::iface::try_set_mac(name, [2, 0, 0, 0, 0, 0x99]).is_err()
            || c.mac() != [2, 0, 0, 0, 0, 0x99]
            || narf_net::iface::try_set_mac(name, factory).is_err()
        {
            return TestResult::Fail("physical MAC configuration failed");
        }
        if c.recover().is_err() {
            return TestResult::Fail("physical reset recovery failed");
        }
        use narf_power::device_pm::DevicePmOps;
        if c.suspend().is_err() || c.ready() || c.resume().is_err() || !c.ready() {
            return TestResult::Fail("physical device suspend/resume failed");
        }
        TestResult::Pass
    }) else {
        return TestResult::Fail("physical I225/I226 present but probe failed");
    };
    result
}
kernel_test_in!("drivers/net/igc", smoke_igc_live_controller_lifecycle);

fn smoke_igc_rings_independent_geometry() -> TestResult {
    let m = Model::new();
    let q = Queue::new_sized(64, 128).unwrap();
    hardware::queue_sized(
        &m,
        3,
        q.tx_ring.dma_addr().raw(),
        q.rx_ring.dma_addr().raw(),
        64,
        128,
    )
    .unwrap();
    check!(
        m.value(0xe0c8) == 1024 && m.value(0xc0c8) == 2048 && m.value(0xc0d8) == 0,
        "independent ring lengths lost"
    );
    check!(
        Queue::new_sized(63, 128).is_err() && Queue::new_sized(64, 129).is_err(),
        "invalid ring size accepted"
    );
    for _ in 0..130 {
        q.post(&m, 3, dma_frame(&tcp4(0)), TxMeta::plain(), 1500)
            .unwrap();
        let tail = m.value(0xe0d8) as usize;
        let end = (tail + 63) % 64;
        // SAFETY: model is the sole DMA producer of this terminal DD.
        unsafe {
            ptr::write_volatile(q.tx_ring.cpu_mut_ptr_at::<u32>((end * 16 + 12) as u64), 1);
        }
        q.reclaim();
    }
    check!(q.statistics()[1] == 130, "ring wrap lost completions");
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_rings_independent_geometry);

/// Linux `igc_vlan_mode`: CTRL.VME follows `NETIF_F_HW_VLAN_CTAG_RX`.
/// `configure_tables` turns stripping on for the queue receive path, which
/// reinserts tags; the module copy datapath, which delivers buffers as
/// received, turns it off again without disturbing the rest of CTRL.
fn smoke_igc_vlan_mode_follows_rx_tag_handling() -> TestResult {
    let m = Model::new();
    m.write(0, 0x40);
    hardware::configure_tables(&m, [2, 0, 0, 0, 0, 1], 1500, &[0x6d; 40], &[0; 128]);
    check!(
        m.value(0) == 0x40 | (1 << 30),
        "configure_tables did not enable VLAN stripping for the queue path"
    );
    hardware::vlan_mode(&m, false);
    check!(
        m.value(0) == 0x40,
        "VLAN stripping stayed on, or CTRL lost other bits, with tags kept in frame"
    );
    hardware::vlan_mode(&m, true);
    check!(
        m.value(0) == 0x40 | (1 << 30),
        "VLAN stripping was not restored"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_vlan_mode_follows_rx_tag_handling
);

/// Linux `igc_tx_timeout` → reset: a stalled TX ring is flushed
/// (`igc_disable_tx_ring_hw`: SWFLUSH with QUEUE_ENABLE clear) and
/// reprogrammed empty and enabled (`igc_configure_tx_ring`), so the module
/// datapath recovers instead of retiring the device. RX is not touched, and
/// a queue that never re-enables reports the failure.
fn smoke_igc_tx_ring_reset_recovers_stalled_ring() -> TestResult {
    let m = Model::new();
    hardware::queue_sized(&m, 0, 0x1000, 0x2000, 64, 256).unwrap();
    // A live, stalled ring: one descriptor posted, never completed.
    m.write(0xe028, m.value(0xe028) | (1 << 25));
    m.write(0xc028, m.value(0xc028) | (1 << 25));
    m.write(0xe010, 5);
    m.write(0xe018, 6);
    m.write(0xc018, 255);
    let rx_before: Vec<u32> = (0..0x40).step_by(4).map(|o| m.value(0xc000 + o)).collect();
    m.writes.borrow_mut().clear();
    check!(
        hardware::reset_tx_ring(&m, 0, 0x1000, 64).is_ok(),
        "a stalled TX ring was not recovered"
    );
    check!(
        m.writes
            .borrow()
            .first()
            .is_some_and(|&(reg, value)| reg == 0xe028
                && value & (1 << 26) != 0
                && value & (1 << 25) == 0),
        "the ring was not stopped with a software flush first"
    );
    check!(
        m.value(0xe000) == 0x1000
            && m.value(0xe008) == 1024
            && m.value(0xe010) == 0
            && m.value(0xe018) == 0
            && m.value(0xe028) & (1 << 25) != 0,
        "the TX ring was not reprogrammed empty and enabled"
    );
    let rx_after: Vec<u32> = (0..0x40).step_by(4).map(|o| m.value(0xc000 + o)).collect();
    check!(
        rx_before == rx_after && m.writes.borrow().iter().all(|&(reg, _)| reg >= 0xe000),
        "a TX ring reset touched the receive ring"
    );
    m.stuck_queue.set(true);
    check!(
        hardware::reset_tx_ring(&m, 0, 0x1000, 64).is_err(),
        "a queue that never re-enabled was reported recovered"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_tx_ring_reset_recovers_stalled_ring
);

fn smoke_igc_phy_policy_pause_eee_wake() -> TestResult {
    use narf_net::nic::{LinkSettings, Pause};
    let m = Model::new();
    let pause = Pause {
        autoneg: true,
        rx: true,
        tx: false,
    };
    hardware::setup_phy_policy(
        &m,
        false,
        &LinkSettings {
            advertised: 0x38,
            ..Default::default()
        },
        pause,
        true,
    )
    .unwrap();
    check!(
        m.phy_value(4) & 0xfe0 == 0xd00 && m.phy_value(9) & 0x300 == 0x200,
        "advertisement/pause policy wrong"
    );
    check!(
        *m.mmd.borrow().get(&(7, 60)).unwrap() == 6 && *m.mmd.borrow().get(&(7, 62)).unwrap() == 1,
        "EEE PHY advertisement wrong"
    );
    check!(
        m.value(0xe38) & 0x1c == 0x1c && m.value(0xe30) & 0x70000 == 0x70000,
        "EEE MAC policy wrong"
    );
    check!(
        hardware::resolve_pause(0xc00, 0x800, pause) == (true, false),
        "asymmetric RX pause resolution wrong"
    );
    check!(
        hardware::resolve_pause(0x400, 0x800, pause) == (false, false),
        "incompatible pause enabled"
    );
    m.mmd.borrow_mut().extend([((7, 61), 6), ((7, 63), 1)]);
    m.regs.borrow_mut().insert(0xe30, 0x20070000);
    m.regs.borrow_mut().insert(8, 0x400083);
    let eee = hardware::eee_status(&m).unwrap();
    check!(
        eee.active && eee.advertised == 0x38 && eee.partner == 0x38,
        "negotiated EEE status not reported"
    );
    m.regs.borrow_mut().insert(8, 0);
    check!(
        hardware::wake(&m, 0x2f).unwrap() && m.value(0x5808) == 0x1f && m.value(0x5800) == 2,
        "Linux wake flags not translated"
    );
    check!(m.phy_value(0) & 0x800 == 0, "wake PHY powered down");
    check!(
        m.value(0x100) == 0x0400_8032 && m.value(0) & 0x0010_0000 != 0,
        "the receive unit is off while the filters wait"
    );
    hardware::wake(&m, 0).unwrap();
    check!(
        m.value(0x5808) == 0 && m.phy_value(0) & 0x800 != 0,
        "disabled wake left PHY powered"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_phy_policy_pause_eee_wake);

/// `igc_deliver_wake_packet`: a packet is taken only from the filters that
/// keep it (`WAKE_PKT_WUS`), and only when all of it fits in WUPM.
fn smoke_igc_wake_packet() -> TestResult {
    let m = Model::new();
    m.regs
        .borrow_mut()
        .extend((0..32u64).map(|i| (0x5a00 + i * 4, 0x0302_0100 + i as u32 * 0x0404_0404)));
    // WUS, WUPL, the length of the packet.
    for (status, length, want) in [
        (0x4, 0xf000 | 61, Some(61)),
        (0x20, 128, Some(128)),
        (0x400, 60, Some(60)),
        (0x2, 60, None),
        (0x4, 129, None),
        (0x4, 0, None),
    ] {
        m.regs.borrow_mut().insert(0x5810, status);
        m.regs.borrow_mut().insert(0x5900, length);
        let mut memory = [core::mem::MaybeUninit::uninit(); hardware::WUPM_BYTES];
        let packet = hardware::wake_packet(&m, &mut memory);
        check!(
            packet.as_ref().map(|p| p.len()) == want,
            "wrong choice of the wake packet"
        );
        check!(
            packet.is_none_or(|p| p.iter().enumerate().all(|(i, b)| usize::from(*b) == i)),
            "wake packet read in a wrong order"
        );
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_wake_packet);

fn smoke_igc_clock_frequency_and_timestamp_slots() -> TestResult {
    let m = Model::new();
    crate::ptp::write(&m, 12_000_000_123).unwrap();
    check!(
        crate::ptp::read(&m).unwrap() == 12_000_000_123,
        "clock seconds/nanos split wrong"
    );
    crate::ptp::frequency(&m, -1000).unwrap();
    check!(
        m.value(0xb608) == 0x800035af,
        "negative frequency conversion wrong"
    );
    let before = m.writes.borrow().len();
    check!(
        crate::ptp::frequency(&m, 62_500_000).is_err() && m.writes.borrow().len() == before,
        "invalid frequency wrote hardware"
    );
    let mut clock = crate::ptp::ClockState::new();
    clock.config = narf_net::nic::TimestampConfig { tx: true, rx: true };
    crate::ptp::configure(&m, 4, clock.config);
    check!(
        m.value(0xc0cc) & 0x40064000 == 0x40004000 && m.value(0xb620) == 0x418,
        "RX clock selector or timestamp mode wrong"
    );
    check!(
        clock.reserve(2, 77, 0).unwrap() == 0xa0000 && clock.reserve(2, 88, 0).is_err(),
        "TX timestamp slot overwritten"
    );
    m.regs
        .borrow_mut()
        .extend([(8, 0x82), (0xb614, 4), (0xb6b8, 123), (0xb6bc, 12)]);
    clock.collect(&m, 10);
    let event = clock.events.pop_front().unwrap();
    check!(
        event.cookie == 77 && event.nanoseconds == 12_000_000_203,
        "TX timestamp/latency wrong"
    );
    clock.reserve(2, 88, 0).unwrap();
    m.regs.borrow_mut().insert(0xb614, 0);
    clock.collect(&m, 1_000_000_001);
    check!(
        clock.timeouts == 1 && clock.pending[2].is_none(),
        "TX timestamp timeout retained busy register"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_clock_frequency_and_timestamp_slots
);

fn smoke_igc_rx_timestamp_prefix_and_truncation() -> TestResult {
    let q = Queue::new().unwrap();
    let m = Model::new();
    m.regs.borrow_mut().insert(8, 0x82);
    let packet = tcp4(0);
    let mut bytes = vec![0; 16];
    bytes[8..12].copy_from_slice(&1234u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&9u32.to_le_bytes());
    bytes.extend_from_slice(&packet);
    inject(&q, 0, &bytes, 0x8003, 0, 0);
    let (frames, drops) = q.receive(&m, 0, 1500, 1);
    check!(
        drops == 0
            && frames.len() == 1
            && frames[0].payload() == packet
            && frames[0].offset() == 16,
        "timestamp prefix delivered as Ethernet"
    );
    check!(
        frames[0].rx_meta().timestamp_ns == Some(9_000_000_934),
        "RX timestamp clock/latency wrong"
    );
    inject(&q, 1, &[0; 8], 0x8003, 0, 0);
    let (f, d) = q.receive(&m, 0, 1500, 1);
    check!(f.is_empty() && d == 1, "truncated timestamp accepted");
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_rx_timestamp_prefix_and_truncation
);

fn smoke_igc_gate_validation_and_cbs_registers() -> TestResult {
    use narf_net::nic::{Gate, Shaper, TrafficSchedule};
    let m = Model::new();
    let config = TrafficSchedule {
        base_time_ns: 0,
        cycle_ns: 10000,
        gates: vec![
            Gate {
                mask: 1,
                interval_ns: 4000,
            },
            Gate {
                mask: 2,
                interval_ns: 6000,
            },
        ],
        shapers: vec![Shaper {
            queue: 0,
            idle_slope_kbps: 100000,
            send_slope_kbps: -2400000,
            high_credit: 10,
            low_credit: -100,
        }],
        ..Default::default()
    };
    let schedule = crate::traffic::Schedule::validate(config.clone(), 2, 15000).unwrap();
    let extra = crate::traffic::Schedule::validate(config.clone(), 3, 15000).unwrap();
    check!(
        extra.windows[2] == (10000, 10000),
        "permanently closed gate was programmed as an open cycle"
    );
    check!(
        schedule.base == 20000,
        "past base not advanced to next cycle"
    );
    schedule.apply(&m, 2, true, false);
    check!(
        m.value(0x3324) == 0
            && m.value(0x3334) == 4000
            && m.value(0x3328) == 4000
            && m.value(0x3338) == 10000,
        "gate windows wrong"
    );
    check!(
        m.value(0x3004) == 0x4000098a && m.value(0x3344) == 0x86 && m.value(0x300c) == 0x8004a81c,
        "CBS credits/slope wrong"
    );
    check!(
        m.value(0x3354) == 0,
        "TX arbitration written without the reverse flag"
    );
    schedule.apply(&m, 2, true, true);
    check!(
        m.value(0x3354) == 0x1b,
        "reverse TX arbitration not programmed"
    );
    let idle = crate::traffic::Schedule::validate(Default::default(), 2, 15000).unwrap();
    idle.apply(&m, 2, true, true);
    check!(
        m.value(0x3354) == 0xe4,
        "disabled TSN did not restore default TX arbitration"
    );
    let mut bad = config;
    bad.gates = vec![
        Gate {
            mask: 1,
            interval_ns: 3000,
        },
        Gate {
            mask: 2,
            interval_ns: 3000,
        },
        Gate {
            mask: 1,
            interval_ns: 4000,
        },
    ];
    let count = m.writes.borrow().len();
    check!(
        crate::traffic::Schedule::validate(bad, 2, 0).is_err() && m.writes.borrow().len() == count,
        "unrepresentable gate schedule wrote MMIO"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_gate_validation_and_cbs_registers
);

fn smoke_igc_launch_next_cycle_workaround() -> TestResult {
    use narf_net::nic::TrafficSchedule;
    let m = Model::new();
    let q = Queue::new().unwrap();
    let schedule = crate::traffic::Schedule::validate(
        TrafficSchedule {
            base_time_ns: 1_000_000,
            cycle_ns: 1_000_000,
            launch_time_queues: 1,
            ..Default::default()
        },
        1,
        0,
    )
    .unwrap();
    let launch = schedule.launch(0, 2_100_000, 1_010_000).unwrap();
    q.post_options(
        &m,
        0,
        dma_frame(&tcp4(0)),
        TxMeta::plain(),
        1500,
        crate::queue::TxOptions {
            launch: Some(launch),
            ..Default::default()
        },
    )
    .unwrap();
    // SAFETY: model inspects descriptors after the production release/TDT.
    let (empty, ctx) = unsafe {
        (
            ptr::read_volatile(q.tx_ring.cpu_ptr_at::<crate::igc::AdvTxCtxtDesc>(0)),
            ptr::read_volatile(q.tx_ring.cpu_ptr_at::<crate::igc::AdvTxCtxtDesc>(32)),
        )
    };
    check!(
        m.value(0xe018) == 4
            && empty.launch_time == 0
            && empty.mss_l4len_idx == 0
            && ctx.launch_time == 100000
            && ctx.mss_l4len_idx == 0x80,
        "next-cycle empty frame/context FIRST wrong"
    );
    check!(
        schedule.launch(0, 3_100_000, 1_010_000).is_err(),
        "unencodable launch horizon accepted"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_launch_next_cycle_workaround);

fn smoke_igc_merge_verification_and_retry_limit() -> TestResult {
    let mut merge = crate::merge::Merge::new();
    merge.config = narf_net::nic::Preemption {
        enabled: true,
        tx_enabled: true,
        verify: true,
        verify_ms: 10,
        minimum_fragment: 128,
    };
    check!(
        merge.tick(0, true, 2) == (true, false) && !merge.status.active,
        "unsolicited response enabled preemption"
    );
    merge.tick(1, true, 4);
    merge.tick(2, true, 2);
    check!(
        merge.status.active && merge.status.verified,
        "verified partner did not enable preemption"
    );
    let m = Model::new();
    merge.apply(&m, 2, 1);
    check!(
        m.value(0x3344) & 8 != 0
            && m.value(0xe068) & (1 << 27) != 0
            && m.value(0x3570) & 0xc002 == 0x4002,
        "merge express/preemptible programming wrong"
    );
    merge.tick(3, false, 0);
    check!(
        !merge.status.active && !merge.status.verified,
        "link loss kept verified partner"
    );
    merge.tick(4, true, 0);
    merge.tick(10_000_004, true, 0);
    merge.tick(20_000_004, true, 0);
    merge.tick(30_000_004, true, 0);
    check!(
        merge.status.failed && merge.status.attempts == 3,
        "verification retries unbounded"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_merge_verification_and_retry_limit
);

fn smoke_igc_smd_control_packets() -> TestResult {
    let m = Model::new();
    let q = Queue::new().unwrap();
    q.post_smd(&m, 1).unwrap();
    // SAFETY: model marks the single SMD descriptor complete.
    // SAFETY: model publishes terminal DD in the live software-owned ring.
    unsafe {
        ptr::write_volatile(q.tx_ring.cpu_mut_ptr_at::<u32>(12), 1);
    }
    q.reclaim();
    check!(q.merge_events() == 4, "SMD-V DD not reported");
    inject(&q, 0, &[0; 60], 0x4003, 0, 0);
    let (f, d) = q.receive(&m, 0, 1500, 1);
    check!(
        f.is_empty() && d == 0 && q.merge_events() == 2,
        "SMD-R leaked into protocol stack"
    );
    let mut stamp = [0u8; 76];
    stamp[8] = 123;
    inject(&q, 1, &stamp, 0xc003, 0, 0);
    let (f, d) = q.receive(&m, 0, 1500, 1);
    check!(
        f.is_empty() && d == 0 && q.merge_events() == 2,
        "timestamp prefix hid SMD-R control packet"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_smd_control_packets);

fn smoke_igc_flow_filters_and_validation() -> TestResult {
    use narf_net::nic::FlowRule;
    let m = Model::new();
    let rules = vec![
        FlowRule {
            location: 0,
            queue: 2,
            ethertype: Some(0x88f7),
            destination_mac: None,
            source_mac: None,
            vlan_priority: None,
            vlan_etype: None,
            vlan_tci: None,
            user_data: None,
            user_mask: None,
            default_queue: false,
            spec: None,
            drop: false,
        },
        FlowRule {
            location: 1,
            queue: 1,
            ethertype: None,
            destination_mac: Some([2, 1, 2, 3, 4, 5]),
            source_mac: None,
            vlan_priority: None,
            vlan_etype: None,
            vlan_tci: None,
            user_data: None,
            user_mask: None,
            default_queue: false,
            spec: None,
            drop: false,
        },
        FlowRule {
            location: 2,
            queue: 3,
            ethertype: None,
            destination_mac: None,
            source_mac: None,
            vlan_priority: Some(7),
            vlan_etype: None,
            vlan_tci: None,
            user_data: None,
            user_mask: None,
            default_queue: false,
            spec: None,
            drop: false,
        },
    ];
    crate::traffic::validate_flows(&rules, 4, 0).unwrap();
    crate::traffic::flows(&m, &rules, 1);
    check!(
        m.value(0x5cb0) == 0x840288f7
            && m.value(0x540c) == 0x90040504
            && m.value(0x55b0) == 0xb0000000,
        "flow filter register encoding wrong"
    );
    let mut bad = rules.clone();
    bad.push(rules[0].clone());
    check!(
        crate::traffic::validate_flows(&bad, 4, 0).is_err(),
        "duplicate rule accepted"
    );
    check!(
        crate::traffic::validate_flows(&rules, 2, 0).is_err(),
        "filter targets absent queue"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_flow_filters_and_validation);

fn smoke_igc_flow_filters_gap14() -> TestResult {
    use narf_net::nic::FlowRule;
    fn flow(location: u16, queue: u16) -> FlowRule {
        FlowRule {
            location,
            queue,
            ethertype: None,
            destination_mac: None,
            source_mac: None,
            vlan_priority: None,
            vlan_etype: None,
            vlan_tci: None,
            user_data: None,
            user_mask: None,
            default_queue: false,
            spec: None,
            drop: false,
        }
    }
    let m = Model::new();
    let mut src = flow(0, 1);
    src.source_mac = Some([6, 5, 4, 3, 2, 1]);
    let mut def = flow(1, 3);
    def.default_queue = true;
    // Destination MAC + user data: a flex rule (Linux
    // `igc_ethtool_init_nfc_rule`: multiple criteria). No VLAN field,
    // so the EtherType/user-data offsets are 12/14.
    let mut flex = flow(2, 2);
    flex.destination_mac = Some([2, 1, 2, 3, 4, 5]);
    flex.user_data = Some([0xaa; 8]);
    flex.user_mask = Some([0xff, 0, 0xff, 0, 0xff, 0, 0xff, 0]);
    // Full-TCI match: a flex rule. The TCI bytes are the stored
    // host-order value, as Linux copies them (igc_add_flex_filter).
    let mut tci = flow(3, 0);
    tci.vlan_tci = Some(0x1234);
    // EtherType + VLAN priority: multiple criteria, so flex; the
    // priority-only TCI is still the PCP field at offset 14.
    let mut multi = flow(4, 1);
    multi.ethertype = Some(0x88cc);
    multi.vlan_priority = Some(5);
    let rules = alloc::vec![src, def.clone(), flex.clone(), tci, multi];
    crate::traffic::validate_flows(&rules, 4, 0).unwrap();
    crate::traffic::flows(&m, &rules, 1);
    // Source MAC lands in RAL slot 1 with the ASEL bit (0x90010000).
    // Default queue 3 lands in MRQC bits 5:3.
    check!(
        m.value(0x5408) == 0x03040506 && m.value(0x540c) == 0x90050102 && m.value(0x5818) == 0x18,
        "source-MAC / default-queue register encoding wrong"
    );
    // Flex slot 0 (FHFT 0x9000, bank 0): dst MAC rows + user data at
    // offset 14 with the partial mask (byte 14 full; 16, 18, 20 full;
    // 15, 17, 19, 21 masked out).
    check!(
        m.value(0x5804) == 0
            && m.value(0x90fc) == 0x220
            && m.value(0x9000) == 0x03020102
            && m.value(0x9004) == 0x00000504
            && m.value(0x9008) == 0x3f
            && m.value(0x9010) == 0
            && m.value(0x9014) == 0xaaaa0000
            && m.value(0x9018) == 0x40
            && m.value(0x9020) == 0xaaaaaaaa
            && m.value(0x9024) == 0x0000aaaa
            && m.value(0x9028) == 0x15,
        "flex filter slot 0 encoding wrong"
    );
    // Flex slot 1 (FHFT 0x9100): full-TCI bytes at offset 14.
    check!(
        m.value(0x91fc) == 0x20
            && m.value(0x9110) == 0
            && m.value(0x9114) == 0x12340000
            && m.value(0x9118) == 0xc0,
        "flex filter full-TCI encoding wrong"
    );
    // Flex slot 2 (FHFT 0x9200): EtherType BE at 12, PCP TCI at 14.
    check!(
        m.value(0x92fc) == 0x120 && m.value(0x9214) == 0xa000cc88 && m.value(0x9218) == 0xf0,
        "flex filter multi-criterion encoding wrong"
    );
    check!(
        m.value(0x5808) == 0x74000,
        "flex enables wrong (FLEX_HQ + FLX0-2)"
    );
    // Location space is 65; the 65th slot (64) is valid, 65 is not.
    let mut edge = flow(64, 0);
    edge.ethertype = Some(0x88f8);
    let mut over = flow(65, 0);
    over.ethertype = Some(0x88f9);
    check!(
        crate::traffic::validate_flows(&alloc::vec![edge], 4, 0).is_ok()
            && crate::traffic::validate_flows(&alloc::vec![over], 4, 0).is_err(),
        "location 64/65 boundary wrong"
    );
    // An exact-duplicate flex filter at another location is -EEXIST,
    // and a second default-queue rule is too (Linux check_nfc_rule).
    let mut dup = flow(10, 2);
    dup.destination_mac = Some([2, 1, 2, 3, 4, 5]);
    dup.user_data = Some([0xaa; 8]);
    dup.user_mask = Some([0xff, 0, 0xff, 0, 0xff, 0, 0xff, 0]);
    let mut def2 = flow(11, 0);
    def2.default_queue = true;
    check!(
        crate::traffic::validate_flows(&alloc::vec![flex.clone(), dup], 4, 0) == Err(17)
            && crate::traffic::validate_flows(&alloc::vec![def.clone(), def2], 4, 0) == Err(17),
        "duplicate flex / default-queue rule accepted"
    );
    // A rule with no match field (and not the wildcard) is -EINVAL,
    // and the 33rd flex rule is -ENOSPC.
    let empty = flow(12, 0);
    let mut many = alloc::vec::Vec::new();
    for i in 0..33u16 {
        let mut r = flow(i, 0);
        r.user_data = Some([i as u8; 8]);
        many.push(r);
    }
    check!(
        crate::traffic::validate_flows(&alloc::vec![empty], 4, 0) == Err(22)
            && crate::traffic::validate_flows(&many, 4, 0) == Err(28),
        "empty / over-capacity flex rules accepted"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_flow_filters_gap14);

fn smoke_igc_min_fragment_rounding() -> TestResult {
    // Linux `igc_fpe_get_supported_frag_size` (igc_tsn.c:441-453):
    // smallest of {64, 128, 192, 256} at or above the request, 256
    // above the largest.
    for (v, want) in [
        (0, 64),
        (60, 64),
        (64, 64),
        (65, 128),
        (128, 128),
        (129, 192),
        (192, 192),
        (193, 256),
        (252, 256),
        (256, 256),
        (300, 256),
        (65535, 256),
    ] {
        if crate::igc::control::round_min_fragment(v) != want {
            return TestResult::Fail("min-fragment rounding wrong");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_min_fragment_rounding);

fn smoke_igc_sctp_crc_descriptor() -> TestResult {
    let mut bytes = tcp4(0);
    bytes.truncate(46);
    bytes[16..18].copy_from_slice(&32u16.to_be_bytes());
    bytes[23] = 132;
    bytes[42..46].fill(0xaa);
    let p = TxPlan::prepare(&mut bytes, TxMeta::with_csum(L4CsumKind::Sctp), 0, 1500).unwrap();
    check!(
        p.context.unwrap().type_tucmd_mlhl == 0x20201400
            && p.info & 0x300 == 0x300
            && bytes[42..46] == [0; 4],
        "SCTP used TCP/UDP checksum seed"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_sctp_crc_descriptor);

fn smoke_igc_xsk_direct_dma_completion_and_duplicate_fill() -> TestResult {
    use narf_net::bypass::{
        umem::Umem,
        xdp::{UmemSlot, XdpSocket},
    };
    let m = Model::new();
    let q = Queue::new().unwrap();
    let umem = Umem::register(4096 * 4, 4096).unwrap();
    let mut parts = XdpSocket::create(umem.clone());
    parts
        .fill_prod
        .try_send(
            UmemSlot {
                frame_idx: 0,
                len: 0,
            }
            .pack(),
        )
        .unwrap();
    parts
        .fill_prod
        .try_send(
            UmemSlot {
                frame_idx: 0,
                len: 0,
            }
            .pack(),
        )
        .unwrap();
    parts
        .fill_prod
        .try_send(
            UmemSlot {
                frame_idx: 1,
                len: 0,
            }
            .pack(),
        )
        .unwrap();
    // SAFETY: new queues have never reached hardware.
    unsafe {
        q.bind_xsk(Some(parts.socket.clone()));
        q.reset_after_quiesce();
    }
    // SAFETY: inspect the software-armed RX descriptors.
    let (a, b) = unsafe {
        (
            ptr::read_volatile(q.rx_ring.cpu_ptr_at::<crate::queue::RxRead>(0)),
            ptr::read_volatile(q.rx_ring.cpu_ptr_at::<crate::queue::RxRead>(16)),
        )
    };
    check!(
        a.address == umem.desc().base_phys && b.address == umem.desc().base_phys + 4096,
        "duplicate FILL aliased active DMA"
    );
    // igc_clean_rx_irq_zc: the native program redirects into the queue's
    // socket (xsk_rcv_zc), which gets the UMEM buffer itself.
    let to_socket: alloc::sync::Arc<dyn narf_net::bypass::classifier::XdpProgram> =
        alloc::sync::Arc::new(FixedXdp(
            narf_net::bypass::classifier::XdpAction::RedirectXsk {
                id: narf_net::bypass::xsk::xsk_map_id(&parts.socket),
            },
            0,
        ));
    inject(&q, 0, &tcp4(0), 3, 0, 0);
    let (f, d) = q.receive_xdp(&m, 0, 1500, 1, Some(&to_socket));
    let slot = UmemSlot::unpack(parts.rx_cons.try_recv().unwrap().unwrap());
    check!(
        f.is_empty() && d == 0 && slot.frame_idx == 0 && slot.len == 54,
        "direct UMEM RX copied into stack"
    );
    parts
        .tx_prod
        .try_send(
            UmemSlot {
                frame_idx: 2,
                len: 54,
            }
            .pack(),
        )
        .unwrap();
    q.poll_xsk(&m, 0, 1500);
    // SAFETY: inspect posted TX, then act as the device publishing final DD.
    let desc = unsafe { ptr::read_volatile(q.tx_ring.cpu_ptr_at::<crate::igc::AdvTxDataDesc>(0)) };
    check!(
        desc.buffer_addr == umem.desc().base_phys + 8192 && umem.lease(2).is_err(),
        "TX copied or released before DD"
    );
    check!(
        parts.comp_cons.try_recv().unwrap().is_none(),
        "completion before DD"
    );
    // SAFETY: model publishes terminal DD in the live software-owned ring.
    unsafe {
        ptr::write_volatile(q.tx_ring.cpu_mut_ptr_at::<u32>(12), 1);
    }
    q.reclaim();
    let done = UmemSlot::unpack(parts.comp_cons.try_recv().unwrap().unwrap());
    check!(
        done.frame_idx == 2 && umem.lease(2).is_ok(),
        "DD failed to return ownership"
    );
    q.set_gate_closed(true);
    let tail = m.value(0xe018);
    check!(
        q.post(&m, 0, dma_frame(&tcp4(0)), TxMeta::plain(), 1500)
            .is_err(),
        "permanently closed queue accepted a frame"
    );
    parts
        .tx_prod
        .try_send(
            UmemSlot {
                frame_idx: 3,
                len: 54,
            }
            .pack(),
        )
        .unwrap();
    q.poll_xsk(&m, 0, 1500);
    let rejected = UmemSlot::unpack(parts.comp_cons.try_recv().unwrap().unwrap());
    check!(
        rejected.frame_idx == 3
            && umem.lease(3).is_ok()
            && m.value(0xe018) == tail
            && q.statistics()[4] == 0,
        "closed gate published DMA or retained rejected UMEM ownership"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_xsk_direct_dma_completion_and_duplicate_fill
);

fn smoke_igc_xsk_rx_backpressure_recycles_unpublished_buffer() -> TestResult {
    use narf_net::bypass::{
        umem::Umem,
        xdp::{UmemSlot, XdpSocket},
    };
    let m = Model::new();
    let q = Queue::new().unwrap();
    let umem = Umem::register(8192, 4096).unwrap();
    let mut parts = XdpSocket::create(umem.clone());
    parts
        .fill_prod
        .try_send(
            UmemSlot {
                frame_idx: 0,
                len: 0,
            }
            .pack(),
        )
        .unwrap();
    // SAFETY: model queues have never been exposed to hardware.
    unsafe {
        q.bind_xsk(Some(parts.socket.clone()));
    }
    for _ in 0..64 {
        parts
            .socket
            .push_rx(UmemSlot {
                frame_idx: 1,
                len: 54,
            })
            .unwrap();
    }
    // The native program redirects into the queue's socket, whose RX ring
    // is full (xsk_rcv_zc: -ENOBUFS).
    let to_socket: alloc::sync::Arc<dyn narf_net::bypass::classifier::XdpProgram> =
        alloc::sync::Arc::new(FixedXdp(
            narf_net::bypass::classifier::XdpAction::RedirectXsk {
                id: narf_net::bypass::xsk::xsk_map_id(&parts.socket),
            },
            0,
        ));
    inject(&q, 0, &tcp4(0), 3, 0, 0);
    let (frames, drops) = q.receive_xdp(&m, 0, 1500, 1, Some(&to_socket));
    check!(
        frames.is_empty() && drops == 1 && umem.lease(0).is_err(),
        "RX backpressure lost the unpublished UMEM frame"
    );
    // SAFETY: the model has no outstanding hardware transactions.
    unsafe {
        q.reset_after_quiesce();
    }
    // SAFETY: model owns this software-armed descriptor and its DMA allocation.
    let read = unsafe { ptr::read_volatile(q.rx_ring.cpu_ptr_at::<crate::queue::RxRead>(0)) };
    check!(
        read.address == umem.desc().base_phys,
        "unpublished buffer was not reused for RX"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_xsk_rx_backpressure_recycles_unpublished_buffer
);

fn smoke_igc_clear_on_read_statistics_persist() -> TestResult {
    struct Clear(Model);
    impl Registers for Clear {
        fn read(&self, reg: u64) -> u32 {
            let v = self.0.read(reg);
            if (0x4000..0x4200).contains(&reg) {
                self.0.regs.borrow_mut().insert(reg, 0);
            }
            v
        }
        fn write(&self, reg: u64, value: u32) {
            self.0.write(reg, value)
        }
        fn wait(&self, us: u64, ready: impl FnMut() -> bool) -> bool {
            self.0.wait(us, ready)
        }
        fn delay(&self, us: u64) {
            self.0.delay(us)
        }
    }
    let m = Clear(Model::new());
    m.0.regs.borrow_mut().extend([
        (0x4000, 3),
        (0x4010, 7),
        (0x4074, 12),
        (0x4088, 0x12345678),
        (0x408c, 2),
        (0xc030, 9),
    ]);
    let mut counters = crate::counters::Counters::new();
    check!(
        counters.sample(&m, 1, false) == (3, 7, 9),
        "counter deltas lost"
    );
    counters.sample(&m, 1, false);
    check!(
        counters.value(0x4088) == 0x212345678
            && counters.value(0x4074) == 12
            && counters.drops[0] == 9,
        "clear-on-read totals lost or counted twice"
    );
    m.0.regs.borrow_mut().insert(0x4074, 11);
    counters.sample(&m, 1, true);
    check!(
        counters.value(0x4074) == 12,
        "inherited counters corrupted software totals"
    );
    check!(
        counters.snapshot().len() > 55,
        "hardware counter coverage incomplete"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_clear_on_read_statistics_persist
);
fn smoke_igc_nvm_reads_odd_ranges_without_writes() -> TestResult {
    let m = Model::new();
    let bytes = hardware::read_nvm(&m, 1, 5).unwrap();
    check!(
        bytes == [0x5a, 0xa4, 0x5a, 0xa7, 0x5a],
        "odd NVM byte range wrong"
    );
    check!(
        m.value(0x5b5c) & 1 == 0 && m.value(0x5b50) & 3 == 0,
        "NVM semaphore not released"
    );
    let before = m.writes.borrow().len();
    check!(
        hardware::read_nvm(&m, u32::MAX, 2).is_err() && m.writes.borrow().len() == before,
        "overflowing NVM range touched MMIO"
    );
    check!(
        !m.writes
            .borrow()
            .iter()
            .any(|(reg, _)| matches!(*reg, 0x12018 | 0x1201c)),
        "NVM write command issued"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_nvm_reads_odd_ranges_without_writes
);
fn smoke_igc_nvm_write_edge_words_checksum_and_flash() -> TestResult {
    let m = Model::new();
    // EECD: AUTO_RD done + flash detected + flash-update done
    // (IGC_EECD_FLASH_DETECTED_I225 0x00080000, IGC_EECD_FLUDONE_I225
    // 0x04000000, igc_defines.h:199-200).
    m.regs
        .borrow_mut()
        .insert(0x10, 0x200 | 0x00080000 | 0x04000000);
    // Odd offset + odd end: both edge words read-modify-write.
    // Untouched bytes come from the model pattern word i = i ^ 0x5aa5:
    // word 1 0x5aa4 -> 0x11a4, word 2 -> 0x3322, word 3 0x5aa6 -> 0x5a44.
    check!(
        hardware::write_eeprom(
            &m,
            0x8086 | (0x15f3 << 16),
            0x15f3,
            3,
            &[0x11, 0x22, 0x33, 0x44]
        )
        .is_ok(),
        "flash-present NVM write failed"
    );
    let mut sum = 0u16;
    for i in 0..0x3f {
        let word = match i {
            1 => 0x11a4,
            2 => 0x3322,
            3 => 0x5a44,
            _ => (i as u16) ^ 0x5aa5,
        };
        sum = sum.wrapping_add(word);
    }
    let expected_checksum = 0xbaba_u16.wrapping_sub(sum);
    let srwr: Vec<u32> = m
        .writes
        .borrow()
        .iter()
        .filter(|(reg, _)| *reg == 0x12018)
        .map(|(_, v)| *v)
        .collect();
    check!(
        srwr == [
            (1 << 2) | (0x11a4 << 16) | 1,
            (2 << 2) | (0x3322 << 16) | 1,
            (3 << 2) | (0x5a44 << 16) | 1,
            (0x3f << 2) | (u32::from(expected_checksum) << 16) | 1,
        ],
        "SRWR write sequence wrong"
    );
    check!(
        m.writes
            .borrow()
            .iter()
            .any(|(reg, v)| *reg == 0x10 && v & 0x00800000 != 0),
        "flash commit (EECD FLUPD) not issued"
    );
    check!(
        hardware::read_nvm(&m, 3, 4).unwrap() == [0x11, 0x22, 0x33, 0x44],
        "written NVM bytes did not read back"
    );
    let image = hardware::read_nvm(&m, 0, 128).unwrap();
    let total = image.chunks_exact(2).fold(0u16, |s, b| {
        s.wrapping_add(u16::from_le_bytes([b[0], b[1]]))
    });
    check!(total == 0xbaba, "NVM checksum invariant broken after write");
    check!(
        m.value(0x5b5c) & 1 == 0 && m.value(0x5b50) & 3 == 0,
        "NVM semaphore not released"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_nvm_write_edge_words_checksum_and_flash
);
fn smoke_igc_nvm_write_refusals() -> TestResult {
    let m = Model::new();
    m.regs
        .borrow_mut()
        .insert(0x10, 0x200 | 0x00080000 | 0x04000000);
    let magic = 0x8086 | (0x15f3 << 16);
    let srwr_writes = || {
        m.writes
            .borrow()
            .iter()
            .filter(|(reg, _)| *reg == 0x12018)
            .count()
    };
    check!(
        hardware::write_eeprom(&m, magic, 0x15f3, 0, &[]) == Err(IgcError::Other("EEPROM empty"))
            && srwr_writes() == 0,
        "empty EEPROM write not refused"
    );
    check!(
        hardware::write_eeprom(&m, 0xdeadbeef, 0x15f3, 0, &[1])
            == Err(IgcError::Other("bad EEPROM magic"))
            && srwr_writes() == 0,
        "bad EEPROM magic not refused"
    );
    check!(
        hardware::write_eeprom(&m, magic, 0x15f3, 127, &[1, 2])
            == Err(IgcError::Other("NVM range"))
            && srwr_writes() == 0,
        "out-of-range EEPROM write not refused"
    );
    // Flash-absent i225: no flash detected, write op does not exist.
    let bare = Model::new();
    check!(
        !hardware::flash_present(&bare)
            && hardware::write_eeprom(&bare, magic, 0x15f3, 0, &[1])
                == Err(IgcError::Other("no flash"))
            && bare
                .writes
                .borrow()
                .iter()
                .filter(|(reg, _)| *reg == 0x12018)
                .count()
                == 0,
        "flash-absent NVM write not refused"
    );
    // Stuck NVM: the edge-word read times out, nothing lands in shadow
    // RAM and no flash commit is issued.
    m.stuck_nvm.set(true);
    check!(
        hardware::write_eeprom(&m, magic, 0x15f3, 3, &[0x11, 0x22]).is_err()
            && m.shadow.borrow().is_empty()
            && !m
                .writes
                .borrow()
                .iter()
                .any(|(reg, v)| *reg == 0x10 && v & 0x00800000 != 0),
        "stuck NVM write partially landed"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_nvm_write_refusals);
fn smoke_igc_timestamp_timeout_quarantine_and_clock_rate() -> TestResult {
    let m = Model::new();
    let mut clock = crate::ptp::ClockState::new();
    clock.config.tx = true;
    clock.reserve(1, 17, 0).unwrap();
    clock.collect(&m, 1_000_000_001);
    check!(
        clock.reserve(1, 18, 1_000_000_002).is_err(),
        "timed-out timestamp slot reused before terminal arrival"
    );
    check!(
        clock.events.pop_front().unwrap().error == Some(110),
        "timestamp timeout lost error completion"
    );
    m.regs.borrow_mut().insert(0xb614, 2);
    clock.collect(&m, 1_000_000_003);
    check!(
        clock.reserve(1, 18, 1_000_000_004).is_ok(),
        "late timestamp did not retire quarantine"
    );
    clock.cancel(19);
    let cancelled = clock.events.pop_front().unwrap();
    check!(
        cancelled.cookie == 18
            && cancelled.error == Some(19)
            && clock.pending.iter().all(Option::is_none)
            && clock.reserve(1, 19, 1_000_000_005).is_err(),
        "device removal lost cancellation or released a live timestamp slot"
    );
    clock.reserve(0, 20, 1_000_000_005).unwrap();
    m.regs.borrow_mut().insert(0xb614, 1);
    m.regs.borrow_mut().insert(0xb618, u32::MAX);
    clock.collect(&m, 1_000_000_006);
    check!(
        clock.events.pop_front().unwrap().error == Some(5),
        "invalid hardware timestamp lost its terminal error"
    );
    check!(
        crate::ptp::advance(3_000_000_000, 2_000_000_000, 1000) == 5_000_002_000
            && crate::ptp::advance(3_000_000_000, 2_000_000_000, -1000) == 4_999_998_000,
        "reset clock continuity ignored adjusted frequency"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_timestamp_timeout_quarantine_and_clock_rate
);

fn smoke_igc_ethtool_regs_dump_layout() -> TestResult {
    let m = Model::new();
    m.regs.borrow_mut().extend([
        (0, 0x1111_1111),
        (8, 0x2222_2222),
        (0x18, 0x3333_3333),
        (0x20, 0x4444_4444),
        (0x1520, 0x66),
        (0x1504, 0x77),
        (0x4000, 5),
        (0x4074, 7),
        (0x4088, 0x1234_5678),
        (0x4100, 9),
        (0x4148, 3),
        (0x414c, 4),
        (0xc08c, 0xaa),
        (0x5488, 0xb2),
        (0xc040, 0xc1),
        (0xe0e8, 0xd3),
        (0x1680, 0xe0),
        (0x16a4, 0xe9),
        (0x5400, 0xa0),
        (0x5404, 0xb0),
        (0x5404 + 4 * 8, 0xb4),
        (0xe000, 0xc0),
        (0xe0c0, 0xc3),
        (0xe004, 0xface),
        (0x55b0, 0x55),
        (0x5ccc, 0xe7),
    ]);
    let mut counters = crate::counters::Counters::new();
    counters.sample(&m, 4, false);
    // Live-register values changed after sampling must not leak into the
    // dump: statistics words come from the accumulated counters.
    m.regs.borrow_mut().insert(0x4000, 0x77);
    m.regs.borrow_mut().insert(0x4100, 0x77);
    let dump = crate::igc::control::regs_dump(&m, &counters);
    check!(dump.len() == 740, "register dump is not 740 words");
    check!(dump[152] == 0xface, "TDBAH0 overwritten by TDBAL3");
    check!(
        dump[0] == 0x1111_1111
            && dump[1] == 0x2222_2222
            && dump[2] == 0x3333_3333
            && dump[3] == 0x4444_4444,
        "general registers wrong"
    );
    check!(
        dump[6] == 0x66 && dump[7] == 0x66 && dump[12] == 0x77 && dump[13] == 0x77,
        "interrupt shadow words wrong"
    );
    check!(dump[16] == 9, "IAC word did not use the accumulated value");
    check!(
        dump[30] == 5 && dump[56] == 7 && dump[60] == 0x1234_5678,
        "statistics words did not use the accumulated counters"
    );
    check!(
        dump[32] == 0 && dump[42] == 0 && dump[89] == 0 && dump[90] == 0,
        "never-accumulated statistics words not zero"
    );
    check!(dump[213] == 3 && dump[214] == 4, "LPI counter words wrong");
    check!(
        dump[93] == 0xaa && dump[97] == 0xb2 && dump[100] == 0xc1 && dump[171] == 0xd3,
        "per-queue registers wrong"
    );
    check!(dump[123] == 0xe0 && dump[132] == 0xe9, "EITR words wrong");
    check!(
        dump[133..139].iter().all(|v| *v == 0),
        "reserved words 133..138 not zero"
    );
    check!(
        dump[139] == 0xa0 && dump[145] == 0xb0 && dump[149] == 0xc0,
        "RAL/RAH/TDBAL overlap quirk not reproduced"
    );
    check!(
        dump[172] == 0xa0 && dump[188] == 0xb0,
        "second RAL/RAH copies wrong"
    );
    check!(
        dump[204] == 0x55 && dump[212] == 0xe7,
        "VLANPQF/ETQF words wrong"
    );
    check!(
        dump[215..].iter().all(|v| *v == 0),
        "trailing words 215..739 not zero"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_ethtool_regs_dump_layout);

fn smoke_igc_ethtool_mm_stats() -> TestResult {
    let m = Model::new();
    m.regs.borrow_mut().extend([
        (0x42a0, 0x0102_0304),
        (0x4284, 11),
        (0x4298, 12),
        (0x429c, 13),
    ]);
    let mut counters = crate::counters::Counters::new();
    counters.sample(&m, 4, false);
    let stats = counters.mm_stats();
    check!(
        stats.reassembly_errors == 6
            && stats.smd_errors == 4
            && stats.reassembly_ok == 11
            && stats.tx_frag_count == 12
            && stats.rx_frag_count == 13,
        "MAC merge statistics wrong"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_ethtool_mm_stats);

fn smoke_igc_ethtool_fw_version() -> TestResult {
    let m = Model::new();
    m.phy.borrow_mut().insert(30, 0x1234);
    check!(
        hardware::fw_version(&m) == Some(alloc::string::String::from("5aa0:1234")),
        "firmware version format wrong"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_ethtool_fw_version);

fn smoke_igc_ethtool_coalesce_rule() -> TestResult {
    use crate::igc::control::check_coalesce_usecs;
    check!(
        check_coalesce_usecs(0).is_ok()
            && check_coalesce_usecs(1).is_ok()
            && check_coalesce_usecs(3).is_ok()
            && check_coalesce_usecs(10).is_ok()
            && check_coalesce_usecs(10_000).is_ok(),
        "valid coalesce usecs rejected"
    );
    check!(
        check_coalesce_usecs(2).is_err()
            && check_coalesce_usecs(4).is_err()
            && check_coalesce_usecs(9).is_err()
            && check_coalesce_usecs(10_001).is_err(),
        "invalid coalesce usecs accepted"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_ethtool_coalesce_rule);

fn smoke_igc_ethtool_rxfh_fields() -> TestResult {
    use crate::igc::control::{rxfh_field_data, rxfh_field_flags};
    check!(
        rxfh_field_data(0x01, false, false) == Ok(0xf0)
            && rxfh_field_data(0x05, false, false) == Ok(0xf0)
            && rxfh_field_data(0x03, false, false) == Ok(0x30)
            && rxfh_field_data(0x10, false, false) == Ok(0x30),
        "TCP/SCTP/IP RSS hash fields wrong"
    );
    check!(
        rxfh_field_data(0x02, false, false) == Ok(0x30)
            && rxfh_field_data(0x02, true, false) == Ok(0xf0)
            && rxfh_field_data(0x06, false, true) == Ok(0xf0)
            && rxfh_field_data(0x06, false, false) == Ok(0x30),
        "UDP RSS hash fields did not follow the UDP flags"
    );
    check!(
        rxfh_field_data(0x12, false, false).is_err()
            && rxfh_field_data(0xff, false, false).is_err(),
        "unreportable flow type accepted"
    );
    check!(
        rxfh_field_flags(0x01, 0xf0, false, false) == Ok((false, false))
            && rxfh_field_flags(0x01, 0x30, false, false).is_err(),
        "TCP field validation wrong"
    );
    check!(
        rxfh_field_flags(0x02, 0x30, true, false) == Ok((false, false))
            && rxfh_field_flags(0x02, 0xf0, false, true) == Ok((true, true))
            && rxfh_field_flags(0x02, 0x70, false, false).is_err(),
        "UDP field validation wrong"
    );
    check!(
        rxfh_field_flags(0x09, 0x30, false, false) == Ok((false, false))
            && rxfh_field_flags(0x09, 0xf0, false, false).is_err()
            && rxfh_field_flags(0x10, 0x30, false, false).is_err(),
        "AH/IP field validation wrong"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_ethtool_rxfh_fields);

fn smoke_igc_ethtool_linux_stats() -> TestResult {
    let m = Model::new();
    m.regs.borrow_mut().extend([
        (0x4000, 5),
        (0x4004, 6),
        (0x400c, 7),
        (0x40a4, 8),
        (0x40ac, 9),
        (0x4010, 11),
        (0x4018, 2),
        (0x4020, 3),
        (0x4028, 3),
        (0x402c, 4),
        (0xc030, 13),
    ]);
    let mut counters = crate::counters::Counters::new();
    counters.sample(&m, 4, false);
    let s = crate::igc::IgcStats {
        tx_timeouts: 3,
        tx_rejected: 5,
        ..Default::default()
    };
    let stats = crate::igc::control::linux_stats(
        &counters,
        &s,
        7,
        &[
            [100, 200, 0, 300, 400, 13, 2, 1],
            [101, 201, 0, 301, 401, 0, 0, 0],
        ],
    );
    let get = |name: &str| {
        stats
            .iter()
            .find(|stat| stat.name == name)
            .map(|stat| stat.value)
    };
    check!(
        stats.len() == 38 + 9 + 16,
        "Linux statistics table has the wrong length"
    );
    check!(
        get("collisions") == Some(7)
            && get("rx_errors") == Some(35)
            && get("tx_errors") == Some(5)
            && get("rx_fifo_errors") == Some(24)
            && get("tx_timeout_count") == Some(3)
            && get("tx_dropped") == Some(5)
            && get("tx_hwtstamp_skipped") == Some(7),
        "Linux global/net statistics formulas wrong"
    );
    check!(
        get("tx_queue_0_packets") == Some(100)
            && get("tx_queue_0_restart") == Some(0)
            && get("rx_queue_0_drops") == Some(13)
            && get("rx_queue_0_csum_err") == Some(2)
            && get("rx_queue_1_bytes") == Some(401),
        "Linux per-queue statistics wrong"
    );
    check!(
        get("rx_packets").is_none() && get("tx_packets").is_none(),
        "Linux statistics table duplicated names the caller reports"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_ethtool_linux_stats);

fn smoke_igc_ethtool_queue_statistics_shape() -> TestResult {
    let q = crate::queue::Queue::new().unwrap();
    let values = q.statistics();
    check!(
        values.len() == 10 && values[8] == 0 && values[9] == 0,
        "queue statistics not extended with csum_err/alloc_failed"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_ethtool_queue_statistics_shape);

fn complete_tx(q: &Queue, slot: usize) {
    // SAFETY: the test is the only DMA model writing this queue's ring.
    unsafe {
        ptr::write_volatile(q.tx_ring.cpu_mut_ptr_at::<u32>((slot * 16 + 12) as u64), 1);
    }
}

fn smoke_igc_tx_backpressure_follows_ring_geometry() -> TestResult {
    // Linux igc_maybe_stop_tx(ring, DESC_NEEDED) / TX_WAKE_THRESHOLD on a
    // 64-descriptor ring: stop below one worst-case frame (20), wake at 40.
    let q = Queue::new_sized(64, 64).unwrap();
    let m = Model::new();
    check!(
        q.txq().geometry().ring_len == 64 && q.txq().thresholds() == (20, 40),
        "stop/wake thresholds are not derived from the ring"
    );
    let aware = crate::queue::TxOptions {
        backpressure: true,
        ..Default::default()
    };
    let offer =
        |options| q.post_options(&m, 0, dma_frame(&tcp4(0)), TxMeta::plain(), 1500, options);
    let mut posted = 0usize;
    loop {
        match offer(aware) {
            Ok(()) => posted += 1,
            Err(IgcError::TxBusy) => break,
            Err(_) => return TestResult::Fail("a frame that fits the ring was rejected"),
        }
        check!(posted < 64, "the queue never pushed back");
    }
    // One descriptor per frame, 63 usable: 44 posted leaves 19 free.
    check!(
        posted == 44 && q.txq().is_stopped(),
        "the queue did not stop one worst-case frame short of full"
    );
    check!(
        q.statistics()[3] == 0,
        "a frame refused as busy was counted as rejected"
    );
    // The descriptors kept free are for frames that cannot wait.
    check!(
        offer(Default::default()).is_ok(),
        "a control frame was refused while descriptors remained"
    );
    for slot in 0..20 {
        complete_tx(&q, slot);
    }
    check!(
        q.reclaim() == 20 && q.txq().is_stopped() && offer(aware) == Err(IgcError::TxBusy),
        "woke below the wake threshold"
    );
    for slot in 20..22 {
        complete_tx(&q, slot);
    }
    check!(
        q.reclaim() == 2 && !q.txq().is_stopped() && q.txq().restarts() == 1,
        "did not wake once at the wake threshold"
    );
    check!(
        offer(aware).is_ok() && q.statistics()[3] == 0,
        "refused after the wake"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_tx_backpressure_follows_ring_geometry
);

fn smoke_igc_tx_charges_return_on_completion_refusal_and_reset() -> TestResult {
    let q = Queue::new_sized(64, 64).unwrap();
    let m = Model::new();
    let account = narf_net::txq::TxAccount::new(0xfff1_0001, q.txq().clone());
    let aware = crate::queue::TxOptions {
        backpressure: true,
        ..Default::default()
    };
    // TSO super-frames: a context and two data descriptors each. Returns how
    // many were taken and the bytes charged for them.
    let fill = || -> Option<(usize, u32)> {
        let (mut posted, mut charged) = (0usize, 0u32);
        loop {
            let mut frame = dma_frame(&tcp4(8000));
            let len = frame.len();
            frame.set_tx_charge(account.charge(len));
            match q.post_options(&m, 0, frame, TxMeta::with_tso(1460), 1500, aware) {
                Ok(()) => {
                    posted += 1;
                    charged += len;
                }
                Err(IgcError::TxBusy) => return Some((posted, charged)),
                Err(_) => return None,
            }
            if posted > 64 {
                return None;
            }
        }
    };
    let Some((posted, charged)) = fill() else {
        return TestResult::Fail("a super-frame that fits the ring was rejected");
    };
    // 45 descriptors used leaves 18: less than one more worst-case frame.
    check!(
        posted == 15 && q.txq().is_stopped(),
        "super-frames did not stop the queue at the ring's threshold"
    );
    check!(
        account.queued() == charged,
        "the refused frame kept its connection's charge"
    );
    // An idle ring holds any frame: completing everything must wake it.
    for frame in 0..posted {
        complete_tx(&q, frame * 3 + 2);
    }
    check!(
        q.reclaim() == posted && !q.txq().is_stopped(),
        "a drained ring stayed stopped"
    );
    check!(
        account.queued() == 0,
        "completion did not return the connection's charges"
    );
    // Stopped again, then the watchdog resets the ring with frames in it.
    check!(
        fill().is_some() && q.txq().is_stopped() && account.queued() != 0,
        "the queue did not stop a second time"
    );
    // SAFETY: no device is attached to this queue.
    unsafe {
        q.reset_after_quiesce();
    }
    check!(
        !q.txq().is_stopped(),
        "a reset left the transmit queue stopped"
    );
    check!(
        account.queued() == 0,
        "frames discarded by the reset kept their connection's charges"
    );
    check!(
        q.post_options(
            &m,
            0,
            dma_frame(&tcp4(8000)),
            TxMeta::with_tso(1460),
            1500,
            aware
        )
        .is_ok()
            && q.statistics()[3] == 0,
        "the queue refused a frame after the reset"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_tx_charges_return_on_completion_refusal_and_reset
);

fn smoke_igc_refused_frame_returns_its_buffer_to_the_pool() -> TestResult {
    fn plain(_: &[u8], _: TxMeta) -> Result<(), ()> {
        Ok(())
    }
    fn owned(_: u64, _: Frame, _: TxMeta) -> Result<(), ()> {
        Ok(())
    }
    const NAME: &str = "igc-pool-selftest";
    let name = narf_net::iface::register(NAME, [2, 0, 0, 0, 0, 10], plain);
    check!(name == NAME, "the test interface was renamed");
    let q = Queue::new_sized(64, 64).unwrap();
    q.set_owner(NAME);
    // The stack builds in the queue's own pool, as probe publishes it.
    let pool = q.tx_pool().clone();
    let prefilled = pool.available();
    narf_net::iface::enable_zero_copy_tx_context(NAME, 0, owned, vec![pool.clone()], 0, true);
    let m = Model::new();
    let aware = crate::queue::TxOptions {
        backpressure: true,
        ..Default::default()
    };
    // Stop the queue with frames that are not the pool's.
    while q
        .post_options(&m, 0, dma_frame(&tcp4(0)), TxMeta::plain(), 1500, aware)
        .is_ok()
    {}
    check!(q.txq().is_stopped(), "the queue did not stop");
    // More refusals than the pool has buffers: each must come back.
    for _ in 0..20 {
        let Some(mut frame) = narf_net::iface::tx_acquire(NAME, 54) else {
            let _ = narf_net::iface::unregister(NAME);
            return TestResult::Fail("a refusal took a buffer out of the zero-copy pool for good");
        };
        frame.payload_mut().copy_from_slice(&tcp4(0));
        if q.post_options(&m, 0, frame, TxMeta::plain(), 1500, aware) != Err(IgcError::TxBusy) {
            let _ = narf_net::iface::unregister(NAME);
            return TestResult::Fail("a stopped queue took a backpressured frame");
        }
    }
    let available = pool.available();
    let _ = narf_net::iface::unregister(NAME);
    check!(
        available == prefilled,
        "refused frames were not returned to their pool"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_refused_frame_returns_its_buffer_to_the_pool
);

/// Linux `igc_xmit_frame_ring` returns `NETDEV_TX_BUSY` from
/// `igc_maybe_stop_tx` before `igc_tso` / `igc_tx_csum` touch the skb, and
/// `dev_requeue_skb` keeps it at the head of the qdisc. A frame refused as
/// busy therefore comes back to the requeue path byte for byte, still
/// charged to its connection and not counted as rejected, and posts once
/// the queue wakes.
fn smoke_igc_busy_frame_is_handed_back_for_requeue() -> TestResult {
    // Planning leaves the frame alone; the header writes are what prepare adds.
    let original = tcp4(3000);
    let Ok(plan) = TxPlan::plan(&original, TxMeta::with_tso(1460), 0, 1500) else {
        return TestResult::Fail("a valid TSO frame was not planned");
    };
    let mut planned = original.clone();
    plan.write_headers(&mut planned);
    let mut prepared = original.clone();
    check!(
        TxPlan::prepare(&mut prepared, TxMeta::with_tso(1460), 0, 1500).is_ok()
            && planned == prepared
            && planned != original,
        "plan + write_headers differ from prepare"
    );

    let q = Queue::new_sized(64, 64).unwrap();
    let m = Model::new();
    let account = narf_net::txq::TxAccount::new(0xfff1_0003, q.txq().clone());
    let aware = crate::queue::TxOptions {
        backpressure: true,
        ..Default::default()
    };
    let mut posted = 0usize;
    while q
        .post_options(&m, 0, dma_frame(&tcp4(0)), TxMeta::plain(), 1500, aware)
        .is_ok()
    {
        posted += 1;
        check!(posted < 64, "the queue never pushed back");
    }
    check!(q.txq().is_stopped(), "the queue did not stop");
    let mut frame = dma_frame(&original);
    let len = frame.len();
    frame.set_tx_charge(account.charge(len));
    let back = match q.post_options_requeue(&m, 0, frame, TxMeta::with_tso(1460), 1500, aware) {
        Err((IgcError::TxBusy, Some(frame))) => frame,
        Err((IgcError::TxBusy, None)) => {
            return TestResult::Fail("a busy frame was consumed instead of handed back")
        }
        _ => return TestResult::Fail("a stopped queue took a backpressured frame"),
    };
    check!(
        back.payload() == &original[..],
        "a busy frame came back with its headers rewritten"
    );
    check!(
        account.queued() == len,
        "a busy frame lost its connection's charge"
    );
    check!(
        q.statistics()[3] == 0,
        "a frame refused as busy was counted as rejected"
    );
    for slot in 0..posted {
        complete_tx(&q, slot);
    }
    check!(
        q.reclaim() == posted && !q.txq().is_stopped(),
        "the drained ring stayed stopped"
    );
    check!(
        q.post_options_requeue(&m, 0, back, TxMeta::with_tso(1460), 1500, aware)
            .is_ok()
            && q.statistics()[3] == 0,
        "the requeued frame was refused after the wake"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_busy_frame_is_handed_back_for_requeue
);

fn smoke_igc_txpool_rejected_frames_return_their_buffers() -> TestResult {
    // A refused frame's buffer goes back to its pool; a rejected one (a
    // closed traffic gate, a full ring for a sender that does not honour
    // backpressure) was dropped instead, freeing the 64 KiB buffer and
    // shrinking the queue's pool, so the copy path later allocated a
    // replacement on the data path. Linux frees the skb
    // (`dev_kfree_skb_any`); it has no pool to shrink.
    fn plain(_: &[u8], _: TxMeta) -> Result<(), ()> {
        Ok(())
    }
    fn owned(_: u64, _: Frame, _: TxMeta) -> Result<(), ()> {
        Ok(())
    }
    const NAME: &str = "igc-txpool-rej";
    let name = narf_net::iface::register(NAME, [2, 0, 0, 0, 0, 11], plain);
    check!(name == NAME, "the test interface was renamed");
    let q = Queue::new_sized(64, 64).unwrap();
    q.set_owner(NAME);
    let pool = q.tx_pool().clone();
    let prefilled = pool.available();
    narf_net::iface::enable_zero_copy_tx_context(NAME, 0, owned, vec![pool.clone()], 0, true);
    let m = Model::new();
    let pool_frame = || {
        narf_net::iface::tx_acquire(NAME, 54).map(|mut frame| {
            frame.payload_mut().copy_from_slice(&tcp4(0));
            frame
        })
    };
    // A closed traffic gate rejects every frame.
    q.set_gate_closed(true);
    for _ in 0..2 * prefilled {
        let Some(frame) = pool_frame() else {
            let _ = narf_net::iface::unregister(NAME);
            return TestResult::Fail("a closed gate took a buffer out of the zero-copy pool");
        };
        if q.post(&m, 0, frame, TxMeta::plain(), 1500).is_ok() {
            let _ = narf_net::iface::unregister(NAME);
            return TestResult::Fail("a closed gate took a frame");
        }
    }
    q.set_gate_closed(false);
    // A full ring rejects a frame offered without backpressure.
    while q
        .post(&m, 0, dma_frame(&tcp4(0)), TxMeta::plain(), 1500)
        .is_ok()
    {}
    for _ in 0..2 * prefilled {
        let Some(frame) = pool_frame() else {
            let _ = narf_net::iface::unregister(NAME);
            return TestResult::Fail("a full ring took a buffer out of the zero-copy pool");
        };
        if q.post(&m, 0, frame, TxMeta::plain(), 1500) != Err(IgcError::QueueTooSmall) {
            let _ = narf_net::iface::unregister(NAME);
            return TestResult::Fail("a full ring took a frame");
        }
    }
    let available = pool.available();
    let _ = narf_net::iface::unregister(NAME);
    check!(
        available == prefilled,
        "rejected frames were not returned to their pool"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc-txpool",
    smoke_igc_txpool_rejected_frames_return_their_buffers
);

fn smoke_igc_rxerr_rqdpc_is_fifo_and_mpc_is_missed() -> TestResult {
    // Linux `igc_update_stats`: each queue's RQDPC (a frame dropped because
    // its ring had no free descriptor) and MPC add to `rx_fifo_errors`; MPC
    // alone is `rx_missed_errors`; `rx_over_errors` is never assigned; and
    // `rx_errors` sums the hardware error counters (CRCERRS here), not the
    // drops. The hardware host showed every RQDPC drop as rx_over_errors and
    // rx_errors too, and MPC never as missed.
    fn plain(_: &[u8], _: TxMeta) -> Result<(), ()> {
        Ok(())
    }
    const NAME: &str = "igc-rxerr-selftest";
    let name = narf_net::iface::register(NAME, [2, 0, 0, 0, 0, 12], plain);
    check!(name == NAME, "the test interface was renamed");
    let m = Model::new();
    m.regs.borrow_mut().extend([
        (0xc030, 7), // RQDPC(0)
        (0xc070, 5), // RQDPC(1)
        (0x4010, 3), // MPC
        (0x4000, 2), // CRCERRS
    ]);
    let mut counters = crate::counters::Counters::new();
    let (crc, missed, fifo) = counters.sample(&m, 4, false);
    check!(
        (crc, missed, fifo) == (2, 3, 12),
        "the sample did not read CRCERRS, MPC and the queues' RQDPC"
    );
    let device_missed = crate::counters::publish_rx_errors(NAME, crc, missed, fifo);
    let stats = narf_net::iface::lookup(NAME).map(|iface| iface.stats);
    let _ = narf_net::iface::unregister(NAME);
    let Some(stats) = stats else {
        return TestResult::Fail("the test interface disappeared");
    };
    check!(stats.rx_fifo == 15, "RQDPC + MPC is not rx_fifo_errors");
    check!(stats.rx_missed_errors == 3, "MPC is not rx_missed_errors");
    check!(stats.rx_over_errors == 0, "igc reported rx_over_errors");
    check!(
        stats.rx_errs == 2 && stats.rx_crc_errors == 2,
        "rx_errors counted the drops, not the hardware errors"
    );
    check!(
        device_missed == 3,
        "the device's missed-packet count took the RQDPC drops"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc-rxerr",
    smoke_igc_rxerr_rqdpc_is_fifo_and_mpc_is_missed
);

fn smoke_igc_tx_pool_sized_from_ring() -> TestResult {
    // The pool is bounded by what its ring can hold in flight (one frame per
    // descriptor, one slot reserved) and starts with the ring's worth of
    // worst-case frames (`ring / DESC_NEEDED`), whatever `ethtool -G` set.
    for tx in [64usize, 256, 1024] {
        let q = Queue::new_sized(tx, 64).unwrap();
        check!(
            q.tx_pool_cap() == tx - 1,
            "TX pool bound is not the ring's frame capacity"
        );
        check!(
            q.tx_pool().available() == tx / crate::queue::MAX_FRAME_DESCS as usize,
            "TX pool did not start with one ring of worst-case frames"
        );
        check!(
            q.tx_pool().buf_len() == crate::packet::MAX_TSO,
            "TX pool buffers cannot hold the largest frame the device takes"
        );
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_tx_pool_sized_from_ring);

fn smoke_igc_tx_pool_exhaustion_backpressures_until_clean() -> TestResult {
    // Hardware boot 414df61d: eight 64 KiB buffers per queue against a
    // 256-slot ring left every TCP frame past the eighth in flight to be
    // copied into a fresh allocation ("transmit pool empty", 2,595 times).
    // The pool must grow to cover the ring, never past it, then refuse
    // until a completion returns a buffer, and never allocate again.
    let q = Queue::new_sized(64, 64).unwrap();
    let m = Model::new();
    let bytes = tcp4(0);
    let cap = q.tx_pool_cap();
    for i in 0..cap {
        let Ok(frame) = q.tx_copy(&bytes) else {
            return TestResult::Fail("copy refused before the ring was full");
        };
        let meta = TxMeta::plain().with_more(i + 1 != cap);
        check!(
            q.post(&m, 0, frame, meta, 1500).is_ok(),
            "a frame of the pool did not fit the ring"
        );
    }
    check!(
        q.tx_copy(&bytes).err() == Some(crate::queue::TxCopyRefusal::Exhausted),
        "the pool grew past the frames its ring can hold"
    );
    // The driver stops the queue on exhaustion (`try_xmit_copy`)...
    q.txq().refused();
    check!(q.txq().is_stopped(), "exhaustion did not stop the queue");
    // ...and cleaning the ring wakes it and refills the pool.
    for slot in 0..cap {
        complete_tx(&q, slot);
    }
    check!(q.reclaim() == cap, "completed frames not reclaimed");
    check!(
        !q.txq().is_stopped() && q.tx_pool().available() == cap,
        "cleaning did not wake the queue and return every buffer"
    );
    q.txq().run_wakeups();
    // Warm: a second ring's worth is served without one miss.
    let misses = q.tx_pool().stats().cache_misses;
    let mut held = Vec::new();
    for _ in 0..cap {
        match q.tx_copy(&bytes) {
            Ok(frame) => held.push(frame),
            Err(_) => return TestResult::Fail("a warm pool refused a frame"),
        }
    }
    check!(
        q.tx_pool().stats().cache_misses == misses,
        "a warm pool missed (allocated) on the steady-state path"
    );
    // Malformed and oversized frames are errors, not backpressure.
    check!(
        q.tx_copy(&bytes[..10]).err() == Some(crate::queue::TxCopyRefusal::Invalid)
            && q.tx_copy(&vec![0; crate::packet::MAX_TSO + 1]).err()
                == Some(crate::queue::TxCopyRefusal::Invalid),
        "an unsendable frame was reported as backpressure"
    );
    for frame in held {
        q.recycle(frame.into_parts().0);
    }
    check!(
        q.tx_pool().available() == cap,
        "recycled TX buffers were not kept"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_tx_pool_exhaustion_backpressures_until_clean
);

fn smoke_igc_rx_rearms_from_recycled_buffers() -> TestResult {
    // Linux igc_clean_rx_irq re-arms from reused pages; the receive path
    // here took a fresh page from the allocator for every frame, under the
    // RX lock with interrupts off. It must re-arm from the queue's pool and
    // get every dispatched buffer back.
    let q = Queue::new_sized(64, 64).unwrap();
    let m = Model::new();
    let b = tcp4(0);
    let spare = q.rx_pool().available();
    check!(spare == 64, "RX pool does not hold one spare per slot");
    for slot in 0..4 {
        inject(&q, slot, &b, 3, 0, 0);
    }
    let (frames, drops) = q.receive(&m, 0, 1500, 64);
    check!(
        frames.len() == 4 && drops == 0 && q.rx_pool().available() == spare - 4,
        "received frames were not replaced from the RX pool"
    );
    check!(
        q.rx_pool().stats().cache_misses == 0,
        "re-arming missed the RX pool"
    );
    for frame in frames {
        q.recycle(frame.into_parts().0);
    }
    check!(
        q.rx_pool().available() == spare,
        "dispatched RX buffers were not recycled"
    );
    // Every spare held by consumers: the frame is dropped and its own
    // buffer re-arms the slot, so the ring never shrinks.
    let mut held = Vec::new();
    while let Some(buffer) = q.rx_pool().try_acquire() {
        held.push(buffer);
    }
    inject(&q, 4, &b, 3, 0, 0);
    let (frames, drops) = q.receive(&m, 0, 1500, 64);
    check!(
        frames.is_empty() && drops == 1 && q.statistics()[9] == 1,
        "a frame with no spare buffer was not dropped and counted"
    );
    inject(&q, 5, &b, 3, 0, 0);
    let (frames, _) = q.receive(&m, 0, 1500, 64);
    check!(
        frames.is_empty() && m.value(0xc018) == 5,
        "the slot was not re-armed after the drop"
    );
    // Consumers kept the spares: the pump's replenish restores them.
    drop(held);
    check!(
        q.replenish_rx() == spare && q.rx_pool().available() == spare,
        "replenish did not restore one spare per slot"
    );
    check!(
        q.replenish_rx() == 0,
        "a full RX pool was replenished again"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_rx_rearms_from_recycled_buffers);

fn smoke_igc_dynamic_itr_follows_linux_ring_itr() -> TestResult {
    // Linux igc_update_ring_itr / igc_write_itr at ecd997b0189a, with the
    // literal ITR values of igc.h (START 648, 4K 980, 20K 196).
    use crate::itr::{dynamic_mode, eitr, ring_itr, Work};
    let frames = |bytes: u64, n: u64| Work {
        rx_packets: n,
        rx_bytes: bytes * n,
        ..Work::default()
    };
    let gig = Some(1000);
    check!(
        dynamic_mode(3) == Some(true)
            && dynamic_mode(1) == Some(false)
            && dynamic_mode(0).is_none()
            && dynamic_mode(166).is_none(),
        "rx-usecs 1/3 are not the dynamic modes"
    );
    check!(
        eitr(648) == 0x8000_0288 && eitr(0) == 0x8000_7ffc,
        "EITR word does not match igc_write_itr"
    );
    check!(
        ring_itr(648, gig, true, frames(1514, 10)) == 769,
        "full-size frames: (1514 + 24) / 2"
    );
    check!(
        ring_itr(648, gig, true, frames(600, 10)) == 208,
        "mid-size frames get the /3 boost"
    );
    check!(
        ring_itr(648, gig, true, frames(64, 100)) == 196
            && ring_itr(648, gig, false, frames(64, 100)) == 44,
        "small frames: conservative floor is 20K interrupts/s"
    );
    let tso = Work {
        rx_packets: 4,
        rx_bytes: 4 * 66,
        tx_packets: 1,
        tx_bytes: 64_000,
    };
    check!(
        ring_itr(648, gig, true, tso) == 1500,
        "larger direction's mean, capped at 3000 bytes"
    );
    check!(
        ring_itr(777, gig, true, Work::default()) == 777,
        "an idle vector changed interval"
    );
    check!(
        ring_itr(648, Some(100), true, frames(64, 100)) == 980
            && ring_itr(648, Some(10), true, Work::default()) == 980,
        "10/100 links are not fixed at 4K interrupts/s"
    );
    check!(
        ring_itr(648, Some(2500), true, frames(1514, 10)) == 769
            && ring_itr(648, None, true, frames(1514, 10)) == 769,
        "gigabit-and-above policy depends on the speed"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc",
    smoke_igc_dynamic_itr_follows_linux_ring_itr
);

/// The igc receive pump is the softirq model's: an Interactive-class pump
/// with a Default-class deferral task on the queue's CPU. Its queue is
/// completed, the vector re-enabled, only once a poll leaves the ring
/// empty, as `igc_poll` returns the budget and keeps polling until then.
fn smoke_igc_softirq_pump_runs_like_napi() -> TestResult {
    use core::future::Future as _;
    use narf_scheduler::affinity::{Affinity, CpuId};
    use narf_scheduler::SchedClass;
    let (pump, deferral) = crate::igc::rx_task_specs(3);
    check!(
        pump.class == SchedClass::Interactive && pump.affinity == Affinity::pinned(CpuId(3)),
        "the receive pump does not run ahead of its queue CPU's tasks"
    );
    let Some(deferral) = deferral else {
        return TestResult::Fail("the queue has no deferral task");
    };
    check!(
        deferral.class == SchedClass::Default && deferral.affinity == pump.affinity,
        "the deferral task is not a Default-class task on the queue's CPU"
    );

    // A 100-frame burst on queue 1, vector 2.
    let q = Queue::new().unwrap();
    let m = Model::new();
    let b = tcp4(0);
    for slot in 0..100 {
        inject(&q, slot, &b, 3, 0, 0);
    }
    let polls = Cell::new(0u32);
    let completed_after = RefCell::new(Vec::new());
    let handoff = narf_net::napi::SoftirqHandoff::new();
    let run = narf_net::napi::softirq_run(
        || {
            let (frames, _) = crate::igc::napi_clean(&q, &m, 1, 1500, None);
            let n = frames.len() as u32;
            for frame in frames {
                q.recycle(frame.into_parts().0);
            }
            polls.set(polls.get() + 1);
            (n, q.pending_rx())
        },
        || {
            completed_after.borrow_mut().push(polls.get());
            crate::igc::napi_complete(Some(&q), &m, Some(2))
        },
        &handoff,
        || 0,
    );
    let mut run = core::pin::pin!(run);
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    let mut end = None;
    for _ in 0..100 {
        if let core::task::Poll::Ready(e) = run.as_mut().poll(&mut cx) {
            end = Some(e);
            break;
        }
    }
    check!(
        end == Some(narf_net::napi::SoftirqEnd::Completed),
        "a 100-frame burst did not complete"
    );
    check!(
        polls.get() == 2 && completed_after.borrow().as_slice() == [2],
        "the queue was completed before its ring drained"
    );
    let eims: Vec<u32> = m
        .writes
        .borrow()
        .iter()
        .filter(|(reg, _)| *reg == 0x1524)
        .map(|(_, value)| *value)
        .collect();
    check!(
        eims == [1 << 2],
        "the vector was not re-enabled exactly once, by its own bit"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc-softirq",
    smoke_igc_softirq_pump_runs_like_napi
);

/// One queue's share of `smoke_igc_queue_fast_paths_are_per_queue`: four
/// NAPI polls of queue `q` through its own handle, each frame's transmit
/// queue selected and reached as the stack's transmit does, and one refused
/// frame. Returns the frames received, the descriptors dropped and the
/// frames whose transmit queue differed from the RSS function's.
fn igc_queue_fast_path_job(
    q: usize,
    set: &crate::queue_set::QueueSet,
    rss: &narf_net::rss::RssConfig,
) -> (u64, u64, u64) {
    let m = Model::new();
    let mut handle = set.handle(q);
    let (mut frames_seen, mut drops, mut mismatched) = (0u64, 0u64, 0u64);
    for _ in 0..4 {
        let _entry = set.enter(q);
        let Some(queue) = handle.current(set).cloned() else {
            return (frames_seen, drops, mismatched + 1);
        };
        if q >= set.count() {
            mismatched += 1;
        }
        let (frames, dropped) = queue.receive(&m, q, 1500, 16);
        set.note_rx_drops(q, dropped);
        drops += dropped;
        for frame in frames {
            frames_seen += 1;
            let tx = set.select(frame.payload());
            if tx != rss.rx_queue(frame.payload()) || set.get(tx).is_none() {
                mismatched += 1;
            }
            queue.recycle(frame.into_parts().0);
        }
    }
    set.note_tx_rejected(q);
    (frames_seen, drops, mismatched)
}

/// Each queue's poll and transmit paths touch only that queue's state, as
/// each Linux `igc_q_vector` polls its own `igc_ring`, `igc_xmit_frame`
/// indexes its ring, and every ring keeps its own counters for
/// `igc_update_stats` to sum. Four queues polled and transmitted on at once,
/// one per CPU when there are enough, take no device-wide lock, and the
/// queues' counters still sum to the device totals.
fn smoke_igc_queue_fast_paths_are_per_queue() -> TestResult {
    use crate::queue_set::QueueSet;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU64, Ordering};
    let rss = narf_net::rss::RssConfig::standard(4, 128);
    let b = tcp4(0);
    let mut queues = Vec::new();
    for _ in 0..4 {
        let queue = Queue::new().unwrap();
        // An errored descriptor chain (one dropped packet), then 40 frames.
        inject(&queue, 0, &b, 0x80000001, 0, 0);
        inject(&queue, 1, &b, 3, 0, 0);
        for slot in 2..42 {
            inject(&queue, slot, &b, 3, 0, 0);
        }
        queues.push(Arc::new(queue));
    }
    let set = Arc::new(QueueSet::new(queues, &rss));
    {
        let _entry = set.enter(1);
        check!(
            set.busy(1) && !set.busy(2),
            "an operation on queue 1 marked queue 2 busy"
        );
    }
    check!(set.idle(), "an ended operation left a queue busy");

    let before = set.device_locks();
    let frames = Arc::new(AtomicU64::new(0));
    let drops = Arc::new(AtomicU64::new(0));
    let mismatched = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicU64::new(0));
    let run = {
        let (set, rss) = (set.clone(), rss.clone());
        let (frames, drops, mismatched, done) = (
            frames.clone(),
            drops.clone(),
            mismatched.clone(),
            done.clone(),
        );
        move |q: usize| {
            let (f, d, m) = igc_queue_fast_path_job(q, &set, &rss);
            frames.fetch_add(f, Ordering::AcqRel);
            drops.fetch_add(d, Ordering::AcqRel);
            mismatched.fetch_add(m, Ordering::AcqRel);
            done.fetch_add(1, Ordering::AcqRel);
        }
    };
    if narf_lib::smp::cpu_count() >= 5 {
        for q in 0..4 {
            let run = run.clone();
            narf_scheduler::spawn_stackful_pinned(async move { run(q) }, q as u32 + 1);
        }
        let mut spins = 0u64;
        while done.load(Ordering::Acquire) < 4 && spins < 4_000_000_000 {
            narf_lib::sync::service_masked_spin();
            core::hint::spin_loop();
            spins += 1;
        }
        check!(
            done.load(Ordering::Acquire) == 4,
            "the per-CPU queue polls did not finish"
        );
    } else {
        for q in 0..4 {
            run(q);
        }
    }
    check!(
        set.device_locks() == before,
        "a queue's poll or transmit path took a device-wide lock"
    );
    check!(
        mismatched.load(Ordering::Acquire) == 0,
        "a frame's transmit queue was not its flow's RSS queue"
    );
    check!(
        frames.load(Ordering::Acquire) == 160 && drops.load(Ordering::Acquire) == 4,
        "the queues did not receive their 40 frames and drop their errored packet"
    );
    let (rx_drops, tx_rejected) = set.totals();
    check!(
        rx_drops == drops.load(Ordering::Acquire) && tx_rejected == 4,
        "the queues' counters do not sum to the device totals"
    );
    check!(set.idle(), "a finished poll left its queue busy");
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc-queues",
    smoke_igc_queue_fast_paths_are_per_queue
);

/// The receive pump's mirror check takes no global lock per poll once it
/// has read the mirror registry, and sees an attach after it happens.
fn smoke_igc_rx_mirror_check_takes_no_global_lock() -> TestResult {
    const NAME: &str = "igc-mirror-locks";
    let mut state = crate::publish::RxMirrorState::new();
    check!(
        !state.attached(NAME),
        "a mirror was attached before any consumer"
    );
    let locks = crate::publish::rx_mirror_locks();
    for _ in 0..64 {
        check!(
            !state.attached(NAME),
            "a mirror was attached before any consumer"
        );
    }
    let taken = crate::publish::rx_mirror_locks() - locks;
    crate::publish::note_rx_mirror_attached(NAME);
    let attached = state.attached(NAME);
    crate::publish::clear_rx_mirror_attached(NAME);
    let cleared = !state.attached(NAME);
    check!(
        taken == 0,
        "the mirror check took the mirror registry lock per poll"
    );
    check!(
        attached && cleared,
        "the mirror check did not see an attach or a clear"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/igc-rx-locks",
    smoke_igc_rx_mirror_check_takes_no_global_lock
);

// ── native XDP (igc_xdp.c; igc_main.c `igc_bpf` / `igc_xdp_xmit`) ──────

/// A program with a fixed verdict that trims `.1` bytes off the tail.
struct FixedXdp(narf_net::bypass::classifier::XdpAction, usize);

impl narf_net::bypass::classifier::XdpProgram for FixedXdp {
    fn name(&self) -> &str {
        "igc-xdp-fixed"
    }
    fn run(
        &self,
        _iface: &str,
        frame: &mut [u8],
    ) -> (narf_net::bypass::classifier::XdpAction, usize) {
        (self.0, frame.len().saturating_sub(self.1))
    }
}

/// Linux `igc_probe` sets `xdp_features` to `NETDEV_XDP_ACT_BASIC |
/// NETDEV_XDP_ACT_REDIRECT | NETDEV_XDP_ACT_XSK_ZEROCOPY`, and
/// `igc_xdp_set_prog` adds `NETDEV_XDP_ACT_NDO_XMIT | _NDO_XMIT_SG`
/// (`xdp_features_set_redirect_target(dev, true)`) while a program is
/// installed. `igc_get_tx_ring` folds the CPU into the transmit queues.
fn smoke_igc_xdp_features_and_tx_ring() -> TestResult {
    check!(
        crate::igc::igc_xdp_features(false) == 0x0b,
        "igc_probe's xdp_features are not BASIC|REDIRECT|XSK_ZEROCOPY"
    );
    check!(
        crate::igc::igc_xdp_features(true) == 0x4f,
        "an installed program did not add NDO_XMIT|NDO_XMIT_SG"
    );
    check!(
        crate::igc::igc_get_tx_ring(0, 4) == 0
            && crate::igc::igc_get_tx_ring(5, 4) == 1
            && crate::igc::igc_get_tx_ring(7, 4) == 3
            && crate::igc::igc_get_tx_ring(3, 0) == 0,
        "igc_get_tx_ring did not fold the CPU into the queues"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_xdp_features_and_tx_ring);

/// `__igc_xdp_run_prog`: the native program decides on the received frame,
/// which keeps its receive metadata and takes the length the program left.
/// Linux `igc_clean_rx_irq` attaches the timestamp (`ctx.rx_ts`) and the
/// descriptor's fields (`igc_process_skb_fields`) after the program ran.
fn smoke_igc_native_xdp_run_prog() -> TestResult {
    use narf_net::bypass::classifier::{self, XdpAction, XdpProgram};
    let pass: alloc::sync::Arc<dyn XdpProgram> =
        alloc::sync::Arc::new(FixedXdp(XdpAction::Pass, 4));
    let bytes = tcp4(10);
    let mut frame = dma_frame(&bytes);
    frame.set_rx_meta(narf_net::RxMeta {
        rx_hash: 0x1234,
        timestamp_ns: Some(77),
        ..narf_net::RxMeta::default()
    });
    let (action, frame) = crate::igc::igc_xdp_run_prog(&pass, "igc-xdp-run", frame);
    check!(
        action == XdpAction::Pass && frame.payload() == &bytes[..bytes.len() - 4],
        "the native program's verdict or length was not applied to the frame"
    );
    check!(
        frame.rx_meta().rx_hash == 0x1234 && frame.rx_meta().timestamp_ns == Some(77),
        "the native program run dropped the frame's receive hash or timestamp"
    );
    let drop: alloc::sync::Arc<dyn XdpProgram> =
        alloc::sync::Arc::new(FixedXdp(XdpAction::Drop, 0));
    let (drops, _) = classifier::xdp_stats();
    let (action, _) = crate::igc::igc_xdp_run_prog(&drop, "igc-xdp-run", dma_frame(&bytes));
    check!(
        action == XdpAction::Drop && classifier::xdp_stats().0 == drops + 1,
        "a native XDP_DROP was not counted"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_native_xdp_run_prog);

/// `igc_clean_rx_irq_zc` → `__igc_xdp_run_prog`: an AF_XDP queue runs the
/// device's native program on each frame in its UMEM buffer. XDP_DROP keeps
/// the buffer from the socket; XDP_PASS copies the frame to the stack
/// (`igc_construct_skb_zc`) at the length the program left; a redirect into
/// the queue's socket hands the buffer over (`xsk_rcv_zc`). Without a
/// native program the queue has no XSK pool (`igc_get_xsk_pool`): the frame
/// is the stack's and the socket gets nothing.
fn smoke_igc_xsk_queue_runs_native_program() -> TestResult {
    use narf_net::bypass::classifier::{XdpAction, XdpProgram};
    use narf_net::bypass::{
        umem::Umem,
        xdp::{UmemSlot, XdpSocket},
    };
    let m = Model::new();
    let q = Queue::new().unwrap();
    let umem = Umem::register(4096 * 4, 4096).unwrap();
    let mut parts = XdpSocket::create(umem.clone());
    for frame_idx in 0..4 {
        parts
            .fill_prod
            .try_send(UmemSlot { frame_idx, len: 0 }.pack())
            .unwrap();
    }
    // SAFETY: new queues have never reached hardware.
    unsafe {
        q.bind_xsk(Some(parts.socket.clone()));
        q.reset_after_quiesce();
    }
    let drop: alloc::sync::Arc<dyn XdpProgram> =
        alloc::sync::Arc::new(FixedXdp(XdpAction::Drop, 0));
    inject(&q, 0, &tcp4(0), 3, 0, 0);
    let (frames, drops) = q.receive_xdp(&m, 0, 1500, 1, Some(&drop));
    check!(
        frames.is_empty() && drops == 1 && parts.rx_cons.try_recv().unwrap().is_none(),
        "a frame the native program dropped reached the socket"
    );
    let pass: alloc::sync::Arc<dyn XdpProgram> =
        alloc::sync::Arc::new(FixedXdp(XdpAction::Pass, 4));
    inject(&q, 1, &tcp4(0), 3, 0, 0);
    let (frames, drops) = q.receive_xdp(&m, 0, 1500, 1, Some(&pass));
    check!(
        frames.len() == 1
            && frames[0].len() == 50
            && drops == 0
            && parts.rx_cons.try_recv().unwrap().is_none(),
        "the native program's XDP_PASS did not reach the stack at its length"
    );
    let redirect: alloc::sync::Arc<dyn XdpProgram> = alloc::sync::Arc::new(FixedXdp(
        XdpAction::RedirectXsk {
            id: narf_net::bypass::xsk::xsk_map_id(&parts.socket),
        },
        4,
    ));
    inject(&q, 2, &tcp4(0), 3, 0, 0);
    let (frames, drops) = q.receive_xdp(&m, 0, 1500, 1, Some(&redirect));
    let slot = parts.rx_cons.try_recv().unwrap().map(UmemSlot::unpack);
    check!(
        frames.is_empty() && drops == 0 && slot.is_some_and(|s| s.len == 50),
        "a redirect into the queue's socket did not hand its buffer over"
    );
    // No native program: the frame is the stack's, the socket gets nothing.
    inject(&q, 3, &tcp4(0), 3, 0, 0);
    let (frames, _) = q.receive(&m, 0, 1500, 1);
    check!(
        frames.len() == 1 && parts.rx_cons.try_recv().unwrap().is_none(),
        "a queue without a native program published to its socket"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_xsk_queue_runs_native_program);

/// `igc_clean_rx_irq_zc` runs the native program once per frame: a frame it
/// passed on a zero-copy queue is copied out for the stack
/// (`igc_construct_skb_zc`) and must not meet the program again in the
/// clean's dispatch, while a page-path frame still runs it there.
fn smoke_igc_xsk_pass_runs_program_once() -> TestResult {
    use narf_net::bypass::classifier::{XdpAction, XdpProgram};
    use narf_net::bypass::{
        umem::Umem,
        xdp::{UmemSlot, XdpSocket},
    };
    let m = Model::new();
    let q = Queue::new().unwrap();
    let umem = Umem::register(4096 * 4, 4096).unwrap();
    let mut parts = XdpSocket::create(umem.clone());
    parts
        .fill_prod
        .try_send(
            UmemSlot {
                frame_idx: 0,
                len: 0,
            }
            .pack(),
        )
        .unwrap();
    // SAFETY: new queues have never reached hardware.
    unsafe {
        q.bind_xsk(Some(parts.socket.clone()));
        q.reset_after_quiesce();
    }
    // Each run trims four bytes, so a second run shows in the length.
    let pass: alloc::sync::Arc<dyn XdpProgram> =
        alloc::sync::Arc::new(FixedXdp(XdpAction::Pass, 4));
    inject(&q, 0, &tcp4(0), 3, 0, 0);
    let (mut frames, _) = q.receive_xdp(&m, 0, 1500, 1, Some(&pass));
    let rss = q.take_xdp_rss();
    check!(
        frames.len() == 1 && rss == [None],
        "a zero-copy XDP_PASS frame was not marked as already run"
    );
    let (action, frame) = crate::igc::rx_xdp_verdict(
        Some(&pass),
        "igc-xsk-pass0",
        frames.remove(0),
        rss.first().copied(),
    );
    check!(
        action == XdpAction::Pass && frame.len() == 50,
        "the native program ran twice on a zero-copy XDP_PASS frame"
    );
    let (action, frame) = crate::igc::rx_xdp_verdict(
        Some(&pass),
        "igc-xsk-pass0",
        dma_frame(&tcp4(0)),
        Some(Some(1)),
    );
    check!(
        action == XdpAction::Pass && frame.len() == 50,
        "a page-path frame skipped the native program"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_xsk_pass_runs_program_once);

/// `igc_xdp_metadata_ops` (igc_main.c): `igc_xdp_rx_hash` reports the RSS
/// hash and `igc_xdp_rss_type[igc_rss_type(rx_desc)]` (type 1, TCP over
/// IPv4, is `XDP_RSS_TYPE_L4_IPV4_TCP`; 10..15 are reserved,
/// `XDP_RSS_TYPE_NONE`), `igc_xdp_rx_timestamp` the inline timestamp or
/// `-ENODATA`; there is no `xmo_rx_vlan_tag`, and the device reports
/// `TIMESTAMP | HASH`.
fn smoke_igc_xdp_metadata_ops() -> TestResult {
    use narf_net::bypass::xdp_buff::{XdpMetaVal, XDP_RSS_TYPE_L4_IPV4_TCP, XDP_RSS_TYPE_NONE};
    let m = crate::igc::igc_xdp_rx_meta(0xabcd, 1, Some(9));
    check!(
        m.hash == XdpMetaVal::Value((0xabcd, XDP_RSS_TYPE_L4_IPV4_TCP))
            && m.timestamp == XdpMetaVal::Value(9)
            && m.vlan_tag == XdpMetaVal::Unsupported,
        "igc_xdp_metadata_ops answers differ from Linux"
    );
    let r = crate::igc::igc_xdp_rx_meta(1, 12, None);
    check!(
        r.hash == XdpMetaVal::Value((1, XDP_RSS_TYPE_NONE)) && r.timestamp == XdpMetaVal::NoData,
        "a reserved RSS type / missing timestamp was not NONE / -ENODATA"
    );
    check!(
        m.features() == 3,
        "igc's metadata features are not TIMESTAMP | HASH"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_xdp_metadata_ops);

/// A native program's redirect needs the target's `ndo_xdp_xmit`
/// (`__xdp_enqueue`: `-EOPNOTSUPP` without `NETDEV_XDP_ACT_NDO_XMIT`); a
/// generic program's goes out the target's ordinary transmit
/// (`xdp_do_generic_redirect` → `generic_xdp_tx`).
fn smoke_igc_xdp_redirect_native_and_generic() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_net::bypass::classifier::{self, XdpAction};
    static SENT: AtomicU32 = AtomicU32::new(0);
    fn count(_: &[u8], _: TxMeta) -> Result<(), ()> {
        SENT.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    const NAME: &str = "igc-xdp-redir0";
    let name = narf_net::iface::register(NAME, [2, 0, 0, 0, 0, 13], count);
    check!(name == NAME, "the test interface was renamed");
    narf_net::iface::set_link_state(NAME, true);
    let Some(ifindex) = narf_net::iface::ifindex_of(NAME) else {
        let _ = narf_net::iface::unregister(NAME);
        return TestResult::Fail("the test interface has no ifindex");
    };
    SENT.store(0, Ordering::Relaxed);
    let mut bytes = tcp4(0);
    let (_, tx_drops) = classifier::xdp_tx_stats();
    let redirect = XdpAction::Redirect { ifindex };
    crate::igc::native_redirect("igc-xdp-src", &mut bytes, redirect, None, true, 0);
    let native = (
        SENT.load(Ordering::Relaxed),
        classifier::xdp_tx_stats().1 - tx_drops,
    );
    crate::igc::native_redirect("igc-xdp-src", &mut bytes, redirect, None, false, 0);
    let generic = SENT.load(Ordering::Relaxed);
    let _ = narf_net::iface::unregister(NAME);
    check!(
        native == (0, 1),
        "a native redirect used a target without ndo_xdp_xmit"
    );
    check!(
        generic == 1,
        "a generic redirect did not use the target's ordinary transmit"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_xdp_redirect_native_and_generic);

/// Census pin (#3828): the claimed table is exactly Linux igc's
/// sixteen ids, including I225-V `8086:15f3`, with no duplicates;
/// the two gigabit-only parts (I220-V/I221-V) are in the table the
/// module build's `probe_gigabit` split keys off.
fn smoke_igc_supported_device_ids_exact() -> TestResult {
    use crate::igc::SUPPORTED_DEVICE_IDS;
    const WANT: &[u16] = &[
        0x15f2, 0x15f3, 0x0d9f, 0x15f8, 0x15f7, 0x3100, 0x3101, 0x5502, 0x15fd, 0x125b, 0x125c,
        0x125d, 0x3102, 0x5503, 0x125f, 0x125e,
    ];
    check!(
        SUPPORTED_DEVICE_IDS == WANT,
        "igc claimed id table drifted from Linux igc"
    );
    check!(
        crate::igc::IGC_VENDOR == 0x8086 && SUPPORTED_DEVICE_IDS.contains(&0x15f3),
        "I225-V 8086:15f3 not claimed"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_supported_device_ids_exact);
