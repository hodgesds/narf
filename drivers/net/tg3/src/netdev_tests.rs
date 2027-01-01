// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/broadcom/. See LICENSES.md.

//! The built-in driver against a register model of a PCIe BCM5751. Expected
//! values are Linux tg3's (`tg3_reset_hw`, `tg3_power_down_prepare`,
//! `tg3_set_wol`). The host tests of `tg3.ko` go through the same chip code
//! in more detail.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bus::{BusAddr, BusDevice, BusKind, DeviceId, PcieAddr};
use narf_ipc::channel;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::{Frame, RX_RING_N, TX_RING_N};
use narf_power::device_pm::DevicePmOps;

use crate::datapath;
use crate::host::{Bus, DmaBuffer, Host, Uplink};
use crate::netdev::Port;
use crate::wake::WakeOnLan;

const BCM5751: u16 = 0x1677;
const WAKE_PHY: u32 = 0x01;
const WAKE_MAGIC: u32 = 0x20;
/// PCI Express capability offset in the model's config space.
const PCIE_CAP: u16 = 0xd0;
const FIRMWARE_ANSWER: u32 = !0x4b65_7654;

struct Chip {
    regs: Vec<u32>,
    sram: Vec<u32>,
    phy: [u16; 32],
    misc_host_ctrl: u32,
    command: u16,
    chip_resets: u32,
    accesses: u32,
    wake: bool,
    /// Where the driver sees the status block, its first allocation.
    status: usize,
}

impl Chip {
    fn reg(&self, off: usize) -> u32 {
        self.regs[off / 4]
    }

    /// Side effects of a register write: the memory window onto the SRAM,
    /// the core-clock reset, the NVRAM arbiter and the PHY engine.
    fn write(&mut self, off: usize, value: u32) {
        self.regs[off / 4] = value;
        match off {
            0x84 => {
                let at = self.reg(0x7c) as usize / 4;
                self.sram[at] = value;
            }
            0x6804 if value & 1 != 0 => {
                self.regs[off / 4] = value & !1;
                // The bootcode runs and answers.
                self.sram[0xb50 / 4] = FIRMWARE_ANSWER;
                self.chip_resets += 1;
            }
            0x7020 if value & 0x2 != 0 => self.regs[off / 4] = 0x200,
            0x44c => {
                let reg = (value >> 16) as usize & 0x1f;
                let mut data = value as u16;
                if value & 0x0800_0000 != 0 {
                    data = self.phy[reg];
                } else if value & 0x0400_0000 != 0 {
                    self.phy[reg] = if reg == 0 { data & !0x8000 } else { data };
                }
                self.regs[off / 4] = (value & !0x2000_ffff) | u32::from(data);
            }
            _ => {}
        }
    }
}

struct Model(Arc<IrqSafeSpinLock<Chip>>);

impl Bus for Model {
    fn read32(&self, off: u64) -> u32 {
        let mut chip = self.0.lock();
        chip.accesses += 1;
        if off == 0x84 {
            let at = chip.reg(0x7c) as usize / 4;
            return chip.sram[at];
        }
        chip.reg(off as usize)
    }
    fn write32(&self, off: u64, value: u32) {
        let mut chip = self.0.lock();
        chip.accesses += 1;
        chip.write(off as usize, value);
    }
    fn cfg_read(&self, offset: u16) -> Result<u32, i32> {
        Ok(match offset {
            0x68 => self.0.lock().misc_host_ctrl,
            // PCI_CAP_ID_EXP, the last in the list.
            PCIE_CAP => 0x10,
            _ => 0,
        })
    }
    fn cfg_write(&self, offset: u16, value: u32) -> Result<(), i32> {
        if offset == 0x68 {
            self.0.lock().misc_host_ctrl = value;
        }
        Ok(())
    }
    fn command(&self) -> Result<u16, i32> {
        Ok(self.0.lock().command)
    }
    fn set_command(&self, command: u16) -> Result<(), i32> {
        self.0.lock().command = command;
        Ok(())
    }
    fn alloc_dma32(&self, len: usize) -> Result<DmaBuffer, i32> {
        let buffer =
            narf_driver_runtime::alloc_coherent(len, DomainId::DRIVER_0).map_err(|_| -12)?;
        let mut chip = self.0.lock();
        if chip.status == 0 {
            chip.status = buffer.cpu_mut_ptr_at::<u8>(0) as usize;
        }
        Ok(buffer)
    }
    fn can_wake(&self) -> bool {
        true
    }
    fn set_wake(&self, enable: bool) -> bool {
        self.0.lock().wake = enable;
        enable
    }
}

/// A BCM5751 A1 on an add-in card, with a gigabit link.
fn chip() -> Chip {
    let mut regs = alloc::vec![0u32; datapath::MIN_MMIO_LEN as usize / 4];
    regs[0x34 / 4] = u32::from(PCIE_CAP);
    let mut sram = alloc::vec![0u32; 0x1000 / 4];
    sram[0xb50 / 4] = FIRMWARE_ANSWER;
    sram[0xc00 / 4] = FIRMWARE_ANSWER;
    sram[0xb54 / 4] = 0x4b65_7654;
    sram[0xb5c / 4] = 0x0001_0000;
    // The station address 00:10:18:12:34:56.
    sram[0xc14 / 4] = 0x484b_0010;
    sram[0xc18 / 4] = 0x1812_3456;
    let mut phy = [0u16; 32];
    phy[0x00] = 0x1140;
    phy[0x01] = 0x796d;
    phy[0x05] = 0x45e1;
    phy[0x0a] = 0x3c00;
    phy[0x19] = 0x0700;
    Chip {
        regs,
        sram,
        phy,
        misc_host_ctrl: 0x4001_0000,
        command: 0x0406,
        chip_resets: 0,
        accesses: 0,
        wake: false,
        status: 0,
    }
}

type Shared = Arc<IrqSafeSpinLock<Chip>>;

fn bring_up() -> Result<(Shared, Port), &'static str> {
    let chip = Arc::new(IrqSafeSpinLock::new(chip()));
    let (rx_producer, rx_consumer) = channel::<Frame, RX_RING_N>();
    let (tx_producer, _tx_consumer) = channel::<Frame, TX_RING_N>();
    let uplink = Uplink::new(rx_producer);
    let host = Host::on(Box::new(Model(chip.clone())), uplink.clone());
    let nic = datapath::bring_up(host, BCM5751).map_err(|_| "tg3_init_one failed on the model")?;
    let addr = PcieAddr::new(0, 0, 0, 0);
    let device = BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor: datapath::PCI_VENDOR_BROADCOM,
            device: BCM5751,
            class: 0x02_0000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    };
    let port = Port::new(nic, device, uplink, rx_consumer, tx_producer);
    Ok((chip, port))
}

/// `(register, mask, value)` that does not hold, by its name.
fn differs(chip: &Chip, rows: &[(&'static str, usize, u32, u32)]) -> Option<&'static str> {
    rows.iter()
        .find(|(_, off, mask, value)| chip.reg(*off) & mask != *value)
        .map(|row| row.0)
}

/// The chip after `tg3_reset_hw`.
const RUNS: &[(&str, usize, u32, u32)] = &[
    ("tg3: GRC_MODE", 0x6800, u32::MAX, 0x0413_0034),
    ("tg3: RDMAC_MODE", 0x4800, u32::MAX, 0x0803_03fe),
    ("tg3: the write DMA engine is off", 0x4c00, 0x2, 0x2),
    ("tg3: standard ring producer", 0x26c, u32::MAX, 200),
    ("tg3: MAC_MODE is not GMII", 0x400, 0x0004_000c, 0x8),
    ("tg3: the receiver is off", 0x468, 0x2, 0x2),
];

fn smoke_tg3_builtin_sleeps() -> TestResult {
    let (chip, port) = match bring_up() {
        Ok(up) => up,
        Err(why) => return TestResult::Fail(why),
    };
    if let Some(why) = differs(&chip.lock(), RUNS) {
        return TestResult::Fail(why);
    }
    let frame = [0x55u8; 60];
    if port.transmit(&frame).is_err() || chip.lock().reg(0x304) != 1 {
        return TestResult::Fail("tg3: no frame went to the chip");
    }
    // The interrupt masks the chip, and the poll opens it again.
    port.nic.use_line(true);
    let status = chip.lock().status;
    // SAFETY: the driver's status block, of 0x50 bytes; its first word holds
    // the status bits and the one at 0x10 the consumer of the send ring.
    unsafe {
        core::ptr::write_volatile((status + 0x10) as *mut u32, 1u32.to_le() << 16);
        core::ptr::write_volatile(status as *mut u32, 1u32.to_le());
    }
    if !port.nic.claim_interrupt() || chip.lock().reg(0x204) != 1 {
        return TestResult::Fail("tg3: the interrupt was not taken");
    }
    let _ = port.poll();
    if chip.lock().reg(0x204) != 0 {
        return TestResult::Fail("tg3: the interrupt stays masked after the poll");
    }

    // tg3_set_wol.
    if port.set_wol(WAKE_MAGIC | WAKE_PHY) != Err(22) {
        return TestResult::Fail("tg3 took a wake option that it lacks");
    }
    if port.set_wol(WAKE_MAGIC) != Ok(true) || port.wol() != (WAKE_MAGIC, WAKE_MAGIC) {
        return TestResult::Fail("tg3 did not take the magic packet");
    }
    if !chip.lock().wake {
        return TestResult::Fail("tg3 did not mark its function as one that wakes");
    }

    // tg3_suspend with Wake-on-LAN: the halted chip looks for the packet.
    let resets = chip.lock().chip_resets;
    if DevicePmOps::suspend(&port).is_err() {
        return TestResult::Fail("tg3 did not suspend");
    }
    {
        let chip = chip.lock();
        let asleep: &[(&str, usize, u32, u32)] = &[
            ("tg3 sleeps with a DMA engine on", 0x4c00, 0x2, 0),
            ("tg3 sleeps with its interrupt open", 0x68, 0x2, 0x2),
            ("tg3: no magic packet", 0x400, u32::MAX, 0x0004_0004),
            ("tg3: receiver off with WoL", 0x468, u32::MAX, 0x2),
            ("tg3: fast clocks", 0x74, 0x0010_1000, 0x0010_1000),
        ];
        if let Some(why) = differs(&chip, asleep) {
            return TestResult::Fail(why);
        }
        if chip.chip_resets != resets + 1 {
            return TestResult::Fail("tg3_halt did not reset the chip");
        }
        if chip.sram[0xd30 / 4] != 0x474c_0007 || chip.phy[0x09] != 0 {
            return TestResult::Fail("tg3 did not prepare firmware and PHY for the sleep");
        }
    }
    // Nothing touches the registers, which may be gone in D3.
    let accesses = chip.lock().accesses;
    if port.transmit(&frame).is_ok() || port.poll() != (0, false) || port.nic.claim_interrupt() {
        return TestResult::Fail("tg3 works while it sleeps");
    }
    if chip.lock().accesses != accesses {
        return TestResult::Fail("tg3 touches its registers while it sleeps");
    }
    for off in [
        0x400, 0x468, 0x2454, 0x26c, 0x304, 0x3c3c, 0x4800, 0x4c00, 0x6800,
    ] {
        chip.lock().regs[off / 4] = 0;
    }

    // tg3_resume: the whole bring-up with empty rings.
    if DevicePmOps::resume(&port).is_err() {
        return TestResult::Fail("tg3 did not resume");
    }
    if let Some(why) = differs(&chip.lock(), RUNS) {
        return TestResult::Fail(why);
    }
    if chip.lock().reg(0x204) != 0 {
        return TestResult::Fail("tg3: the interrupt stays masked after the resume");
    }
    if port.transmit(&frame).is_err() || chip.lock().reg(0x304) != 1 {
        return TestResult::Fail("tg3: no frame goes out after the resume");
    }

    // Without Wake-on-LAN the PHY has no power.
    if port.set_wol(0) != Ok(false) || DevicePmOps::suspend(&port).is_err() {
        return TestResult::Fail("tg3 did not suspend without Wake-on-LAN");
    }
    {
        let chip = chip.lock();
        if chip.phy[0x00] != 0x0800 || chip.wake {
            return TestResult::Fail("tg3 sleeps with its PHY on");
        }
        if chip.reg(0x400) & 0x0004_0000 != 0 || chip.reg(0x468) & 0x2 != 0 {
            return TestResult::Fail("tg3 listens without Wake-on-LAN");
        }
    }
    if DevicePmOps::resume(&port).is_err() || !port.nic.link_up() {
        return TestResult::Fail("tg3 has no link after the second sleep");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/tg3", smoke_tg3_builtin_sleeps);
