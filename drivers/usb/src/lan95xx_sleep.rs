// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/net/usb/smsc95xx.c (GPL-2.0-or-later): smsc95xx_suspend,
//   smsc95xx_resume, smsc95xx_reset_resume, smsc_crc,
//   smsc95xx_enter_suspend0, smsc95xx_enter_suspend1,
//   smsc95xx_enter_suspend2, smsc95xx_ethtool_get_wol,
//   smsc95xx_ethtool_set_wol.
// - drivers/net/usb/smsc95xx.h (GPL-2.0-or-later): the registers.
// Linux kernel credits: see LICENSES.md.

//! The LAN95xx in a system sleep, and its Wake-on-LAN.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use async_trait::async_trait;
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::nic::{NicControl, WolInfo};

use super::{
    lan95xx_multicast_program, ChipId, Lan95xxDeviceControl, INTERNAL_PHY_ID, LAN95XX_DEVICES,
    MAC_CR, MAC_CR_RXEN_, PHY_BMSR, PM_CTRL,
};
use crate::device::USBDevice;
use crate::usbnet::{self, WAKE_ARP, WAKE_BCAST, WAKE_MAGIC, WAKE_MCAST, WAKE_PHY, WAKE_UCAST};

const PM_CTL_SUS_MODE: u32 = 0x60;
const PM_CTL_SUS_MODE_0: u32 = 0x00;
const PM_CTL_SUS_MODE_1: u32 = 0x20;
const PM_CTL_SUS_MODE_2: u32 = 0x40;
const PM_CTL_PHY_RST: u32 = 0x10;
const PM_CTL_WOL_EN: u32 = 0x08;
const PM_CTL_ED_EN: u32 = 0x04;
const PM_CTL_WUPS: u32 = 0x03;
const PM_CTL_WUPS_ED: u32 = 0x01;
const PM_CTL_WUPS_WOL: u32 = 0x02;

/// The wakeup frame filters, written one word after the other.
const WUFF: u16 = 0x128;
const WUCSR: u16 = 0x12c;
const WUCSR_WUFR: u32 = 0x40;
const WUCSR_MPR: u32 = 0x20;
const WUCSR_WAKE_EN: u32 = 0x04;
const WUCSR_MPEN: u32 = 0x02;

const PHY_EDPD_CONFIG: u16 = 16;
/// Link pulses of 768 ms, and one of them seen is a partner.
const PHY_EDPD_CONFIG_DEFAULT: u16 = 0x8000 | 0x2000 | 0x1000;
const PHY_MODE_CTRL_STS: u16 = 17;
const MODE_CTRL_STS_EDPWRDOWN: u16 = 0x2000;
const BMCR_RESET: u16 = 0x8000;

/// `SUPPORTED_WAKE`.
const SUPPORTED_WAKE: u32 = WAKE_PHY | WAKE_UCAST | WAKE_BCAST | WAKE_MCAST | WAKE_ARP | WAKE_MAGIC;
/// Those that a wakeup frame filter recognizes.
const FRAMES: u32 = WAKE_BCAST | WAKE_MCAST | WAKE_ARP | WAKE_UCAST;

/// The registers of a chip and of its PHY.
#[async_trait]
trait Registers: Sync {
    async fn read(&self, reg: u16) -> Result<u32, ()>;
    async fn write(&self, reg: u16, value: u32) -> Result<(), ()>;
    async fn phy_read(&self, reg: u16) -> Result<u16, ()>;
    async fn phy_write(&self, reg: u16, value: u16) -> Result<(), ()>;
}

#[async_trait]
impl Registers for USBDevice {
    async fn read(&self, reg: u16) -> Result<u32, ()> {
        super::reg_read(self, reg).await
    }
    async fn write(&self, reg: u16, value: u32) -> Result<(), ()> {
        super::reg_write(self, reg, value).await
    }
    async fn phy_read(&self, reg: u16) -> Result<u16, ()> {
        super::mdio_read(self, INTERNAL_PHY_ID, reg).await
    }
    async fn phy_write(&self, reg: u16, value: u16) -> Result<(), ()> {
        super::mdio_write(self, INTERNAL_PHY_ID, reg, value).await
    }
}

async fn change(regs: &impl Registers, reg: u16, clear: u32, set: u32) -> Result<u32, ()> {
    let value = (regs.read(reg).await? & !clear) | set;
    regs.write(reg, value).await?;
    Ok(value)
}

/// `FEATURE_8_WAKEUP_FILTERS`.
fn filter_count(chip: ChipId) -> usize {
    if edpd_timing(chip) || chip == ChipId::Lan9512 {
        8
    } else {
        4
    }
}

/// `FEATURE_PHY_NLP_CROSSOVER`.
fn edpd_timing(chip: ChipId) -> bool {
    matches!(
        chip,
        ChipId::Lan9500A | ChipId::Lan9530 | ChipId::Lan89530 | ChipId::Lan9730
    )
}

/// `smsc_crc`, for the lower half of a register.
fn frame_crc(bytes: &[u8]) -> u32 {
    let crc = bytes.iter().fold(0xffff_u16, |crc, byte| {
        (0..8).fold(crc ^ u16::from(*byte), |crc, _| {
            (crc >> 1) ^ if crc & 1 != 0 { 0xa001 } else { 0 }
        })
    });
    u32::from(crc.reverse_bits())
}

/// The words for `WUFF`: the masks of all `count` filters, their commands,
/// their offsets and their checksums.
fn wakeup_filters(wolopts: u32, mac: &[u8; 6], count: usize) -> Vec<u32> {
    // The event, the bytes that count, the command, where they are in the
    // frame, and what they have to be.
    let kinds: [(u32, u32, u32, u32, &[u8]); 4] = [
        (WAKE_BCAST, 0x3f, 0x05, 0, &[0xff; 6]),
        (WAKE_MCAST, 0x07, 0x09, 0, &[0x01, 0x00, 0x5e]),
        (WAKE_ARP, 0x03, 0x05, 0x0c, &[0x08, 0x06]),
        (WAKE_UCAST, 0x3f, 0x01, 0, mac),
    ];
    let mut words = alloc::vec![0; count * 4 + count / 4 * 2 + count / 2];
    let (masks, rest) = words.split_at_mut(count * 4);
    let (commands, rest) = rest.split_at_mut(count / 4);
    let (offsets, checksums) = rest.split_at_mut(count / 4);
    let wanted = kinds.iter().filter(|kind| wolopts & kind.0 != 0);
    for (i, (_, mask, command, offset, bytes)) in wanted.enumerate() {
        masks[i * 4] = *mask;
        commands[i / 4] |= command << ((i % 4) * 8);
        offsets[i / 4] |= offset << ((i % 4) * 8);
        checksums[i / 2] |= frame_crc(bytes) << ((i % 2) * 16);
    }
    words
}

/// Set the mode of the sleep, with the wakeup status in `status` cleared.
async fn enter(regs: &impl Registers, mode: u32, status: u32) -> Result<(), ()> {
    let clear = PM_CTL_SUS_MODE | PM_CTL_WUPS | PM_CTL_PHY_RST;
    let value = change(regs, PM_CTRL, clear, mode).await?;
    if status != 0 {
        regs.write(PM_CTRL, value | status).await?;
    }
    Ok(())
}

/// `smsc95xx_suspend` after `usbnet_suspend`, for a sleep of the system.
async fn suspend_chip(
    regs: &impl Registers,
    chip: ChipId,
    mac: &[u8; 6],
    wolopts: u32,
) -> Result<(), ()> {
    // The link bit is latched low: the second read is the truth.
    let _ = regs.phy_read(PHY_BMSR).await?;
    let link_up = regs.phy_read(PHY_BMSR).await? & super::BMSR_LINK != 0;

    // "if no wol options set, or if link is down and we're not waking on PHY
    // activity, enter lowest power SUSPEND2 mode"
    if wolopts == 0 || !(link_up || wolopts & WAKE_PHY != 0) {
        change(regs, WUCSR, WUCSR_MPEN | WUCSR_WAKE_EN, 0).await?;
        change(regs, PM_CTRL, PM_CTL_ED_EN | PM_CTL_WOL_EN, 0).await?;
        return enter(regs, PM_CTL_SUS_MODE_2, 0).await;
    }
    if !link_up {
        // Only the energy of a cable can wake it.
        if edpd_timing(chip) {
            regs.phy_write(PHY_EDPD_CONFIG, PHY_EDPD_CONFIG_DEFAULT)
                .await?;
        }
        let mode = regs.phy_read(PHY_MODE_CTRL_STS).await?;
        regs.phy_write(PHY_MODE_CTRL_STS, mode | MODE_CTRL_STS_EDPWRDOWN)
            .await?;
        return enter(regs, PM_CTL_SUS_MODE_1, PM_CTL_WUPS_ED | PM_CTL_ED_EN).await;
    }

    let mut wake = 0;
    if wolopts & FRAMES != 0 {
        for word in wakeup_filters(wolopts, mac, filter_count(chip)) {
            regs.write(WUFF, word).await?;
        }
        // Clear what is pending.
        change(regs, WUCSR, 0, WUCSR_WUFR).await?;
        wake |= WUCSR_WAKE_EN;
    }
    if wolopts & WAKE_MAGIC != 0 {
        change(regs, WUCSR, 0, WUCSR_MPR).await?;
        wake |= WUCSR_MPEN;
    }
    change(regs, WUCSR, WUCSR_WAKE_EN | WUCSR_MPEN, wake).await?;
    let on_phy = |bit| if wolopts & WAKE_PHY != 0 { bit } else { 0 };
    let sources = PM_CTL_WOL_EN | on_phy(PM_CTL_ED_EN);
    change(regs, PM_CTRL, 0, sources).await?;
    // The receiver has to see the frames.
    change(regs, MAC_CR, 0, MAC_CR_RXEN_).await?;
    let status = PM_CTL_WUPS_WOL | on_phy(PM_CTL_WUPS_ED);
    enter(regs, PM_CTL_SUS_MODE_0, status).await
}

/// `smsc95xx_resume` before `phy_init_hw`.
async fn resume_chip(regs: &impl Registers) -> Result<(), ()> {
    change(regs, WUCSR, WUCSR_WAKE_EN | WUCSR_MPEN, 0).await?;
    change(regs, PM_CTRL, PM_CTL_WOL_EN, PM_CTL_WUPS).await?;
    Ok(())
}

/// `phy_init_hw`, and the start of the negotiation.
async fn restart_phy(regs: &impl Registers) -> Result<(), ()> {
    regs.phy_write(super::PHY_BMCR, BMCR_RESET).await?;
    for _ in 0..super::BUSY_POLL_ITERS {
        if regs.phy_read(super::PHY_BMCR).await? & BMCR_RESET == 0 {
            break;
        }
        narf_scheduler::yield_now().await;
    }
    let _ = regs.phy_read(super::PHY_INT_SRC).await?;
    regs.phy_write(super::PHY_INT_MASK, super::PHY_INT_MASK_DEFAULT)
        .await?;
    regs.phy_write(super::PHY_ANAR, super::ANAR_ADVERTISE)
        .await?;
    regs.phy_write(super::PHY_BMCR, super::BMCR_ANEN | super::BMCR_RSTAN)
        .await
}

/// What the stack asked for, which a reset of the chip forgets.
#[derive(Clone, Debug, Default)]
pub(super) struct ReceiveMode {
    pub promiscuous: bool,
    pub all_multicast: bool,
    pub multicast: Vec<[u8; 6]>,
}

/// What the interface and the sleep share.
#[derive(Debug)]
pub(super) struct Shared {
    wolopts: AtomicU32,
    /// The chip was put to sleep, and has its wakeup to be cleared.
    suspended: AtomicBool,
    pub mode: IrqSafeSpinLock<ReceiveMode>,
}

impl Shared {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            wolopts: AtomicU32::new(0),
            suspended: AtomicBool::new(false),
            mode: IrqSafeSpinLock::new(ReceiveMode::default()),
        })
    }
}

impl NicControl for Lan95xxDeviceControl {
    fn channels_supported(&self) -> bool {
        false
    }

    fn rss_supported(&self) -> bool {
        false
    }

    /// `smsc95xx_ethtool_get_wol`.
    fn wol(&self) -> Result<WolInfo, i32> {
        Ok(WolInfo {
            supported: SUPPORTED_WAKE,
            wolopts: self.shared.wolopts.load(Ordering::Acquire),
            sopass: [0; 6],
        })
    }

    /// `smsc95xx_ethtool_set_wol`.
    fn set_wol(&self, wol: WolInfo) -> Result<(), i32> {
        const EINVAL: i32 = 22;
        if wol.wolopts & !SUPPORTED_WAKE != 0 {
            return Err(EINVAL);
        }
        self.shared.wolopts.store(wol.wolopts, Ordering::Release);
        let (controller, slot) = (self.device.controller_id(), self.device.slot_id());
        usbnet::set_wakeup_enable(controller, slot, wol.wolopts != 0);
        Ok(())
    }
}

/// The driver's own part of a sleep.
#[derive(Debug)]
pub(super) struct Sleep {
    pub idx: usize,
    pub shared: Arc<Shared>,
}

impl Sleep {
    /// `smsc95xx_reset`, with the receive mode that the stack set.
    async fn reset(&self, device: &USBDevice) -> Result<(), ()> {
        let (burst_cap, _) = super::burst_for_speed(device.speed())?;
        let (_, mac_cr, _) = super::reset(device, burst_cap).await?;
        let mode = self.shared.mode.lock().clone();
        let program = lan95xx_multicast_program(
            mac_cr,
            mode.promiscuous,
            mode.all_multicast,
            &mode.multicast,
        );
        super::write_multicast(device, &program).await?;
        let mut g = LAN95XX_DEVICES.lock();
        if let Some(rec) = g.get_mut(self.idx) {
            rec.mac_cr = program.mac_cr;
        }
        Ok(())
    }

    /// The link is down until its PHY says otherwise.
    fn link_down(&self) {
        let name = {
            let mut g = LAN95XX_DEVICES.lock();
            let Some(rec) = g.get_mut(self.idx) else {
                return;
            };
            (rec.link_up, rec.link_speed, rec.link_duplex) = (false, None, None);
            rec.iface_name.clone()
        };
        narf_net::iface::set_link_metadata(&name, false, None, None);
    }
}

#[async_trait]
impl usbnet::Chip for Sleep {
    async fn restart(&self, device: &USBDevice, config: &[u8]) -> bool {
        super::set_endpoints(device, config).await.is_ok()
    }

    async fn suspend(&self, device: &USBDevice) {
        let about = {
            let g = LAN95XX_DEVICES.lock();
            g.get(self.idx).map(|rec| (rec.chip, rec.mac))
        };
        let Some((chip, mac)) = about else {
            return;
        };
        self.shared.suspended.store(true, Ordering::Release);
        let wolopts = self.shared.wolopts.load(Ordering::Acquire);
        // One that does not answer is woken all the same.
        let _ = suspend_chip(device, chip, &mac, wolopts).await;
    }

    /// `smsc95xx_resume` and `smsc95xx_reset_resume`.
    async fn resume(&self, device: &USBDevice, reset: bool) {
        self.link_down();
        if reset && self.reset(device).await.is_err() {
            return;
        }
        if self.shared.suspended.swap(false, Ordering::AcqRel) && resume_chip(device).await.is_err()
        {
            return;
        }
        let _ = restart_phy(device).await;
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Registers that hold what is written to them, but for the status bits
    /// that a write of one clears.
    struct Model {
        regs: IrqSafeSpinLock<BTreeMap<u16, u32>>,
        phy: IrqSafeSpinLock<BTreeMap<u16, u16>>,
        filters: IrqSafeSpinLock<Vec<u32>>,
    }

    #[async_trait]
    impl Registers for Model {
        async fn read(&self, reg: u16) -> Result<u32, ()> {
            Ok(self.regs.lock().get(&reg).copied().unwrap_or(0))
        }
        async fn write(&self, reg: u16, value: u32) -> Result<(), ()> {
            if reg == WUFF {
                self.filters.lock().push(value);
                return Ok(());
            }
            self.regs.lock().insert(reg, value);
            Ok(())
        }
        async fn phy_read(&self, reg: u16) -> Result<u16, ()> {
            Ok(self.phy.lock().get(&reg).copied().unwrap_or(0))
        }
        async fn phy_write(&self, reg: u16, value: u16) -> Result<(), ()> {
            self.phy.lock().insert(reg, value);
            Ok(())
        }
    }

    const MAC: [u8; 6] = [0x00, 0x80, 0x0f, 1, 2, 3];

    fn asleep(chip: ChipId, wolopts: u32, link: bool) -> Option<Model> {
        let bmsr = if link { super::super::BMSR_LINK } else { 0 };
        let model = Model {
            regs: IrqSafeSpinLock::new(BTreeMap::new()),
            phy: IrqSafeSpinLock::new(BTreeMap::from([(PHY_BMSR, bmsr)])),
            filters: IrqSafeSpinLock::new(Vec::new()),
        };
        let done = narf_scheduler::block_on_spin(suspend_chip(&model, chip, &MAC, wolopts)).is_ok();
        done.then_some(model)
    }

    impl Model {
        fn reg(&self, reg: u16) -> u32 {
            self.regs.lock().get(&reg).copied().unwrap_or(0)
        }
    }

    /// A chip that nothing is to wake goes into its deepest sleep.
    fn smoke_lan95xx_sleeps_deeply_without_wol() -> TestResult {
        for (wolopts, link) in [(0, true), (WAKE_MAGIC, false)] {
            let Some(model) = asleep(ChipId::Lan9500A, wolopts, link) else {
                return TestResult::Fail("the suspend failed");
            };
            if model.reg(PM_CTRL) != PM_CTL_SUS_MODE_2 || model.reg(WUCSR) != 0 {
                return TestResult::Fail("not in SUSPEND2, or with a wakeup");
            }
        }
        TestResult::Pass
    }

    /// The options of Wake-on-LAN set the filters, the sources and the mode,
    /// and the resume clears them.
    fn smoke_lan95xx_wol_programs_the_chip() -> TestResult {
        let wolopts = WAKE_MAGIC | WAKE_ARP | WAKE_BCAST;
        let Some(model) = asleep(ChipId::Lan9500, wolopts, true) else {
            return TestResult::Fail("the suspend failed");
        };
        let pm = PM_CTL_SUS_MODE_0 | PM_CTL_WOL_EN | PM_CTL_WUPS_WOL;
        if model.reg(PM_CTRL) != pm {
            return TestResult::Fail("not in SUSPEND0 with Wake-on-LAN");
        }
        if model.reg(WUCSR) & (WUCSR_WAKE_EN | WUCSR_MPEN) != WUCSR_WAKE_EN | WUCSR_MPEN {
            return TestResult::Fail("the wakeup sources are off");
        }
        if model.reg(MAC_CR) & MAC_CR_RXEN_ == 0 {
            return TestResult::Fail("the receiver is off");
        }
        // Four filters: 16 mask words, a command, an offset, two checksums.
        let filters = model.filters.lock().clone();
        if filters.len() != 20 || (filters[0], filters[4], filters[8]) != (0x3f, 0x03, 0) {
            return TestResult::Fail("the masks are wrong");
        }
        if (filters[16], filters[17]) != (0x0505, 0x0c00) {
            return TestResult::Fail("the commands or offsets are wrong");
        }
        let crc = frame_crc(&[0xff; 6]) | (frame_crc(&[0x08, 0x06]) << 16);
        if filters[18] != crc || filters[19] != 0 {
            return TestResult::Fail("the checksums are wrong");
        }
        if narf_scheduler::block_on_spin(resume_chip(&model)).is_err()
            || model.reg(WUCSR) & (WUCSR_WAKE_EN | WUCSR_MPEN) != 0
            || model.reg(PM_CTRL) & PM_CTL_WOL_EN != 0
        {
            return TestResult::Fail("the resume left a wakeup on");
        }
        TestResult::Pass
    }

    /// Without a link, only a cable that is put in can wake it.
    fn smoke_lan95xx_waits_for_a_cable() -> TestResult {
        let Some(model) = asleep(ChipId::Lan9730, WAKE_PHY, false) else {
            return TestResult::Fail("the suspend failed");
        };
        if model.reg(PM_CTRL) != PM_CTL_SUS_MODE_1 | PM_CTL_WUPS_ED | PM_CTL_ED_EN {
            return TestResult::Fail("not in SUSPEND1");
        }
        let phy = model.phy.lock();
        if phy.get(&PHY_EDPD_CONFIG) != Some(&PHY_EDPD_CONFIG_DEFAULT)
            || phy.get(&PHY_MODE_CTRL_STS) != Some(&MODE_CTRL_STS_EDPWRDOWN)
        {
            return TestResult::Fail("the PHY does not look for energy");
        }
        TestResult::Pass
    }

    /// CRC-16 with the bits of the result reversed: "123456789" gives 0x4b37,
    /// reversed 0xecd2.
    fn smoke_lan95xx_filter_crc() -> TestResult {
        if frame_crc(b"123456789") == 0xecd2 {
            TestResult::Pass
        } else {
            TestResult::Fail("the checksum of a filter is wrong")
        }
    }

    kernel_test_in!(
        "drivers/usb/lan95xx",
        smoke_lan95xx_sleeps_deeply_without_wol
    );
    kernel_test_in!("drivers/usb/lan95xx", smoke_lan95xx_wol_programs_the_chip);
    kernel_test_in!("drivers/usb/lan95xx", smoke_lan95xx_waits_for_a_cable);
    kernel_test_in!("drivers/usb/lan95xx", smoke_lan95xx_filter_crc);
}
