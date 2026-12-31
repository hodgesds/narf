// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/usb/host/xhci-pci.c (GPL-2.0): xhci_pci_quirks,
//   xhci_ssic_port_unused_quirk, xhci_pme_quirk, xhci_sparse_control_quirk,
//   xhci_pme_acpi_rtd3_enable.
// - drivers/usb/host/pci-quirks.c (GPL-2.0): usb_enable_intel_xhci_ports,
//   usb_asmedia_modifyflowcontrol.
// - drivers/usb/host/xhci.c (GPL-2.0): xhci_zero_64b_regs,
//   xhci_compliance_mode_recovery_timer_quirk_check.
//   Original authors: Sarah Sharp; Mathias Nyman
// Linux kernel credits: see LICENSES.md.

//! What single controller models need at a reset or a system sleep
//! ([`Quirks`]), and the register writes for it. Ports that hang are in
//! `stuck_ports`.

use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_bus::{BusDevice, BusDeviceCap, DeviceId};
use narf_capabilities::{Cap, Write};
use narf_time::Deadline;

use super::lpm::LpmHost;
use super::op;
use super::sleep::{Reg, Regs, USBCMD, USBSTS};
use super::{INTEL_VENDOR, IR_ERDP_HI, IR_ERDP_LO, IR_ERSTBA_HI, IR_ERSTBA_LO, IR_STRIDE};

/// `XHCI_MAX_HALT_USEC`.
pub(super) const MAX_HALT_MS: u64 = 32;

/// `PMCTRL`: writing 1 to the flag clears the internal PME.
const PMCTRL: Reg = Reg::Window(0x80a4);
const PMCTRL_INTERNAL_PME: u32 = 1 << 28;
/// `SSIC_PORT_CFG2` of each `SSIC_PORT_NUM` port.
const SSIC_PORT_CFG2: [Reg; 2] = [Reg::Window(0x880c), Reg::Window(0x880c + 0x30)];
const SSIC_PROG_DONE: u32 = 1 << 30;
const SSIC_PORT_UNUSED: u32 = 1 << 31;
/// `SPARSE_CNTL_ENABLE` and `SPARSE_DISABLE_BIT`.
const SPARSE_CNTL_ENABLE: Reg = Reg::Window(0xc12c);
const SPARSE_DISABLE: u32 = 1 << 17;

/// `USB_INTEL_XUSB2PR` and the registers after it: which ports the xHCI
/// controller has, and which it can have.
const INTEL_XUSB2PR: u16 = 0xd0;
const INTEL_USB2PRM: u16 = 0xd4;
const INTEL_USB3_PSSEN: u16 = 0xd8;
const INTEL_USB3PRM: u16 = 0xdc;
/// `PCI_CLASS_SERIAL_USB_EHCI`.
const CLASS_EHCI: u32 = 0x0c_03_20;

const ASMT_CONTROL: u16 = 0xe0;
const ASMT_CONTROL_WRITE: u8 = 1 << 1;
const ASMT_DATA_WRITE0: u16 = 0xf8;
const ASMT_DATA_WRITE1: u16 = 0xfc;
const ASMT_WRITEREG_CMD: u32 = 0x10423;
const ASMT_FLOWCTL_ADDR: u32 = 0xfa30;
const ASMT_FLOWCTL_DATA: u32 = 0xba;
/// `usb_asmedia_wait_write`: 1000 tries, 50 us apart.
const ASMT_WAIT_MS: u64 = 50;

/// `intel_dsm_guid` (AC340CB7-E901-45BF-B7E6-2B34EC931E23) in `_DSM` buffer
/// byte order.
const INTEL_DSM_GUID: [u8; 16] = [
    0xb7, 0x0c, 0x34, 0xac, 0x01, 0xe9, 0xbf, 0x45, 0xb7, 0xe6, 0x2b, 0x34, 0xec, 0x93, 0x1e, 0x23,
];

/// What a controller model needs (`xhci_pci_quirks`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Quirks {
    /// `XHCI_SUSPEND_DELAY`.
    pub(super) suspend_delay: bool,
    /// `XHCI_SLOW_SUSPEND`: the controller takes long to halt.
    pub(super) slow_halt: bool,
    /// `XHCI_SNPS_BROKEN_SUSPEND`: the save may never report its end.
    pub(super) save_may_hang: bool,
    /// `XHCI_RESET_ON_RESUME`.
    pub(super) reset_on_resume: bool,
    /// `XHCI_BROKEN_D3COLD_S2I`: suspend-to-idle may only use D3hot.
    no_idle_d3cold: bool,
    /// `XHCI_PME_STUCK_QUIRK`: an old PME keeps a new one from the system.
    stuck_pme: bool,
    /// `XHCI_SSIC_PORT_UNUSED`: no D3 while the SSIC ports count as used.
    ssic_ports: bool,
    /// `XHCI_DISABLE_SPARSE`.
    sparse_control: bool,
    /// `XHCI_MISSING_CAS`: a device that went in during the sleep can leave
    /// its port stuck without a sign of it.
    pub(super) missing_cas: bool,
    /// `XHCI_RESET_TO_DEFAULT`: the firmware is slow to boot with a port in
    /// U3.
    pub(super) no_u3_at_boot: bool,
    /// `XHCI_SPURIOUS_REBOOT`: some boards turn on again after a power-off,
    /// unless the EHCI controller has the ports.
    pub(super) spurious_reboot: bool,
    /// `XHCI_SPURIOUS_WAKEUP`: the controller wakes a machine that is off.
    pub(super) spurious_wakeup: bool,
    /// `XHCI_ASMEDIA_MODIFY_FLOWCONTROL`: each reset undoes the setting.
    pub(super) asmedia_flow_control: bool,
    /// `XHCI_ZERO_64B_REGS`: a reset keeps the upper half of old addresses.
    pub(super) zero_64bit_registers: bool,
    /// `XHCI_COMP_MODE_QUIRK`: see `stuck_ports`.
    pub(super) compliance_timer: bool,
    /// `usb_enable_intel_xhci_ports`: an EHCI controller shares the ports.
    pub(super) shared_ports: bool,
    /// `XHCI_LPM_SUPPORT`: USB 3 links may go into U1 and U2.
    pub(super) usb3_lpm: Option<LpmHost>,
}

impl Quirks {
    /// The quirks that follow from the PCI IDs.
    pub(super) fn of(vendor: u16, device: u16, revision: u8) -> Self {
        let id = (vendor, device);
        Self {
            suspend_delay: matches!(id, (0x1022, 0x145c | 0x15e0 | 0x15e1 | 0x43bb)),
            slow_halt: id == (0x1b73, 0x1000) && revision == 4, // Fresco Logic
            save_may_hang: matches!(id, (0x1022, 0x15e0 | 0x15e1)),
            reset_on_resume: matches!(
                id,
                (0x1022, 0x15e5) // AMD Raven 2
                    | (0x1b6f, 0x7023 | 0x7052) // Etron EJ168, EJ188
                    | (0x1912, 0x0015) // Renesas
                    | (0x1106, _) // VIA
                    | (0x1db7, 0xdc27) // Phytium
                    | (0x1b21, 0x3042) // ASMedia
                    | (0x1d17, 0x9202) // Zhaoxin
            ),
            no_idle_d3cold: id == (0x1022, 0x1639), // AMD Renoir
            stuck_pme: matches!(
                id,
                (INTEL_VENDOR, 0x9d2f | 0xa12f) // Sunrise Point-LP and -H
                    | (INTEL_VENDOR, 0x22b5) // Cherry View
                    | (INTEL_VENDOR, 0x0aa8 | 0x1aa8) // Broxton-M and -B
                    | (INTEL_VENDOR, 0x5aa8 | 0x19d0) // Apollo Lake, Denverton
                    | (INTEL_VENDOR, 0xa3af) // Comet Lake
            ),
            ssic_ports: id == (INTEL_VENDOR, 0x22b5),
            sparse_control: id == (0x1022, 0x15e5),
            missing_cas: matches!(
                id,
                (INTEL_VENDOR, 0x22b5 | 0x9d2f | 0xa12f | 0x5aa8 | 0x19d0)
            ),
            // Tiger Lake, Alder Lake and Alder Lake-N PCH.
            no_u3_at_boot: matches!(id, (INTEL_VENDOR, 0xa0ed | 0x51ed | 0x54ed)),
            // Panther Point, Lynx Point-LP and Wildcat Point-LP.
            spurious_reboot: matches!(id, (INTEL_VENDOR, 0x1e31 | 0x9c31 | 0x9cb1)),
            spurious_wakeup: matches!(id, (INTEL_VENDOR, 0x9c31 | 0x9cb1)),
            asmedia_flow_control: id == (0x1b21, 0x1142),
            zero_64bit_registers: matches!(id, (0x1912, 0x0014 | 0x0015)),
            compliance_timer: false,
            shared_ports: false,
            usb3_lpm: LpmHost::of(vendor, device),
        }
    }

    /// The quirks of `function` in this machine; `translated` when its DMA
    /// goes through an IOMMU.
    pub(super) fn probe(function: &Function, translated: bool) -> Self {
        let id = &function.device.id;
        // The revision ID is the low byte of its register.
        let revision = function.read32(0x08) as u8;
        let mut quirks = Self::of(id.vendor, id.device, revision);
        // Address 0 is no fault without an IOMMU, but memory.
        quirks.zero_64bit_registers &= translated;
        let mut system = [narf_firmware_smbios::SmbiosSystem::ZERO];
        quirks.compliance_timer = narf_firmware_smbios::copy_system(&mut system) > 0
            && has_faulty_redriver(&system[0].manufacturer, &system[0].product_name);
        let devices = narf_bus::registry::devices();
        quirks.shared_ports = shares_ports(id, devices.iter().map(|device| device.id));
        quirks
    }

    /// Whether the controller may lose its power in this sleep; `idle` for
    /// suspend-to-idle. A port that hangs without an event has to be read,
    /// also in D3.
    pub(super) fn d3cold_allowed(&self, idle: bool) -> bool {
        !(self.compliance_timer || idle && self.no_idle_d3cold)
    }

    /// The register writes of `xhci_pci_suspend`, before `xhci_suspend`.
    pub(super) fn before_d3<R: Regs>(&self, regs: &R) {
        if self.stuck_pme {
            clear_internal_pme(regs);
        }
        if self.ssic_ports {
            set_ssic_ports_unused(regs, true);
        }
        if self.sparse_control {
            regs.write(
                SPARSE_CNTL_ENABLE,
                regs.read(SPARSE_CNTL_ENABLE) & !SPARSE_DISABLE,
            );
        }
    }

    /// `xhci_pci_suspend`, when `xhci_suspend` failed.
    pub(super) fn d3_refused<R: Regs>(&self, regs: &R) {
        if self.ssic_ports {
            set_ssic_ports_unused(regs, false);
        }
    }

    /// The register writes of `xhci_pci_resume`, before `xhci_resume`.
    pub(super) fn after_d3<R: Regs>(&self, regs: &R) {
        if self.ssic_ports {
            set_ssic_ports_unused(regs, false);
        }
        if self.stuck_pme {
            clear_internal_pme(regs);
        }
    }
}

/// `xhci_compliance_mode_recovery_timer_quirk_check`: the machines whose
/// USB 3 ports sit behind an SN65LVPE502CP redriver. The strings are the
/// SMBIOS system vendor and product.
fn has_faulty_redriver(vendor: &[u8], product: &[u8]) -> bool {
    let has = |text: &[u8], part: &str| text.windows(part.len()).any(|w| w == part.as_bytes());
    has(vendor, "Hewlett-Packard")
        && ["Z420", "Z620", "Z820", "Z1 Workstation"]
            .iter()
            .any(|model| has(product, model))
}

/// Whether `usb_enable_intel_xhci_ports` switches the ports of controller
/// `id`: `all` functions include an Intel EHCI controller. One Sony model
/// cannot switch.
fn shares_ports(id: &DeviceId, mut all: impl Iterator<Item = DeviceId>) -> bool {
    id.vendor == INTEL_VENDOR
        && (id.subsystem_vendor, id.subsystem_id) != (0x104d, 0x90a8)
        && all.any(|other| other.vendor == INTEL_VENDOR && other.class == CLASS_EHCI)
}

/// `xhci_pme_quirk`.
fn clear_internal_pme<R: Regs>(regs: &R) {
    regs.write(PMCTRL, regs.read(PMCTRL) | PMCTRL_INTERNAL_PME);
    let _ = regs.read(PMCTRL);
}

/// `xhci_ssic_port_unused_quirk`. The profile counts as unfinished while the
/// port's use changes.
fn set_ssic_ports_unused<R: Regs>(regs: &R, unused: bool) {
    for port in SSIC_PORT_CFG2 {
        regs.write(port, regs.read(port) & !SSIC_PROG_DONE);
        let used = regs.read(port) & !SSIC_PORT_UNUSED;
        regs.write(port, used | if unused { SSIC_PORT_UNUSED } else { 0 });
        regs.write(port, regs.read(port) | SSIC_PROG_DONE);
        let _ = regs.read(port);
    }
}

/// `xhci_zero_64b_regs` on a halted controller behind an IOMMU, before its
/// reset. The controller faults on address 0, and the reset clears that.
pub(super) fn zero_64bit_registers<R: Regs>(regs: &R, interrupters: u16) {
    regs.write(USBCMD, regs.read(USBCMD) & !op::USBCMD_HSEE);
    regs.write(USBSTS, regs.read(USBSTS) | op::USBSTS_HSE);
    let zero = |low: Reg, high: Reg| {
        if regs.read(high) != 0 {
            regs.write(low, 0);
            regs.write(high, 0);
        }
    };
    for base in [op::OP_DCBAAP, op::OP_CRCR] {
        zero(Reg::Op(base), Reg::Op(base + 4));
    }
    for set in (0..u64::from(interrupters)).map(|n| n * IR_STRIDE) {
        zero(Reg::Ir0(set + IR_ERSTBA_LO), Reg::Ir0(set + IR_ERSTBA_HI));
        zero(Reg::Ir0(set + IR_ERDP_LO), Reg::Ir0(set + IR_ERDP_HI));
    }
    let _ = regs.wait(USBSTS, op::USBSTS_HSE, op::USBSTS_HSE, MAX_HALT_MS);
}

/// The configuration space of a controller. A read of a function that is
/// gone returns all ones.
pub(super) trait Config {
    fn read8(&self, offset: u16) -> u8;
    fn write8(&self, offset: u16, value: u8);
    fn read32(&self, offset: u16) -> u32;
    fn write32(&self, offset: u16, value: u32);
    /// Wait up to `ms` until `done`; whether it was.
    fn wait(&self, ms: u64, done: impl FnMut() -> bool) -> bool;
}

/// `usb_enable_intel_xhci_ports`: the xHCI controller gets every port that
/// it can have. SuperSpeed goes first, so that a USB 3 device does not
/// connect at high speed.
pub(super) fn take_shared_ports<C: Config>(config: &C) {
    config.write32(INTEL_USB3_PSSEN, config.read32(INTEL_USB3PRM));
    config.write32(INTEL_XUSB2PR, config.read32(INTEL_USB2PRM));
}

/// `usb_disable_xhci_ports`: the EHCI controller gets them all.
pub(super) fn give_ports_back<C: Config>(config: &C) {
    config.write32(INTEL_USB3_PSSEN, 0);
    config.write32(INTEL_XUSB2PR, 0);
}

/// `usb_asmedia_wait_write`.
fn asmedia_ready<C: Config>(config: &C) -> bool {
    let mut control = 0;
    let ready = config.wait(ASMT_WAIT_MS, || {
        control = config.read8(ASMT_CONTROL);
        control == u8::MAX || control & ASMT_CONTROL_WRITE == 0
    });
    ready && control != u8::MAX
}

/// `usb_asmedia_modifyflowcontrol`.
pub(super) fn set_asmedia_flow_control<C: Config>(config: &C) {
    for (word0, word1) in [
        (ASMT_WRITEREG_CMD, ASMT_FLOWCTL_ADDR),
        (ASMT_FLOWCTL_DATA, 0),
    ] {
        if !asmedia_ready(config) {
            return;
        }
        config.write32(ASMT_DATA_WRITE0, word0);
        config.write32(ASMT_DATA_WRITE1, word1);
        config.write8(ASMT_CONTROL, ASMT_CONTROL_WRITE);
    }
}

/// The PCI function of a controller. The one of a platform controller has no
/// configuration space, and no quirk that needs it.
pub(super) struct Function {
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    /// The firmware knows that the function goes to D3.
    rtd3_enabled: AtomicBool,
}

impl Function {
    pub(super) fn new(cap: Cap<BusDeviceCap, Write>, device: BusDevice) -> Self {
        Self {
            cap,
            device,
            rtd3_enabled: AtomicBool::new(false),
        }
    }

    /// `pci_disable_device`, and D3hot if `sleeps`. Nobody uses the function
    /// any more.
    pub(super) fn turn_off(&self, sleeps: bool) {
        use narf_bus::pci::{self, PciPowerState};
        let _ = pci::clear_command(&self.cap, &self.device, pci::cmd::BUS_MASTER);
        if sleeps && pci::set_power_state(&self.cap, &self.device, PciPowerState::D3Hot).is_ok() {
            self.wait(pci::PM_D3HOT_DELAY_MS, || false);
        }
    }

    /// The ACPI object of the function.
    pub(super) fn acpi_companion(&self) -> Option<String> {
        narf_power::pci_sysfs_acpi::companion(&self.device)
    }

    /// `xhci_pme_acpi_rtd3_enable`. Linux calls it at the probe. Here the
    /// ACPI tables may not be open to drivers yet then, so it comes before
    /// the first D3.
    pub(super) fn enable_rtd3(&self, quirks: &Quirks) {
        if !quirks.stuck_pme || self.rtd3_enabled.load(Ordering::Acquire) {
            return;
        }
        let Some(path) = self.acpi_companion() else {
            return;
        };
        // Firmware without the method needs nothing.
        let _ = narf_aml::eval::evaluate_dsm(
            &path,
            INTEL_DSM_GUID,
            3,
            1,
            narf_aml::Value::Package(narf_aml::shared_vec()),
        );
        self.rtd3_enabled.store(true, Ordering::Release);
    }
}

impl Config for Function {
    fn read8(&self, offset: u16) -> u8 {
        narf_bus::pci::read_config8(&self.cap, &self.device, offset).unwrap_or(u8::MAX)
    }
    fn write8(&self, offset: u16, value: u8) {
        let _ = narf_bus::pci::write_config8(&self.cap, &self.device, offset, value);
    }
    fn read32(&self, offset: u16) -> u32 {
        narf_bus::pci::read_config32(&self.cap, &self.device, offset).unwrap_or(u32::MAX)
    }
    fn write32(&self, offset: u16, value: u32) {
        let _ = narf_bus::pci::write_config32(&self.cap, &self.device, offset, value);
    }
    fn wait(&self, ms: u64, done: impl FnMut() -> bool) -> bool {
        narf_scheduler::responsive_spin_until(done, Deadline::after_ms(ms))
    }
}

#[cfg(feature = "kernel-test")]
#[path = "quirks_tests.rs"]
mod tests;
