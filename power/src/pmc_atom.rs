// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file, v7.4:
// - drivers/platform/x86/pmc_atom.c (GPL-2.0-only), Copyright (c)
//   2014-2015,2017,2022 Intel Corporation.
//   Original author: Aubrey Li
// - include/linux/platform_data/x86/pmc_atom.h (GPL-2.0-only), Copyright (c)
//   2014-2015,2022 Intel Corporation.
// - include/linux/platform_data/x86/simatic-ipc.h (GPL-2.0), Copyright (c)
//   Siemens AG, 2018-2023: the station number.
// Linux kernel credits: see LICENSES.md.

//! The power management controller (PMC) of a Bay Trail or Cherry Trail.
//!
//! It is a part of the PCI function of the LPC bridge. It knows which devices
//! and power islands of the chip sleep, and how long the whole chip did. The
//! rest of the kernel gets from it:
//!
//! - [`read`]: its registers, for the DMA controllers of the LPSS
//!   ([`crate::lpss_iosf`]);
//! - [`power_off`]: S5 without the firmware's help, after ACPI could not do it;
//! - the clocks that it gives to the board ([`clocks`]);
//! - `/sys/kernel/debug/pmc_atom/`: `dev_state`, `pss_state`, `sleep_state`;
//! - a line in the log for each device that still runs when the system goes to
//!   sleep, as it keeps the chip from its deepest state.

use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_filesystem::debugfs::{DebugDir, DebugFile};
use narf_firmware_smbios::{boot_table, DmiField, DmiIdent, RawTable};
use narf_lib::sync::OnceLock;

mod clocks;

const INTEL: u16 = 0x8086;
/// `PCI_DEVICE_ID_VLV_PMC`, `PCI_DEVICE_ID_CHT_PMC`.
const BAY_TRAIL: u16 = 0x0f1c;
const CHERRY_TRAIL: u16 = 0x229c;

// The configuration space of the function.
/// `ACPI_BASE_ADDR_OFFSET`: the I/O ports of the ACPI registers.
const ACPI_BASE_ADDR: u16 = 0x40;
/// `PMC_BASE_ADDR_OFFSET`, `PMC_MMIO_REG_LEN`.
const PMC_BASE_ADDR: u16 = 0x44;
const PMC_LEN: u64 = 0x100;
/// `ACPI_BASE_ADDR_MASK`, `PMC_BASE_ADDR_MASK`.
const BASE_ADDR_MASK: u32 = 0xffff_fe00;

// The registers.
/// `PMC_FUNC_DIS`, `PMC_FUNC_DIS_2`: the devices that the firmware turned off.
pub(crate) const FUNC_DIS: u64 = 0x34;
const FUNC_DIS_2: u64 = 0x38;
/// `PMC_S0IX_WAKE_EN`, and `PMC_WAKE_EN_SETTING`: neither the LPC clock nor a
/// GPIO ends S0ix.
const S0IX_WAKE_EN: u64 = 0x3c;
const WAKE_EN_SETTING: u32 = !(1 << 4 | 1 << 5 | 1 << 18 | 1 << 19 | 1 << 20);
/// `PMC_S0IR_TMR` to `PMC_S0_TMR`, in units of 32 us (`PMC_TMR_SHIFT`).
const TIMERS: [(&str, u64); 5] = [
    ("S0IR", 0x80),
    ("S0I1", 0x84),
    ("S0I2", 0x88),
    ("S0I3", 0x8c),
    ("S0  ", 0x90),
];
const TIMER_SHIFT: u32 = 5;
/// `PMC_PSS`: the power islands that are off.
const PSS: u64 = 0x98;
/// `PMC_D3_STS_0`, `PMC_D3_STS_1`: the devices that sleep.
pub(crate) const D3_STS_0: u64 = 0xa0;
const D3_STS_1: u64 = 0xa4;

/// `PM1_CNT`, `SLEEP_TYPE_MASK`, `SLEEP_TYPE_S5`, `SLEEP_ENABLE`.
const PM1_CNT: u16 = 0x4;
const SLEEP_TYPE_MASK: u32 = 0b111 << 10;
const SLEEP_TYPE_S5: u32 = 0x1c00;
const SLEEP_ENABLE: u32 = 1 << 13;

/// `d3_sts_0_map`: the device of each bit of `PMC_D3_STS_0` and `PMC_FUNC_DIS`.
static DEVICES: [&str; 32] = [
    "LPSS1_F0_DMA",
    "LPSS1_F1_PWM1",
    "LPSS1_F2_PWM2",
    "LPSS1_F3_HSUART1",
    "LPSS1_F4_HSUART2",
    "LPSS1_F5_SPI",
    "LPSS1_F6_Reserved",
    "LPSS1_F7_Reserved",
    "SCC_EMMC",
    "SCC_SDIO",
    "SCC_SDCARD",
    "SCC_MIPI",
    "HDA",
    "LPE",
    "OTG",
    "USH",
    "GBE",
    "SATA",
    "USB_EHCI",
    "SEC",
    "PCIE_PORT0",
    "PCIE_PORT1",
    "PCIE_PORT2",
    "PCIE_PORT3",
    "LPSS2_F0_DMA",
    "LPSS2_F1_I2C1",
    "LPSS2_F2_I2C2",
    "LPSS2_F3_I2C3",
    // As Linux has it.
    "LPSS2_F3_I2C4",
    "LPSS2_F5_I2C5",
    "LPSS2_F6_I2C6",
    "LPSS2_F7_I2C7",
];

/// `struct pmc_reg_map` and `struct pmc_data`: what differs between the chips.
#[derive(Debug)]
struct Chip {
    /// `d3_sts_1` and `func_dis_2`: a device with its bit in either register.
    more_devices: &'static [(&'static str, u8, u8)],
    /// `pss`: a power island with its bit.
    islands: &'static [(&'static str, u8)],
    /// `false_pos_sts_0`, `false_pos_sts_1`: "Some blocks are not used on
    /// lower-featured versions of the SoC and always report D0".
    false_positives: [u32; 2],
    /// `clks`: the clocks that a platform clock can come from, with their rate.
    clocks: &'static [(&'static str, u64)],
}

static BAY_TRAIL_CHIP: Chip = Chip {
    more_devices: &[
        ("SMB", 0, 0),
        ("OTG_SS_PHY", 1, 1),
        ("USH_SS_PHY", 2, 2),
        ("DFX", 3, 3),
    ],
    islands: &[
        ("GBE", 0),
        ("SATA", 1),
        ("HDA", 2),
        ("SEC", 3),
        ("PCIE", 4),
        ("LPSS", 5),
        ("LPE", 6),
        ("DFX", 7),
        ("USH_CTRL", 8),
        ("USH_SUS", 9),
        ("USH_VCCS", 10),
        ("USH_VCCA", 11),
        ("OTG_CTRL", 12),
        ("OTG_VCCS", 13),
        ("OTG_VCCA_CLK", 14),
        ("OTG_VCCA", 15),
        ("USB", 16),
        ("USB_SUS", 17),
    ],
    false_positives: [
        1 << 16 | 1 << 17 | 0b1111 << 20 | 1 << 29,
        1 << 0 | 1 << 2 | 1 << 3,
    ],
    clocks: &[("xtal", 25_000_000), ("pll", 19_200_000)],
};

static CHERRY_TRAIL_CHIP: Chip = Chip {
    more_devices: &[("SMB", 0, 0), ("GMM", 1, 3), ("ISH", 2, 4)],
    islands: &[
        ("SATA", 1),
        ("HDA", 2),
        ("SEC", 3),
        ("PCIE", 4),
        ("LPSS", 5),
        ("LPE", 6),
        ("UFS", 7),
        ("UXD", 11),
        ("UXD_FD", 12),
        ("UX_ENG", 15),
        ("USB_SUS", 16),
        ("GMM", 17),
        ("ISH", 18),
        ("DFX_MASTER", 26),
        ("DFX_CLUSTER1", 27),
        ("DFX_CLUSTER2", 28),
        ("DFX_CLUSTER3", 29),
        ("DFX_CLUSTER4", 30),
        ("DFX_CLUSTER5", 31),
    ],
    false_positives: [1 << 16 | 1 << 17 | 1 << 31, 1 << 0 | 1 << 2],
    clocks: &[("xtal", 19_200_000)],
};

/// The registers of the PMC, in memory of the machine or of a test.
trait Registers: Send + Sync {
    fn read(&self, offset: u64) -> u32;
    fn write(&self, offset: u64, value: u32);
}

/// Where the registers are mapped, for good.
struct Mapped(u64);

impl Registers for Mapped {
    fn read(&self, offset: u64) -> u32 {
        // SAFETY: an aligned register inside the live mapping of the PMC.
        unsafe { narf_arch::mmio::read32(self.0 + offset) }
    }
    fn write(&self, offset: u64, value: u32) {
        // SAFETY: as in `read`.
        unsafe { narf_arch::mmio::write32(self.0 + offset, value) }
    }
}

/// `struct pmc_dev`.
#[derive(Clone)]
struct Pmc {
    registers: Arc<dyn Registers>,
    chip: &'static Chip,
}

/// A device in the state registers.
struct DeviceState {
    /// Its number in `dev_state`.
    index: usize,
    name: &'static str,
    asleep: bool,
    disabled: bool,
    /// It may report that it runs though nothing uses it.
    unreliable: bool,
}

impl Pmc {
    /// `pmc_hw_reg_setup`, for a new device.
    fn new(registers: Arc<dyn Registers>, chip: &'static Chip) -> Self {
        registers.write(S0IX_WAKE_EN, WAKE_EN_SETTING);
        Self { registers, chip }
    }

    /// The state of each device, in the order of `dev_state`.
    fn devices(&self) -> impl Iterator<Item = DeviceState> {
        let read = |offset| self.registers.read(offset);
        let disabled = [read(FUNC_DIS), read(FUNC_DIS_2)];
        let asleep = [read(D3_STS_0), read(D3_STS_1)];
        let unreliable = self.chip.false_positives;
        let low = DEVICES
            .iter()
            .enumerate()
            .map(|(bit, &name)| (0, bit, name, bit as u8, bit as u8));
        let high = self
            .chip
            .more_devices
            .iter()
            .enumerate()
            .map(|(index, &(name, asleep, disabled))| (1, index, name, asleep, disabled));
        low.chain(high).map(
            move |(word, index, name, sleep_bit, disable_bit)| DeviceState {
                index: 32 * word + index,
                name,
                asleep: asleep[word] >> sleep_bit & 1 != 0,
                disabled: disabled[word] >> disable_bit & 1 != 0,
                unreliable: unreliable[word] >> sleep_bit & 1 != 0,
            },
        )
    }

    /// `pmc_dev_state_show`.
    fn show_devices(&self, out: &mut String) {
        for device in self.devices() {
            let _ = writeln!(
                out,
                "Dev: {:<2} - {:<32}\tState: {} [{}]",
                device.index,
                device.name,
                if device.disabled {
                    "Disabled"
                } else {
                    "Enabled "
                },
                if device.asleep { "D3" } else { "D0" },
            );
        }
    }

    /// `pmc_pss_state_show`.
    fn show_islands(&self, out: &mut String) {
        let off = self.registers.read(PSS);
        for (index, (name, bit)) in self.chip.islands.iter().enumerate() {
            let state = if off >> bit & 1 != 0 { "Off" } else { "On" };
            let _ = writeln!(out, "Island: {index:<2} - {name:<32}\tState: {state}");
        }
    }

    /// `pmc_sleep_tmr_show`.
    fn show_residency(&self, out: &mut String) {
        for (state, offset) in TIMERS {
            let us = u64::from(self.registers.read(offset)) << TIMER_SHIFT;
            let _ = writeln!(out, "{state} Residency:\t{us}us");
        }
    }

    /// `pmc_dbgfs_register`.
    fn create_files(&self, parent: &DebugDir) {
        type Show = fn(&Pmc, &mut String);
        let Ok(dir) = parent.create_dir("pmc_atom") else {
            return;
        };
        let files: [(&str, Show); 3] = [
            ("dev_state", Self::show_devices),
            ("pss_state", Self::show_islands),
            ("sleep_state", Self::show_residency),
        ];
        for (name, show) in files {
            let pmc = self.clone();
            let file = DebugFile::show(0o444, move |out| {
                show(&pmc, out);
                Ok(())
            });
            let _ = dir.create_file(name, file);
        }
    }

    /// `pmc_s2idle_check`: tell `error` what keeps the chip from S0i3, and
    /// `debug` what only may.
    fn check(&self, mut error: impl FnMut(&str), mut debug: impl FnMut(&str)) {
        for device in self.devices().filter(|d| !d.asleep && !d.disabled) {
            let line = alloc::format!("{} is in D0 prior to s2idle\n", device.name);
            if device.unreliable {
                debug(&line);
            } else {
                error(&line);
            }
        }
        for (clock, control) in clocks::forced_on(&*self.registers) {
            error(&alloc::format!(
                "clock {clock} is ON prior to freeze (ctl {control:#010x})\n"
            ));
        }
    }
}

/// `struct acpi_s2idle_dev_ops pmc_s2idle_ops`.
struct SleepCheck;

impl crate::lps0::Handler for SleepCheck {
    fn name(&self) -> &'static str {
        "pmc_atom"
    }
    fn check(&self) {
        if let Some(pmc) = device() {
            pmc.check(
                |line| {
                    let _ = write!(narf_console::Writer, "pmc_atom: {line}");
                },
                crate::pm_debug::debug_log,
            );
        }
    }
}

/// `acpi_base_addr`, once [`power_off`] may use it. Zero if it may not.
static ACPI_BASE: AtomicU32 = AtomicU32::new(0);

/// `pmc_power_off`: enter S5 by the register of the ACPI base at `acpi_base`.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn enter_s5(acpi_base: u32, read: impl FnOnce(u16) -> u32, write: impl FnOnce(u16, u32)) {
    // Linux adds in 32 bits and keeps the 16 of a port.
    let port = (acpi_base as u16).wrapping_add(PM1_CNT);
    let value = read(port) & !SLEEP_TYPE_MASK | SLEEP_TYPE_S5 | SLEEP_ENABLE;
    write(port, value);
}

/// The power-off handler (`pm_power_off`), for a machine that ACPI did not power
/// off. It returns if there is no PMC, or if the machine goes on.
#[cfg(target_arch = "x86_64")]
pub(crate) fn power_off() {
    let base = ACPI_BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    let _ = writeln!(
        narf_console::Writer,
        "pmc_atom: Preparing to enter system sleep state S5"
    );
    enter_s5(
        base,
        // SAFETY: the PM1 control register, which the PMC decodes at its base.
        |port| unsafe { narf_arch::x86_64::io_port::inl(port) },
        // SAFETY: as above. The caller wants the machine off.
        |port, value| unsafe { narf_arch::x86_64::io_port::outl(port, value) },
    );
}

/// `simatic_ipc_find_dmi_entry_helper`: the number of a Siemens machine, from
/// its own entry in the SMBIOS table.
fn siemens_station(table: &RawTable) -> Option<u32> {
    /// `SIMATIC_IPC_DMI_ENTRY_OEM`.
    const OEM: u8 = 129;
    table.structures_of_type(OEM).into_iter().find_map(|entry| {
        let mut rest = entry.formatted().get(4..)?;
        // Type (binary), length, group, entry and type of the number.
        while let [_, length, ..] = *rest {
            if let [0xff, 9, 0x05, 0x02, 0x02, a, b, c, d, ..] = *rest {
                return Some(u32::from_le_bytes([a, b, c, d]));
            }
            rest = rest.get(usize::from(length.max(1))..)?;
        }
        None
    })
}

/// `critclk_systems`: this machine needs the platform clocks that its firmware
/// turned on.
fn clocks_are_critical(table: &RawTable) -> bool {
    const MACHINES: [(&str, &[(DmiField, &str)]); 3] = [
        // A USB hub outside of the chip.
        (
            "MPL CEC1x",
            &[
                (DmiField::SysVendor, "MPL AG"),
                (DmiField::ProductName, "CEC10 Family"),
            ],
        ),
        // Several Ethernet controllers.
        ("Lex BayTrail", &[(DmiField::SysVendor, "Lex BayTrail")]),
        (
            "Beckhoff Baytrail",
            &[
                (DmiField::SysVendor, "Beckhoff Automation"),
                (DmiField::ProductFamily, "CBxx63"),
            ],
        ),
    ];
    /// `SIMATIC_IPC_IPC227E`, `SIMATIC_IPC_IPC277E`.
    const SIEMENS: [u32; 2] = [0x901, 0x902];

    let ident = DmiIdent::decode(table);
    let contains = |field: DmiField, text: &str| {
        ident.get(field).is_some_and(|value| {
            value
                .windows(text.len())
                .any(|part| part == text.as_bytes())
        })
    };
    let name = MACHINES
        .iter()
        .find(|(_, rows)| rows.iter().all(|&(field, text)| contains(field, text)))
        .map(|(name, _)| *name)
        .or_else(|| {
            let station = siemens_station(table).filter(|id| SIEMENS.contains(id));
            (contains(DmiField::SysVendor, "SIEMENS AG") && station.is_some())
                .then_some("SIEMENS AG")
        });
    if let Some(name) = name {
        let _ = writeln!(
            narf_console::Writer,
            "pmc_atom: {name}: PMC critical clocks quirk enabled"
        );
    }
    name.is_some()
}

/// `pmc_atom_init` and `pmc_setup_dev`.
fn probe() -> Option<Pmc> {
    let device = narf_bus::devices().into_iter().find(|device| {
        device.id.vendor == INTEL && [BAY_TRAIL, CHERRY_TRAIL].contains(&device.id.device)
    })?;
    let chip = if device.id.device == BAY_TRAIL {
        &BAY_TRAIL_CHIP
    } else {
        &CHERRY_TRAIL_CHIP
    };
    let authority = narf_bus::bootstrap_registry_authority();
    let (_handle, cap) = narf_bus::claim_device_cap(&authority, device.addr).ok()?;
    let base = |offset| {
        let value = narf_bus::pci::read_config32(&cap, &device, offset).ok()? & BASE_ADDR_MASK;
        (!matches!(value, 0 | BASE_ADDR_MASK)).then_some(value)
    };
    if let Some(ports) = base(ACPI_BASE_ADDR) {
        ACPI_BASE.store(ports, Ordering::Release);
    }
    // SAFETY: the register window of the PMC, which nobody else maps.
    let mapping = unsafe {
        narf_memory::ioremap::ioremap(
            u64::from(base(PMC_BASE_ADDR)?),
            PMC_LEN,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .ok()?;
    let pmc = Pmc::new(Arc::new(Mapped(mapping.va())), chip);
    pmc.create_files(&DebugDir::root());
    clocks::register(
        pmc.registers.clone(),
        chip.clocks,
        boot_table().is_some_and(clocks_are_critical),
    );
    crate::lps0::register(&SleepCheck);
    Some(pmc)
}

fn device() -> Option<&'static Pmc> {
    static DEVICE: OnceLock<Option<Pmc>> = OnceLock::new();
    DEVICE.get_or_init(probe).as_ref()
}

/// Find the PMC and set it up, once. For the boot: this maps memory, which the
/// phases of a sleep without interrupts must not do.
pub fn init() {
    let _ = device();
}

/// `pmc_atom_read`. `None` if there is no PMC.
pub(crate) fn read(offset: u64) -> Option<u32> {
    device().map(|pmc| pmc.registers.read(offset))
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "pmc_atom/tests.rs"]
mod tests;
