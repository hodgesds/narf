// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Platform / chipset peripheral drivers.
//!
//! Clean-room implementations of standardised platform devices
//! whose specs are public (Intel ICH SMBus, TPM 2.0). Each driver
//! lives in its own module + registers via Stage::Subsys initcalls.
//!
//! - ACPI: <https://uefi.org/specs/ACPI/>
//! - TPM 2.0: <https://trustedcomputinggroup.org/resource/tpm-library-specification/>

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

#[cfg(target_arch = "x86_64")]
pub mod ac_adapter;
#[cfg(target_arch = "x86_64")]
pub mod acer_wmi;
/// ACPI device objects in sysfs and their physical nodes (`acpi_scan_init`).
pub mod acpi_bus_sysfs;
/// `/sys/firmware/acpi/interrupts/` (Linux `drivers/acpi/sysfs.c`).
pub mod acpi_interrupts;
#[cfg(target_arch = "x86_64")]
pub mod alienware_wmi;
/// AMD AOAC (Always-On / Modern-Standby D-state control), x86-64 only.
#[cfg(target_arch = "x86_64")]
pub mod amd_aoac;
/// AMD ASF (Alert Standard Format) transport scaffold.
pub mod amd_asf;
pub mod amd_pmc;
pub mod amd_pmc_quirks;
/// AMD PMF power-mode slider, x86-64 only (it drives `platform_profile`).
#[cfg(target_arch = "x86_64")]
pub mod amd_pmf;
pub mod amd_smu;
/// ACPI battery (`PNP0C0A`, `MSHW0146`), built on every
/// architecture as Linux's `drivers/acpi/battery.c` is wherever ACPI
/// is: an ACPI aarch64 laptop binds its batteries, a devicetree-only
/// board has none and binds nothing.
pub mod battery;
/// Vendor battery charge-control hooks (`battery_hook_register` users).
#[cfg(target_arch = "x86_64")]
pub mod battery_charge;
/// ACPI battery hooks (`battery_hook_register`).
#[cfg(target_arch = "x86_64")]
pub mod battery_hook;
/// BCM2835/BCM2711 auxiliary clock provider
/// (`brcm,bcm2835-aux`, Pi 4): the mini-UART/SPI1/SPI2
/// gate clocks in `AUX_ENABLES`, parented on the CPRMAN
/// VPU clock; unblocks the AUX SPI probe's clock
/// resolution.
pub mod bcm2835_aux_clk;
/// CPRMAN clock provider (`brcm,bcm2835-cprman` /
/// `brcm,bcm2711-cprman`, Pi 4): the register-level clock
/// provider Pi consumers resolve through the clock framework.
pub mod bcm2835_cprman;
/// BCM2835/BCM2711 DMA engine (`brcm,bcm2835-dma`, Pi 4):
/// channel allocation from the tree's masks, scatter/cyclic
/// control-block chains for paced peripherals (PCM/I2S next).
pub mod bcm2835_dma;
/// BCM2835/BCM2711 PCM/I2S interface (`brcm,bcm2835-i2s`,
/// Pi 4): DAI-equivalent configure/start/stop over the
/// register block; no codec, card, or DMA streaming yet.
pub mod bcm2835_i2s;
/// VideoCore mailbox + firmware property interface
/// (`brcm,bcm2835-mbox`, Pi 4): framebuffer and firmware-clock
/// tags over the property channel. Polling only; the live
/// transport (clock provider + framebuffer allocation)
/// registers when the tree states the firmware link and
/// `dma-ranges` (clocks also need the firmware-clocks node).
pub mod bcm2835_mbox;
/// BCM2835/BCM2711 PWM controller (`brcm,bcm2835-pwm`,
/// Pi 4): two mark-space channels registered into the
/// `narf_pwm` controller registry by DT phandle.
pub mod bcm2835_pwm;
/// BCM4775 GNSS model for panther (Pixel 7 D4, #5729):
/// DT admission, GPIO handshake, opaque-SSP fail-closed
/// gate, NMEA GGA/RMC fix decode.
pub mod bcm4775_gnss;
/// BCM4775 SPI client binding (Pixel 7 panther, #5694):
/// SpiDriver probe over the DT-instantiated client,
/// pending GPIO polarity from board evidence.
pub mod bcm4775_spi;
#[cfg(target_arch = "x86_64")]
mod button_pm;
#[cfg(target_arch = "x86_64")]
pub mod buttons;
#[cfg(target_arch = "x86_64")]
mod creator;
/// EC uses x86 I/O ports (`narf_arch::x86_64::io_port`); not present
/// on aarch64 platforms, where the embedded controller is reached
/// through SoC-specific MMIO instead.
#[cfg(target_arch = "x86_64")]
pub mod ec;
/// EC hotkey → input-ring bridge. Lives next to the EC since
/// it depends on the EC's `_Qxx` registry to land events.
#[cfg(target_arch = "x86_64")]
pub mod ec_hotkeys;
#[cfg(target_arch = "x86_64")]
pub mod edac;
pub mod fan;
pub mod gpio_dt;
/// GS201 ACPM transport seam (#5730): DT census of the IPC
/// block / MFD buses / channel consumers plus the
/// fail-closed, mockable transport trait for the S2MP
/// regulator and DVFS lanes; binds nothing where absent.
pub mod gs201_acpm;
/// GS201 clock providers (CMU_TOP/APM/MISC + stock vendor
/// node, Pixel 7 Wave A #5677): DT-bound, ignore-unused by
/// default; binds nothing where the nodes are absent.
pub mod gs201_clk;
/// GS201 pinctrl DT binding (Pixel 7 #5678): binds the
/// merged controller/bank/state parse as a read-only
/// census; applies no pinmux state, arms no EINT.
pub mod gs201_pinctrl;
/// GS201 regulators + power domains (S2MPG12/13 on the ACPM
/// bus, `samsung,exynos-pd` domains, Pixel 7 #5736 from design
/// #5679): read-only census probe, locked bootloader-owned
/// rails, ACPM seam fail-closed, refcounted domain model;
/// binds nothing where the nodes are absent.
pub mod gs201_power;
/// Alder Lake GNA / Shared SRAM / eSPI — identified, bind refused
/// until a real driver exists (#3828 census slice A).
#[cfg(target_arch = "x86_64")]
pub mod intel_adl_admission;
pub mod intel_hid;
#[cfg(target_arch = "x86_64")]
pub mod intel_pmc_core;
/// Intel PMC USB Type-C mux (`INTC105C`) over the PMC IPC.
pub mod intel_pmc_mux;
/// Intel PMT telemetry discovery-table decode (Linux
/// `drivers/platform/x86/intel/pmt/telemetry.c`).
#[cfg(target_arch = "x86_64")]
pub mod intel_pmt;
/// Intel SCU / PMC IPC mailbox (`INTC1026`).
pub mod intel_scu_ipc;
/// Intel VSEC / PMT — telemetry + crashlog capability discovery.
#[cfg(target_arch = "x86_64")]
pub mod intel_vsec;
pub mod ipmi;
pub mod itco_wdt;
#[cfg(target_arch = "x86_64")]
pub mod lid;
/// MAX77759 gauge/charger/Type-C I2C binding (Pixel 7
/// panther, #5686): read-only probe over the I2C client
/// registry; binds nothing where the client is absent.
pub mod max77759_i2c;
#[cfg(target_arch = "x86_64")]
pub mod mce;
/// Intel MEI / HECI — host interface to the CSME. Uses PCI
/// config-space firmware-status words and an MMIO register block
/// that only appear on Intel PCHs.
#[cfg(target_arch = "x86_64")]
pub mod mei;
/// MEI client bus (`bus.c`): client drivers bind to firmware clients
/// by UUID.
#[cfg(target_arch = "x86_64")]
pub mod mei_bus;
/// MEI GSC proxy client: the CSME end of the Intel GSC proxy, handed
/// to the display driver through `narf_drivers::gsc_proxy`.
#[cfg(target_arch = "x86_64")]
pub mod mei_gsc_proxy;
/// MEI HDCP client: the CSME's HDCP 2.2 firmware, handed to the display
/// driver through `narf_drivers::hdcp_component` (`narf.intel.hdcp=1`).
#[cfg(target_arch = "x86_64")]
pub mod mei_hdcp;
/// Register-level CSME HECI model driving the MEI smokes.
#[cfg(target_arch = "x86_64")]
#[doc(hidden)]
pub mod mei_model;
/// PCC channels and the PCC OpRegion handler.
pub mod pcc;
/// Power-service composition: wires lid/button events, snapshot
/// providers, and the action executor into `narf_power::service`.
#[cfg(target_arch = "x86_64")]
pub mod power_service;
/// Intel DTT — Dynamic Tuning Technology processor thermal device.
#[cfg(target_arch = "x86_64")]
pub mod proc_thermal;
/// QEMU's pvpanic device: the kernel's last word to the hypervisor.
pub mod pvpanic;
/// ST21NFC NFCC I2C binding (Pixel 7 panther, #5694):
/// binds the DT-instantiated client to the NCI session
/// model, unpowered until clock/GPIO wiring lands.
pub mod st21nfc_i2c;
/// Regulator framework (#1053): the top-level `narf-regulator`
/// crate, sibling to `narf-clk`, re-exported here where the
/// framework core first landed.
pub use narf_regulator as regulator;
/// I2C adapter for the regulator framework's PMIC `RegBus` seam.
pub mod regulator_i2c;
pub mod regulator_pmic;
pub mod regulator_sequence;
pub mod regulator_supply;
/// The PC CMOS RTC's alarm, `rtc0`'s hardware (rtc-cmos).
#[cfg(target_arch = "x86_64")]
pub mod rtc_cmos;
/// The ARM PL031 RTC's alarm, `rtc0`'s hardware on aarch64 (rtc-pl031).
pub mod rtc_pl031;
/// ACPI Smart Battery Subsystem (ACPI0002): SBS battery /
/// selector / charger over the SMBus host. x86_64 only — the
/// in-tree SMBus host is the ICH PIO controller and the power
/// service it feeds is x86_64-gated too.
#[cfg(target_arch = "x86_64")]
pub mod sbs;
/// SCMI mailbox transport + clock/voltage providers
/// (`arm,scmi`, #1051): SMT shared-memory channel execution,
/// DT discovery, and providers registered into the clock
/// and regulator frameworks, gated on base-protocol
/// discovery.
pub mod scmi;
pub mod smbus;
pub mod thermal;
pub mod thermal_pm;
pub mod tpm;
/// Attestation composition (#945): AK provisioning + guarded
/// quote production over the registered TPM device.
pub mod tpm_attestation;
pub mod vendor_hwmon;
/// The Virtual Machine Generation ID: whether this machine is a copy.
pub mod vmgenid;
pub mod watchdog_dt;
/// Vendor WMI hotkey dispatch — Dell, HP, and Lenovo laptop Fn-key
/// events delivered through ACPI WMI event GUIDs.
/// Must init after `narf-aml` WMI GUID enumeration (Stage::Subsys,
/// ordered after the ACPI namespace walk). Runs on any arch where
/// WMI-capable firmware is present; currently only x86_64 laptops
/// expose PNP0C14 WMI devices so gate it accordingly.
#[cfg(target_arch = "x86_64")]
pub mod wmi_vendors;

/// Shared WMI MOF/GUID helpers used by vendor platform drivers.
pub mod wmi_core;

/// Vendor-neutral rfkill state surface: radios as state (soft /
/// hard block) published at `/sys/class/rfkill/`, with the
/// airplane-mode key wired to actual radio state. Architecture
/// independent: Wi-Fi and Bluetooth radios register on every platform.
pub mod rfkill;
pub mod rfkill_dev;

/// Vendor-neutral platform-profile surface:
/// `/sys/firmware/acpi/platform_profile{,_choices}` with one
/// active vendor backend (HP / IdeaPad / ASUS).
#[cfg(target_arch = "x86_64")]
pub mod platform_profile;

/// Lenovo Think-LMI BIOS-settings protocol (ThinkPad).
#[cfg(target_arch = "x86_64")]
pub mod think_lmi;

/// `/sys/class/firmware-attributes/` drivers: Think-LMI and Dell WMI
/// sysman BIOS settings and passwords.
#[cfg(target_arch = "x86_64")]
pub mod firmware_attributes;

/// Platform driver registry — vendor probe + per-driver init dispatch.
/// Identifies OEM via SMBIOS Type-1 manufacturer and routes to the
/// appropriate per-vendor driver at Stage::Subsys.
#[cfg(target_arch = "x86_64")]
pub mod registry;

/// Lenovo ThinkPad ACPI platform driver.
/// Hotkeys via HKEY, battery charge-control hook, fan control.
#[cfg(target_arch = "x86_64")]
pub mod thinkpad_acpi;

/// Dell battery charge control over the dell-smbios tokens (dell-laptop).
#[cfg(target_arch = "x86_64")]
pub mod dell_battery;
/// Dell laptop platform driver.
/// SMBIOS SMI commands, WMI hotkeys, keyboard backlight, battery charge limit.
#[cfg(target_arch = "x86_64")]
pub mod dell_laptop;
/// The dell-smbios token layer (0xDA token table, token calls).
#[cfg(target_arch = "x86_64")]
pub mod dell_smbios;

/// HP WMI platform driver.
/// BIOS GUID queries, hotkeys, wireless toggle, Coolsense fan profile.
#[cfg(target_arch = "x86_64")]
pub mod hp_wmi;

/// ASUS WMI platform driver (asus-wmi + asus-nb-wmi).
/// Hotkeys, fan curves, throttle policy, Optimus GPU toggle.
#[cfg(target_arch = "x86_64")]
pub mod asus_wmi;

/// Lenovo IdeaPad / Yoga platform driver.
/// VPC2004 ACPI device, battery charge-types hook, performance mode.
#[cfg(target_arch = "x86_64")]
pub mod ideapad_laptop;

/// Samsung Galaxy Book battery charge limit (samsung-galaxybook).
#[cfg(target_arch = "x86_64")]
pub mod samsung_galaxybook;
/// Samsung laptop platform driver.
/// SABI SMI interface, hotkeys, performance mode, USB charge in sleep.
#[cfg(target_arch = "x86_64")]
pub mod samsung_laptop;
#[cfg(target_arch = "x86_64")]
pub mod surface_acpi;
#[cfg(target_arch = "x86_64")]
pub mod system76_acpi;

#[cfg(target_arch = "x86_64")]
mod mei_hdcp_tests;
#[cfg(target_arch = "x86_64")]
mod mei_tests;
#[cfg(feature = "kernel-test")]
mod shared_registry_tests;
mod tests;
mod tpm_fixture;

/// Stage::Subsys initcalls for this driver crate.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    #[cfg(target_arch = "x86_64")]
    mce::register_initcalls();
    #[cfg(target_arch = "x86_64")]
    edac::register_initcalls();
    #[cfg(target_arch = "x86_64")]
    alienware_wmi::register_initcalls();
    #[cfg(target_arch = "x86_64")]
    surface_acpi::register_initcalls();
    #[cfg(target_arch = "x86_64")]
    system76_acpi::register_initcalls();
    // acpi_scan_init: the ACPI device objects, before any driver binds.
    narf_init::register(Stage::Subsys, "acpi-scan", acpi_bus_sysfs::init);
    narf_init::register(Stage::Subsys, "smbus", || {
        smbus::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "tpm", || {
        tpm::try_init_default();
        InitResult::Ok
    });
    pvpanic::register_initcalls();
    vmgenid::register_initcalls();
    // `pmc_core_probe` (Intel TGL/ADL/RPL): PWRMBASE and `pmc_core/`.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Device, "intel-pmc-core", || {
        if let Err(error) = intel_pmc_core::init() {
            if error != intel_pmc_core::PmcError::UnknownCpu {
                use core::fmt::Write as _;
                let _ = writeln!(narf_console::Writer, "intel_pmc_core: not bound: {error:?}");
            }
        }
        InitResult::Ok
    });
    // `amd_pmc_probe`, once PCI enumeration has listed the root complex: the
    // S0i3 OS hint around suspend-to-idle, through the LPS0 handler list.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Device, "amd-pmc", || {
        if let Err(error) = amd_pmc::init() {
            if !matches!(
                error,
                amd_pmc::PmcError::Absent | amd_pmc::PmcError::UnknownCpu(_)
            ) {
                use core::fmt::Write as _;
                let _ = writeln!(narf_console::Writer, "amd_pmc: not bound: {error:?}");
            }
        }
        InitResult::Ok
    });
    // `amd_pmf_probe` (static slider): after PCI enumeration has listed the
    // root complex, before the Stage::Late platform_profile publication.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Device, "amd-pmf", || match amd_pmf::init() {
        Ok(()) => InitResult::Ok,
        Err(amd_pmf::PmfError::Absent | amd_pmf::PmfError::UnknownCpu(_)) => InitResult::NotPresent,
        Err(error) => {
            use core::fmt::Write as _;
            let _ = writeln!(narf_console::Writer, "amd-pmf: not bound: {error:?}");
            InitResult::NotPresent
        }
    });
    // ThinkPad LEDs (tracker #2448): the dual-build driver crate
    // registers the seven available LEDs with the LED class.
    // Stage::Device, next to the LED class's own Device initcall —
    // registration is dynamic (#956), so the stage only orders boot
    // logging; an LED registered before the class exists is picked
    // up by the class's re-reconcile, and vice versa.
    #[cfg(all(target_arch = "x86_64", not(feature = "thinkpad-led-module-only")))]
    narf_init::register(Stage::Device, "thinkpad-led", || {
        narf_drivers_platform_thinkpad_led::builtin::register();
        InitResult::Ok
    });
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "acpi-ec", || {
        ec::init();
        InitResult::Ok
    });
    // rtc-cmos: the CMOS alarm behind /dev/rtc0 and rtc0/wakealarm,
    // through the ACPI RTC event that `acpi-ec`'s SCI drain delivers.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "rtc-cmos", || {
        if rtc_cmos::init() {
            narf_power::alarmtimer::rtc_add_device();
            InitResult::Ok
        } else {
            InitResult::NotPresent
        }
    });
    // rtc-pl031: the devicetree PL031 behind /dev/rtc0 and rtc0/wakealarm
    // on aarch64, its alarm a GIC SPI.
    #[cfg(target_arch = "aarch64")]
    narf_init::register(Stage::Subsys, "rtc-pl031", || {
        if rtc_pl031::init() {
            narf_power::alarmtimer::rtc_add_device();
            InitResult::Ok
        } else {
            InitResult::NotPresent
        }
    });
    // bcm2835-mbox: claim the VideoCore mailbox node on DT
    // boards (Pi 4); binds nothing where the node is absent.
    bcm2835_mbox::register_dt_driver();
    // arm-scmi: claim the SCMI firmware node on DT boards;
    // binds nothing where absent, and defers until a mailbox
    // controller registers its doorbell. Registered here so
    // its clock/regulator providers exist before consumers
    // resolve them in the Stage::Device walk.
    scmi::register_dt_driver();
    // bcm2835-cprman: claim the CPRMAN clock controller node
    // on DT boards (Pi 4); binds nothing where absent. The
    // node sits ahead of its consumers in the tree, so the
    // Stage::Device walk registers the provider before
    // PL011/I2C/SPI/SDHCI resolve their clocks.
    bcm2835_cprman::register_dt_driver();
    // gs201-clk: claim the GS201/GS101 CMU clock-controller
    // nodes (and the stock vendor node) on DT boards (Pixel
    // 7); binds nothing where absent. Parent rates resolve
    // lazily by phandle, so CMU probe order does not matter.
    gs201_clk::register_dt_driver();
    // gs201-acpm: census the ACPM IPC/MFD nodes on DT
    // boards (Pixel 7); records routing only, claims no
    // MMIO and sends nothing.
    gs201_acpm::register_dt_driver();
    // gs201-power: claim the GS201 S2MP PMIC and exynos-pd
    // nodes on DT boards (Pixel 7); binds nothing where
    // absent. Probe is read-only census + locked-rail
    // registration: bootloader rails untouched, no ACPM
    // transport yet, so consumers resolve and are refused
    // distinctly instead of deferring or gating blind.
    gs201_power::register_dt_driver();
    // gs201-pinctrl: claim the GS201 pinctrl nodes on DT
    // boards (Pixel 7); binds nothing where absent. Probe
    // is a read-only census of controllers/banks/states:
    // no MMIO claim, no pinmux state applied, no EINT
    // armed, so bootloader pin configuration is untouched
    // until a wiring slice applies an audited state set.
    gs201_pinctrl::register_dt_driver();
    // max77759-i2c: bind the MAX77759 TOP client (Pixel 7
    // panther) read-only once its adapter registers its DT
    // children; binds nothing where absent.
    max77759_i2c::register();
    // st21nfc-i2c: bind the ST21NFC client (Pixel 7
    // panther) once its adapter registers its DT children;
    // binds nothing where absent, sends nothing at bind.
    st21nfc_i2c::register();
    // bcm4775-spi: register the BCM4775 GNSS SpiDriver
    // (Pixel 7 panther); binds nothing where absent.
    bcm4775_spi::register();
    // bcm2835-aux-clk: claim the AUX gate-clock node on
    // DT boards (Pi 4); binds nothing where absent. The
    // node sits ahead of its consumers (mini-UART,
    // SPI1/SPI2) in the tree, so their clock resolutions
    // find the provider registered.
    #[cfg(not(feature = "bcm2835-aux-clk-module-only"))]
    bcm2835_aux_clk::register_dt_driver();
    // bcm2835-dma: claim the DMA engine node on DT boards
    // (Pi 4); binds nothing where absent. Consumers claim
    // channels through `bcm2835_dma::engine()`.
    bcm2835_dma::register_dt_driver();
    // bcm2835-i2s / bcm2835-pwm: claim the PCM and PWM
    // nodes on DT boards (Pi 4); bind nothing where absent
    // or disabled. Their clocks resolve through the CPRMAN
    // provider registered above.
    #[cfg(not(feature = "bcm2835-i2s-module-only"))]
    bcm2835_i2s::register_dt_driver();
    #[cfg(not(feature = "bcm2835-pwm-module-only"))]
    bcm2835_pwm::register_dt_driver();
    narf_init::register(Stage::Subsys, "acpi-battery", || {
        battery::init();
        InitResult::Ok
    });
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "acpi-ac-adapter", || {
        ac_adapter::init();
        InitResult::Ok
    });
    // samsung-galaxybook: bound by ACPI HID (SAM0426..SAMB430), not
    // through samsung-laptop's SMBIOS vendor gate.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(
        Stage::Subsys,
        "samsung-galaxybook",
        samsung_galaxybook::galaxybook_probe_all,
    );
    narf_init::register(Stage::Subsys, "acpi-thermal", || {
        thermal::init();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "acpi-fan", || {
        fan::init();
        InitResult::Ok
    });
    // DT `pwm-fan` nodes (#911): claim the compatible through the
    // bus DT-match table; the Stage::Device `probe_all_dt` walk
    // binds each enabled node, resolving its PWM controller from
    // the `narf_pwm` registry.
    narf_init::register(Stage::Subsys, "pwm-fan-dt", || {
        fan::register_dt_driver();
        InitResult::Ok
    });
    // Platform thermal suspend/resume (#916): registers the
    // `platform-thermal` device_pm entry so resume re-asserts the
    // last cooling level. After the thermal and fan initcalls;
    // registration only stores the handler pair, so ordering here
    // is about boot-log readability, not correctness.
    narf_init::register(Stage::Subsys, "platform-thermal-pm", || {
        thermal_pm::register();
        InitResult::Ok
    });
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "acpi-lid", || {
        lid::init();
        InitResult::Ok
    });
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "acpi-buttons", || {
        button_pm::init();
        buttons::init();
        InitResult::Ok
    });
    // ACPI lid/buttons input leaf (tracker #3944): reports SW_LID /
    // KEY_POWER / KEY_SLEEP into the input core, additive to the
    // acpi-lid / acpi-buttons power-service wiring above. Lazy: a
    // machine with none of PNP0C0D/C/E subscribes to nothing.
    #[cfg(all(target_arch = "x86_64", not(feature = "acpi-input-module-only")))]
    narf_init::register(Stage::Subsys, "acpi-input", || {
        narf_drivers_platform_acpi_input::builtin::register();
        InitResult::Ok
    });
    // acpi_update_all_gpes, once the drivers above handle what the GPE
    // methods notify them of.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "acpi-gpes", || {
        ec::enable_gpes();
        InitResult::Ok
    });
    // SBS smart battery (ACPI0002): discovery needs the probed
    // SMBus host controller (PCI probes run at Stage::Device,
    // between Subsys and Late), and the power-service battery
    // provider falls back to the SBS snapshot — so this runs at
    // Stage::Late, registered ahead of power-service-wiring.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Late, "acpi-sbs", || {
        sbs::init();
        InitResult::Ok
    });
    // Power-service wiring: subscribe the lid/button event sources
    // and install the snapshot providers + action executor into
    // narf_power::service. Stage::Late so it lands after both this
    // crate's Subsys drivers and narf-power's service worker.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Late, "power-service-wiring", || {
        power_service::init();
        InitResult::Ok
    });
    // EC hotkey bridge must register after acpi-ec (which installs
    // the SCI handler) but before any code that wants to inject
    // synthetic events for testing. Subsys order = registration
    // order within a stage, so this is correctly placed below
    // acpi-ec.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "acpi-ec-hotkeys", || {
        ec_hotkeys::init();
        InitResult::Ok
    });
    // No "acpi-backlight" registration here any more (#949): the
    // platform crate's parallel `_BCL`/`_BCM`/`_BQC` registry was
    // retired — the single ACPI brightness owner is
    // `narf_drivers_backlight::acpi_video`, registered from the
    // frame composition root and arbitrated there.
    // `intel_scu_platform_probe`: the PMC IPC, ahead of its Stage::Late
    // user below.
    narf_init::register(
        Stage::Device,
        "intel-scu-ipc",
        intel_scu_ipc::intel_scu_platform_probe_all,
    );
    // `pmc_usb_probe`: after narf-drivers-usbpd's Stage::Late
    // `typec-usb-role-class` initcall has installed the ACPI firmware-node
    // backend the connector nodes are read through.
    narf_init::register(
        Stage::Late,
        "intel-pmc-mux",
        intel_pmc_mux::intel_pmc_mux_probe_all,
    );
    narf_init::register(Stage::Subsys, "intel-hid", || {
        intel_hid::init();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "amd-asf", || {
        amd_asf::init();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "acpi-pcc", || {
        pcc::init();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "ipmi", || {
        ipmi::register_initcalls();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "itco_wdt", || {
        itco_wdt::register_initcalls();
        InitResult::Ok
    });
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "mei-me", || {
        mei::register_pci_driver();
        InitResult::Ok
    });
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "intel_vsec", || {
        intel_vsec::register_pci_driver();
        InitResult::Ok
    });
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "proc_thermal", || {
        proc_thermal::register_pci_driver();
        InitResult::Ok
    });
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "intel_adl_admission", || {
        intel_adl_admission::register_pci_driver();
        InitResult::Ok
    });
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "amd-aoac", || {
        // Best-effort: silently skip on non-AMD or unrecognised silicon.
        let _ = amd_aoac::init();
        InitResult::Ok
    });
    // The ACPI-WMI GUID registry: every PNP0C14 device's `_WDG`
    // (`drivers/platform/wmi/core.c::acpi_wmi_probe`). The WMI drivers
    // below look their GUIDs up in it.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "acpi-wmi", || {
        let _ = narf_aml::wmi::enumerate_guids();
        InitResult::Ok
    });
    // WMI vendor dispatch must run after the AML namespace walk +
    // WMI GUID enumeration. Best-effort: on non-laptop or non-WMI
    // systems `init()` returns UnknownVendor and we skip silently.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "wmi-vendors", || {
        let _ = wmi_vendors::init();
        InitResult::Ok
    });
    // Vendor platform driver registry: probe SMBIOS manufacturer,
    // then route to ThinkPad / IdeaPad / Dell / HP / ASUS / Samsung.
    // Must run after wmi-vendors (which ensures WMI GUIDs are listed).
    // Best-effort: UnknownVendor or NoSmbios just means not a laptop.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "laptop-vendor-drivers", || {
        let _ = registry::probe_and_register();
        InitResult::Ok
    });
    // The firmware-attributes drivers (Think-LMI, Dell WMI sysman),
    // once the GUID registry is populated. Absence is the normal case.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "firmware-attributes", || {
        firmware_attributes::probe_all();
        InitResult::Ok
    });
    // The rfkill userspace surfaces (/sys/class/rfkill/*, /dev/rfkill)
    // on every architecture: Wi-Fi and Bluetooth radios register here
    // whether or not a vendor laptop driver exists. Published once every
    // Stage::Subsys driver has registered its radios; later radios
    // publish themselves.
    narf_init::register(Stage::Late, "rfkill-userspace", || {
        rfkill::publish_sysfs();
        InitResult::Ok
    });
    // /sys/firmware/acpi/platform_profile for the vendor laptop drivers.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Late, "wmi-userspace-surfaces", || {
        platform_profile::publish_sysfs();
        InitResult::Ok
    });
}
