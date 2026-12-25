# drivers/platform — Platform & Chipset Peripheral Drivers

`narf-drivers-platform` is the home for drivers that talk to the
platform and chipset peripherals glued to a machine's board rather
than to the general expansion buses — the embedded controller, the
SMBus/SMBus-over-PCI host, the TPM, thermal and fan control, laptop
lid/battery/button telemetry, vendor hotkey and WMI dispatch, and a
range of Intel/AMD chipset features such as the management engine
host interface, VSEC/PMT telemetry capabilities, processor thermal
tuning, and AMD modern-standby D-state control. Each device is a
clean-room implementation against a public specification (the ACPI
and TPM 2.0 specs, Intel ICH SMBus, and documented vendor
interfaces), and each lives in its own module.

Conceptually this crate sits above the kernel's driver and bus
layers and leans heavily on firmware services. Many of its drivers
are driven by ACPI: they walk the AML namespace, respond to SCI
events routed through the embedded controller's event registry, and
consume SMBIOS data to identify the OEM. A vendor registry probes the
SMBIOS Type-1 manufacturer string and routes to the matching per-
vendor laptop driver — ThinkPad, IdeaPad, Dell, HP, ASUS, Samsung,
Surface, System76 — so that only the driver appropriate to the
running hardware activates. The rest (SMBus, TPM, thermal, fan,
backlight, IPMI, watchdog, and the Intel/AMD chipset features)
register independently. The Intel management-engine (MEI/HECI) driver
goes beyond link bring-up: it walks the firmware client properties,
connects host clients with per-client flow control, and carries the
GSC proxy client that the Intel display driver binds through
`narf_drivers::gsc_proxy` on Meteor Lake and Arrow Lake.

All of these are wired into the kernel through the staged initcall
registry: the crate exposes a single entry point that registers its
drivers at the subsystem stage, and ordering among them is deliberate
where it matters — the EC's event handler must be installed before
the hotkey bridge that depends on it, and the vendor WMI and laptop-
vendor dispatch must run after the ACPI/AML namespace walk has
enumerated the WMI GUIDs. Registration is uniformly best-effort: on
hardware that lacks a given device the initcall simply reports the
device absent and the kernel continues.

The vendor laptop drivers publish their state through two
vendor-neutral userspace surfaces at the late stage: an rfkill
registry (`/sys/class/rfkill/`) that turns the airplane-mode key
and the HP rfkill2 firmware table into radio state, and a
platform-profile registry (`/sys/firmware/acpi/platform_profile`)
backed by whichever driver — HP, IdeaPad, ASUS, or AMD PMF — owns
the machine's profile. AMD PMF (`amd_pmf`) is the static power
slider on Rembrandt/Phoenix/Strix-class AMD laptops: it reads the
BIOS's per-profile, per-power-source limit tables over the `APMF`
method and pushes them to the SMU through the mailbox it shares
with `amd_pmc` (`amd_smu`), re-pushing on every AC change. BIOS
settings and passwords are published in the firmware-attributes class
(`/sys/class/firmware-attributes/`) by Think-LMI for Lenovo and WMI
sysman for Dell; see
[Firmware attributes](specification/firmware-attributes.md).

`pvpanic` serves virtual machines: it tells QEMU that the kernel died, so
the host can restart or dump the guest. It binds the PCI function
(`-device pvpanic-pci`), the ISA port that ACPI describes as `QEMU0001`
(`-device pvpanic`) and the `qemu,pvpanic-mmio` devicetree node, raises the
event through `narf_console::register_panic_notifier`, and has Linux's
`capability` and `events` attributes in sysfs. It is a credited derived work
of Linux v6.8 `drivers/misc/pvpanic/`.

`vmgenid` (`-device vmgenid`, ACPI `VM_Gen_Counter`, or a `microsoft,vmgenid`
devicetree node) serves them too: when the
hypervisor changes the ID, as it does for a machine restored from a snapshot, the
random pool is seeded again, WireGuard drops the sessions it sends with, and
user space gets a `change` uevent with `NEW_VMGENID=1`.

Much of the crate is inherently x86-specific. The embedded
controller reaches its registers through x86 I/O ports, the Intel
management-engine and chipset features only appear on Intel PCHs, and
the laptop/vendor paths assume PC firmware; those modules are gated to
x86_64. The aarch64 equivalents (SoC-specific PMIC and MMIO embedded-
controller paths) are not yet ported, so the board-telemetry drivers
compile only on x86_64, while a smaller architecture-neutral core
(SMBus, TPM, thermal, fan) builds everywhere. A `kernel-test` feature
gates in-tree test support. The crate is `no_std`.

System-sleep submission, per-request completion and SCI wake composition are
specified in [Platform power service and SCI wake](specification/power-service.md).

The System76 keyboard backlight (`system76_acpi::kbd_backlight`) is a
loadable module only, in `system76_kbd/`; see
[System76 keyboard-backlight LED](specification/system76-kbd.md).
