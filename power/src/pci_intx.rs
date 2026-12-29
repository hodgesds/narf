// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A bound function's INTx, requested shared: Linux `pdev->irq`
//! (`drivers/acpi/pci_irq.c::acpi_pci_irq_enable`, or
//! `drivers/pci/of.c::of_irq_parse_and_map_pci`) with
//! `request_irq(.., IRQF_SHARED, ..)`.

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_interrupts::dispatch::{self, IrqAction, SyncHandler};
use narf_interrupts::shared_intx::{SharedLine, Trigger};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

/// A handler on a function's INTx line; dropping it is `free_irq`.
#[derive(Debug)]
pub struct Intx {
    name: &'static str,
    cookie: u64,
    vector: u8,
    /// `None` when the line was routed outside the shared-line registry and
    /// this handler joined its vector.
    line: Option<SharedLine>,
}

impl Intx {
    /// Route `device`'s interrupt pin and install `action` on it, then let
    /// the function drive the pin. The handler runs with `cookie` on every
    /// interrupt of the line, whichever sharer raised it, so it must return
    /// `IrqStatus::None` when its device is quiet. `None` when the function
    /// has no pin or firmware does not route it.
    pub fn request(
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
        action: IrqAction,
    ) -> Option<Self> {
        let IrqAction { name, cookie, .. } = action;
        let pin = narf_bus::pci::read_intx_pin(cap, device).ok()?;
        if !(1..=4).contains(&pin) {
            return None;
        }
        let intx = match line(cap, device, pin)? {
            Ok(line) => {
                line.request_irq(action).ok()?;
                Self {
                    name,
                    cookie,
                    vector: line.vector(),
                    line: Some(line),
                }
            }
            Err(vector) => {
                action.install(vector);
                Self {
                    name,
                    cookie,
                    vector,
                    line: None,
                }
            }
        };
        narf_bus::pci::clear_command(cap, device, narf_bus::pci::cmd::INTX_DISABLE).ok()?;
        Some(intx)
    }

    /// The dispatch vector the line is delivered on.
    pub fn vector(&self) -> u8 {
        self.vector
    }
}

impl Drop for Intx {
    fn drop(&mut self) {
        match self.line.take() {
            Some(line) => {
                let _ = line.free_irq(self.name, self.cookie);
            }
            None => {
                dispatch::remove_handler(self.vector, self.name, self.cookie);
                dispatch::synchronize_irq(self.vector);
            }
        }
    }
}

/// The lines of the PCIe ports, which keep their services for good.
static PORTS: IrqSafeSpinLock<TcbVec<Intx>> = IrqSafeSpinLock::new(TcbVec::new());

/// Let the PCIe ports use INTx where they cannot send messages. Before they are
/// probed.
pub fn serve_ports() {
    narf_bus::pcie_port::set_intx_request(request_port);
}

fn request_port(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    cookie: u64,
    handler: SyncHandler,
) -> Option<u8> {
    let action = IrqAction {
        name: "pcieport",
        cookie,
        handler,
        // The port services are the bus core's own state.
        domain: DomainId::FRAME,
    };
    let intx = Intx::request(cap, device, action)?;
    let vector = intx.vector();
    PORTS.lock().push(intx);
    Some(vector)
}

/// The line `pin` is wired to, or the vector of a line that another driver
/// routed itself.
#[cfg(target_arch = "x86_64")]
fn line(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    pin: u8,
) -> Option<Result<SharedLine, u8>> {
    use narf_acpi::ioapic::{gsi_route, MASKED, POLARITY_LOW, TRIGGER_LEVEL};
    use narf_interrupts::shared_intx;
    let irq = crate::pci_acpi::acpi_pci_irq_lookup(cap, *device, pin)?;
    let trigger = Trigger {
        level: irq.level,
        active_low: irq.active_low,
    };
    // SAFETY: the MADT is parsed before PCI probe, and `irq.gsi` is where
    // firmware routes this function's pin.
    match unsafe { SharedLine::get_gsi(irq.gsi, trigger) } {
        Ok(line) => return Some(Ok(line)),
        Err(shared_intx::Error::Busy) if !shared_intx::is_exclusive(irq.gsi) => {}
        Err(_) => return None,
    }
    // SAFETY: as above.
    let (vector, _, low) = unsafe { gsi_route(irq.gsi) }?;
    let level = if irq.level { TRIGGER_LEVEL } else { 0 };
    let polarity = if irq.active_low { POLARITY_LOW } else { 0 };
    // Joinable only when it is live, wired as this pin is, and handled.
    let joinable = low & MASKED == 0
        && low & (TRIGGER_LEVEL | POLARITY_LOW) == level | polarity
        && !dispatch::installed_handler_names(vector).is_empty();
    joinable.then_some(Err(vector))
}

/// The SPI the pin reaches: swizzled up to the root bus, then through the
/// host bridge's `interrupt-map`.
#[cfg(target_arch = "aarch64")]
fn line(
    _cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    mut pin: u8,
) -> Option<Result<SharedLine, u8>> {
    use narf_bus::BusKind;
    use narf_interrupts::of_irq;
    const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
    let mut dev = *device;
    while let Some(bridge) = narf_bus::pci::upstream_bridge(&dev) {
        let BusKind::Pcie { addr, .. } = dev.kind else {
            return None;
        };
        pin = (pin - 1 + addr.device) % 4 + 1;
        dev = bridge;
    }
    let BusKind::Pcie { addr, .. } = dev.kind else {
        return None;
    };
    let dtb = narf_bus::boot_dtb()?;
    // SAFETY: the boot path reserved the firmware's device tree in RAM the
    // direct map covers; `discover` bounds every slice by its `totalsize`.
    let blob = unsafe { narf_firmware_fdt::discover(dtb.raw() as usize, MAX_DTB_SIZE) }?;
    let devfn = addr.device << 3 | addr.function;
    let irq = of_irq::pci_intx(blob, addr.segment, addr.bus, devfn, pin)?;
    if !of_irq::is_gic(blob, irq.controller) {
        return None;
    }
    let (intid, level) = of_irq::gic_spi(&irq)?;
    let trigger = Trigger {
        level,
        active_low: false,
    };
    // SAFETY: the GIC is initialised before PCI probe, and `intid` is where
    // the device tree routes this function's pin.
    unsafe { SharedLine::get_spi(intid, trigger) }.ok().map(Ok)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn line(_: &Cap<BusDeviceCap, Write>, _: &BusDevice, _: u8) -> Option<Result<SharedLine, u8>> {
    None
}
