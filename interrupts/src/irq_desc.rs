// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What Linux keeps in an `irq_desc` for userspace to read:
//! `/sys/kernel/irq/<n>/` (`kernel/irq/irqdesc.c` `irq_attrs`) and the chip
//! part of a `/proc/interrupts` line (`kernel/irq/proc.c::irq_seq_show`).
//!
//! NARF's descriptor is its dispatch vector. The facts come from whoever
//! set the vector up:
//!
//! - a wired line ([`crate::shared_intx`], [`crate::oneshot`]): the x86
//!   IO-APIC (`hwirq` = pin, `fasteoi` for level / `edge` for edge, as
//!   `mp_register_handler` names them) or the aarch64 GICv3 SPI (`hwirq` =
//!   INTID, no flow name, as `gic_irq_domain_map` sets none);
//! - a PCI MSI / MSI-X vector, registered by the bus through
//!   [`set_msi_chip`]: the per-device domain's chip name (`"%s%s-%s"`:
//!   parent prefix, `PCI-MSI` / `PCI-MSIX`, the device name), `hwirq` = the
//!   MSI index (`pci_msi_domain_set_desc`), `edge` on x86
//!   (`x86_init_dev_msi_info`) and no flow name under the ITS;
//! - anything else (a vector a driver installed directly) has no chip.
//!
//! Counts, actions and wakeup come from the dispatcher's own state, so
//! nothing here touches the interrupt path.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

/// One descriptor's userspace-visible facts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IrqDescInfo {
    /// `irq_data.chip->name`; `None` without a chip.
    pub chip_name: Option<String>,
    /// `irq_data.hwirq` when the descriptor has a domain.
    pub hwirq: Option<u64>,
    /// `irqd_is_level_type`.
    pub level: bool,
    /// `desc->name`, the flow handler's name.
    pub flow: Option<&'static str>,
    /// `desc->action` names, in chain order.
    pub actions: Vec<&'static str>,
    /// `irqd_is_wakeup_set`.
    pub wakeup: bool,
}

/// MSI / MSI-X vectors: chip name and MSI index.
static MSI_CHIPS: IrqSafeSpinLock<BTreeMap<u8, (String, u64)>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// The per-device MSI domain's parent prefix (`msi_parent_ops::prefix`):
/// none for the x86 vector domain without remapping, `ITS-` under the
/// GICv3 ITS.
#[cfg(target_arch = "aarch64")]
const MSI_PREFIX: &str = "ITS-";
#[cfg(not(target_arch = "aarch64"))]
const MSI_PREFIX: &str = "";

/// Record `vector` as MSI index `index` of `dev_name` (`pci_name`) in the
/// device's `domain` (`"PCI-MSI"` or `"PCI-MSIX"`). The record goes when
/// the vector is freed.
pub fn set_msi_chip(vector: u8, domain: &str, dev_name: &str, index: u64) {
    let chip = alloc::format!("{MSI_PREFIX}{domain}-{dev_name}");
    MSI_CHIPS.lock().insert(vector, (chip, index));
    msi_changed(dev_name);
}

/// Whether `vector` is a PCI MSI, and so no wired line.
#[cfg(target_arch = "aarch64")]
pub(crate) fn is_msi(vector: u8) -> bool {
    MSI_CHIPS.lock().contains_key(&vector)
}

/// The vector's descriptor is freed (`free_desc`).
pub(crate) fn forget(vector: u8) {
    let removed = MSI_CHIPS.lock().remove(&vector);
    if let Some((chip, _)) = removed {
        if let Some((_, dev)) = split_chip(&chip) {
            msi_changed(dev);
        }
    }
}

/// `(is_msix, pci_name)` of a PCI MSI chip name.
fn split_chip(chip: &str) -> Option<(bool, &str)> {
    let rest = chip.strip_prefix(MSI_PREFIX)?;
    if let Some(dev) = rest.strip_prefix("PCI-MSIX-") {
        Some((true, dev))
    } else {
        rest.strip_prefix("PCI-MSI-").map(|dev| (false, dev))
    }
}

/// The MSI / MSI-X vectors recorded for PCI function `dev_name`
/// (`pci_name`), ascending: `(vector, is_msix)` — the entries of Linux's
/// `msi_irqs/` directory (`msi_sysfs_populate_desc`).
pub fn msi_vectors_of(dev_name: &str) -> Vec<(u8, bool)> {
    MSI_CHIPS
        .lock()
        .iter()
        .filter_map(|(&v, (chip, _))| match split_chip(chip) {
            Some((msix, dev)) if dev == dev_name => Some((v, msix)),
            _ => None,
        })
        .collect()
}

/// Receiver of "this PCI function's MSI vectors changed" (`pci_name`).
pub type MsiChangeHook = fn(dev_name: &str);

static MSI_CHANGE_HOOK: IrqSafeSpinLock<Option<MsiChangeHook>> = IrqSafeSpinLock::new(None);

/// Install the `msi_irqs/` projection's change hook (sysfs).
pub fn set_msi_change_hook(hook: MsiChangeHook) {
    *MSI_CHANGE_HOOK.lock() = Some(hook);
}

fn msi_changed(dev_name: &str) {
    let hook = *MSI_CHANGE_HOOK.lock();
    if let Some(hook) = hook {
        hook(dev_name);
    }
}

/// x86: the IO-APIC pin a GSI is (`mp_irqdomain_alloc`: `hwirq =
/// info->ioapic.pin`).
#[cfg(target_arch = "x86_64")]
fn ioapic_pin(gsi: u32) -> Option<u64> {
    let mut ioapics = [narf_acpi::IoApic::default(); narf_acpi::MAX_IOAPICS];
    let n = narf_acpi::copy_ioapics(&mut ioapics);
    // The IOAPIC with the highest base at or below the GSI owns it.
    ioapics[..n]
        .iter()
        .filter(|io| io.gsi_base <= gsi)
        .map(|io| io.gsi_base)
        .max()
        .map(|base| u64::from(gsi - base))
}

/// The chip of a wired line routed to this vector.
fn wired_chip(source: u32, level: bool) -> (String, Option<u64>, Option<&'static str>) {
    #[cfg(target_arch = "x86_64")]
    {
        let flow = if level { "fasteoi" } else { "edge" };
        (String::from("IO-APIC"), ioapic_pin(source), Some(flow))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = level;
        (String::from("GICv3"), Some(u64::from(source)), None)
    }
}

/// Everything `/sys/kernel/irq/<vector>/` and the vector's
/// `/proc/interrupts` line show.
pub fn describe(vector: u8) -> IrqDescInfo {
    let mut info = IrqDescInfo {
        actions: crate::dispatch::installed_handler_names(vector),
        wakeup: crate::wake::wake_armed(vector),
        ..IrqDescInfo::default()
    };
    let msi = MSI_CHIPS.lock().get(&vector).cloned();
    if let Some((chip, index)) = msi {
        info.chip_name = Some(chip);
        info.hwirq = Some(index);
        info.flow = if cfg!(target_arch = "x86_64") {
            Some("edge")
        } else {
            None
        };
    } else if let Some((source, trigger)) = crate::shared_intx::line_of_vector(vector) {
        let (chip, hwirq, flow) = wired_chip(source, trigger.level);
        info.chip_name = Some(chip);
        info.hwirq = hwirq;
        info.level = trigger.level;
        info.flow = flow;
    }
    info
}

/// `per_cpu_count_show`: every possible CPU's count, comma-separated.
pub fn per_cpu_count(vector: u8) -> String {
    use core::fmt::Write as _;
    let cpus = (narf_lib::smp::cpu_count().max(1) as usize).min(crate::dispatch::PERCPU_FIRES_MAX);
    let mut out = String::new();
    for cpu in 0..cpus {
        let sep = if cpu == 0 { "" } else { "," };
        let _ = write!(
            out,
            "{sep}{}",
            crate::dispatch::fire_count_on_cpu(vector, cpu)
        );
    }
    out.push('\n');
    out
}

fn smoke_interrupts_irq_desc_msi_chip() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    set_msi_chip(v, "PCI-MSIX", "0000:00:03.0", 2);
    let d = describe(v);
    let _ = crate::vector::free(v);
    let after = describe(v);
    let want = alloc::format!("{MSI_PREFIX}PCI-MSIX-0000:00:03.0");
    if d.chip_name.as_deref() != Some(want.as_str()) || d.hwirq != Some(2) || d.level {
        return TestResult::Fail("an MSI-X vector's chip name or hwirq is wrong");
    }
    if d.flow
        != (if cfg!(target_arch = "x86_64") {
            Some("edge")
        } else {
            None
        })
    {
        return TestResult::Fail("an MSI-X vector's flow name is wrong");
    }
    if after.chip_name.is_some() || after.hwirq.is_some() {
        return TestResult::Fail("freeing the vector kept its MSI chip");
    }
    let counts = per_cpu_count(v);
    let cpus = (narf_lib::smp::cpu_count().max(1) as usize).min(crate::dispatch::PERCPU_FIRES_MAX);
    if !counts.ends_with('\n') || counts.trim_end().split(',').count() != cpus {
        return TestResult::Fail("per_cpu_count is not one count per possible CPU");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("interrupts/irq_desc", smoke_interrupts_irq_desc_msi_chip);
