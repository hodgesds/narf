// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The per-function PCI attributes beyond identity
//! (`/sys/bus/pci/devices/<BDF>/…`).
//!
//! Linux: `pci_dev_attrs`, `pci_bridge_attrs`, `pcie_dev_attrs`,
//! `pci_dev_reset_attrs`, `pci_dev_reset_method_attrs`, the resource and
//! ROM bin attributes (`drivers/pci/pci-sysfs.c`), `msi_irqs/`
//! (`kernel/irq/msi.c`), `label` / `index` / `acpi_index`
//! (`drivers/pci/pci-label.c`), the AER statistics (`aer_stats_attrs`,
//! `drivers/pci/pcie/aer.c`), `driver_override` (driver core) and the
//! `iommu_group` link (`iommu_group_add_device`).
//!
//! Every value comes from the bus crate's state for the function; this
//! file only formats it. [`populate`] is idempotent: it runs on every
//! populate of the function's kobject.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bus::pci_resources::{
    PciResource, Resources, IORESOURCE_IO, IORESOURCE_MEM, IORESOURCE_PREFETCH,
};
use narf_bus::{BusDevice, BusKind, PciOpError, PcieAddr};
use narf_lib::smp;

use super::bin_ops::{self, BinMmap, BinOps};
use super::{
    cpu_list, cpumask_pb, get_or_create_child, get_root, kobject_add_attr,
    kobject_add_fallible_attr, kobject_add_sized_bin_attr, kobject_add_writable_attr,
    kobject_remove_attr, pci_config_read, pci_host_name, pci_slot_name, Kobject,
};
use crate::FsError;
use narf_lib::tcb_arena::TcbArc;

/// The errno a PCI operation answers with.
/// `CAP_SYS_ADMIN`.
const CAP_SYS_ADMIN: u32 = 21;

pub(super) fn errno(e: PciOpError) -> FsError {
    match e {
        PciOpError::Invalid => FsError::InvalidData,
        PciOpError::NoDevice => FsError::NoDevice,
        PciOpError::Busy => FsError::Busy,
        PciOpError::NoMemory => FsError::OutOfMemory,
        PciOpError::Exists => FsError::AlreadyExists,
        PciOpError::Io => FsError::Io(narf_block::BlockError::IOError),
        PciOpError::NotSupported => FsError::NotATty,
        PciOpError::Permission => FsError::OperationNotPermitted,
        PciOpError::Again => FsError::WouldBlock,
        PciOpError::TimedOut => FsError::TransferTimedOut,
    }
}

/// `lib/kstrtox.c::kstrtoull(s, 0, ..)`: optional `+`, a `0x` (hex) or
/// `0` (octal) prefix selecting the base, at least one digit, one optional
/// trailing newline, nothing else.
pub(super) fn kstrtoul0(buf: &[u8]) -> Result<u64, FsError> {
    let s = buf.strip_prefix(b"+").unwrap_or(buf);
    let (base, digits) = match s {
        [b'0', x, d, ..] if (*x | 0x20) == b'x' && d.is_ascii_hexdigit() => (16, &s[2..]),
        [b'0', ..] => (8, s),
        _ => (10, s),
    };
    let mut value: u64 = 0;
    let mut n = 0;
    for &c in digits {
        let d = match c {
            b'0'..=b'9' => u64::from(c - b'0'),
            b'a'..=b'f' => u64::from(c - b'a' + 10),
            b'A'..=b'F' => u64::from(c - b'A' + 10),
            _ => break,
        };
        if d >= base {
            break;
        }
        value = value
            .checked_mul(base)
            .and_then(|v| v.checked_add(d))
            .ok_or(FsError::InvalidData)?;
        n += 1;
    }
    if n == 0 {
        return Err(FsError::InvalidData);
    }
    let rest = &digits[n..];
    match rest {
        [] | [b'\n'] => Ok(value),
        _ => Err(FsError::InvalidData),
    }
}

/// A PCI write's store: the bus operation, then the sysfs updates it
/// queued (bind / unbind links, MSI vectors), so they are visible when the
/// write returns.
fn applying<G>(store: G) -> impl Fn(&[u8]) -> Result<(), FsError> + Send + Sync + 'static
where
    G: Fn(&[u8]) -> Result<(), FsError> + Send + Sync + 'static,
{
    move |buf| {
        let r = store(buf);
        super::pci_bus::apply_pending();
        r
    }
}

/// Add a write-only attribute declared with `mode` (no `show`: reading is
/// refused, as kernfs refuses a read open of a file with no read
/// permission).
pub(super) fn add_store_attr<G>(kobj: &Kobject, name: &'static str, mode: u16, store: G)
where
    G: Fn(&[u8]) -> Result<(), FsError> + Send + Sync + 'static,
{
    kobject_add_fallible_attr(kobj, name, || Err(FsError::PermissionDenied));
    kobj.store_attrs
        .lock()
        .insert(name, crate::published::store(applying(store)));
    kobj.modes.lock().insert(name, mode);
}

/// [`kobject_add_writable_attr`] with a declared `mode`.
fn add_rw_attr<F, G>(kobj: &Kobject, name: &'static str, mode: u16, show: F, store: G)
where
    F: Fn() -> String + Send + Sync + 'static,
    G: Fn(&[u8]) -> Result<(), FsError> + Send + Sync + 'static,
{
    kobject_add_writable_attr(kobj, name, show, applying(store));
    kobj.modes.lock().insert(name, mode);
}

fn config_byte(cfg_phys: narf_memory::PhysAddr, offset: usize) -> Option<u8> {
    let mut b = [0u8; 1];
    (pci_config_read(cfg_phys, offset, &mut b) == 1).then_some(b[0])
}

/// The function's own kobject (`/sys/devices/pci<seg>:<bus>/<BDF>`).
pub(super) fn device_kobj(addr: PcieAddr) -> Option<TcbArc<Kobject>> {
    get_root()
        .get_child("devices")?
        .get_child(&pci_host_name(addr))?
        .get_child(&pci_slot_name(addr))
}

/// Publish every attribute of this file for `device` on `kobj`.
pub(super) fn populate(kobj: &TcbArc<Kobject>, device: BusDevice) {
    let BusKind::Pcie { addr, cfg_phys } = device.kind else {
        return;
    };
    identity(kobj, device, addr, cfg_phys);
    sriov(kobj, addr, cfg_phys);
    link(kobj, device, cfg_phys);
    firmware_attrs(kobj, device);
    control(kobj, device);
    resources(kobj, device);
    rom(kobj, device);
    aer(kobj, device);
    sync_msi_irqs(kobj, addr);
    sync_iommu_group_link(kobj, &device);
}

fn identity(
    kobj: &TcbArc<Kobject>,
    device: BusDevice,
    addr: PcieAddr,
    cfg_phys: narf_memory::PhysAddr,
) {
    // `revision_show`: the Revision ID read at enumeration.
    if let Some(rev) = config_byte(cfg_phys, 0x08) {
        kobject_add_attr(kobj, "revision", move || format!("0x{rev:02x}\n"));
    }
    // `irq_show`: the first MSI vector while MSI (not MSI-X) is enabled,
    // else the INTx line.
    let name = narf_bus::pci_name(addr);
    kobject_add_attr(kobj, "irq", move || {
        let first_msi = narf_interrupts::irq_desc::msi_vectors_of(&name)
            .into_iter()
            .find(|&(_, msix)| !msix);
        let irq = match first_msi {
            Some((vector, _)) => u32::from(vector),
            None => u32::from(config_byte(cfg_phys, 0x3c).unwrap_or(0)),
        };
        format!("{irq}\n")
    });
    // `pci_dev_show_local_cpu`: no device NUMA node (`numa_node` is not
    // published), so `cpu_online_mask`.
    kobject_add_attr(kobj, "local_cpus", || {
        let n = smp::cpu_count().max(1);
        format!("{}\n", cpumask_pb(&smp::online_bitmap(), n))
    });
    kobject_add_attr(kobj, "local_cpulist", || {
        cpu_list(&smp::online_bitmap(), smp::cpu_count().max(1) as usize)
    });
    // `boot_vga` is visible for VGA-class functions only.
    if narf_bus::vgaarb::is_vga(&device) {
        kobject_add_attr(kobj, "boot_vga", move || {
            format!("{}\n", narf_bus::vgaarb::boot_vga(&device))
        });
    }
}

/// Walk the PCIe extended-capability list through `read` (dword
/// reads at config offsets) for the SR-IOV capability (ID
/// 0x0010) and decode it. Pure over the reader so a fixture can
/// drive it; the production reader is `pci_config_read`.
pub(super) fn sriov_caps_with<F: Fn(usize) -> Option<u32>>(
    read: F,
) -> Option<narf_bus::sriov::SriovCaps> {
    let mut offset = 0x100usize;
    // The ext-cap list is at most 48 entries of >= 8 bytes in the
    // 4 KiB window; bound the walk independently of the chain.
    for _ in 0..48 {
        let header = read(offset)?;
        if header == 0 || header == u32::MAX {
            return None;
        }
        if header & 0xffff == 0x0010 {
            let mut words = [0u32; 16];
            for (i, word) in words.iter_mut().enumerate() {
                *word = read(offset + i * 4)?;
            }
            return Some(narf_bus::sriov::SriovCaps::decode(offset as u64, &words));
        }
        let next = ((header >> 20) & 0xfff) as usize;
        if next == 0 {
            return None;
        }
        offset = next;
    }
    None
}

fn sriov_caps(cfg_phys: narf_memory::PhysAddr) -> Option<narf_bus::sriov::SriovCaps> {
    sriov_caps_with(|offset| {
        let mut bytes = [0u8; 4];
        (pci_config_read(cfg_phys, offset, &mut bytes) == 4).then(|| u32::from_le_bytes(bytes))
    })
}

/// A driver errno from the SR-IOV hook as an `FsError`.
pub(super) fn sriov_errno(errno: i32) -> FsError {
    match errno {
        1 => FsError::OperationNotPermitted,
        5 => eio(),
        13 => FsError::PermissionDenied,
        16 => FsError::Busy,
        19 => FsError::NoDevice,
        22 => FsError::InvalidData,
        95 => FsError::OperationNotSupported,
        _ => FsError::InvalidData,
    }
}

/// `sriov_totalvfs` / `sriov_numvfs` (`drivers/pci/iov.c`
/// `sriov_attrs`): visible only on a PF whose SR-IOV capability
/// reports a nonzero TotalVFs. totalvfs is the capability value,
/// read live. numvfs shows the PF netdev's enabled count through
/// the frame-installed hook (falling back to the capability's
/// NumVFs when no netdev is bound) and stores through the same
/// hook — the standard `echo N > .../sriov_numvfs` admin path,
/// CAP_SYS_ADMIN-gated and TotalVFs-bounded like Linux's
/// `sriov_numvfs_store` / `pci_iov_set_numvfs`.
fn sriov(kobj: &TcbArc<Kobject>, addr: PcieAddr, cfg_phys: narf_memory::PhysAddr) {
    let Some(caps) = sriov_caps(cfg_phys) else {
        return;
    };
    if caps.total_vfs == 0 {
        return;
    }
    let total = caps.total_vfs;
    kobject_add_attr(kobj, "sriov_totalvfs", move || {
        let total = sriov_caps(cfg_phys).map_or(total, |c| c.total_vfs);
        format!("{total}\n")
    });
    add_rw_attr(
        kobj,
        "sriov_numvfs",
        0o644,
        move || {
            let num = super::sriov_hook(addr.segment, addr.bus, addr.device, addr.function, None)
                .and_then(|r| r.ok())
                .unwrap_or_else(|| sriov_caps(cfg_phys).map_or(0, |c| c.num_vfs));
            format!("{num}\n")
        },
        move |buf| {
            if !crate::caller_capable(CAP_SYS_ADMIN) {
                return Err(FsError::OperationNotPermitted);
            }
            let value = kstrtoul0(buf)?;
            if value > u64::from(total) {
                return Err(FsError::InvalidData);
            }
            match super::sriov_hook(
                addr.segment,
                addr.bus,
                addr.device,
                addr.function,
                Some(value as u16),
            ) {
                Some(Ok(_)) => Ok(()),
                Some(Err(errno)) => Err(sriov_errno(errno)),
                None => Err(FsError::OperationNotSupported),
            }
        },
    );
}

fn link(kobj: &TcbArc<Kobject>, device: BusDevice, cfg_phys: narf_memory::PhysAddr) {
    use narf_bus::pci_link;
    // `pcie_dev_attrs_are_visible`: PCI Express functions only.
    if pci_link::is_pcie(&device) {
        kobject_add_attr(kobj, "max_link_speed", move || {
            format!(
                "{}\n",
                pci_link::max_link_speed(&device)
                    .unwrap_or(pci_link::speed_string(pci_link::PCI_SPEED_UNKNOWN))
            )
        });
        kobject_add_attr(kobj, "max_link_width", move || {
            let w = pci_link::max_link_width(&device)
                .unwrap_or(u32::from(pci_link::PCIE_LNK_WIDTH_UNKNOWN));
            format!("{w}\n")
        });
        kobject_add_fallible_attr(kobj, "current_link_speed", move || {
            pci_link::current_link_speed(&device)
                .map(|s| format!("{s}\n"))
                .ok_or(FsError::InvalidData)
        });
        kobject_add_fallible_attr(kobj, "current_link_width", move || {
            pci_link::current_link_width(&device)
                .map(|w| format!("{w}\n"))
                .ok_or(FsError::InvalidData)
        });
    }
    // `pci_bridge_attrs_are_visible`: PCI-to-PCI and CardBus bridges.
    let header = config_byte(cfg_phys, 0x0e).unwrap_or(0) & 0x7f;
    if header == 1 || header == 2 {
        for (name, offset) in [
            ("secondary_bus_number", 0x19),
            ("subordinate_bus_number", 0x1a),
        ] {
            kobject_add_fallible_attr(kobj, name, move || {
                config_byte(cfg_phys, offset)
                    .map(|b| format!("{b}\n"))
                    .ok_or(FsError::InvalidData)
            });
        }
        // `reset_subordinate_store` (`DEVICE_ATTR_WO`): CAP_SYS_ADMIN,
        // then `kstrtoul(buf, 0)` (any failure -EINVAL); nonzero resets the
        // bus below the bridge.
        add_store_attr(kobj, "reset_subordinate", 0o200, move |buf| {
            if !crate::caller_capable(CAP_SYS_ADMIN) {
                return Err(FsError::OperationNotPermitted);
            }
            let value = kstrtoul0(buf).map_err(|_| FsError::InvalidData)?;
            narf_bus::pci_bus_reset::reset_subordinate_store(
                &super::pci_bus::authority(),
                &device,
                value,
            )
            .map_err(errno)
        });
    }
}

/// `find_smbios_instance_string`: the SMBIOS type 41 (Onboard Devices
/// Extended Information) entry at this function's segment, bus and devfn
/// — enabled entries only (`dmi_save_extended_devices`), the last such
/// entry first (`dmi_devices` is built by prepending), designation strings
/// of only spaces read as empty (`dmi_string_nosave`).
fn smbios_onboard(addr: PcieAddr) -> Option<(String, u8)> {
    use narf_firmware_smbios::{SmbiosOnboardExt, MAX_ONBOARD_EXT};
    let mut buf = [SmbiosOnboardExt::ZERO; MAX_ONBOARD_EXT];
    let n = narf_firmware_smbios::copy_onboard_ext(&mut buf);
    let devfn = (addr.device << 3) | addr.function;
    let e = buf[..n].iter().rev().find(|e| {
        e.device_type & 0x80 != 0
            && e.segment_group == addr.segment
            && e.bus == addr.bus
            && e.dev_func == devfn
    })?;
    let len = e
        .reference_designation
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(e.reference_designation.len());
    let raw = &e.reference_designation[..len];
    let name = if raw.iter().all(|&b| b == b' ') {
        String::new()
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    Some((name, e.device_type_instance))
}

/// The attributes whose visibility depends on the function's ACPI
/// companion: `label` / `index` / `acpi_index` and `reset` /
/// `reset_method` (whose methods include `acpi`). NARF resolves companions
/// once the platform delegates its power authority, after the first
/// populate; the ACPI owner installs this as a PCI function hook then
/// ([`super::install_pci_function_hook`]), which re-runs it for every
/// published function.
pub fn firmware_attrs(kobj: &TcbArc<Kobject>, device: BusDevice) {
    let BusKind::Pcie { addr, .. } = device.kind else {
        return;
    };
    labels(kobj, device, addr);
    reset_attrs(kobj, device);
}

fn labels(kobj: &TcbArc<Kobject>, device: BusDevice, addr: PcieAddr) {
    use narf_bus::pci_firmware;
    // `acpi_attr_is_visible`: the companion implements the PCI firmware
    // `_DSM` device name and returns a well-formed package. The SMBIOS
    // group is hidden then (`smbios_attr_is_visible`).
    if let Some(name) = pci_firmware::acpi_name(&device) {
        kobject_remove_attr(kobj, "index");
        kobject_remove_attr(kobj, "label");
        if name.index.is_some() {
            kobject_add_fallible_attr(kobj, "acpi_index", move || {
                pci_firmware::acpi_name(&device)
                    .and_then(|n| n.index)
                    .map(|i| format!("{i}\n"))
                    .ok_or(FsError::Io(narf_block::BlockError::IOError))
            });
        }
        if name.index.is_some() && name.label.is_some() {
            kobject_add_fallible_attr(kobj, "label", move || {
                pci_firmware::acpi_name(&device)
                    .and_then(|n| n.label)
                    .map(|l| format!("{l}\n"))
                    .ok_or(FsError::Io(narf_block::BlockError::IOError))
            });
        }
        return;
    }
    kobject_remove_attr(kobj, "acpi_index");
    // `smbios_attr_is_visible`: an SMBIOS onboard device with a non-empty
    // designation.
    if let Some((name, instance)) = smbios_onboard(addr) {
        if !name.is_empty() {
            kobject_add_attr(kobj, "label", move || format!("{name}\n"));
            kobject_add_attr(kobj, "index", move || format!("{}\n", i32::from(instance)));
        }
    }
}

fn reset_attrs(kobj: &TcbArc<Kobject>, device: BusDevice) {
    // `pci_dev_reset_attr_is_visible`: a reset method was found when the
    // function was added.
    if narf_bus::pci_reset::reset_supported_at_add(&device) {
        add_store_attr(kobj, "reset", 0o200, move |buf| {
            let value = kstrtoul0(buf)?;
            narf_bus::pci_reset::reset_store(&super::pci_bus::authority(), &device, value)
                .map_err(errno)
        });
        add_rw_attr(
            kobj,
            "reset_method",
            0o644,
            move || narf_bus::pci_reset::reset_method_show(&device),
            move |buf| narf_bus::pci_reset::reset_method_store(&device, buf).map_err(errno),
        );
    }
}

fn control(kobj: &TcbArc<Kobject>, device: BusDevice) {
    let addr = device.addr;
    // `enable_show` / `enable_store`.
    add_rw_attr(
        kobj,
        "enable",
        0o644,
        move || format!("{}\n", narf_bus::pci_enable::enable_count(addr)),
        move |buf| {
            let value = kstrtoul0(buf)?;
            narf_bus::pci_enable::enable_store(&device, value).map_err(errno)
        },
    );
    // `remove_store`: any nonzero value removes the function and the
    // functions below it.
    add_store_attr(kobj, "remove", 0o220, move |buf| {
        if kstrtoul0(buf)? != 0 {
            narf_bus::pci_remove::remove(&super::pci_bus::authority(), &device).map_err(errno)?;
        }
        Ok(())
    });
    // `dev_rescan_store`: rescan the bus the function sits on.
    add_store_attr(kobj, "rescan", 0o200, move |buf| {
        if kstrtoul0(buf)? != 0 {
            narf_bus::pci_remove::rescan_device_bus(&super::pci_bus::authority(), &device)
                .map_err(errno)?;
        }
        Ok(())
    });
    // `driver_override` (`bus_type::driver_override`).
    add_rw_attr(
        kobj,
        "driver_override",
        0o644,
        move || narf_bus::pci_driver_core::driver_override_show(addr),
        move |buf| narf_bus::pci_driver_core::set_driver_override(addr, buf).map_err(errno),
    );
}

/// The sized resources the `resource` file printed (`0x%016llx 0x%016llx
/// 0x%016llx` per line), recorded once in the bus crate so nothing sizes the
/// BARs again.
fn parse_resource_file(text: &str) -> Option<Resources> {
    let mut out = [PciResource::default(); 7];
    let mut lines = text.lines();
    for slot in out.iter_mut() {
        let mut fields = lines
            .next()?
            .split_ascii_whitespace()
            .map(|f| u64::from_str_radix(f.trim_start_matches("0x"), 16).ok());
        *slot = PciResource {
            start: fields.next()??,
            end: fields.next()??,
            flags: fields.next()??,
        };
    }
    Some(out)
}

const RESOURCE_NAMES: [&str; 6] = [
    "resource0",
    "resource1",
    "resource2",
    "resource3",
    "resource4",
    "resource5",
];
const RESOURCE_WC_NAMES: [&str; 6] = [
    "resource0_wc",
    "resource1_wc",
    "resource2_wc",
    "resource3_wc",
    "resource4_wc",
    "resource5_wc",
];

fn empty_bin_read() -> super::BinAttrRead {
    Arc::new(|_, _| 0)
}

fn eio() -> FsError {
    FsError::Io(narf_block::BlockError::IOError)
}

/// `pci_mmap_resource`: a memory BAR maps uncached (`pgprot_device`) or,
/// for `_wc`, write-combined. A BAR a driver has claimed is refused, as
/// `iomem_is_exclusive` refuses busy regions under
/// `CONFIG_IO_STRICT_DEVMEM`.
fn mem_mmap(device: BusDevice, res: PciResource, wc: bool) -> bin_ops::BinMmapFn {
    Arc::new(move || {
        if narf_bus::pci_driver_core::bound_driver(device.addr).is_some() {
            return Err(FsError::InvalidData);
        }
        Ok(BinMmap {
            phys: res.start,
            len: res.len(),
            memory_type: if wc {
                narf_memory::MemoryType::WriteCombining
            } else {
                narf_memory::MemoryType::Uncached
            },
        })
    })
}

fn resources(kobj: &TcbArc<Kobject>, device: BusDevice) {
    let Some(text) = kobj.attr_show("resource") else {
        return;
    };
    if let Some(res) = parse_resource_file(&text) {
        narf_bus::pci_resources::record(device.addr, res);
    }
    let Some(res) = narf_bus::pci_resources::resources(device.addr) else {
        return;
    };
    for (bar, r) in res.iter().take(6).copied().enumerate() {
        let len = r.len();
        if len == 0 {
            continue;
        }
        if r.flags & IORESOURCE_IO != 0 {
            // `pci_dev_resource_io_attr`: port I/O through read/write; no
            // mmap of I/O space (`pci_mmap_resource_io_unsupported`).
            let name = RESOURCE_NAMES[bar];
            kobject_add_sized_bin_attr(kobj, name, 0o600, len, empty_bin_read());
            let (start, end) = (r.start, r.end);
            let io_err = |e| match e {
                narf_bus::pci_resource_io::ResourceIoError::Invalid => FsError::InvalidData,
                narf_bus::pci_resource_io::ResourceIoError::NoIoPorts => FsError::NoDeviceAddress,
            };
            bin_ops::set(
                kobj,
                name,
                BinOps {
                    read: Some(Arc::new(move |off, buf| {
                        narf_bus::pci_resource_io::resource_io(start, end, off, buf, false)
                            .map_err(io_err)
                    })),
                    write: Some(Arc::new(move |off, buf| {
                        let mut tmp = buf.to_vec();
                        narf_bus::pci_resource_io::resource_io(start, end, off, &mut tmp, true)
                            .map_err(io_err)
                    })),
                    mmap: Some(Arc::new(|| Err(FsError::InvalidData))),
                },
            );
        } else if r.flags & IORESOURCE_MEM != 0 {
            // `pci_dev_resource_uc_attr`: mmap only; read and write have no
            // callback (`-EIO`).
            let name = RESOURCE_NAMES[bar];
            kobject_add_sized_bin_attr(kobj, name, 0o600, len, empty_bin_read());
            bin_ops::set(
                kobj,
                name,
                BinOps {
                    read: Some(Arc::new(|_, _| Err(eio()))),
                    write: Some(Arc::new(|_, _| Err(eio()))),
                    mmap: Some(mem_mmap(device, r, false)),
                },
            );
            if r.flags & IORESOURCE_PREFETCH != 0 {
                let name = RESOURCE_WC_NAMES[bar];
                kobject_add_sized_bin_attr(kobj, name, 0o600, len, empty_bin_read());
                bin_ops::set(
                    kobj,
                    name,
                    BinOps {
                        read: Some(Arc::new(|_, _| Err(eio()))),
                        write: Some(Arc::new(|_, _| Err(eio()))),
                        mmap: Some(mem_mmap(device, r, true)),
                    },
                );
            }
        }
    }
}

fn rom(kobj: &TcbArc<Kobject>, device: BusDevice) {
    // `pci_dev_rom_attr_is_visible`: the function has a ROM BAR.
    let size = narf_bus::pci_rom::rom_size(&device);
    if size == 0 {
        return;
    }
    kobject_add_sized_bin_attr(kobj, "rom", 0o600, size, empty_bin_read());
    bin_ops::set(
        kobj,
        "rom",
        BinOps {
            read: Some(Arc::new(move |off, buf| {
                narf_bus::pci_rom::rom_read(&device, off, buf).map_err(errno)
            })),
            write: Some(Arc::new(move |off, buf| {
                narf_bus::pci_rom::rom_write(&device, off, buf);
                Ok(buf.len())
            })),
            mmap: None,
        },
    );
}

fn aer(kobj: &TcbArc<Kobject>, device: BusDevice) {
    use narf_bus::pcie_aer_stats as stats;
    // `aer_stats_attrs_are_visible`: functions with AER (`aer_info`); the
    // root-port totals on Root Ports and RC Event Collectors only.
    if !stats::has_aer(&device) {
        return;
    }
    let addr = device.addr;
    kobject_add_attr(kobj, "aer_dev_correctable", move || {
        stats::dev_correctable(addr)
    });
    kobject_add_attr(kobj, "aer_dev_fatal", move || stats::dev_fatal(addr));
    kobject_add_attr(kobj, "aer_dev_nonfatal", move || stats::dev_nonfatal(addr));
    if stats::is_rootport(&device) {
        kobject_add_attr(kobj, "aer_rootport_total_err_cor", move || {
            format!("{}\n", stats::rootport_totals(addr).0)
        });
        kobject_add_attr(kobj, "aer_rootport_total_err_fatal", move || {
            format!("{}\n", stats::rootport_totals(addr).1)
        });
        kobject_add_attr(kobj, "aer_rootport_total_err_nonfatal", move || {
            format!("{}\n", stats::rootport_totals(addr).2)
        });
    }
}

/// `msi_irqs/`: one `<irq>` file per allocated MSI / MSI-X vector, reading
/// `msi` or `msix` (`msi_mode_show`); the directory exists while the
/// function has vectors (`msi_sysfs_populate_desc` /
/// `msi_sysfs_remove_desc`).
pub(super) fn sync_msi_irqs(kobj: &TcbArc<Kobject>, addr: PcieAddr) {
    let vectors = narf_interrupts::irq_desc::msi_vectors_of(&narf_bus::pci_name(addr));
    if vectors.is_empty() {
        kobj.remove_child("msi_irqs");
        return;
    }
    let dir = get_or_create_child(kobj, "msi_irqs");
    let wanted: Vec<String> = vectors.iter().map(|(v, _)| v.to_string()).collect();
    for name in dir.attr_names() {
        if !wanted.iter().any(|w| w == name) {
            kobject_remove_attr(&dir, name);
        }
    }
    for (vector, msix) in vectors {
        let mode = if msix { "msix\n" } else { "msi\n" };
        let name: &'static str = leak_name(vector);
        kobject_add_attr(&dir, name, move || mode.to_string());
    }
}

/// Attribute names are `&'static str`; the 256 vector numbers are interned
/// once.
fn leak_name(vector: u8) -> &'static str {
    static NAMES: narf_lib::sync::IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u8, &'static str)>> =
        narf_lib::sync::IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
    let mut g = NAMES.lock();
    if let Some((_, n)) = g.iter().find(|(v, _)| *v == vector) {
        return n;
    }
    let n: &'static str = alloc::boxed::Box::leak(vector.to_string().into_boxed_str());
    g.push((vector, n));
    n
}

/// The `iommu_group` link (`iommu_group_add_device`:
/// `../../../kernel/iommu_groups/<n>` from the function's kobject).
pub(super) fn sync_iommu_group_link(kobj: &TcbArc<Kobject>, device: &BusDevice) {
    match narf_bus::iommu_group::group_id(device) {
        Some(id) => kobj.add_symlink("iommu_group", format!("../../../kernel/iommu_groups/{id}")),
        None => {
            kobj.remove_symlink("iommu_group");
        }
    }
}
