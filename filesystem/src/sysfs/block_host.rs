// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux device-model ABI: drivers/base/core.c (device_add_class_symlinks,
// dev_uevent), fs/kernfs/symlink.c (kernfs_get_target_path),
// drivers/nvme/host/{core.c,sysfs.c} (nvme_class_uevent, nvme_dev_attrs),
// drivers/virtio/virtio.c (virtio_dev_attrs, virtio_uevent),
// drivers/scsi/{scsi_sysfs.c,hosts.c} and drivers/ata/{libata-transport.c,
// libata-scsi.c} (ata_tport_add, ata_scsiop_inq_std).
// Linux kernel credits: see LICENSES.md.

//! The physical device a whole disk hangs off.
//!
//! Linux parents every gendisk under the device that produced it, and udev's
//! `path_id` and lsblk walk that chain: an NVMe namespace sits under its
//! controller (`<pci>/nvme/nvme0/nvme0n1`), a virtio disk under its virtio
//! device (`<pci>/virtio0/block/vda`), a SATA disk under libata's SCSI
//! translation (`<pci>/ata1/host0/target0:0:0/0:0:0:0/block/sda`). Drivers
//! describe those parents here, before they register the disk; the block
//! projection ([`super::refresh_block_devices`]) builds the chain and places
//! the disk in it. A disk no driver describes stays a virtual device
//! (`/sys/devices/virtual/block`), as Linux places dm, loop, zram and ram.

use crate::tcb_map::{ArenaString, TcbMap};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_block::scsi::PDT_CD_DVD;
use narf_block::scsi_device::{self, ScsiInfo};
use narf_bus::PcieAddr;
use narf_lib::sync::IrqSafeSpinLock;

use super::{
    add_writable_uevent, class_register, get_or_create_child, get_root, kobject_add_attr,
    kobject_add_writable_attr, kstrtoull10, pci_host_name, pci_slot_name, Kobject,
};

/// An NVMe controller: Linux `nvme_ctrl.ctrl_device`, class `nvme`.
#[derive(Clone, Debug)]
pub struct NvmeController {
    /// Probe-order instance: the controller is `nvme<instance>`.
    pub instance: u32,
    /// The PCI function the controller is.
    pub pci: PcieAddr,
    /// Identify Controller MN, SN and FR as the device returned them
    /// (space padded): Linux shows the whole field.
    pub model: [u8; 40],
    pub serial: [u8; 20],
    pub firmware_rev: [u8; 8],
    /// Identify Controller CNTLID.
    pub cntlid: u16,
    /// Identify Controller CNTRLTYPE (byte 111): 1 = I/O, 2 =
    /// discovery, 3 = admin, anything else shows `reserved`
    /// (Linux `cntrltype_show`).
    pub cntrltype: u8,
    /// Identify Controller SUBNQN (bytes 768..1024).
    pub subsysnqn: [u8; 256],
    /// Programmed I/O submission-queue depth (`sqsize`).
    pub sqsize: u32,
    /// `/dev/nvme<instance>`'s device number.
    pub devt: (u32, u32),
    /// The controller's live `nvme_ctrl_state` name, by instance.
    pub state: fn(u32) -> &'static str,
    /// APST exit-latency budget by instance (Linux
    /// `ps_max_latency_us` show).
    pub ps_max_latency_us: fn(u32) -> u64,
    /// Record a new APST budget and reconfigure the controller
    /// (Linux `ps_max_latency_us` store); `false` refuses the
    /// write.
    pub set_ps_max_latency_us: fn(u32, u64) -> bool,
    /// Reset the controller (Linux write-only `reset_controller`);
    /// `false` refuses the write.
    pub reset_controller: fn(u32) -> bool,
    /// Rescan namespaces (Linux write-only `rescan_controller`).
    pub rescan_controller: fn(u32) -> bool,
}

/// A virtio device on a virtio-pci function: Linux `struct virtio_device`.
#[derive(Clone, Debug)]
pub struct VirtioDevice {
    pub pci: PcieAddr,
    /// `virtio<index>`, from [`alloc_virtio_index`].
    pub index: u32,
    /// Virtio device id (`VIRTIO_ID_BLOCK` = 2) and vendor (the PCI
    /// subsystem vendor), `virtio_device_id`.
    pub device: u32,
    pub vendor: u32,
    /// Bound driver name (`virtio_blk`).
    pub driver: &'static str,
    /// The negotiated feature bits (`virtio_device::features`), fixed once
    /// FEATURES_OK is set.
    pub features: [u64; 2],
    /// Live read of the device status register.
    pub status: fn() -> u8,
}

/// A SATA disk behind an AHCI port, as libata presents it through SCSI:
/// one `ata_port`, one `Scsi_Host` per port, the disk at target 0 LUN 0.
#[derive(Clone, Debug)]
pub struct AtaDisk {
    pub pci: PcieAddr,
    /// `ata<print_id>` (from [`alloc_ata_ports`]).
    pub print_id: u32,
    /// The port's `port_no` attribute: its index on the host, from 1.
    pub port_no: u32,
    /// The device on the port: 1 for the slave of a parallel channel.
    pub devno: u32,
    /// `host<host_no>` (from [`alloc_ata_ports`]).
    pub host_no: u32,
    /// IDENTIFY model (words 27–46) and firmware revision (words 23–26).
    pub model: String,
    pub firmware: String,
    /// The SCSI host template's `proc_name` (`"ahci"`).
    pub proc_name: &'static str,
}

/// The parent of a disk its driver names explicitly.
#[derive(Clone, Debug)]
pub enum DiskHost {
    Virtio(VirtioDevice),
    Ata(AtaDisk),
    /// The logical unit a SCSI disk or CD-ROM drive is. The same as is given
    /// to [`scsi_device::add`], with [`ScsiInfo::disk`] set.
    Scsi(ScsiInfo),
}

static NVME_CONTROLLERS: IrqSafeSpinLock<TcbMap<u32, NvmeController>> =
    IrqSafeSpinLock::new(TcbMap::new());
static DISK_HOSTS: IrqSafeSpinLock<TcbMap<ArenaString, DiskHost>> =
    IrqSafeSpinLock::new(TcbMap::new());

/// Linux `virtio_index_ida`.
static NEXT_VIRTIO_INDEX: AtomicU32 = AtomicU32::new(0);
/// Linux `ata_print_id` (first port is `ata1`).
static NEXT_ATA_PRINT_ID: AtomicU32 = AtomicU32::new(1);

/// Publish NVMe controller `c` (replacing an earlier record of the same
/// instance). Its namespaces register with a `DiskIdentity` naming the
/// controller and are placed under it.
pub fn publish_nvme_controller(c: NvmeController) {
    let instance = c.instance;
    NVME_CONTROLLERS.lock().insert(instance, c.clone());
    materialize_nvme(&c);
}

/// Withdraw NVMe controller `instance` (removal, or before a re-publish).
pub fn unpublish_nvme_controller(instance: u32) {
    let Some(c) = NVME_CONTROLLERS.lock().remove(&instance) else {
        return;
    };
    let name = format!("nvme{instance}");
    let root = get_root();
    if let Some(glue) = root
        .get_child("devices")
        .and_then(|d| d.get_child(&pci_host_name(c.pci)))
        .and_then(|h| h.get_child(&pci_slot_name(c.pci)))
        .and_then(|f| f.get_child("nvme"))
    {
        glue.remove_child(&name);
    }
    class_register("nvme").remove_symlink(&name);
    if let Some(chr) = root.get_child("dev").and_then(|d| d.get_child("char")) {
        chr.remove_symlink(&format!("{}:{}", c.devt.0, c.devt.1));
    }
}

/// Name the physical parent of whole disk `disk`; call before registering
/// it. Replaces an earlier parent of the same name.
pub fn set_disk_host(disk: &str, host: DiskHost) {
    DISK_HOSTS
        .lock()
        .insert(ArenaString::copy_from_str(disk), host);
}

/// Forget the parent of `disk`.
pub fn clear_disk_host(disk: &str) {
    DISK_HOSTS.lock().remove(disk);
}

/// The next `virtio<N>` index (Linux `register_virtio_device`).
pub fn alloc_virtio_index() -> u32 {
    NEXT_VIRTIO_INDEX.fetch_add(1, Ordering::Relaxed)
}

/// Reserve `n_ports` ATA ports: libata numbers every port of a host,
/// populated or not (`ata_host_register`), and gives each its own SCSI
/// host (`ata_scsi_add_hosts`). Returns the first port's `ata` print id
/// and SCSI host number; port `i` takes `+ i` of each.
pub fn alloc_ata_ports(n_ports: u32) -> (u32, u32) {
    (
        NEXT_ATA_PRINT_ID.fetch_add(n_ports, Ordering::Relaxed),
        scsi_device::alloc_host_numbers(n_ports),
    )
}

/// Where a whole disk is placed: the directory holding its kobject and the
/// parent device its `device` link names, both below `/sys/devices`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Placement {
    pub dir: String,
    pub device: Option<String>,
}

/// Linux puts devices with no parent under `/sys/devices/virtual/<class>`.
pub(super) const VIRTUAL_BLOCK: &str = "virtual/block";

fn virtual_placement() -> Placement {
    Placement {
        dir: VIRTUAL_BLOCK.to_string(),
        device: None,
    }
}

/// The directory of a PCI function below `/sys/devices`
/// ([`ScsiInfo::sysfs_parent`] of what is on a SCSI host adapter).
pub fn pci_path(pci: PcieAddr) -> String {
    format!("{}/{}", pci_host_name(pci), pci_slot_name(pci))
}

fn nvme_dir(c: &NvmeController) -> String {
    format!("{}/nvme/nvme{}", pci_path(c.pci), c.instance)
}

fn virtio_dir(v: &VirtioDevice) -> String {
    format!("{}/virtio{}", pci_path(v.pci), v.index)
}

fn scsi_device_dir(a: &AtaDisk) -> String {
    let (h, t) = (a.host_no, a.devno);
    format!(
        "{}/ata{}/host{h}/target{h}:0:{t}/{h}:0:{t}:0",
        pci_path(a.pci),
        a.print_id
    )
}

/// The directory of a logical unit.
fn scsi_dir(info: &ScsiInfo) -> String {
    let (h, c, t) = (info.host_no, info.channel, info.id);
    format!(
        "{}/host{h}/target{h}:{c}:{t}/{}",
        info.sysfs_parent,
        info.name()
    )
}

/// The NVMe controller a namespace's identity names, if it is published.
fn nvme_controller_of(entry: &narf_block::RegisteredBlockDevice) -> Option<NvmeController> {
    let id = entry
        .identity
        .as_ref()
        .filter(|id| id.transport == "nvme")?;
    let instance: u32 = id.controller.strip_prefix("nvme")?.parse().ok()?;
    NVME_CONTROLLERS.lock().get(&instance).cloned()
}

/// Where whole disk `entry` belongs. Only a disk with no registry parent
/// has a physical parent: a decrypted view stacked on a partition is a
/// virtual (device-mapper) disk even though it inherits the identity.
pub(super) fn placement(entry: &narf_block::RegisteredBlockDevice) -> Placement {
    if entry.parent.is_some() {
        return virtual_placement();
    }
    let host = DISK_HOSTS.lock().get(entry.name).cloned();
    match host {
        Some(DiskHost::Virtio(v)) => {
            let dev = virtio_dir(&v);
            Placement {
                dir: format!("{dev}/block"),
                device: Some(dev),
            }
        }
        Some(DiskHost::Ata(a)) => {
            let dev = scsi_device_dir(&a);
            Placement {
                dir: format!("{dev}/block"),
                device: Some(dev),
            }
        }
        Some(DiskHost::Scsi(info)) => {
            let dev = scsi_dir(&info);
            Placement {
                dir: format!("{dev}/block"),
                device: Some(dev),
            }
        }
        None => match nvme_controller_of(entry) {
            Some(c) => {
                let dev = nvme_dir(&c);
                Placement {
                    dir: dev.clone(),
                    device: Some(dev),
                }
            }
            None => virtual_placement(),
        },
    }
}

/// Build the parent chain of whole disk `entry` (idempotent).
pub(super) fn materialize(entry: &narf_block::RegisteredBlockDevice) {
    if entry.parent.is_some() {
        return;
    }
    let host = DISK_HOSTS.lock().get(entry.name).cloned();
    match host {
        Some(DiskHost::Virtio(v)) => materialize_virtio(&v),
        Some(DiskHost::Ata(a)) => materialize_ata(&a),
        Some(DiskHost::Scsi(info)) => {
            if let Some(sdev) = materialize_scsi(&info) {
                let _ = get_or_create_child(&sdev, "block");
            }
        }
        None => {
            if let Some(c) = nvme_controller_of(entry) {
                materialize_nvme(&c);
            }
        }
    }
}

/// Build every published NVMe controller (one may have no namespace).
pub(super) fn materialize_controllers() {
    let all: Vec<_> = NVME_CONTROLLERS.lock().values().cloned().collect();
    for c in &all {
        materialize_nvme(c);
    }
}

/// The kobject at `path` below `/sys/devices`, if it exists.
pub(super) fn lookup(devices: &TcbArc<Kobject>, path: &str) -> Option<TcbArc<Kobject>> {
    path.split('/')
        .try_fold(devices.clone(), |node, part| node.get_child(part))
}

/// The kobject at `path` below `/sys/devices`, created as needed.
pub(super) fn ensure(devices: &TcbArc<Kobject>, path: &str) -> TcbArc<Kobject> {
    path.split('/').fold(devices.clone(), |node, part| {
        get_or_create_child(&node, part)
    })
}

/// The symlink text from directory `from` to `target` (both `/sys/...`),
/// as kernfs writes it (`kernfs_get_target_path`): up from `from` to the
/// nearest directory that contains `target`'s parent, then down.
pub(crate) fn rel_link(from: &str, target: &str) -> String {
    let from: Vec<&str> = from.split('/').filter(|s| !s.is_empty()).collect();
    let to: Vec<&str> = target.split('/').filter(|s| !s.is_empty()).collect();
    let parent = &to[..to.len().saturating_sub(1)];
    let common = from.iter().zip(parent).take_while(|(a, b)| a == b).count();
    let mut out = String::new();
    for _ in common..from.len() {
        out.push_str("../");
    }
    out.push_str(&to[common..].join("/"));
    out
}

fn devices_dir() -> TcbArc<Kobject> {
    get_or_create_child(&get_root(), "devices")
}

/// A device directory: `uevent` plus a `subsystem` link to `subsystem`
/// (a `/sys/bus/<bus>` or `/sys/class/<class>` path), when it has one.
fn device_node(
    parent: &TcbArc<Kobject>,
    name: &str,
    uevent: String,
    subsystem: Option<&str>,
) -> TcbArc<Kobject> {
    let node = get_or_create_child(parent, name);
    add_writable_uevent(&node, uevent);
    if let Some(subsystem) = subsystem {
        node.add_symlink("subsystem", rel_link(&node.path(), subsystem));
    }
    node
}

/// A class device of `class` named `name` under `parent`, with the
/// `/sys/class/<class>/<name>` and `device` links (`device_add`).
fn class_device(
    parent: &TcbArc<Kobject>,
    class: &'static str,
    name: &str,
    uevent: String,
) -> TcbArc<Kobject> {
    let glue = get_or_create_child(parent, class);
    let node = device_node(&glue, name, uevent, Some(&format!("/sys/class/{class}")));
    node.add_symlink("device", rel_link(&node.path(), &parent.path()));
    class_register(class).add_symlink(name, rel_link(&format!("/sys/class/{class}"), &node.path()));
    node
}

/// A bus device's `/sys/bus/<bus>/devices/<name>` link and, when bound,
/// its `driver` link and the driver's back-link.
fn bus_links(node: &TcbArc<Kobject>, bus: &str, driver: Option<&str>) {
    let root = get_root();
    let bus_dir = get_or_create_child(&get_or_create_child(&root, "bus"), bus);
    let devices = get_or_create_child(&bus_dir, "devices");
    devices.add_symlink(node.name.clone(), rel_link(&devices.path(), &node.path()));
    if let Some(driver) = driver {
        let drv = get_or_create_child(&get_or_create_child(&bus_dir, "drivers"), driver);
        drv.add_symlink(node.name.clone(), rel_link(&drv.path(), &node.path()));
        node.add_symlink("driver", rel_link(&node.path(), &drv.path()));
    }
}

fn const_attr(node: &Kobject, name: &'static str, value: String) {
    kobject_add_attr(node, name, move || value.clone());
}

/// `"%.*s\n"` of a fixed-size identify field: up to the first NUL.
fn fixed_str(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    format!("{}\n", String::from_utf8_lossy(&field[..end]))
}

/// Linux `cntrltype_show` strings for Identify CNTRLTYPE.
fn cntrltype_str(cntrltype: u8) -> &'static str {
    match cntrltype {
        1 => "io",
        2 => "discovery",
        3 => "admin",
        _ => "reserved",
    }
}

fn materialize_nvme(c: &NvmeController) {
    let devices = devices_dir();
    let pci = ensure(&devices, &pci_path(c.pci));
    let name = format!("nvme{}", c.instance);
    let (major, minor) = c.devt;
    // `dev_uevent` (MAJOR/MINOR/DEVNAME) then `nvme_class_uevent`; a PCIe
    // controller has no fabrics options, so NVME_TRTYPE is all it adds.
    let node = class_device(
        &pci,
        "nvme",
        &name,
        format!("MAJOR={major}\nMINOR={minor}\nDEVNAME={name}\nNVME_TRTYPE=pcie\n"),
    );
    const_attr(&node, "dev", format!("{major}:{minor}\n"));
    const_attr(&node, "model", fixed_str(&c.model));
    const_attr(&node, "serial", fixed_str(&c.serial));
    const_attr(&node, "firmware_rev", fixed_str(&c.firmware_rev));
    const_attr(&node, "cntlid", format!("{}\n", c.cntlid));
    const_attr(
        &node,
        "cntrltype",
        format!("{}\n", cntrltype_str(c.cntrltype)),
    );
    // Remaining `nvme_dev_attrs` identity attrs (tracker #3752):
    // cnum is the controller instance, subsysnqn the Identify
    // SUBNQN field, sqsize the programmed I/O SQ depth, and
    // numa_node -1 (no node affinity is recorded for the PCI
    // function, which is what Linux reports then).
    const_attr(&node, "cnum", format!("{}\n", c.instance));
    const_attr(&node, "subsysnqn", fixed_str(&c.subsysnqn));
    const_attr(&node, "sqsize", format!("{}\n", c.sqsize));
    const_attr(&node, "numa_node", "-1\n".to_string());
    // `nvme_pci_ctrl_ops.name` and `nvme_pci_get_address`.
    const_attr(&node, "transport", "pcie\n".to_string());
    const_attr(&node, "address", format!("{}\n", pci_slot_name(c.pci)));
    let (state, instance) = (c.state, c.instance);
    kobject_add_attr(&node, "state", move || format!("{}\n", state(instance)));
    // `ps_max_latency_us` (Linux `nvme_dev_attrs`, 0644): show the
    // APST budget, store reconfigures APST (0 disables it).
    let (show_ps, set_ps, instance) = (c.ps_max_latency_us, c.set_ps_max_latency_us, c.instance);
    kobject_add_writable_attr(
        &node,
        "ps_max_latency_us",
        move || format!("{}\n", show_ps(instance)),
        move |buf| {
            let value = kstrtoull10(buf)?;
            if set_ps(instance, value) {
                Ok(())
            } else {
                Err(crate::FsError::Io(narf_block::BlockError::IOError))
            }
        },
    );
    // `reset_controller` / `rescan_controller` (Linux
    // `nvme_dev_attrs`, DEVICE_ATTR_WO 0200): any write triggers
    // the synchronous reset/rescan; read is refused.
    for (attr, store) in [
        ("reset_controller", c.reset_controller),
        ("rescan_controller", c.rescan_controller),
    ] {
        let instance = c.instance;
        kobject_add_writable_attr(&node, attr, alloc::string::String::new, move |_buf| {
            if store(instance) {
                Ok(())
            } else {
                Err(crate::FsError::Io(narf_block::BlockError::IOError))
            }
        });
        node.modes.lock().insert(attr, 0o200);
    }
    let root = get_root();
    let chr = get_or_create_child(&get_or_create_child(&root, "dev"), "char");
    chr.add_symlink(
        format!("{major}:{minor}"),
        rel_link(&chr.path(), &node.path()),
    );
}

/// Build the directory of a virtio device that is no disk, and return it,
/// below `/sys/devices` ([`ScsiInfo::sysfs_parent`] of what is on it).
pub fn publish_virtio_device(v: &VirtioDevice) -> String {
    materialize_virtio(v);
    virtio_dir(v)
}

fn materialize_virtio(v: &VirtioDevice) {
    let devices = devices_dir();
    let pci = ensure(&devices, &pci_path(v.pci));
    let modalias = format!("virtio:d{:08X}v{:08X}", v.device, v.vendor);
    // `dev_uevent` (DRIVER) then `virtio_uevent` (MODALIAS).
    let node = device_node(
        &pci,
        &format!("virtio{}", v.index),
        format!("DRIVER={}\nMODALIAS={modalias}\n", v.driver),
        Some("/sys/bus/virtio"),
    );
    const_attr(&node, "device", format!("0x{:04x}\n", v.device));
    const_attr(&node, "vendor", format!("0x{:04x}\n", v.vendor));
    const_attr(&node, "modalias", format!("{modalias}\n"));
    // `features_show`: one character per bit, VIRTIO_FEATURES_BITS of them.
    let mut features: String = (0..128)
        .map(|bit| {
            if v.features[bit / 64] & (1u64 << (bit % 64)) != 0 {
                '1'
            } else {
                '0'
            }
        })
        .collect();
    features.push('\n');
    const_attr(&node, "features", features);
    let status = v.status;
    kobject_add_attr(&node, "status", move || format!("0x{:08x}\n", status()));
    bus_links(&node, "virtio", Some(v.driver));
}

/// The SCSI INQUIRY model libata builds from IDENTIFY: the first 16
/// characters of the ATA model (`ata_scsiop_inq_std`), shown `"%.16s"`.
fn inquiry_model(model: &str) -> String {
    let mut b = [b' '; 16];
    for (slot, byte) in b.iter_mut().zip(model.bytes()) {
        *slot = byte;
    }
    format!("{}\n", String::from_utf8_lossy(&b))
}

/// The INQUIRY revision libata builds: firmware characters 5–8 unless
/// blank, then 1–4, then `"n/a "` (`ata_scsiop_inq_std`).
fn inquiry_rev(firmware: &str) -> String {
    let mut fw = [b' '; 8];
    for (slot, byte) in fw.iter_mut().zip(firmware.bytes()) {
        *slot = byte;
    }
    let mut rev = [fw[4], fw[5], fw[6], fw[7]];
    if rev == *b"    " {
        rev = [fw[0], fw[1], fw[2], fw[3]];
    }
    if rev[0] == 0 || rev[0] == b' ' {
        rev = *b"n/a ";
    }
    format!("{}\n", String::from_utf8_lossy(&rev))
}

/// Build the port `ata<print_id>` of the controller at `pci`, and return its
/// directory below `/sys/devices` ([`ScsiInfo::sysfs_parent`] of its device).
pub fn publish_ata_port(pci: PcieAddr, print_id: u32, port_no: u32) -> String {
    let dir = pci_path(pci);
    let pci = ensure(&devices_dir(), &dir);
    // The ata_port transport device has no bus or class: its uevent is
    // filtered (`dev_uevent_filter`), so the file reads empty.
    let port = device_node(&pci, &format!("ata{print_id}"), String::new(), None);
    let port_class = class_device(&port, "ata_port", &port.name, String::new());
    const_attr(&port_class, "port_no", format!("{port_no}\n"));
    format!("{dir}/{}", port.name)
}

/// Build the host, target and device directories of a SCSI device, and return
/// the last one; `None` if it has no parent to be under.
pub(crate) fn materialize_scsi(info: &ScsiInfo) -> Option<TcbArc<Kobject>> {
    if info.sysfs_parent.is_empty() {
        return None;
    }
    let port = ensure(&devices_dir(), &info.sysfs_parent);
    let h = info.host_no;
    let host = device_node(
        &port,
        &format!("host{h}"),
        "DEVTYPE=scsi_host\n".to_string(),
        Some("/sys/bus/scsi"),
    );
    bus_links(&host, "scsi", None);
    let host_class = class_device(&host, "scsi_host", &host.name, String::new());
    const_attr(&host_class, "proc_name", format!("{}\n", info.proc_name));
    let target = device_node(
        &host,
        &format!("target{h}:{}:{}", info.channel, info.id),
        "DEVTYPE=scsi_target\n".to_string(),
        Some("/sys/bus/scsi"),
    );
    bus_links(&target, "scsi", None);
    let driver = info.disk.is_some().then_some(match info.kind {
        PDT_CD_DVD => "sr",
        _ => "sd",
    });
    let modalias = format!("scsi:t-0x{:02x}", info.kind);
    // `scsi_bus_uevent` adds the modalias after DRIVER.
    let mut uevent = String::from("DEVTYPE=scsi_device\n");
    if let Some(driver) = driver {
        uevent += &format!("DRIVER={driver}\n");
    }
    uevent += &format!("MODALIAS={modalias}\n");
    let sdev = device_node(&target, &info.name(), uevent, Some("/sys/bus/scsi"));
    bus_links(&sdev, "scsi", driver);
    let text = |field: &[u8]| format!("{}\n", String::from_utf8_lossy(field));
    const_attr(&sdev, "type", format!("{}\n", info.kind));
    const_attr(&sdev, "scsi_level", format!("{}\n", info.scsi_level()));
    const_attr(&sdev, "vendor", text(&info.vendor));
    const_attr(&sdev, "model", text(&info.product));
    const_attr(&sdev, "rev", text(&info.revision));
    const_attr(&sdev, "modalias", format!("{modalias}\n"));
    const_attr(&sdev, "state", "running\n".to_string());
    Some(sdev)
}

/// The directory of a SCSI device, if it is there.
pub(crate) fn scsi_kobject(info: &ScsiInfo) -> Option<TcbArc<Kobject>> {
    if info.sysfs_parent.is_empty() {
        return None;
    }
    lookup(&devices_dir(), &scsi_dir(info))
}

/// Take a SCSI device's directories away, and its host's with the last device
/// of it.
pub(crate) fn dematerialize_scsi(info: &ScsiInfo) {
    if info.sysfs_parent.is_empty() {
        return;
    }
    let (host, target, name) = (
        format!("host{}", info.host_no),
        format!("target{}:{}:{}", info.host_no, info.channel, info.id),
        info.name(),
    );
    // Its directory may have gone already, with a controller that is reset.
    let parent = lookup(&devices_dir(), &info.sysfs_parent);
    let bus = get_root()
        .get_child("bus")
        .and_then(|b| b.get_child("scsi"));
    let unlink = |name: &str| {
        let Some(bus) = &bus else { return };
        if let Some(devices) = bus.get_child("devices") {
            devices.remove_symlink(name);
        }
        for driver in ["sd", "sr"] {
            if let Some(driver) = bus.get_child("drivers").and_then(|d| d.get_child(driver)) {
                driver.remove_symlink(name);
            }
        }
    };
    unlink(&name);
    let others: Vec<_> = scsi_device::devices()
        .iter()
        .filter(|d| d.info().host_no == info.host_no)
        .map(|d| (d.info().channel, d.info().id))
        .collect();
    let host_dir = parent.as_ref().and_then(|p| p.get_child(&host));
    let shared = others.contains(&(info.channel, info.id));
    if !shared {
        unlink(&target);
    }
    if let Some(host_dir) = &host_dir {
        if shared {
            if let Some(target) = host_dir.get_child(&target) {
                target.remove_child(&name);
            }
        } else {
            host_dir.remove_child(&target);
        }
    }
    if others.is_empty() {
        unlink(&host);
        class_register("scsi_host").remove_symlink(&host);
        if let Some(parent) = &parent {
            parent.remove_child(&host);
        }
    }
}

fn materialize_ata(a: &AtaDisk) {
    let field = |text: String| {
        let mut out = text.into_bytes();
        out.pop();
        out
    };
    let mut info = ScsiInfo {
        host_no: a.host_no,
        id: a.devno,
        // `ata_scsiop_inq_std`: SPC-3, or what the device says it is.
        version: 5,
        vendor: *b"ATA     ",
        proc_name: a.proc_name,
        disk: Some(String::new()),
        sysfs_parent: publish_ata_port(a.pci, a.print_id, a.port_no),
        ..Default::default()
    };
    info.product
        .iter_mut()
        .zip(field(inquiry_model(&a.model)))
        .for_each(|(to, from)| *to = from);
    info.revision
        .iter_mut()
        .zip(field(inquiry_rev(&a.firmware)))
        .for_each(|(to, from)| *to = from);
    if let Some(sdev) = materialize_scsi(&info) {
        let _ = get_or_create_child(&sdev, "block");
    }
}

// ── Smoke tests ───────────────────────────────────────────────────────

fn smoke_sysfs_block_host_rel_link() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    for (from, target, want) in [
        // The shapes the virtual-device projection always produced.
        (
            "/sys/class/block",
            "/sys/devices/virtual/block/sda",
            "../../devices/virtual/block/sda",
        ),
        (
            "/sys/devices/virtual/block/sda/sda1",
            "/sys/class/block",
            "../../../../../class/block",
        ),
        (
            "/sys/devices/virtual/block/dm-0/slaves",
            "/sys/devices/virtual/block/sda/sda1",
            "../../sda/sda1",
        ),
        (
            "/sys/devices/virtual/block/sda/sda1/holders",
            "/sys/devices/virtual/block/dm-0",
            "../../../dm-0",
        ),
        // kernfs climbs to the target's parent: a disk's link to the
        // device it hangs off, and a class device's to its parent.
        (
            "/sys/devices/pci0000:00/0000:00:04.0/nvme/nvme0/nvme0n1",
            "/sys/devices/pci0000:00/0000:00:04.0/nvme/nvme0",
            "../../nvme0",
        ),
        (
            "/sys/devices/pci0000:00/0000:00:04.0/nvme/nvme0",
            "/sys/devices/pci0000:00/0000:00:04.0",
            "../../../0000:00:04.0",
        ),
        (
            "/sys/devices/pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0/block/sda",
            "/sys/devices/pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0",
            "../../../0:0:0:0",
        ),
    ] {
        if rel_link(from, target) != want {
            return TestResult::Fail("relative link differs from kernfs_get_target_path");
        }
    }
    if inquiry_rev("FW01") != "FW01\n"
        || inquiry_rev("1.0 XB2Q") != "XB2Q\n"
        || inquiry_rev("") != "n/a \n"
        || inquiry_model("Samsung SSD 870 EVO 1TB") != "Samsung SSD 870 \n"
    {
        return TestResult::Fail("INQUIRY strings differ from ata_scsiop_inq_std");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/block-host",
    smoke_sysfs_block_host_rel_link
);

fn smoke_sysfs_block_host_parents() -> narf_kernel_test::TestResult {
    use narf_block::registry::{
        __reset_for_test, __restore_for_test, __snapshot_for_test, register_block_device,
        register_block_device_with_identity, register_partition_device,
    };
    use narf_kernel_test::TestResult;
    let fixture =
        || -> TcbArc<dyn narf_block::BlockDeviceSync> { TcbArc::new(super::block_queue::TopoDisk) };
    let addr = |bus| PcieAddr {
        segment: 0xfffe,
        bus,
        device: 3,
        function: 0,
    };
    super::__reset_for_test();
    let snap = __snapshot_for_test();
    __reset_for_test();
    let mut model = [b' '; 40];
    model[..17].copy_from_slice(b"NARF NVMe fixture");
    publish_nvme_controller(NvmeController {
        instance: 247,
        pci: addr(0x12),
        model,
        serial: [b'S'; 20],
        firmware_rev: *b"1.0     ",
        cntlid: 0x41,
        cntrltype: 1,
        subsysnqn: {
            let mut nqn = [0u8; 256];
            nqn[..22].copy_from_slice(b"nqn.2026-12.org.narf.1");
            nqn
        },
        sqsize: 256,
        devt: (240, 247),
        state: |_| "live",
        ps_max_latency_us: |_| 25_000,
        set_ps_max_latency_us: |_, v| v == 0,
        reset_controller: |_| true,
        rescan_controller: |_| true,
    });
    register_block_device_with_identity(
        "smoke-nvme247n1",
        fixture(),
        narf_block::DiskIdentity {
            transport: "nvme",
            controller: String::from("nvme247"),
            nsid: 1,
            ..Default::default()
        },
    );
    register_partition_device(
        "smoke-nvme247n1p1",
        "smoke-nvme247n1",
        TcbArc::new(narf_block::partition::PartitionBlockDevice::new(
            fixture(),
            2048,
            4096,
        )),
        None,
    );
    set_disk_host(
        "smoke-vda",
        DiskHost::Virtio(VirtioDevice {
            pci: addr(0x13),
            index: 900,
            device: 2,
            vendor: 0x1af4,
            driver: "virtio_blk",
            features: [(1 << 32) | (1 << 9), 0],
            status: || 0x0f,
        }),
    );
    register_block_device("smoke-vda", fixture());
    set_disk_host(
        "smoke-sda",
        DiskHost::Ata(AtaDisk {
            pci: addr(0x14),
            print_id: 901,
            port_no: 2,
            devno: 0,
            host_no: 900,
            model: String::from("NARF SATA fixture model"),
            firmware: String::from("FW01"),
            proc_name: "ahci",
        }),
    );
    register_block_device_with_identity(
        "smoke-sda",
        fixture(),
        narf_block::DiskIdentity {
            transport: "ata",
            controller: String::from("smoke-sda"),
            model: String::from("NARF SATA fixture model"),
            ..Default::default()
        },
    );
    let mut unit = ScsiInfo {
        host_no: 902,
        id: 3,
        lun: 1,
        version: 5,
        vendor: *b"QEMU    ",
        product: *b"QEMU HARDDISK   ",
        revision: *b"2.5+",
        proc_name: "vmw_pvscsi",
        disk: Some(String::from("smoke-scsi")),
        sysfs_parent: pci_path(addr(0x15)),
        ..Default::default()
    };
    set_disk_host("smoke-scsi", DiskHost::Scsi(unit.clone()));
    register_block_device("smoke-scsi", fixture());
    unit.host_no = 903;
    unit.id = 1;
    unit.lun = 0;
    unit.kind = PDT_CD_DVD;
    unit.disk = Some(String::from("smoke-sr"));
    unit.sysfs_parent = publish_ata_port(addr(0x16), 902, 2);
    set_disk_host("smoke-sr", DiskHost::Scsi(unit.clone()));
    register_block_device("smoke-sr", fixture());
    super::refresh_block_devices();
    let result = (|| -> Result<(), &'static str> {
        let root = get_root();
        let devices = root.get_child("devices").ok_or("devices")?;
        let class_block = root
            .get_child("class")
            .and_then(|c| c.get_child("block"))
            .ok_or("class/block")?;
        let nvme_dir = "pcifffe:12/fffe:12:03.0/nvme/nvme247";
        let ctrl = lookup(&devices, nvme_dir).ok_or("nvme controller node")?;
        let disk = ctrl
            .get_child("smoke-nvme247n1")
            .ok_or("namespace under controller")?;
        let part = disk
            .get_child("smoke-nvme247n1p1")
            .ok_or("partition under namespace")?;
        if class_block.get_symlink("smoke-nvme247n1").as_deref()
            != Some("../../devices/pcifffe:12/fffe:12:03.0/nvme/nvme247/smoke-nvme247n1")
            || root.get_child("block").and_then(|b| b.get_symlink("smoke-nvme247n1")).as_deref()
                != Some("../devices/pcifffe:12/fffe:12:03.0/nvme/nvme247/smoke-nvme247n1")
            || disk.get_symlink("device").as_deref() != Some("../../nvme247")
            || disk.get_symlink("subsystem").as_deref() != Some("../../../../../../class/block")
            || part.path()
                != "/sys/devices/pcifffe:12/fffe:12:03.0/nvme/nvme247/smoke-nvme247n1/smoke-nvme247n1p1"
            || part.get_symlink("device").is_some()
        {
            return Err("namespace must hang off its controller");
        }
        let show = |k: &Kobject, a: &str| k.attr_show(a).unwrap_or_default();
        if show(&ctrl, "model") != "NARF NVMe fixture                       \n"
            || show(&ctrl, "firmware_rev") != "1.0     \n"
            || show(&ctrl, "cntlid") != "65\n"
            || show(&ctrl, "cntrltype") != "io\n"
            || cntrltype_str(2) != "discovery"
            || cntrltype_str(3) != "admin"
            || cntrltype_str(0) != "reserved"
            || show(&ctrl, "cnum") != "247\n"
            || show(&ctrl, "subsysnqn") != "nqn.2026-12.org.narf.1\n"
            || show(&ctrl, "sqsize") != "256\n"
            || show(&ctrl, "numa_node") != "-1\n"
            || show(&ctrl, "transport") != "pcie\n"
            || show(&ctrl, "address") != "fffe:12:03.0\n"
            || show(&ctrl, "state") != "live\n"
            || show(&ctrl, "ps_max_latency_us") != "25000\n"
            || show(&ctrl, "dev") != "240:247\n"
            || !show(&ctrl, "uevent").ends_with("DEVNAME=nvme247\nNVME_TRTYPE=pcie\n")
            || ctrl.get_symlink("device").as_deref() != Some("../../../fffe:12:03.0")
            || ctrl.get_symlink("subsystem").as_deref() != Some("../../../../../class/nvme")
            || class_register("nvme").get_symlink("nvme247").as_deref()
                != Some("../../devices/pcifffe:12/fffe:12:03.0/nvme/nvme247")
        {
            return Err("nvme controller attributes differ from nvme_dev_attrs");
        }
        let virtio = lookup(&devices, "pcifffe:13/fffe:13:03.0/virtio900").ok_or("virtio node")?;
        let vda = lookup(
            &devices,
            "pcifffe:13/fffe:13:03.0/virtio900/block/smoke-vda",
        )
        .ok_or("virtio disk under virtio device")?;
        let features = show(&virtio, "features");
        if vda.get_symlink("device").as_deref() != Some("../../../virtio900")
            || features.len() != 129
            || features.as_bytes()[9] != b'1'
            || features.as_bytes()[32] != b'1'
            || features.bytes().filter(|&b| b == b'1').count() != 2
            || show(&virtio, "modalias") != "virtio:d00000002v00001AF4\n"
            || show(&virtio, "device") != "0x0002\n"
            || show(&virtio, "vendor") != "0x1af4\n"
            || show(&virtio, "status") != "0x0000000f\n"
            || virtio.get_symlink("subsystem").as_deref() != Some("../../../../bus/virtio")
            || virtio.get_symlink("driver").as_deref()
                != Some("../../../../bus/virtio/drivers/virtio_blk")
        {
            return Err("virtio device differs from virtio_dev_attrs");
        }
        let sdev_dir = "pcifffe:14/fffe:14:03.0/ata901/host900/target900:0:0/900:0:0:0";
        let sdev = lookup(&devices, sdev_dir).ok_or("scsi device node")?;
        let sda = sdev
            .get_child("block")
            .and_then(|b| b.get_child("smoke-sda"))
            .ok_or("sata disk under scsi device")?;
        let host = lookup(&devices, "pcifffe:14/fffe:14:03.0/ata901/host900").ok_or("host")?;
        let port_no = root
            .get_child("class")
            .and_then(|c| c.get_child("ata_port"))
            .and_then(|c| c.get_symlink("ata901"));
        if sda.get_symlink("device").as_deref() != Some("../../../900:0:0:0")
            || sda.get_child("device").is_some()
            || show(&sdev, "vendor") != "ATA     \n"
            || show(&sdev, "model") != "NARF SATA fixtur\n"
            || show(&sdev, "rev") != "FW01\n"
            || show(&sdev, "type") != "0\n"
            || !show(&sdev, "uevent").starts_with("DEVTYPE=scsi_device\n")
            || show(&host, "uevent") != "DEVTYPE=scsi_host\n"
            || port_no.as_deref()
                != Some("../../devices/pcifffe:14/fffe:14:03.0/ata901/ata_port/ata901")
            || lookup(&devices, "pcifffe:14/fffe:14:03.0/ata901/ata_port/ata901")
                .map(|p| show(&p, "port_no"))
                .as_deref()
                != Some("2\n")
            || lookup(
                &devices,
                "pcifffe:14/fffe:14:03.0/ata901/host900/scsi_host/host900",
            )
            .map(|h| show(&h, "proc_name"))
            .as_deref()
                != Some("ahci\n")
        {
            return Err("SATA disk must sit under libata's SCSI device");
        }
        let sdev = lookup(
            &devices,
            "pcifffe:15/fffe:15:03.0/host902/target902:0:3/902:0:3:1",
        )
        .ok_or("native scsi device node")?;
        let disk = sdev
            .get_child("block")
            .and_then(|b| b.get_child("smoke-scsi"))
            .ok_or("disk under native scsi device")?;
        if disk.get_symlink("device").as_deref() != Some("../../../902:0:3:1")
            || show(&sdev, "vendor") != "QEMU    \n"
            || show(&sdev, "model") != "QEMU HARDDISK   \n"
            || show(&sdev, "rev") != "2.5+\n"
            || !show(&sdev, "uevent").contains("DRIVER=sd\n")
        {
            return Err("a SCSI disk must hang off its adapter's host");
        }
        let sdev = lookup(
            &devices,
            "pcifffe:16/fffe:16:03.0/ata902/host903/target903:0:1/903:0:1:0",
        )
        .ok_or("packet device node")?;
        if sdev
            .get_child("block")
            .and_then(|b| b.get_child("smoke-sr"))
            .is_none()
            || show(&sdev, "type") != "5\n"
            || show(&sdev, "modalias") != "scsi:t-0x05\n"
            || !show(&sdev, "uevent").contains("DRIVER=sr\n")
        {
            return Err("a CD-ROM drive must hang off its ATA port's host");
        }
        dematerialize_scsi(&unit);
        if scsi_kobject(&unit).is_some()
            || root
                .get_child("bus")
                .and_then(|b| b.get_child("scsi"))
                .and_then(|b| b.get_child("drivers"))
                .and_then(|d| d.get_child("sr"))
                .is_some_and(|sr| sr.get_symlink("903:0:1:0").is_some())
        {
            return Err("a drive that is gone must leave nothing behind");
        }
        // Withdrawing the controller re-homes nothing by itself; the next
        // refresh moves its namespaces back to the virtual tree.
        unpublish_nvme_controller(247);
        super::refresh_block_devices();
        if lookup(&devices, nvme_dir).is_some()
            || lookup(&devices, "virtual/block/smoke-nvme247n1/smoke-nvme247n1p1").is_none()
            || class_block.get_symlink("smoke-nvme247n1").as_deref()
                != Some("../../devices/virtual/block/smoke-nvme247n1")
        {
            return Err("an unpublished controller must not keep its namespaces");
        }
        Ok(())
    })();
    unpublish_nvme_controller(247);
    clear_disk_host("smoke-vda");
    clear_disk_host("smoke-sda");
    clear_disk_host("smoke-scsi");
    clear_disk_host("smoke-sr");
    __restore_for_test(snap);
    super::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/block-host",
    smoke_sysfs_block_host_parents
);
