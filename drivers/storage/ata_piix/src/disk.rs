// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2003-2004 Red Hat, Inc.  All rights reserved.
// Copyright 2003-2004 Jeff Garzik
// Linux sources for portions of this file:
// - drivers/ata/libata-scsi.c (ata_scsi_rw_xlat, ata_scsi_write_same_xlat,
//   atapi_xlat, atapi_qc_complete) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/ata/libata-scsi.c
// Modified 2026-12-22: rewritten in Rust for NARF's block interfaces.
// Linux kernel credits: see LICENSES.md.

//! What a channel offers the rest of the kernel: ATA disks as block
//! devices, and packet devices as units of a SCSI host that the shared
//! SCSI layer drives.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_block::scsi_device::{self, ScsiData, ScsiInfo};
use narf_block::{BlockCaps, BlockIoError, BlockTopology};
use narf_drivers_storage_core::ata_id::{self, AtaFeatures};
use narf_drivers_storage_core::satl::{self, AtaEnd, AtaFailure, Satl};
use narf_drivers_storage_core::scsi_cmd::{DataDir, HostStatus, Payload, ScsiCmd, ScsiResult};
use narf_drivers_storage_core::scsi_disk::{
    self, AttachError, Attachment, HostLimits, ScsiDisk, ScsiHost,
};
use narf_drivers_storage_core::scsi_unit;
use narf_filesystem::sysfs::block_host::{
    publish_ata_port, set_disk_host, AtaDisk as AtaNode, DiskHost,
};
use narf_io::DmaDevice;

use crate::channel::{Buf, Channel, DiskFacts, Failed, Packet, XFER_BYTES};

/// One ATA disk.
#[derive(Debug)]
pub struct Disk {
    channel: Arc<Channel>,
    dev: u8,
    facts: DiskFacts,
}

fn io_error(f: Failed) -> BlockIoError {
    match f {
        Failed::Gone => BlockIoError::DeviceRemoved,
        Failed::Offline | Failed::Error(_) => BlockIoError::DriverError,
    }
}

impl Disk {
    /// The disk at `dev`, if there is one with a usable geometry.
    pub fn new(channel: &Arc<Channel>, dev: u8) -> Option<Self> {
        let facts = channel.disk(dev)?;
        let bs = facts.sector_bytes;
        let ok =
            facts.sectors != 0 && bs.is_power_of_two() && (512..=XFER_BYTES as u32).contains(&bs);
        ok.then(|| Self {
            channel: Arc::clone(channel),
            dev,
            facts,
        })
    }

    /// What the disk can do, and whether its write cache is on now.
    fn features(&self) -> AtaFeatures {
        AtaFeatures {
            write_cache_enabled: self.channel.write_cache(self.dev),
            ..self.facts.features
        }
    }

    pub fn facts(&self) -> &DiskFacts {
        &self.facts
    }

    /// Bytes of a checked transfer.
    fn check(&self, lba: u64, n: u16, have: usize) -> Result<usize, BlockIoError> {
        let len = usize::from(n) * self.facts.sector_bytes as usize;
        if have < len {
            return Err(BlockIoError::BufferTooSmall);
        }
        match lba.checked_add(u64::from(n)) {
            Some(end) if end <= self.facts.sectors => Ok(len),
            _ => Err(BlockIoError::OutOfRange),
        }
    }

    fn chunk_lba(&self, lba: u64, chunk: usize) -> u64 {
        lba + (chunk * XFER_BYTES / self.facts.sector_bytes as usize) as u64
    }
}

impl narf_block::BlockDeviceSync for Disk {
    fn lba_size(&self) -> u32 {
        self.facts.sector_bytes
    }
    fn capacity(&self) -> u64 {
        self.facts.sectors
    }
    fn read(&self, lba: u64, n_blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let len = self.check(lba, n_blocks, out.len())?;
        for (i, part) in out[..len].chunks_mut(XFER_BYTES).enumerate() {
            self.channel
                .read_write(self.dev, self.chunk_lba(lba, i), Buf::Read(part))
                .map_err(io_error)?;
        }
        Ok(())
    }
    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        let len = self.check(lba, n_blocks, data.len())?;
        for (i, part) in data[..len].chunks(XFER_BYTES).enumerate() {
            self.channel
                .read_write(self.dev, self.chunk_lba(lba, i), Buf::Write(part))
                .map_err(io_error)?;
        }
        Ok(())
    }
    fn flush(&self) -> Result<(), BlockIoError> {
        let f = &self.features();
        if ata_id::flush_must_fail(f) {
            // Writes may sit in a cache no command drains.
            return Err(BlockIoError::DriverError);
        }
        match ata_id::flush_ext_choice(f) {
            Some(ext) if f.write_cache_enabled => {
                self.channel.flush(self.dev, ext).map_err(io_error)
            }
            _ => Ok(()),
        }
    }
    fn has_real_flush(&self) -> bool {
        true
    }
    fn capabilities(&self) -> BlockCaps {
        BlockCaps {
            volatile_cache: self.features().write_cache_enabled,
            // libata leaves the native command off by default: too many
            // drives get it wrong.
            fua: false,
        }
    }
    fn supports_trim(&self) -> bool {
        self.facts.trim
    }
    fn trim(&self, lba: u64, n_blocks: u64) -> Result<(), BlockIoError> {
        if !self.facts.trim {
            return Err(BlockIoError::DriverError);
        }
        let end = lba
            .checked_add(n_blocks)
            .filter(|end| *end <= self.facts.sectors)
            .ok_or(BlockIoError::OutOfRange)?;
        let mut at = lba;
        while at < end {
            // One 512-byte block of ranges per command.
            let mut ranges = [(0u64, 0u16); 64];
            let mut used = 0;
            while used < ranges.len() && at < end {
                let n = (end - at).min(u64::from(u16::MAX)) as u16;
                ranges[used] = (at, n);
                at += u64::from(n);
                used += 1;
            }
            let mut block = [0u8; 512];
            ata_id::encode_dsm_range_block(&ranges[..used], &mut block);
            self.channel.trim(self.dev, &block).map_err(io_error)?;
        }
        Ok(())
    }
    fn topology(&self) -> BlockTopology {
        let mut t = ata_id::ata_topology(&self.facts.features);
        // That assumes 512-byte sectors; scale to this disk's.
        let k = self.facts.sector_bytes / 512;
        t.physical_block_size *= k;
        t.alignment_offset *= k;
        if !self.facts.trim {
            t.max_discard_sectors = 0;
        } else {
            t.max_discard_sectors = t.max_discard_sectors.saturating_mul(k);
        }
        t
    }
}

// ── commands of others ────────────────────────────────────────────

/// The way of libata's SCSI translation to one disk.
#[derive(Clone, Debug)]
pub struct Port {
    pub channel: Arc<Channel>,
    pub dev: u8,
}

impl satl::AtaPort for Port {
    fn issue(
        &self,
        tf: &satl::Taskfile,
        data: ScsiData<'_>,
        timeout_ms: u32,
    ) -> Result<AtaEnd, AtaFailure> {
        self.channel.taskfile(self.dev, tf, data, timeout_ms)
    }
    fn max_transfer(&self) -> u32 {
        XFER_BYTES as u32
    }
    fn identity_changed(&self, _id: &[u8; 512]) {
        self.channel.renew_identity(self.dev);
    }
}

/// Register the disk `name` as the SCSI device it is to `/dev/sg*` and the
/// `SG_IO` ioctl.
fn publish_unit(channel: &Arc<Channel>, dev: u8, name: &str, at: &Place) {
    let Some(id) = channel.identity(dev) else {
        return;
    };
    let port = Port {
        channel: Arc::clone(channel),
        dev,
    };
    let disk = Satl::new(port, id);
    let a = at.pci;
    let mut info = ScsiInfo {
        host_no: at.host_no,
        id: u32::from(dev),
        host_name: PROC_NAME,
        proc_name: PROC_NAME,
        emulated: true,
        unique_id: at.print_id,
        bus_name: alloc::format!(
            "{:04x}:{:02x}:{:02x}.{}",
            a.segment,
            a.bus,
            a.device,
            a.function
        ),
        cmd_per_lun: 1,
        queue_depth: 1,
        sg_tablesize: (XFER_BYTES / 4096) as u16,
        disk: Some(String::from(name)),
        sysfs_parent: at.port_dir(),
        ..Default::default()
    };
    if let Some(inquiry) = scsi_device::inquire(&*disk) {
        info.set_inquiry(&inquiry);
    }
    scsi_device::add(info, disk);
}

// ── packet devices ────────────────────────────────────────────────

/// The channel as a SCSI host: its devices are targets 0 and 1.
#[derive(Debug)]
pub struct PacketHost {
    channel: Arc<Channel>,
    dma: DmaDevice,
}

impl PacketHost {
    pub fn new(channel: &Arc<Channel>, dma: DmaDevice) -> Self {
        Self {
            channel: Arc::clone(channel),
            dma,
        }
    }

    fn perform(&self, c: &ScsiCmd, long: bool) -> ScsiResult {
        let Ok(dev) = u8::try_from(c.target) else {
            return ScsiResult::host(HostStatus::NoConnect);
        };
        if dev > 1 || c.lun != 0 {
            return ScsiResult::host(HostStatus::NoConnect);
        }
        let len = c.data_len() as usize;
        let buf = match (&c.payload, c.segs.as_ref()) {
            (None, []) => None,
            (Some(Payload::Buffer(b)), [seg])
                if len <= b.len() && seg.dma == b.dma_addr().raw() =>
            {
                // SAFETY: the submitter keeps out of its buffer until the
                // command is over; `len` was checked.
                Some(unsafe {
                    match c.dir {
                        DataDir::Out => {
                            Buf::Write(core::slice::from_raw_parts(b.cpu_ptr::<u8>(), len))
                        }
                        _ => Buf::Read(core::slice::from_raw_parts_mut(b.cpu_mut_ptr::<u8>(), len)),
                    }
                })
                .map(|d| (d, seg.dma))
            }
            // The queue is not offered, so nothing else arrives.
            _ => return ScsiResult::host(HostStatus::Error),
        };
        match self.channel.packet(dev, &c.cdb, buf, c.timeout_ms, long) {
            Packet::Good(n) => {
                let got = n.min(len);
                if let (0x12, 0, Some(Payload::Buffer(b)), true) =
                    (c.cdb[0], c.cdb[1] & 1, &c.payload, got > 3)
                {
                    // `atapi_fixup_inquiry`: drives say that they know no
                    // version, but take the commands of SPC-3.
                    // SAFETY: the command is over, and `got` bytes of its
                    // buffer are the reply.
                    unsafe {
                        let p = b.cpu_mut_ptr::<u8>();
                        if *p.add(2) == 0 {
                            p.add(2).write(5);
                            p.add(3).write(0x32);
                        }
                    }
                }
                ScsiResult {
                    resid: (len - got) as u32,
                    ..ScsiResult::host(HostStatus::Ok)
                }
            }
            Packet::Check { sense, moved } => {
                ScsiResult::check((len - moved.min(len)) as u32, sense.as_slice())
            }
            Packet::TooLong => ScsiResult::host(HostStatus::Error),
            Packet::Reset { timed_out: true } => ScsiResult::host(HostStatus::TimedOut),
            Packet::Reset { timed_out: false } => ScsiResult::host(HostStatus::Error),
            Packet::Gone => ScsiResult::host(HostStatus::NoConnect),
            Packet::Offline => ScsiResult::host(HostStatus::Offline),
        }
    }
}

impl ScsiHost for PacketHost {
    fn limits(&self) -> HostLimits {
        HostLimits {
            max_segments: 1,
            max_segment_bytes: XFER_BYTES as u32,
            max_transfer_bytes: XFER_BYTES as u32,
            dma_alignment: 2,
            queue_depth: 1,
        }
    }
    fn dma(&self) -> &DmaDevice {
        &self.dma
    }
    fn execute(&self, c: &ScsiCmd) -> ScsiResult {
        self.perform(c, false)
    }
    fn execute_long(&self, c: &ScsiCmd) -> ScsiResult {
        self.perform(c, true)
    }
    fn make_way(&self) {
        self.channel.make_way();
    }
}

// ── publication ───────────────────────────────────────────────────

/// Where a channel hangs, for the registry and sysfs.
#[derive(Copy, Clone, Debug)]
pub struct Place {
    pub pci: narf_bus::PcieAddr,
    pub pci_id: (u16, u16),
    /// `ata<print_id>` and its SCSI host number.
    pub print_id: u32,
    pub host_no: u32,
    pub channel: u8,
}

impl Place {
    /// The port's directory below `/sys/devices`, which is made if need be.
    fn port_dir(&self) -> String {
        publish_ata_port(self.pci, self.print_id, u32::from(self.channel) + 1)
    }
}

pub const PROC_NAME: &str = "ata_piix";

/// Next `ata<N>` name; never reused within a boot.
static NEXT_DISK: AtomicUsize = AtomicUsize::new(0);

/// Register everything the channel's scan found.
pub fn publish(channel: &Arc<Channel>, dma: &DmaDevice, at: &Place) {
    let mut host: Option<Arc<PacketHost>> = None;
    for dev in 0..2u8 {
        if let Some(d) = Disk::new(channel, dev) {
            publish_disk(d, at);
        } else if channel.packet_device(dev).is_some() {
            let h = host
                .get_or_insert_with(|| Arc::new(PacketHost::new(channel, dma.clone())))
                .clone();
            publish_packet_device(h, dev, at);
        }
    }
}

fn publish_disk(d: Disk, at: &Place) {
    let n = NEXT_DISK.fetch_add(1, Ordering::Relaxed);
    let name: &'static str = Box::leak(alloc::format!("ata{n}").into_boxed_str());
    let facts = d.facts.clone();
    set_disk_host(
        name,
        DiskHost::Ata(AtaNode {
            pci: at.pci,
            print_id: at.print_id,
            port_no: u32::from(at.channel) + 1,
            host_no: at.host_no,
            devno: u32::from(d.dev),
            model: facts.model.clone(),
            firmware: facts.firmware.clone(),
            proc_name: PROC_NAME,
        }),
    );
    let a = at.pci;
    let identity = narf_block::DiskIdentity {
        transport: "ata",
        // udev `path_id`: each disk of a controller has its own path.
        bus_path: alloc::format!(
            "{:04x}:{:02x}:{:02x}.{}-ata-{}.{}",
            a.segment,
            a.bus,
            a.device,
            a.function,
            at.channel + 1,
            d.dev
        ),
        controller: alloc::format!("ata{}", at.print_id),
        model: facts.model,
        serial: facts.serial,
        firmware: facts.firmware,
        vendor_id: at.pci_id.0,
        ..Default::default()
    };
    let _ = writeln!(
        narf_console::Writer,
        "  ata_piix: {name}: {} sectors of {} bytes, {}",
        facts.sectors,
        facts.sector_bytes,
        identity.model
    );
    let (channel, dev) = (Arc::clone(&d.channel), d.dev);
    let surface: Arc<dyn narf_block::BlockDeviceSync> = Arc::new(d);
    narf_block::register_block_device_with_identity(name, Arc::clone(&surface), identity);
    publish_unit(&channel, dev, name, at);
    let _ = narf_block::partition::scan_and_register_partitions(surface, name);
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: String::from(name),
        kind: narf_drivers::BoundKind::Block,
        pci_vid: Some(at.pci_id.0),
        pci_did: Some(at.pci_id.1),
        domain: narf_drivers::BoundKind::Block.default_domain(),
    });
}

fn publish_packet_device(host: Arc<PacketHost>, dev: u8, at: &Place) {
    let place = Attachment {
        pci: at.pci,
        pci_id: at.pci_id,
        host_no: at.host_no,
        host_name: PROC_NAME,
        proc_name: PROC_NAME,
        emulated: true,
        unique_id: at.print_id,
        sysfs_parent: at.port_dir(),
    };
    match ScsiDisk::attach(Arc::clone(&host) as Arc<dyn ScsiHost>, u32::from(dev), 0) {
        Ok(d) => {
            let name = scsi_disk::publish(&d, &place);
            let _ = writeln!(
                narf_console::Writer,
                "  ata_piix: {name}: {} {}",
                d.vendor(),
                d.model()
            );
        }
        Err(AttachError::NotADisk(inquiry)) => {
            let _ = writeln!(
                narf_console::Writer,
                "  ata_piix: channel {} device {dev}: device type {:#04x}, for SG_IO only",
                at.channel,
                inquiry[0] & 0x1F
            );
            scsi_unit::publish_other(host, u32::from(dev), 0, &inquiry, &place);
        }
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  ata_piix: channel {} device {dev}: {e:?}",
                at.channel
            );
        }
    }
}
