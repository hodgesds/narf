// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Self-update staging on the machine's own ESP (`narf.esp_rw=`), end to
//! end: a GPT disk in RAM with a FAT EFI System Partition and a Linux data
//! partition, scanned and registered the way a storage driver does it,
//! booted under `narf.disks=boot-only`. The ESP is mounted at `/boot`
//! through [`narf_filesystem::root_mount::try_mount_efi_system_partition`]
//! with the real FAT driver, a staged EFI-sized image is written and
//! fsynced through the mount, and the image is read back from the disk
//! bytes by a fresh FAT mount that bypasses the VFS. Nothing else on that
//! disk, and nothing on a second disk with its own ESP, may change.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_block::disk_policy::{self, DiskPolicy};
use narf_block::fs_detect::FsType;
use narf_block::{BlockCaps, BlockDeviceSync, BlockIoError};
use narf_filesystem::root_mount::{
    lookup_factory, register_fs_factory, try_mount_efi_system_partition, RootMountError,
    EFI_SYSTEM_PARTITION_MOUNTPOINT, INSTALLED_ROOT_EFI_SYSTEM_PARTITION_MOUNTPOINT,
};
use narf_filesystem::{DirOps, FsInstance};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

const LBS: usize = 512;
/// The ESP: 2048 sectors (1 MiB) of FAT12 from LBA 64.
const ESP_START: u64 = 64;
const ESP_SECTORS: u64 = 2048;
/// FAT12 sectors per FAT for [`ESP_SECTORS`] one-sector clusters.
const ESP_FAT_SECTORS: u16 = 6;
/// A Linux data partition right after it.
const DATA_START: u64 = ESP_START + ESP_SECTORS;
const DATA_SECTORS: u64 = 64;
const DISK_LBAS: usize = 2240;

const ESP_TYPE: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
const LINUX_TYPE: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
/// The installed machine's ESP, named by `narf.esp_rw=`.
const OWN_ESP: &str = "5b3c1f0e-8d2a-4e6b-9c71-2f4a6d8e0b13";
/// Another disk's ESP, which must stay untouched.
const OTHER_ESP: &str = "a1d7e3c9-0b5f-4a28-8e64-7c9b2d1f3e50";

/// The staged image: EFI-sized for this fixture (512 KiB), PE-shaped head.
const IMAGE_LEN: usize = 512 * 1024;
const IMAGE_NAME: &str = "NARFNEXT.EFI";

/// A RAM disk as a storage driver registers it: synchronous reads and
/// writes over its bytes, with a volatile cache whose drains are counted.
struct RamDisk {
    data: IrqSafeSpinLock<Vec<u8>>,
    flushes: AtomicUsize,
}

impl BlockDeviceSync for RamDisk {
    fn lba_size(&self) -> u32 {
        LBS as u32
    }
    fn capacity(&self) -> u64 {
        (self.data.lock().len() / LBS) as u64
    }
    fn read(&self, lba: u64, n: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let data = self.data.lock();
        let off = lba as usize * LBS;
        let len = n as usize * LBS;
        if off + len > data.len() || out.len() < len {
            return Err(BlockIoError::OutOfRange);
        }
        out[..len].copy_from_slice(&data[off..off + len]);
        Ok(())
    }
    fn write(&self, lba: u64, n: u16, bytes: &[u8]) -> Result<(), BlockIoError> {
        let mut data = self.data.lock();
        let off = lba as usize * LBS;
        let len = n as usize * LBS;
        if off + len > data.len() || bytes.len() < len {
            return Err(BlockIoError::OutOfRange);
        }
        data[off..off + len].copy_from_slice(&bytes[..len]);
        Ok(())
    }
    fn flush(&self) -> Result<(), BlockIoError> {
        self.flushes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn has_real_flush(&self) -> bool {
        true
    }
    fn capabilities(&self) -> BlockCaps {
        BlockCaps {
            volatile_cache: true,
            fua: false,
        }
    }
}

/// A GUID's on-disk GPT bytes (UEFI 2.10 appendix A: the first three
/// fields little-endian, the rest as written).
fn guid_bytes(text: &str) -> [u8; 16] {
    let u = narf_block::partition::parse_uuid(text).unwrap_or([0; 16]);
    [
        u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6], u[8], u[9], u[10], u[11], u[12], u[13],
        u[14], u[15],
    ]
}

/// Protective MBR, primary GPT header and a 128-entry array: slot 0 the
/// FAT12 ESP `esp_partuuid`, slot 1 a Linux data partition filled with
/// 0xA5.
fn gpt_disk(esp_partuuid: &str, data_partuuid: &str) -> Vec<u8> {
    let mut b = vec![0u8; DISK_LBAS * LBS];
    b[446 + 4] = 0xEE;
    b[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    b[446 + 12..446 + 16].copy_from_slice(&((DISK_LBAS - 1) as u32).to_le_bytes());
    b[510] = 0x55;
    b[511] = 0xAA;
    let h = LBS;
    b[h..h + 8].copy_from_slice(b"EFI PART");
    b[h + 8..h + 12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    b[h + 12..h + 16].copy_from_slice(&92u32.to_le_bytes());
    b[h + 24..h + 32].copy_from_slice(&1u64.to_le_bytes());
    b[h + 32..h + 40].copy_from_slice(&((DISK_LBAS - 1) as u64).to_le_bytes());
    b[h + 40..h + 48].copy_from_slice(&34u64.to_le_bytes());
    b[h + 48..h + 56].copy_from_slice(&((DISK_LBAS - 34) as u64).to_le_bytes());
    b[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes());
    b[h + 80..h + 84].copy_from_slice(&128u32.to_le_bytes());
    b[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
    for (slot, type_guid, partuuid, start, sectors) in [
        (0usize, ESP_TYPE, esp_partuuid, ESP_START, ESP_SECTORS),
        (1, LINUX_TYPE, data_partuuid, DATA_START, DATA_SECTORS),
    ] {
        let e = 2 * LBS + slot * 128;
        b[e..e + 16].copy_from_slice(&guid_bytes(type_guid));
        b[e + 16..e + 32].copy_from_slice(&guid_bytes(partuuid));
        b[e + 32..e + 40].copy_from_slice(&start.to_le_bytes());
        b[e + 40..e + 48].copy_from_slice(&(start + sectors - 1).to_le_bytes());
    }
    let fat = super::build_fat12_image_fat_sectors(ESP_SECTORS as u32, ESP_FAT_SECTORS, &[]);
    let esp = ESP_START as usize * LBS;
    b[esp..esp + fat.len()].copy_from_slice(&fat);
    let data = DATA_START as usize * LBS;
    b[data..data + DATA_SECTORS as usize * LBS].fill(0xA5);
    b
}

/// Register `disk` as `name` and its scanned GPT partitions (`{name}p1`,
/// `{name}p2`), as a storage driver does.
fn register(name: &'static str, disk: &TcbArc<RamDisk>) -> Result<(), &'static str> {
    let dev = disk.clone() as TcbArc<dyn BlockDeviceSync>;
    narf_block::register_block_device(name, dev.clone());
    let report = narf_block::partition::scan_and_register_partitions(dev, name)
        .map_err(|_| "GPT scan of the fixture disk failed")?;
    if report.registered.len() == 2 {
        Ok(())
    } else {
        Err("the fixture disk must scan as an ESP and a data partition")
    }
}

fn ram_disk(esp_partuuid: &str, data_partuuid: &str) -> TcbArc<RamDisk> {
    TcbArc::new(RamDisk {
        data: IrqSafeSpinLock::new(gpt_disk(esp_partuuid, data_partuuid)),
        flushes: AtomicUsize::new(0),
    })
}

/// The staged image's bytes: an `MZ` head, then a pattern that differs in
/// every sector.
fn image() -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..IMAGE_LEN)
        .map(|i| ((i >> 9) as u8).wrapping_mul(29) ^ (i as u8))
        .collect();
    bytes[0] = b'M';
    bytes[1] = b'Z';
    bytes
}

fn wait<F: core::future::Future>(fut: F) -> F::Output {
    narf_filesystem::fs_registry::mount_wait(fut)
}

/// Write the staged image through the mounted ESP's root and fsync it.
fn stage(root: &TcbArc<dyn DirOps>, payload: &[u8]) -> Result<(), &'static str> {
    let file = wait(root.create(IMAGE_NAME)).map_err(|_| "create on the mounted ESP failed")?;
    let mut done = 0;
    for chunk in payload.chunks(64 * 1024) {
        match wait(file.write(done as u64, chunk)) {
            Ok(n) if n == chunk.len() => done += n,
            _ => return Err("writing the staged image to the mounted ESP failed"),
        }
    }
    wait(file.fsync(false)).map_err(|_| "fsync of the staged image failed")
}

/// Read `IMAGE_NAME` back from the ESP's bytes on `disk` through a FAT
/// volume of its own, below the policy guard and the VFS.
fn read_back(disk: &TcbArc<RamDisk>) -> Result<Vec<u8>, &'static str> {
    let raw = disk.clone() as TcbArc<dyn BlockDeviceSync>;
    let window = TcbArc::new(narf_block::partition::PartitionBlockDevice::new(
        raw,
        ESP_START,
        ESP_SECTORS,
    )) as TcbArc<dyn BlockDeviceSync>;
    let volume = wait(crate::volume::FatVolume::mount(
        narf_block::SyncBlock::new(window),
        narf_lib::id::DomainId::DRIVER_0,
    ))
    .map_err(|_| "the ESP no longer mounts")?;
    let file = wait(volume.root().lookup_async(IMAGE_NAME))
        .map_err(|_| "the staged image is not on the ESP")?;
    let mut back = vec![0u8; IMAGE_LEN + LBS];
    let n = wait(file.read(0, &mut back)).map_err(|_| "reading the staged image failed")?;
    back.truncate(n);
    Ok(back)
}

/// Whether a write to registry entry `name` would reach its device.
fn writes(name: &str) -> bool {
    let Some(dev) = narf_block::find_block_device(name) else {
        return false;
    };
    let mut block = [0u8; LBS];
    dev.read(0, 1, &mut block).is_ok() && dev.write(0, 1, &block).is_ok()
}

fn smoke_fat_esp_rw_stages_image_on_own_esp() -> TestResult {
    let own = ram_disk(OWN_ESP, "3e9a5c71-6f20-4b8d-a1c4-58e2b7d90f36");
    let other = ram_disk(OTHER_ESP, "c7f1a2b4-9e3d-4c60-8b5a-0d6e4f2a1c98");
    let names = [
        "esprw-ownp1",
        "esprw-ownp2",
        "esprw-own",
        "esprw-otherp1",
        "esprw-otherp2",
        "esprw-other",
    ];
    let prior_fat = lookup_factory(FsType::Fat);
    disk_policy::__reset_root_for_test();
    disk_policy::__set_policy_for_test(Some(DiskPolicy::BootOnly));
    disk_policy::__set_esp_rw_arg_for_test(Some(None));
    register_fs_factory(FsType::Fat, crate::fat_factory);
    let auth = narf_filesystem::bootstrap_mount_authority();
    let own_pristine = own.data.lock().clone();
    let other_pristine = other.data.lock().clone();

    let result = (|| {
        register("esprw-own", &own)?;
        register("esprw-other", &other)?;
        // Plain boot-only: the machine's own ESP is never mounted.
        if !matches!(
            try_mount_efi_system_partition(&auth),
            Err(RootMountError::BootOnly) | Err(RootMountError::NoMountable)
        ) || writes("esprw-ownp1")
        {
            return Err("boot-only without narf.esp_rw= mounted or opened the ESP");
        }
        // The self-update boot: narf.esp_rw=PARTUUID=<the machine's ESP>.
        let arg = alloc::format!("PARTUUID={OWN_ESP}");
        disk_policy::__set_esp_rw_arg_for_test(Some(Some(arg.as_str())));
        let report = try_mount_efi_system_partition(&auth)
            .map_err(|_| "narf.esp_rw= did not mount the named ESP")?;
        if report.device_name != "esprw-ownp1" || report.fs_type != FsType::Fat {
            return Err("narf.esp_rw= mounted a different ESP");
        }
        let root = narf_filesystem::registry()
            .resolve_absolute(EFI_SYSTEM_PARTITION_MOUNTPOINT, |fs, _| {
                (fs.name() == "fat12" && !fs.always_read_only()).then(|| fs.root())
            })
            .flatten()
            .ok_or("/boot is not the named ESP, mounted read-write")?;
        let payload = image();
        let flushes = own.flushes.load(Ordering::Relaxed);
        stage(&root, &payload)?;
        drop(root);
        if own.flushes.load(Ordering::Relaxed) == flushes {
            return Err("fsync on the ESP did not drain the device cache");
        }
        // Only the named ESP's guard passes writes.
        for protected in [
            "esprw-own",
            "esprw-ownp2",
            "esprw-other",
            "esprw-otherp1",
            "esprw-otherp2",
        ] {
            if writes(protected) {
                return Err("narf.esp_rw= made another device writable");
            }
        }
        if read_back(&own)? != payload {
            return Err("the staged image read back from the ESP differs");
        }
        let now = own.data.lock().clone();
        let esp = ESP_START as usize * LBS..(ESP_START + ESP_SECTORS) as usize * LBS;
        if now[..esp.start] != own_pristine[..esp.start]
            || now[esp.end..] != own_pristine[esp.end..]
        {
            return Err("a write reached the ESP's disk outside the ESP");
        }
        if *other.data.lock() != other_pristine {
            return Err("a write reached the other disk");
        }
        Ok(())
    })();

    let cleanup: narf_capabilities::Cap<narf_filesystem::MountPoint, narf_capabilities::Write> =
        narf_capabilities::Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
    let _ = narf_filesystem::registry()
        .unmount(&cleanup, INSTALLED_ROOT_EFI_SYSTEM_PARTITION_MOUNTPOINT);
    let _ = narf_filesystem::registry().unmount(&cleanup, EFI_SYSTEM_PARTITION_MOUNTPOINT);
    for name in names {
        narf_block::unregister_block_device(name);
    }
    disk_policy::__reset_root_for_test();
    disk_policy::__set_esp_rw_arg_for_test(None);
    disk_policy::__set_policy_for_test(None);
    if let Some(prior) = prior_fat {
        register_fs_factory(FsType::Fat, prior);
    }
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/fat/esp_rw",
    smoke_fat_esp_rw_stages_image_on_own_esp
);
