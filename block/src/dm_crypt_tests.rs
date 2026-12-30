// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Raw device-mapper crypt-target compatibility and guard regressions.

use super::{DmCryptError, DmCryptParams, EncryptedBlockDevice};
use crate::{BlockDeviceSync, BlockIoError};
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::{assert::current_domain, id::DomainId};

struct MemoryDisk {
    bytes: IrqSafeSpinLock<Vec<u8>>,
    lba_size: u32,
    expected_domain: Option<DomainId>,
}

impl MemoryDisk {
    fn new(lba_size: u32) -> Self {
        Self {
            bytes: IrqSafeSpinLock::new(alloc::vec![0xa7; 65536]),
            lba_size,
            expected_domain: None,
        }
    }
    fn check_domain(&self) {
        if let Some(expected) = self.expected_domain {
            assert_eq!(
                current_domain(),
                expected,
                "backing driver called inside KEYS"
            );
        }
    }
}

impl BlockDeviceSync for MemoryDisk {
    fn lba_size(&self) -> u32 {
        self.check_domain();
        self.lba_size
    }
    fn capacity(&self) -> u64 {
        self.check_domain();
        65536 / u64::from(self.lba_size)
    }
    fn read(&self, lba: u64, n: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        self.check_domain();
        let start = (lba * u64::from(self.lba_size)) as usize;
        let len = usize::from(n) * self.lba_size as usize;
        let bytes = self.bytes.lock();
        let source = bytes
            .get(start..start + len)
            .ok_or(BlockIoError::OutOfRange)?;
        out.get_mut(..len)
            .ok_or(BlockIoError::BufferTooSmall)?
            .copy_from_slice(source);
        Ok(())
    }
    fn write(&self, lba: u64, n: u16, input: &[u8]) -> Result<(), BlockIoError> {
        self.check_domain();
        let start = (lba * u64::from(self.lba_size)) as usize;
        let len = usize::from(n) * self.lba_size as usize;
        let mut bytes = self.bytes.lock();
        let target = bytes
            .get_mut(start..start + len)
            .ok_or(BlockIoError::OutOfRange)?;
        target.copy_from_slice(input.get(..len).ok_or(BlockIoError::BufferTooSmall)?);
        Ok(())
    }
}

fn params() -> DmCryptParams {
    DmCryptParams {
        data_offset_sectors: 16,
        length_sectors: 32,
        iv_offset_sectors: 0x1230,
        sector_size: 512,
        iv_large_sectors: false,
    }
}

fn smoke_dm_crypt_openssl_vectors() -> TestResult {
    // Generated independently using Python cryptography/OpenSSL AES-XTS:
    // key=bytes(range(key_len)); plaintext[i]=(i*17+3)%256;
    // two data units; plain64 IV is LE128(0x1230+offset/512), divided
    // by sector_size/512 only when iv_large_sectors is selected.
    for (key_len, sector_size, large, backing_lba, expected) in [
        (
            64,
            512,
            false,
            512,
            "34940cba0e91fe0965ae241734b024f040197a648bfdff686c0e3a9d0bfdb572",
        ),
        (
            64,
            4096,
            false,
            512,
            "44c08bae3c79c2c36575b6c8cbfc3ee753222601856f9aa2e05330c41ffed6e8",
        ),
        (
            64,
            4096,
            true,
            4096,
            "24fec77ac92b2fd240f89668a04d74613b62a7a549e83602be136a3149c595d9",
        ),
        (
            32,
            4096,
            true,
            512,
            "30564c6b3d4107eb474290bba163c6bb200f837ca8ab969869c86df22cef0fb1",
        ),
    ] {
        let raw = TcbArc::new(MemoryDisk::new(backing_lba));
        let key: Vec<u8> = (0..key_len).collect();
        let geometry = DmCryptParams {
            sector_size,
            iv_large_sectors: large,
            ..params()
        };
        let Ok(device) = EncryptedBlockDevice::from_dm_crypt(raw.clone(), &key, geometry) else {
            return TestResult::Fail("valid DM geometry rejected");
        };
        let plaintext: Vec<u8> = (0..sector_size as usize * 2)
            .map(|index| (index * 17 + 3) as u8)
            .collect();
        if device.write(0, 2, &plaintext).is_err() {
            return TestResult::Fail("DM vector write failed");
        }
        {
            let bytes = raw.bytes.lock();
            let start = geometry.data_offset_sectors as usize * 512;
            let end = start + plaintext.len();
            let mut hash = narf_crypto::sha256::Sha256::new();
            hash.update(&bytes[start..end]);
            let actual: alloc::string::String = hash
                .finalize()
                .iter()
                .map(|byte| alloc::format!("{byte:02x}"))
                .collect();
            if actual != expected {
                return TestResult::Fail("DM ciphertext disagrees with OpenSSL vector");
            }
            if bytes[..start]
                .iter()
                .chain(bytes[end..].iter())
                .any(|b| *b != 0xa7)
            {
                return TestResult::Fail("DM write escaped its translated payload range");
            }
        }
        let mut readback = alloc::vec![0; plaintext.len()];
        if device.read(0, 2, &mut readback).is_err() || readback != plaintext {
            return TestResult::Fail("DM plaintext round trip failed");
        }
        if device.capacity() != geometry.length_sectors * 512 / u64::from(sector_size)
            || device.write(device.capacity(), 1, &plaintext) != Err(BlockIoError::OutOfRange)
        {
            return TestResult::Fail("DM visible capacity not enforced");
        }
    }
    TestResult::Pass
}
kernel_test_in!("block/dmcrypt", smoke_dm_crypt_openssl_vectors);

fn smoke_dm_crypt_rejects_invalid_geometry() -> TestResult {
    let disk: TcbArc<dyn BlockDeviceSync> = TcbArc::new(MemoryDisk::new(512));
    let base = params();
    for (key_len, input, expected) in [
        (31, base, DmCryptError::InvalidKeyLength),
        (
            64,
            DmCryptParams {
                sector_size: 768,
                ..base
            },
            DmCryptError::UnsupportedSectorSize,
        ),
        (
            64,
            DmCryptParams {
                length_sectors: 0,
                ..base
            },
            DmCryptError::InvalidGeometry,
        ),
        (
            64,
            DmCryptParams {
                length_sectors: 129,
                ..base
            },
            DmCryptError::OutOfRange,
        ),
        (
            64,
            DmCryptParams {
                data_offset_sectors: u64::MAX,
                ..base
            },
            DmCryptError::OutOfRange,
        ),
        (
            64,
            DmCryptParams {
                length_sectors: u64::MAX,
                ..base
            },
            DmCryptError::OutOfRange,
        ),
        (
            64,
            DmCryptParams {
                iv_offset_sectors: u64::MAX,
                ..base
            },
            DmCryptError::OutOfRange,
        ),
        (
            64,
            DmCryptParams {
                sector_size: 4096,
                length_sectors: 7,
                ..base
            },
            DmCryptError::InvalidGeometry,
        ),
        (
            64,
            DmCryptParams {
                sector_size: 4096,
                iv_offset_sectors: 1,
                ..base
            },
            DmCryptError::InvalidGeometry,
        ),
    ] {
        if EncryptedBlockDevice::from_dm_crypt(disk.clone(), &[0x35; 64][..key_len], input).err()
            != Some(expected)
        {
            return TestResult::Fail("invalid DM key or geometry accepted");
        }
    }
    for (lba, offset) in [(513, 16), (0x2_0000, 16), (8192, 8), (4096, 1)] {
        if EncryptedBlockDevice::from_dm_crypt(
            TcbArc::new(MemoryDisk::new(lba)),
            &[0x35; 64],
            DmCryptParams {
                data_offset_sectors: offset,
                ..base
            },
        )
        .err()
            != Some(DmCryptError::InvalidGeometry)
        {
            return TestResult::Fail("unaligned or unsupported backing LBA accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!("block/dmcrypt", smoke_dm_crypt_rejects_invalid_geometry);

/// On a disk whose blocks are above the page the encryption sector keeps its
/// own size and limit, the device has the disk's blocks, and the bytes on the
/// disk are those that a disk of 512-byte blocks gets.
fn smoke_dm_crypt_on_large_blocks() -> TestResult {
    let plaintext: alloc::vec::Vec<u8> = (0..16384u32).map(|i| (i * 7 % 253) as u8).collect();
    for sector_size in [512, 4096] {
        let geometry = DmCryptParams {
            data_offset_sectors: 32,
            iv_offset_sectors: 0,
            sector_size,
            ..params()
        };
        let mut reference: Option<alloc::vec::Vec<u8>> = None;
        for lba in [512, 8192, 16384] {
            let disk = TcbArc::new(MemoryDisk::new(lba));
            let Ok(device) =
                EncryptedBlockDevice::from_dm_crypt(disk.clone(), &[0x35; 64], geometry)
            else {
                return TestResult::Fail("a crypt device on large blocks was refused");
            };
            let block = lba.max(sector_size);
            if device.lba_size() != block || device.capacity() != u64::from(16384 / block) {
                return TestResult::Fail("the crypt device does not have the disk's blocks");
            }
            let blocks = (16384 / block) as u16;
            let mut back = alloc::vec![0u8; 16384];
            if device.write(0, blocks, &plaintext).is_err()
                || device.read(0, blocks, &mut back).is_err()
                || back != plaintext
            {
                return TestResult::Fail("a crypt device on large blocks lost data");
            }
            let stored = disk.bytes.lock().clone();
            match &reference {
                None => reference = Some(stored),
                Some(first) if *first == stored => {}
                Some(_) => return TestResult::Fail("the ciphertext depends on the disk's block"),
            }
        }
    }
    let disk = TcbArc::new(MemoryDisk::new(8192));
    let large = DmCryptParams {
        sector_size: 8192,
        ..params()
    };
    if EncryptedBlockDevice::from_dm_crypt(disk, &[0x35; 64], large).err()
        != Some(DmCryptError::UnsupportedSectorSize)
    {
        return TestResult::Fail("an encryption sector above 4096 bytes was accepted");
    }
    TestResult::Pass
}
kernel_test_in!("block/dmcrypt", smoke_dm_crypt_on_large_blocks);

fn smoke_dm_crypt_preserves_backing_guard() -> TestResult {
    use crate::disk_policy::{self, DiskPolicy, PolicyGuard};
    let disk = TcbArc::new(MemoryDisk::new(512));
    let guard: TcbArc<dyn BlockDeviceSync> = TcbArc::new(PolicyGuard::new(
        "dm-guard-test",
        disk_policy::new_disk_id(),
        disk.clone(),
    ));
    let Ok(device) = EncryptedBlockDevice::from_dm_crypt(guard.clone(), &[0x35; 64], params())
    else {
        return TestResult::Fail("guarded DM construction failed");
    };
    // Raw keys never prove authenticated LUKS ownership, even with the exact
    // backing handle. Thus register_encrypted_root cannot delegate authority.
    if device.wraps(&guard) {
        return TestResult::Fail("raw DM key acquired encrypted-root authority");
    }
    disk_policy::__set_policy_for_test(Some(DiskPolicy::RootRo));
    let refused = device.is_read_only()
        && device.write(0, 1, &[0; 512]) == Err(BlockIoError::ReadOnly)
        && disk.bytes.lock().iter().all(|b| *b == 0xa7);
    disk_policy::__set_policy_for_test(Some(DiskPolicy::All));
    let writable = !device.is_read_only() && device.write(0, 1, &[0; 512]).is_ok();
    disk_policy::__set_policy_for_test(None);
    if refused && writable {
        TestResult::Pass
    } else {
        TestResult::Fail("DM adapter bypassed or failed to preserve backing policy")
    }
}
kernel_test_in!("block/dmcrypt", smoke_dm_crypt_preserves_backing_guard);

fn smoke_dm_crypt_userspace_key_domain() -> TestResult {
    use narf_arch::DomainPrimitive;
    struct Restore(narf_arch::AllocRouting);
    impl Drop for Restore {
        fn drop(&mut self) {
            narf_scheduler::exit_domain_scope(self.0);
        }
    }
    let _preempt = narf_scheduler::preempt_disable();
    let _restore = Restore(narf_scheduler::enter_domain_scope(
        DomainId::USERSPACE_K.raw(),
    ));
    #[cfg(target_arch = "x86_64")]
    let active = narf_arch::x86_64::pks::is_active() || narf_arch::x86_64::pcid::is_active();
    #[cfg(target_arch = "aarch64")]
    let active = narf_arch::aarch64::mte::supported();
    // SAFETY: the architecture's hardware backend is active when captured.
    let before = active.then(|| unsafe { narf_arch::Domain::save() });
    let mut disk = MemoryDisk::new(512);
    disk.expected_domain = Some(DomainId::USERSPACE_K);
    let disk = TcbArc::new(disk);
    let Ok(device) =
        EncryptedBlockDevice::from_dm_crypt_hex(disk.clone(), &"35".repeat(64), params())
    else {
        return TestResult::Fail("userspace-domain DM construction failed");
    };
    let plaintext = [0x76; 512];
    let mut result = [0; 512];
    if device.write(0, 1, &plaintext).is_err()
        || device.read(0, 1, &mut result).is_err()
        || result != plaintext
    {
        return TestResult::Fail("userspace-domain DM crypto failed");
    }
    if EncryptedBlockDevice::from_dm_crypt_hex(disk, &"xz".repeat(64), params()).err()
        != Some(DmCryptError::InvalidKeyEncoding)
    {
        return TestResult::Fail("invalid hex key accepted");
    }
    drop(device);
    if current_domain() != DomainId::USERSPACE_K {
        return TestResult::Fail("key operations leaked logical domain");
    }
    // SAFETY: only read when the same active backend was captured above.
    if before.is_some_and(|before| unsafe { narf_arch::Domain::save() } != before) {
        return TestResult::Fail("key operations leaked hardware rights");
    }
    TestResult::Pass
}
kernel_test_in!("block/dmcrypt", smoke_dm_crypt_userspace_key_domain);
