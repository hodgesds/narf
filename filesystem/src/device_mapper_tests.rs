// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Device-mapper ABI lifecycle and secret-buffer regression tests.
use super::control::*;
use super::*;
use crate::IoctlContext;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

#[path = "device_mapper/control_tests.rs"]
mod control_tests;

struct Ram(IrqSafeSpinLock<Vec<u8>>);
impl BlockDeviceSync for Ram {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        self.0.lock().len() as u64 / 512
    }
    fn topology(&self) -> narf_block::BlockTopology {
        narf_block::BlockTopology {
            external: true,
            ..Default::default()
        }
    }
    fn read(&self, lba: u64, count: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let start = lba as usize * 512;
        let len = count as usize * 512;
        let g = self.0.lock();
        let bytes = g.get(start..start + len).ok_or(BlockIoError::OutOfRange)?;
        out.get_mut(..len)
            .ok_or(BlockIoError::BufferTooSmall)?
            .copy_from_slice(bytes);
        Ok(())
    }
    fn write(&self, lba: u64, count: u16, data: &[u8]) -> Result<(), BlockIoError> {
        let start = lba as usize * 512;
        let len = count as usize * 512;
        self.0
            .lock()
            .get_mut(start..start + len)
            .ok_or(BlockIoError::OutOfRange)?
            .copy_from_slice(data.get(..len).ok_or(BlockIoError::BufferTooSmall)?);
        Ok(())
    }
}
fn request(name: &str) -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    put32(&mut b, 0, 4);
    put32(&mut b, 12, 4096);
    put32(&mut b, 16, HEADER as u32);
    put32(&mut b, 28, EXISTS);
    text_field(&mut b, 48, 128, name);
    b
}
fn table_request(name: &str, readonly: bool) -> Vec<u8> {
    let mut b = request(name);
    put32(&mut b, 20, 1);
    put32(&mut b, 28, EXISTS | if readonly { READONLY } else { 0 });
    put64(&mut b, HEADER + 8, 128);
    b[HEADER + 24..HEADER + 29].copy_from_slice(b"crypt");
    let params = format!(
        "aes-xts-plain64 {} 0 /dev/dm-test-backing 8",
        "42".repeat(64)
    );
    b[HEADER + 40..HEADER + 40 + params.len()].copy_from_slice(params.as_bytes());
    b
}
struct Cleanup;
impl Drop for Cleanup {
    fn drop(&mut self) {
        for name in ["narf-dm-test", "narf-dm-ro"] {
            let _ = __dispatch_for_test(4, &mut request(name));
        }
        narf_block::registry::unregister_block_device("dm-test-backing");
        crate::sysfs::refresh_block_devices();
    }
}
fn lifecycle() -> Result<(), &'static str> {
    let _cleanup = Cleanup;
    let ram = TcbArc::new(Ram(IrqSafeSpinLock::new(vec![0x5a; 1024 * 1024])));
    narf_block::register_block_device("dm-test-backing", ram.clone());
    let mut b = request("narf-dm-test");
    text_field(&mut b, 176, 129, "CRYPT-LUKS2-test");
    __dispatch_for_test(3, &mut b).map_err(|_| "create")?;
    let device = u64_at(&b, 40);
    if (device >> 8) & 0xfff != 253 || u32_at(&b, 28) != EXISTS {
        return Err("created identity/state");
    }
    let registry = registry_name("narf-dm-test").ok_or("mapper alias missing")?;
    if crate::fs_registry::block_source_name("/dev/mapper/narf-dm-test") != Some(registry) {
        return Err("mount source alias");
    }
    let node = crate::devfs_block::lookup_block_file(registry).ok_or("dm node missing")?;
    if node.rdev() != device || node.stat().size != 0 {
        return Err("empty node geometry");
    }
    drop(node);
    __dispatch_for_test(9, &mut table_request("narf-dm-test", false)).map_err(|_| "load")?;
    __dispatch_for_test(6, &mut request("narf-dm-test")).map_err(|_| "resume")?;
    let view = narf_block::find_block_device(registry).ok_or("active device missing")?;
    if !view.topology().external {
        return Err("a mapping on an external disk must be external");
    }
    let plaintext = [0xa7; 512];
    let mut result = [0u8; 512];
    view.write(0, 1, &plaintext)
        .map_err(|_| "encrypted write")?;
    view.read(0, 1, &mut result).map_err(|_| "decrypted read")?;
    if result != plaintext {
        return Err("crypt read/write mismatch");
    }
    {
        let raw = ram.0.lock();
        if raw[..4096].iter().any(|b| *b != 0x5a) || raw[4096..4608] == plaintext {
            return Err("plaintext/header corruption");
        }
    }
    if view.write(128, 1, &plaintext).is_ok() {
        return Err("mapping overrun");
    }
    if !matches!(
        __dispatch_for_test(4, &mut request("narf-dm-test")),
        Err(FsError::Busy)
    ) {
        return Err("remove held mapping");
    }
    if !matches!(
        __dispatch_for_test(9, &mut table_request("narf-dm-test", false)),
        Err(FsError::Busy)
    ) {
        return Err("live key replacement accepted");
    }
    b = request("narf-dm-test");
    put32(&mut b, 28, STATUS_TABLE);
    __dispatch_for_test(12, &mut b).map_err(|_| "table status")?;
    let status = cstr(&b[HEADER + 40..]).map_err(|_| "status encoding")?;
    if status.contains(&"42".repeat(64)) || !status.contains(&"0".repeat(128)) {
        return Err("status leaked key or lost key size");
    }
    b = request("narf-dm-test");
    __dispatch_for_test(11, &mut b).map_err(|_| "deps")?;
    if u32_at(&b, HEADER) != 1 {
        return Err("backing dependency missing");
    }
    drop(view);
    __dispatch_for_test(4, &mut request("narf-dm-test")).map_err(|_| "close after last holder")?;
    if registry_name("narf-dm-test").is_some() || narf_block::find_block_device(registry).is_some()
    {
        return Err("removed mapping remained visible");
    }
    __dispatch_for_test(3, &mut request("narf-dm-ro")).map_err(|_| "readonly create")?;
    __dispatch_for_test(9, &mut table_request("narf-dm-ro", true)).map_err(|_| "readonly load")?;
    __dispatch_for_test(6, &mut request("narf-dm-ro")).map_err(|_| "readonly resume")?;
    let name = registry_name("narf-dm-ro").ok_or("readonly name")?;
    let view = narf_block::find_block_device(name).ok_or("readonly device")?;
    if !view.is_read_only() || !matches!(view.write(0, 1, &plaintext), Err(BlockIoError::ReadOnly))
    {
        return Err("readonly crypt mapping writable");
    }
    let node = crate::devfs_block::lookup_block_file(name).ok_or("readonly node")?;
    let context = Context(IrqSafeSpinLock::new(vec![0u8; 4]));
    narf_scheduler::block_on_spin(node.ioctl_user(0x125e, 0, &context))
        .map_err(|_| "cryptsetup BLKROGET")?;
    if u32_at(&context.0.lock(), 0) != 1 {
        return Err("BLKROGET missed readonly target");
    }
    drop(node);
    drop(view);
    __dispatch_for_test(4, &mut request("narf-dm-ro")).map_err(|_| "readonly close")?;
    Ok(())
}
fn dm_crypt_lifecycle() -> TestResult {
    struct Restore(narf_arch::AllocRouting);
    impl Drop for Restore {
        fn drop(&mut self) {
            narf_scheduler::exit_domain_scope(self.0);
        }
    }
    let _preempt = narf_scheduler::preempt_disable();
    let _restore = Restore(narf_scheduler::enter_domain_scope(
        narf_lib::id::DomainId::USERSPACE_K.raw(),
    ));
    match lifecycle() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("filesystem/device_mapper", dm_crypt_lifecycle);

struct Context(IrqSafeSpinLock<Vec<u8>>);
impl IoctlContext for Context {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let g = self.0.lock();
        destination.copy_from_slice(
            g.get(address as usize..address as usize + destination.len())
                .ok_or(FsError::BadAddress)?,
        );
        Ok(())
    }
    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        self.0
            .lock()
            .get_mut(address as usize..address as usize + source.len())
            .ok_or(FsError::BadAddress)?
            .copy_from_slice(source);
        Ok(())
    }
    fn nonblocking(&self) -> bool {
        false
    }
}
// The header remains readable, but the target copy faults after exposing
// a prefix. SECURE_DATA must still wipe the original userspace buffer.
struct FaultingReadContext(Context);
impl IoctlContext for FaultingReadContext {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        if address >= FIXED as u64 && !destination.is_empty() {
            let prefix = destination.len().min(8);
            self.0.read(address, &mut destination[..prefix])?;
            return Err(FsError::BadAddress);
        }
        self.0.read(address, destination)
    }
    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        self.0.write(address, source)
    }
    fn nonblocking(&self) -> bool {
        false
    }
}
struct CapabilityRestore(Option<fn(u32) -> bool>);
impl Drop for CapabilityRestore {
    fn drop(&mut self) {
        crate::__test_swap_caller_capable_hook(self.0);
    }
}
fn dm_control_permissions_and_secure_errors() -> TestResult {
    let old = crate::__test_swap_caller_capable_hook(Some(|_| false));
    let _restore = CapabilityRestore(old);
    let ctx = Context(IrqSafeSpinLock::new(request("missing-dm-device")));
    if !matches!(
        narf_scheduler::block_on_spin(Control.ioctl_user(0xc138fd00, 0, &ctx)),
        Err(FsError::PermissionDenied)
    ) {
        return TestResult::Fail("DM control missing admin gate");
    }
    crate::__test_swap_caller_capable_hook(Some(|cap| cap == 21));
    let mut b = request("missing-dm-device");
    put32(&mut b, 28, SECURE);
    b[HEADER..HEADER + 32].fill(0x5b);
    *ctx.0.lock() = b;
    let result = narf_scheduler::block_on_spin(Control.ioctl_user(0xc138fd09, 0, &ctx));
    if !matches!(result, Err(FsError::NoDeviceAddress)) {
        return TestResult::Fail("missing mapping result");
    }
    if ctx.0.lock()[HEADER..].iter().any(|b| *b != 0) {
        return TestResult::Fail("secure failed ioctl left user key bytes");
    }
    let mut b = request("missing-dm-device");
    put32(&mut b, 28, SECURE);
    b[HEADER..].fill(0x5b);
    let fault = FaultingReadContext(Context(IrqSafeSpinLock::new(b)));
    let result = narf_scheduler::block_on_spin(Control.ioctl_user(0xc138fd09, 0, &fault));
    let buffer = &fault.0;
    if !matches!(result, Err(FsError::BadAddress)) || buffer.0.lock().iter().any(|b| *b != 0) {
        return TestResult::Fail("secure faulting copy left user key bytes");
    }
    let mut b = request("");
    put32(&mut b, 12, (MAX_REQUEST + 1) as u32);
    *ctx.0.lock() = b;
    if !matches!(
        narf_scheduler::block_on_spin(Control.ioctl_user(0xc138fd02, 0, &ctx)),
        Err(FsError::InvalidData)
    ) {
        return TestResult::Fail("unbounded DM request accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/device_mapper",
    dm_control_permissions_and_secure_errors
);

// ── Boot-unlocked root published as a device-mapper mapping ──────────────
//
// The fixture is an authenticated LUKS2 container on partition
// `dmroot-diskp2` of `dmroot-disk`, designated as the encrypted root under
// `narf.disks=root-rw`, exactly as root mounting designates it before it
// calls `activate_boot_root`.

const BOOT_UUID: &str = narf_block::luks2::__FIXTURE_UUID;
const BOOT_NAME: &str = "luks-01234567-89ab-cdef-0123-456789abcdef";
const BOOT_DM_UUID: &str =
    "CRYPT-LUKS2-0123456789abcdef0123456789abcdef-luks-01234567-89ab-cdef-0123-456789abcdef";
const BOOT_PAYLOAD: usize = 128 * 1024;

struct BootRootFixture {
    saved: Option<Vec<narf_block::RegisteredBlockDevice>>,
}
impl BootRootFixture {
    fn new() -> Result<Self, &'static str> {
        use narf_block::{disk_policy as policy, registry};
        crate::sysfs::__reset_for_test();
        let fixture = Self {
            saved: Some(registry::__snapshot_for_test()),
        };
        registry::__reset_for_test();
        policy::__reset_root_for_test();
        policy::__set_policy_for_test(Some(policy::DiskPolicy::All));
        policy::__set_root_arg_for_test(Some(Some("UUID=01234567-89ab-cdef-0123-456789abcdef")));
        registry::register_block_device(
            "dmroot-disk",
            TcbArc::new(Ram(IrqSafeSpinLock::new(vec![0; 512 * 1024]))),
        );
        registry::register_partition_device(
            "dmroot-diskp2",
            "dmroot-disk",
            narf_block::luks2::__fixture_for_test(BOOT_PAYLOAD),
            Some(registry::PartitionMetadata {
                fs_uuid: BOOT_UUID.into(),
                ..Default::default()
            }),
        );
        let view = Self::open()?;
        // An identity fixture, not a mountable btrfs: the superblock magic
        // the root-rw designation requires, written through real XTS.
        let mut superblock = [0u8; 4096];
        superblock[64..72].copy_from_slice(b"_BHRfS_M");
        view.write(16, 1, &superblock)
            .map_err(|_| "prepare inner filesystem")?;
        policy::__set_policy_for_test(Some(policy::DiskPolicy::RootRw));
        let uuid = narf_block::partition::parse_uuid(BOOT_UUID).ok_or("uuid")?;
        policy::designate_encrypted_root("dmroot-diskp2", uuid, &view)
            .map_err(|_| "designate encrypted root")?;
        Ok(fixture)
    }
    fn open() -> Result<EncryptedBlockDevice, &'static str> {
        let backing = narf_block::find_block_device("dmroot-diskp2").ok_or("backing")?;
        EncryptedBlockDevice::open_luks2(backing, narf_block::luks2::__FIXTURE_PASSPHRASE)
            .map_err(|_| "fixture unlock")
    }
}
impl Drop for BootRootFixture {
    fn drop(&mut self) {
        use narf_block::{disk_policy as policy, registry};
        if let Some((dm, _)) = boot_root() {
            release_boot_root(dm);
        }
        crate::devfs::__reset_mknod_for_test();
        policy::__reset_root_for_test();
        policy::__set_policy_for_test(None);
        policy::__set_root_arg_for_test(None);
        if let Some(saved) = self.saved.take() {
            registry::__restore_for_test(saved);
        }
        crate::sysfs::__reset_for_test();
    }
}

fn dm_count() -> usize {
    DEVICES.lock().len()
}
fn link_target(file: &TcbArc<dyn FileOps>) -> String {
    let mut buf = [0u8; 256];
    let n = narf_scheduler::block_on_spin(file.read(0, &mut buf)).unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

fn boot_root_mapping() -> Result<(), &'static str> {
    use narf_block::disk_policy as policy;
    let _fixture = BootRootFixture::new()?;
    let before = dm_count();

    // Refusals publish nothing: an unauthenticated (raw-key) crypt table, a
    // view over another registration, a reserved name.
    let backing = narf_block::find_block_device("dmroot-diskp2").ok_or("backing")?;
    let raw = EncryptedBlockDevice::from_dm_crypt(
        backing.clone(),
        &[0x35; 64],
        narf_block::encrypted::DmCryptParams {
            data_offset_sectors: 320,
            length_sectors: 256,
            iv_offset_sectors: 0,
            sector_size: 512,
            iv_large_sectors: false,
        },
    )
    .map_err(|_| "raw fixture")?;
    if activate_boot_root("luks-raw", "CRYPT-PLAIN-raw", "dmroot-diskp2", raw).is_ok() {
        return Err("a raw-key crypt table was published as the encrypted root");
    }
    if activate_boot_root(
        BOOT_NAME,
        BOOT_DM_UUID,
        "dmroot-disk",
        BootRootFixture::open()?,
    )
    .is_ok()
    {
        return Err("a view of another registration was published");
    }
    if activate_boot_root(
        "control",
        BOOT_DM_UUID,
        "dmroot-diskp2",
        BootRootFixture::open()?,
    )
    .is_ok()
    {
        return Err("a reserved mapping name was accepted");
    }
    if dm_count() != before
        || registry_name("luks-raw").is_some()
        || registry_name(BOOT_NAME).is_some()
        || boot_root().is_some()
    {
        return Err("a refused activation left a mapping behind");
    }

    // The names libcryptsetup and the generator would have used.
    let name = crate::root_mount::luks_mapping_name(&narf_boot::KernelCmdline::new(""), BOOT_UUID);
    let uuid = luks_dm_uuid(narf_block::encrypted::LuksVersion::Luks2, BOOT_UUID, &name);
    if name != BOOT_NAME || uuid != BOOT_DM_UUID {
        return Err("boot mapping name / DM UUID differ from cryptsetup's");
    }
    let dm = activate_boot_root(&name, &uuid, "dmroot-diskp2", BootRootFixture::open()?)
        .map_err(|_| "activate boot root")?;
    if boot_root().map(|(n, _)| n) != Some(dm)
        || registry_name(&name) != Some(dm)
        || crate::fs_registry::block_source_name(&format!("/dev/mapper/{name}")) != Some(dm)
    {
        return Err("boot mapping is not the listed mapping its name resolves to");
    }
    if activate_boot_root(&name, &uuid, "dmroot-diskp2", BootRootFixture::open()?).is_ok()
        || dm_count() != before + 1
    {
        return Err("a second activation of the same name was accepted");
    }

    // DM_DEV_STATUS: active, named, `dm-<minor>` on major 253, unheld.
    let mut b = request(&name);
    __dispatch_for_test(7, &mut b).map_err(|_| "dev status")?;
    let dev = u64_at(&b, 40);
    let minor = ((dev & 0xff) | ((dev >> 12) & 0xfffff00)) as u32;
    let flags = u32_at(&b, 28);
    if (dev >> 8) & 0xfff != 253
        || dm != format!("dm-{minor}")
        || flags & ACTIVE == 0
        || flags & SUSPENDED != 0
        || flags & READONLY != 0
        || u32_at(&b, 20) != 1
        || u32_at(&b, 24) != 0
        || cstr(&b[176..305]) != Ok(BOOT_DM_UUID)
    {
        return Err("DM_DEV_STATUS of the unheld boot mapping");
    }
    // A holder (the mounted root) makes it busy: libcryptsetup's CRYPT_BUSY.
    let held = narf_block::find_block_device(dm).ok_or("held handle")?;
    b = request(&name);
    __dispatch_for_test(7, &mut b).map_err(|_| "held status")?;
    if u32_at(&b, 24) != 1 {
        return Err("open count does not count the holder");
    }

    // DM_TABLE_DEPS: the LUKS partition's dev_t.
    b = request(&name);
    __dispatch_for_test(11, &mut b).map_err(|_| "deps")?;
    let dep = u64_at(&b, HEADER + 8);
    let dep_text = format!(
        "{}:{}",
        (dep >> 8) & 0xfff,
        (dep & 0xff) | ((dep >> 12) & 0xfffff00)
    );
    if u32_at(&b, HEADER) != 1
        || (dep >> 8) & 0xfff != u64::from(crate::devfs_block::BLOCK_EXT_MAJOR)
    {
        return Err("TABLE_DEPS does not name the LUKS partition");
    }

    // DM_TABLE_STATUS: one crypt target at sector 0 over the whole payload,
    // `crypt_status(STATUSTYPE_TABLE)` field order, the key redacted.
    b = request(&name);
    put32(&mut b, 28, STATUS_TABLE);
    __dispatch_for_test(12, &mut b).map_err(|_| "table status")?;
    let params = cstr(&b[HEADER + 40..]).map_err(|_| "status text")?;
    let expected = format!(
        "aes-xts-plain64 {} 0 {dep_text} 320 2 sector_size:4096 iv_large_sectors",
        "0".repeat(64)
    );
    if u32_at(&b, 20) != 1
        || u64_at(&b, HEADER) != 0
        || u64_at(&b, HEADER + 8) != (BOOT_PAYLOAD / 512) as u64
        || cstr(&b[HEADER + 24..HEADER + 40]) != Ok("crypt")
        || params != expected
    {
        return Err("TABLE_STATUS of the boot mapping");
    }
    if params.contains("000102030405060708090a0b0c0d0e0f") {
        return Err("TABLE_STATUS leaked the volume key");
    }
    b = request(&name);
    __dispatch_for_test(12, &mut b).map_err(|_| "info status")?;
    if cstr(&b[HEADER + 40..]) != Ok("") {
        return Err("STATUSTYPE_INFO of a crypt target is empty");
    }

    // DM_LIST_DEVICES lists it.
    b = request("");
    __dispatch_for_test(2, &mut b).map_err(|_| "list")?;
    let mut listed = false;
    let mut at = HEADER;
    loop {
        if u64_at(&b, at) == dev && cstr(&b[at + 12..]) == Ok(BOOT_NAME) {
            listed = true;
        }
        let next = u32_at(&b, at + 8) as usize;
        if next == 0 {
            break;
        }
        at += next;
    }
    if !listed {
        return Err("DM_LIST_DEVICES omits the boot mapping");
    }

    // Held: no removal, no table replacement, no suspension (EBUSY).
    let mut load = request(&name);
    put32(&mut load, 20, 1);
    put64(&mut load, HEADER + 8, 8);
    load[HEADER + 24..HEADER + 29].copy_from_slice(b"crypt");
    let params = format!(
        "aes-xts-plain64 {} 0 /dev/dmroot-diskp2 320",
        "42".repeat(64)
    );
    load[HEADER + 40..HEADER + 40 + params.len()].copy_from_slice(params.as_bytes());
    let mut suspend = request(&name);
    put32(&mut suspend, 28, SUSPENDED);
    if !matches!(
        __dispatch_for_test(4, &mut request(&name)),
        Err(FsError::Busy)
    ) || !matches!(__dispatch_for_test(9, &mut load), Err(FsError::Busy))
        || !matches!(__dispatch_for_test(6, &mut suspend), Err(FsError::Busy))
    {
        return Err("a held boot mapping accepted remove / load / suspend");
    }
    // ... and its table is still the one serving I/O.
    let mut block = [0u8; 4096];
    held.read(0, 1, &mut block)
        .map_err(|_| "read after refusals")?;
    if block
        .iter()
        .enumerate()
        .any(|(index, byte)| *byte != (index as u8).wrapping_mul(17))
    {
        return Err("boot mapping stopped decrypting the container");
    }

    // Disk policy, unchanged by the projection: root-rw writes only the
    // designated root (through the mapping), root-ro writes nothing.
    let disk = narf_block::find_block_device("dmroot-disk").ok_or("disk")?;
    if !policy::write_allowed(dm)
        || held.write(1, 1, &[0x55; 4096]).is_err()
        || disk.write(0, 1, &[0; 512]).is_ok()
    {
        return Err("root-rw: the mapping lost, or the disk gained, write authority");
    }
    policy::__set_policy_for_test(Some(policy::DiskPolicy::RootRo));
    let refused = matches!(held.write(1, 1, &[0x66; 4096]), Err(BlockIoError::ReadOnly))
        && matches!(backing.write(0, 1, &[0; 512]), Err(BlockIoError::ReadOnly))
        && !policy::write_allowed(dm);
    policy::__set_policy_for_test(Some(policy::DiskPolicy::RootRw));
    if !refused {
        return Err("root-ro: a write reached the encrypted root");
    }
    held.read(1, 1, &mut block).map_err(|_| "read back")?;
    if block != [0x55; 4096] {
        return Err("root-ro refusal changed the encrypted root");
    }

    // Unheld, it can be torn down; stale handles then fail.
    drop(load);
    release_boot_root(dm);
    if registry_name(BOOT_NAME).is_some()
        || narf_block::find_block_device(dm).is_some()
        || boot_root().is_some()
        || held.read(0, 1, &mut block).is_ok()
    {
        return Err("released boot mapping remained usable");
    }
    Ok(())
}
fn dm_boot_root_mapping() -> TestResult {
    match boot_root_mapping() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("filesystem/device_mapper", dm_boot_root_mapping);

/// `systemd-cryptsetup-generator` naming, and libcryptsetup's DM UUID.
fn dm_boot_root_naming() -> TestResult {
    use crate::root_mount::luks_mapping_name;
    use narf_boot::KernelCmdline as Args;
    const U: &str = "72c16934-a9f4-4ba7-97d4-60a630b0ad9e";
    let cases: [(&str, &str); 9] = [
        ("", "luks-72c16934-a9f4-4ba7-97d4-60a630b0ad9e"),
        (
            "rd.luks.uuid=72c16934-a9f4-4ba7-97d4-60a630b0ad9e",
            "luks-72c16934-a9f4-4ba7-97d4-60a630b0ad9e",
        ),
        (
            "rd.luks.uuid=luks-72c16934-a9f4-4ba7-97d4-60a630b0ad9e",
            "luks-72c16934-a9f4-4ba7-97d4-60a630b0ad9e",
        ),
        // The generator names it from the command line's spelling.
        (
            "rd.luks.uuid=72C16934-A9F4-4BA7-97D4-60A630B0AD9E",
            "luks-72C16934-A9F4-4BA7-97D4-60A630B0AD9E",
        ),
        (
            "rd.luks.uuid=72c16934-a9f4-4ba7-97d4-60a630b0ad9e rd.luks.name=72c16934-a9f4-4ba7-97d4-60a630b0ad9e=root",
            "root",
        ),
        // `rd.` is stripped in the initrd: the last of either wins.
        (
            "rd.luks.name=72c16934-a9f4-4ba7-97d4-60a630b0ad9e=first luks.name=72c16934-a9f4-4ba7-97d4-60a630b0ad9e=second",
            "second",
        ),
        // The UUID compares case-insensitively, as `rd.luks.uuid=` selects.
        (
            "luks.name=72c16934-a9f4-4ba7-97d4-60a630b0ad9e=second rd.luks.name=72C16934-A9F4-4BA7-97D4-60A630B0AD9E=third",
            "third",
        ),
        // Another container's name, or an unparseable switch, is ignored.
        (
            "rd.luks.name=00000000-0000-0000-0000-000000000000=other rd.luks.name=cryptroot rd.luks.name=luks-72c16934-a9f4-4ba7-97d4-60a630b0ad9e=x",
            "luks-72c16934-a9f4-4ba7-97d4-60a630b0ad9e",
        ),
        // `rd.luks.uuid=` naming another container does not rename this one.
        (
            "rd.luks.uuid=00000000-0000-0000-0000-000000000000",
            "luks-72c16934-a9f4-4ba7-97d4-60a630b0ad9e",
        ),
    ];
    for (cmdline, expected) in cases {
        if luks_mapping_name(&Args::new(cmdline), U) != expected {
            return TestResult::Fail("boot mapping name differs from the generator's");
        }
    }
    if luks_mapping_name(&Args::new(""), "72C16934-A9F4-4BA7-97D4-60A630B0AD9E")
        != "luks-72c16934-a9f4-4ba7-97d4-60a630b0ad9e"
    {
        return TestResult::Fail("default name from the header UUID is lowercase");
    }
    use narf_block::encrypted::LuksVersion;
    if luks_dm_uuid(
        LuksVersion::Luks1,
        U,
        "luks-72c16934-a9f4-4ba7-97d4-60a630b0ad9e",
    ) != "CRYPT-LUKS1-72c16934a9f44ba797d460a630b0ad9e-luks-72c16934-a9f4-4ba7-97d4-60a630b0ad9e"
    {
        return TestResult::Fail("LUKS1 DM UUID differs from dm_prepare_uuid");
    }
    let long = "n".repeat(127);
    let truncated = luks_dm_uuid(LuksVersion::Luks2, U, &long);
    if truncated.len() != 128 || !truncated.starts_with("CRYPT-LUKS2-72c16934a9f44ba7") {
        return TestResult::Fail("DM UUID not cut to DM_UUID_LEN - 1");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/device_mapper", dm_boot_root_naming);

/// What udev sees of the boot mapping: Linux's `dm-<minor>` sysfs identity,
/// the coldplug ADD and then the resume CHANGE carrying the flags-only
/// cookie, once; `/dev/mapper/<name>` replaceable by udev's own link.
fn boot_root_udev() -> Result<(), &'static str> {
    let _fixture = BootRootFixture::new()?;
    let mut reader = crate::uevent::UeventReader::new();
    let dm = activate_boot_root(
        BOOT_NAME,
        BOOT_DM_UUID,
        "dmroot-diskp2",
        BootRootFixture::open()?,
    )
    .map_err(|_| "activate boot root")?;
    let (_, minor) = device_number(dm).ok_or("dm number")?;
    // Before boot queues the block ADDs, the activation waits for them.
    if reader
        .drain(64)
        .iter()
        .any(|e| e.devpath.ends_with(&format!("/{dm}")))
    {
        return Err("activation uevent preceded the block coldplug ADDs");
    }
    let root = crate::sysfs::sysfs_root();
    let node = root
        .get_child("devices")
        .and_then(|d| d.get_child("virtual"))
        .and_then(|d| d.get_child("block"))
        .and_then(|d| d.get_child(dm))
        .ok_or("dm-N kobject")?;
    let dm_dir = node.get_child("dm").ok_or("dm/ directory")?;
    if dm_dir.attr_show("name").as_deref() != Some(&*format!("{BOOT_NAME}\n"))
        || dm_dir.attr_show("uuid").as_deref() != Some(&*format!("{BOOT_DM_UUID}\n"))
        || dm_dir.attr_show("suspended").as_deref() != Some("0\n")
        || node.attr_show("size").as_deref() != Some(&*format!("{}\n", BOOT_PAYLOAD / 512))
        || node.attr_show("dev").as_deref() != Some(&*format!("253:{minor}\n"))
        || node
            .get_child("slaves")
            .and_then(|s| s.get_symlink("dmroot-diskp2"))
            .is_none()
    {
        return Err("dm-N sysfs identity");
    }
    // Linux `dm-<minor>` uevent: generic block variables only. The mapper
    // link is udev's (10-dm.rules), never a kernel DEVLINKS.
    if node.attr_show("uevent").as_deref()
        != Some(&*format!(
            "MAJOR=253\nMINOR={minor}\nDEVNAME={dm}\nDEVTYPE=disk\n"
        ))
    {
        return Err("dm-N uevent carries more than Linux's");
    }

    crate::sysfs::emit_block_device_add_events();
    let events: Vec<_> = reader
        .drain(256)
        .into_iter()
        .filter(|e| e.devpath.ends_with(&format!("/{dm}")))
        .collect();
    let cookie = format!("{BOOT_ACTIVATION_COOKIE}");
    let has_cookie = |e: &crate::uevent::UeventEnv| {
        e.extras
            .iter()
            .any(|(k, v)| k == "DM_COOKIE" && *v == cookie)
    };
    if cookie != "6291456"
        || events.len() != 2
        || events[0].action != crate::uevent::UeventAction::Add
        || has_cookie(&events[0])
        || events[1].action != crate::uevent::UeventAction::Change
        || !has_cookie(&events[1])
        || events[0].seqnum >= events[1].seqnum
    {
        return Err("coldplug did not emit ADD then the cookie CHANGE");
    }
    crate::sysfs::emit_block_device_add_events();
    if reader
        .drain(256)
        .iter()
        .any(|e| e.devpath.ends_with(&format!("/{dm}")) && has_cookie(e))
    {
        return Err("the activation CHANGE was emitted twice");
    }

    // /dev/mapper: the synthesized link, then udev's atomic replacement.
    let mapper = {
        use crate::FsInstance;
        let root = crate::devfs::DevFs::new().root();
        root.lookup_dir("mapper").ok_or("no /dev/mapper")?
    };
    let link = mapper.lookup(BOOT_NAME).ok_or("mapper link")?;
    if link_target(&link) != format!("/dev/{dm}") {
        return Err("synthesized mapper link target");
    }
    let temp = ".#luks-01234567-89ab-cdef-0123-456789abcdeffeedface";
    let relative = format!("../{dm}");
    if !matches!(
        narf_scheduler::block_on_spin(mapper.symlink(BOOT_NAME, &relative)),
        Err(FsError::Busy)
    ) {
        return Err("symlink over a live mapping name is EEXIST");
    }
    narf_scheduler::block_on_spin(mapper.symlink(temp, &relative))
        .map_err(|_| "udev temporary symlink")?;
    narf_scheduler::block_on_spin(mapper.rename(temp, BOOT_NAME))
        .map_err(|_| "udev rename into place")?;
    let link = mapper.lookup(BOOT_NAME).ok_or("udev mapper link")?;
    let names: Vec<String> = mapper
        .enumerate(0, usize::MAX)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    if link_target(&link) != relative
        || names.iter().filter(|n| *n == BOOT_NAME).count() != 1
        || names.iter().any(|n| n == temp)
        || !names.iter().any(|n| n == "control")
    {
        return Err("udev's mapper link does not replace the synthesized one");
    }
    // A later activation (a root mounted after coldplug) is announced at once.
    release_boot_root(dm);
    if mapper.lookup(BOOT_NAME).is_some()
        || mapper
            .enumerate(0, usize::MAX)
            .iter()
            .any(|(n, _)| n == BOOT_NAME)
    {
        return Err("mapper link outlived its mapping");
    }
    let dm = activate_boot_root(
        BOOT_NAME,
        BOOT_DM_UUID,
        "dmroot-diskp2",
        BootRootFixture::open()?,
    )
    .map_err(|_| "re-activate")?;
    let events: Vec<_> = reader
        .drain(256)
        .into_iter()
        .filter(|e| e.devpath.ends_with(&format!("/{dm}")))
        .collect();
    if events.len() != 2
        || events[0].action != crate::uevent::UeventAction::Add
        || events[1].action != crate::uevent::UeventAction::Change
        || !has_cookie(&events[1])
        || take_activation_cookie(dm).is_some()
    {
        return Err("activation after coldplug was not announced once");
    }
    Ok(())
}
fn sysfs_boot_root_udev() -> TestResult {
    match boot_root_udev() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("filesystem/sysfs", sysfs_boot_root_udev);
