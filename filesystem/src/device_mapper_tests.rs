// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Device-mapper ABI lifecycle and secret-buffer regression tests.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

struct Ram(IrqSafeSpinLock<Vec<u8>>);
impl BlockDeviceSync for Ram {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        self.0.lock().len() as u64 / 512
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
    let ram = Arc::new(Ram(IrqSafeSpinLock::new(vec![0x5a; 1024 * 1024])));
    narf_block::register_block_device("dm-test-backing", ram.clone());
    let mut b = request("narf-dm-test");
    text_field(&mut b, 176, 129, "CRYPT-LUKS2-test");
    __dispatch_for_test(3, &mut b).map_err(|_| "create")?;
    let device = u64_at(&b, 40);
    if (device >> 8) & 0xfff != 253 || u32_at(&b, 28) & (SUSPENDED | EXISTS) != SUSPENDED | EXISTS {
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
    struct Restore(u8);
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
        let g = self.0.lock();
        destination.copy_from_slice(
            g.get(address as usize..address as usize + destination.len())
                .ok_or(FsError::BadAddress)?,
        );
        Ok(())
    }
    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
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
        if address >= HEADER as u64 && !destination.is_empty() {
            let prefix = destination.len().min(8);
            self.0.read(address, &mut destination[..prefix])?;
            return Err(FsError::BadAddress);
        }
        self.0.read(address, destination)
    }
    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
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
        Err(FsError::OperationNotPermitted)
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
        narf_scheduler::block_on_spin(Control.ioctl_user(0xc138fd00, 0, &ctx)),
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
