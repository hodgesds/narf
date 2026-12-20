// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loop-device lifecycle tests: bind/configure, registry
//! publication, partscan, autoclear, and the refusal paths.
use super::*;
use alloc::collections::BTreeMap;
use narf_kernel_test::{kernel_test_in, TestResult};

/// In-memory regular file usable as a loop backing file.
struct RamFile(IrqSafeSpinLock<Vec<u8>>);

impl RamFile {
    fn new(size: usize, fill: u8) -> Arc<Self> {
        Arc::new(Self(IrqSafeSpinLock::new(alloc::vec![fill; size])))
    }
}

impl core::fmt::Debug for RamFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RamFile")
    }
}

impl FileOps for RamFile {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let result = {
            let data = self.0.lock();
            let start = offset as usize;
            if start >= data.len() {
                Ok(0)
            } else {
                let n = buf.len().min(data.len() - start);
                buf[..n].copy_from_slice(&data[start..start + n]);
                Ok(n)
            }
        };
        Box::pin(async move { result })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let result = {
            let mut data = self.0.lock();
            let start = offset as usize;
            if start > data.len() {
                Err(FsError::InvalidData)
            } else {
                if start + buf.len() > data.len() {
                    data.resize(start + buf.len(), 0);
                }
                data[start..start + buf.len()].copy_from_slice(buf);
                Ok(buf.len())
            }
        };
        Box::pin(async move { result })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: self.0.lock().len() as u64,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                perms: 0o644,
            },
            mtime_cycles: 0,
        }
    }

    fn ino(&self) -> u64 {
        0x1000_2000
    }

    fn fallocate<'a>(&'a self, mode: u32, offset: u64, len: u64) -> FsFuture<'a, ()> {
        let result = if mode == FALLOC_PUNCH_HOLE_KEEP_SIZE {
            let mut data = self.0.lock();
            let start = (offset as usize).min(data.len());
            let end = ((offset + len) as usize).min(data.len());
            data[start..end].fill(0);
            Ok(())
        } else {
            Err(FsError::Unsupported)
        };
        Box::pin(async move { result })
    }
}

/// Ioctl context over a flat user-memory buffer (the ioctl
/// argument is a byte offset into it) plus an fd table.
struct TestContext {
    mem: IrqSafeSpinLock<Vec<u8>>,
    files: BTreeMap<i32, Arc<dyn FileOps>>,
}

impl TestContext {
    fn new(files: BTreeMap<i32, Arc<dyn FileOps>>) -> Self {
        Self {
            mem: IrqSafeSpinLock::new(alloc::vec![0u8; 8192]),
            files,
        }
    }
}

impl core::fmt::Debug for TestContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TestContext")
    }
}

impl IoctlContext for TestContext {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        let mem = self.mem.lock();
        let start = address as usize;
        let src = mem
            .get(start..start + destination.len())
            .ok_or(FsError::BadAddress)?;
        destination.copy_from_slice(src);
        Ok(())
    }

    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        let mut mem = self.mem.lock();
        let start = address as usize;
        let dst = mem
            .get_mut(start..start + source.len())
            .ok_or(FsError::BadAddress)?;
        dst.copy_from_slice(source);
        Ok(())
    }

    fn nonblocking(&self) -> bool {
        false
    }

    fn file(&self, fd: i32) -> Result<Arc<dyn FileOps>, FsError> {
        self.files.get(&fd).cloned().ok_or(FsError::BadFd)
    }
}

/// Remove a test device whatever state a failed assertion left it
/// in, so later tests see a clean table.
fn cleanup(number: u32) {
    if let Some(device) = find_device(number) {
        let _ = clear(&device);
    }
    let _ = control_ioctl(LOOP_CTL_REMOVE, u64::from(number));
}

fn lifecycle() -> Result<(), &'static str> {
    cleanup(210);
    control_ioctl(LOOP_CTL_ADD, 210).map_err(|_| "add")?;
    let node = lookup_loop_file("loop210").ok_or("node missing after add")?;
    if node.stat().mode.file_type != FileType::Block
        || node.stat().size != 0
        || node.rdev() != crate::devfs::linux_makedev(7, 210)
        || node.owners() != (0, 6)
    {
        return Err("unbound node identity");
    }
    if lookup_loop_file("loop0210").is_some() || lookup_loop_file("loop").is_some() {
        return Err("malformed loop name resolved");
    }

    let backing = RamFile::new(1024 * 1024, 0x5a);
    let mut files = BTreeMap::new();
    files.insert(3, backing.clone() as Arc<dyn FileOps>);
    let ctx = TestContext::new(files);

    // Unbound status is ENXIO, as on Linux.
    if !matches!(
        crate::wait_sync(node.ioctl_user(LOOP_GET_STATUS64, 0, &ctx)),
        Err(FsError::NoDeviceAddress)
    ) {
        return Err("unbound get-status not ENXIO");
    }

    crate::wait_sync(node.ioctl_user(LOOP_SET_FD, 3, &ctx)).map_err(|_| "set-fd")?;
    if node.stat().size != 1024 * 1024 {
        return Err("bound size");
    }
    // A second bind is EBUSY.
    if !matches!(
        crate::wait_sync(node.ioctl_user(LOOP_SET_FD, 3, &ctx)),
        Err(FsError::Busy)
    ) {
        return Err("double bind not EBUSY");
    }

    // Published in the block registry under its loop name, which
    // is what the mount path resolves.
    let view = narf_block::find_block_device("loop210").ok_or("registry entry missing")?;
    if view.lba_size() != 512 || view.capacity() != 2048 || view.is_read_only() {
        return Err("registry geometry");
    }
    let pattern = [0xa7u8; 512];
    view.write(4, 1, &pattern).map_err(|_| "registry write")?;
    if backing.0.lock()[2048..2560] != pattern {
        return Err("write did not land in backing file");
    }
    let mut readback = [0u8; 512];
    view.read(4, 1, &mut readback)
        .map_err(|_| "registry read")?;
    if readback != pattern {
        return Err("readback mismatch");
    }
    // Discard punches a hole in the backing file.
    if !view.supports_trim() {
        return Err("trim not advertised");
    }
    view.trim(4, 1).map_err(|_| "trim")?;
    if backing.0.lock()[2048..2560].iter().any(|b| *b != 0) {
        return Err("trim did not punch backing file");
    }
    drop(view);

    // Status reports the binding truthfully.
    crate::wait_sync(node.ioctl_user(LOOP_GET_STATUS64, 0, &ctx)).map_err(|_| "get-status")?;
    {
        let mem = ctx.mem.lock();
        if u64_at(&mem, 8) != 0x1000_2000 || u32_at(&mem, 40) != 210 || u32_at(&mem, 52) != 0 {
            return Err("status fields");
        }
    }

    // Offset + size limit through SET_STATUS64 shrink the device
    // and move where its blocks land in the file.
    {
        let mut mem = ctx.mem.lock();
        mem[..LOOP_INFO64_SIZE].fill(0);
        put64(&mut mem, 24, 4096);
        put64(&mut mem, 32, 8192);
        mem[56..60].copy_from_slice(b"img\0");
    }
    crate::wait_sync(node.ioctl_user(LOOP_SET_STATUS64, 0, &ctx)).map_err(|_| "set-status")?;
    if node.stat().size != 8192 {
        return Err("size limit not applied");
    }
    let view = narf_block::find_block_device("loop210").ok_or("registry entry lost")?;
    view.write(0, 1, &pattern).map_err(|_| "offset write")?;
    if backing.0.lock()[4096..4608] != pattern {
        return Err("offset not applied");
    }
    drop(view);

    crate::wait_sync(node.ioctl_user(LOOP_CLR_FD, 0, &ctx)).map_err(|_| "clr-fd")?;
    if narf_block::find_block_device("loop210").is_some() || node.stat().size != 0 {
        return Err("clear did not unpublish");
    }
    drop(node);
    control_ioctl(LOOP_CTL_REMOVE, 210).map_err(|_| "remove")?;
    if lookup_loop_file("loop210").is_some() {
        return Err("removed device still resolves");
    }
    Ok(())
}

fn smoke_loop_lifecycle() -> TestResult {
    let result = lifecycle();
    cleanup(210);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("filesystem/devfs_loop", smoke_loop_lifecycle);

fn configure_partscan_autoclear() -> Result<(), &'static str> {
    cleanup(211);
    control_ioctl(LOOP_CTL_ADD, 211).map_err(|_| "add")?;
    let node = lookup_loop_file("loop211").ok_or("node missing")?;

    // 4 MiB image with one MBR partition at LBA 2048, 4096 sectors.
    let backing = RamFile::new(4 * 1024 * 1024, 0);
    {
        let mut data = backing.0.lock();
        let entry = 446;
        data[entry + 4] = 0x83;
        data[entry + 8..entry + 12].copy_from_slice(&2048u32.to_le_bytes());
        data[entry + 12..entry + 16].copy_from_slice(&4096u32.to_le_bytes());
        data[510] = 0x55;
        data[511] = 0xaa;
    }
    let mut files = BTreeMap::new();
    files.insert(5, backing as Arc<dyn FileOps>);
    let ctx = TestContext::new(files);
    {
        let mut mem = ctx.mem.lock();
        put32(&mut mem, 0, 5);
        put32(&mut mem, 4, 512);
        put32(
            &mut mem,
            LOOP_CONFIG_INFO + 52,
            LO_FLAGS_PARTSCAN | LO_FLAGS_AUTOCLEAR,
        );
        mem[LOOP_CONFIG_INFO + 56..LOOP_CONFIG_INFO + 65].copy_from_slice(b"disk.img\0");
    }
    crate::wait_sync(node.ioctl_user(LOOP_CONFIGURE, 0, &ctx)).map_err(|_| "configure")?;
    let partition =
        narf_block::find_block_device("loop211p1").ok_or("partscan did not register p1")?;
    if partition.capacity() != 4096 {
        return Err("partition capacity");
    }
    drop(partition);

    // Removing a bound device is EBUSY.
    if !matches!(control_ioctl(LOOP_CTL_REMOVE, 211), Err(FsError::Busy)) {
        return Err("remove of bound device not EBUSY");
    }

    // Autoclear: the last open description closing unbinds.
    let opened = node
        .open_instance_checked(false)
        .map_err(|_| "open instance")?
        .ok_or("open instance missing")?;
    drop(opened);
    if narf_block::find_block_device("loop211").is_some()
        || narf_block::find_block_device("loop211p1").is_some()
        || node.stat().size != 0
    {
        return Err("autoclear did not unbind");
    }
    drop(node);
    control_ioctl(LOOP_CTL_REMOVE, 211).map_err(|_| "remove after autoclear")?;
    Ok(())
}

fn smoke_loop_configure_partscan_autoclear() -> TestResult {
    let result = configure_partscan_autoclear();
    cleanup(211);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "filesystem/devfs_loop",
    smoke_loop_configure_partscan_autoclear
);

fn control_and_refusals() -> Result<(), &'static str> {
    cleanup(212);
    // The preallocated devices exist and enumerate.
    let names: Vec<String> = enumerate_loop_devices()
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    for expected in ["loop0", "loop7"] {
        if !names.iter().any(|n| n == expected) {
            return Err("preallocated device not enumerated");
        }
    }
    if device_number("loop0") != Some((7, 0)) {
        return Err("loop0 device number");
    }
    // GET_FREE hands out an unbound device without binding it.
    let free = control_ioctl(LOOP_CTL_GET_FREE, 0).map_err(|_| "get-free")?;
    let free_node =
        lookup_loop_file(&format!("loop{free}")).ok_or("get-free device does not resolve")?;
    if free_node.stat().size != 0 {
        return Err("get-free device is bound");
    }
    drop(free_node);

    control_ioctl(LOOP_CTL_ADD, 212).map_err(|_| "add")?;
    if !matches!(
        control_ioctl(LOOP_CTL_ADD, 212),
        Err(FsError::AlreadyExists)
    ) {
        return Err("duplicate add not EEXIST");
    }
    if !matches!(control_ioctl(LOOP_CTL_REMOVE, 213), Err(FsError::NotFound)) {
        return Err("remove of absent device not ENOENT");
    }

    let node = lookup_loop_file("loop212").ok_or("node missing")?;
    let backing = RamFile::new(512 * 1024, 0);
    let small = RamFile::new(512, 0);
    let mut files = BTreeMap::new();
    files.insert(3, backing as Arc<dyn FileOps>);
    files.insert(4, small as Arc<dyn FileOps>);
    let ctx = TestContext::new(files);

    // Encryption and unknown flags are refused, not ignored.
    {
        let mut mem = ctx.mem.lock();
        put32(&mut mem, 0, 3);
        put32(&mut mem, LOOP_CONFIG_INFO + 44, 1);
    }
    if !matches!(
        crate::wait_sync(node.ioctl_user(LOOP_CONFIGURE, 0, &ctx)),
        Err(FsError::InvalidData)
    ) {
        return Err("encrypt type not refused");
    }
    {
        let mut mem = ctx.mem.lock();
        put32(&mut mem, LOOP_CONFIG_INFO + 44, 0);
        put32(&mut mem, LOOP_CONFIG_INFO + 52, 1 << 20);
    }
    if !matches!(
        crate::wait_sync(node.ioctl_user(LOOP_CONFIGURE, 0, &ctx)),
        Err(FsError::InvalidData)
    ) {
        return Err("unknown flag not refused");
    }
    // Read-only configure: writes fail, reads work.
    {
        let mut mem = ctx.mem.lock();
        put32(&mut mem, LOOP_CONFIG_INFO + 52, LO_FLAGS_READ_ONLY);
    }
    crate::wait_sync(node.ioctl_user(LOOP_CONFIGURE, 0, &ctx)).map_err(|_| "ro configure")?;
    let view = narf_block::find_block_device("loop212").ok_or("registry entry missing")?;
    if !view.is_read_only() || view.write(0, 1, &[1u8; 512]).is_ok() {
        return Err("read-only loop accepted a write");
    }
    drop(view);

    // Block size must be a power of two in range.
    if !matches!(
        crate::wait_sync(node.ioctl_user(LOOP_SET_BLOCK_SIZE, 1000, &ctx)),
        Err(FsError::InvalidData)
    ) {
        return Err("bad block size not refused");
    }
    crate::wait_sync(node.ioctl_user(LOOP_SET_BLOCK_SIZE, 4096, &ctx))
        .map_err(|_| "set block size")?;
    if node.stat().size != 512 * 1024 {
        return Err("block size changed capacity");
    }

    // CHANGE_FD to a file too small for the capacity is refused;
    // to an adequate file it succeeds and keeps the geometry.
    if !matches!(
        crate::wait_sync(node.ioctl_user(LOOP_CHANGE_FD, 4, &ctx)),
        Err(FsError::InvalidData)
    ) {
        return Err("change to small file not refused");
    }
    crate::wait_sync(node.ioctl_user(LOOP_CHANGE_FD, 3, &ctx)).map_err(|_| "change-fd")?;

    // Direct-I/O flag round-trips through status.
    crate::wait_sync(node.ioctl_user(LOOP_SET_DIRECT_IO, 1, &ctx)).map_err(|_| "direct io")?;
    crate::wait_sync(node.ioctl_user(LOOP_GET_STATUS64, 0, &ctx)).map_err(|_| "get-status")?;
    if u32_at(&ctx.mem.lock(), 52) & LO_FLAGS_DIRECT_IO == 0 {
        return Err("direct-io flag not reported");
    }

    crate::wait_sync(node.ioctl_user(LOOP_CLR_FD, 0, &ctx)).map_err(|_| "clr-fd")?;
    drop(node);
    control_ioctl(LOOP_CTL_REMOVE, 212).map_err(|_| "remove")?;
    Ok(())
}

fn smoke_loop_control_and_refusals() -> TestResult {
    let result = control_and_refusals();
    cleanup(212);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("filesystem/devfs_loop", smoke_loop_control_and_refusals);
