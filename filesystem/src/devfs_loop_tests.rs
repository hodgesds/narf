// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loop-device lifecycle tests: bind/configure, registry
//! publication, partscan, autoclear, and the refusal paths.
use super::*;
use alloc::collections::BTreeMap;
use core::sync::atomic::AtomicUsize;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

/// In-memory regular file usable as a loop backing file.
struct RamFile(IrqSafeSpinLock<Vec<u8>>);

impl RamFile {
    fn new(size: usize, fill: u8) -> TcbArc<Self> {
        TcbArc::new(Self(IrqSafeSpinLock::new(alloc::vec![fill; size])))
    }
}

impl core::fmt::Debug for RamFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RamFile")
    }
}

/// The bottom of the stack that the last [`RamFile`] read ran on.
static READ_ON_STACK: AtomicUsize = AtomicUsize::new(0);

impl FileOps for RamFile {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let stack = narf_scheduler::stackful::current_stack_range().map_or(0, |(bottom, _)| bottom);
        READ_ON_STACK.store(stack, Ordering::Relaxed);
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
/// argument is a byte offset into it) plus an fd table. The loop node
/// is open for writing if `writable`, and so is every descriptor but
/// `read_only`.
struct TestContext {
    mem: IrqSafeSpinLock<Vec<u8>>,
    files: BTreeMap<i32, TcbArc<dyn FileOps>>,
    writable: bool,
    read_only: Option<i32>,
    description: Option<Arc<dyn core::any::Any + Send + Sync>>,
}

impl TestContext {
    fn new(files: BTreeMap<i32, TcbArc<dyn FileOps>>) -> Self {
        Self {
            mem: IrqSafeSpinLock::new(alloc::vec![0u8; 8192]),
            files,
            writable: true,
            read_only: None,
            description: None,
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
        narf_lib::context::might_fault();
        let mem = self.mem.lock();
        let start = address as usize;
        let src = mem
            .get(start..start + destination.len())
            .ok_or(FsError::BadAddress)?;
        destination.copy_from_slice(src);
        Ok(())
    }

    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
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

    fn writable(&self) -> bool {
        self.writable
    }

    fn file(&self, fd: i32) -> Result<TcbArc<dyn FileOps>, FsError> {
        self.files.get(&fd).cloned().ok_or(FsError::BadFd)
    }

    fn file_opened(&self, fd: i32) -> Result<crate::OpenedFile, FsError> {
        Ok(crate::OpenedFile {
            file: self.file(fd)?,
            writable: self.read_only != Some(fd),
            description: self.description.clone(),
        })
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
    files.insert(3, backing.clone() as TcbArc<dyn FileOps>);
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
    files.insert(5, backing as TcbArc<dyn FileOps>);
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

/// A bound device has the open file that was given to it, not only what the
/// file is on: closing the descriptor leaves its mount in use.
fn holds_the_open_file() -> Result<(), &'static str> {
    cleanup(218);
    control_ioctl(LOOP_CTL_ADD, 218).map_err(|_| "add")?;
    let node = lookup_loop_file("loop218").ok_or("node missing")?;
    let description: Arc<dyn core::any::Any + Send + Sync> = Arc::new(());
    let mut files = BTreeMap::new();
    files.insert(5, RamFile::new(64 * 1024, 0) as TcbArc<dyn FileOps>);
    let mut ctx = TestContext::new(files);
    ctx.description = Some(description.clone());
    crate::wait_sync(node.ioctl_user(LOOP_SET_FD, 5, &ctx)).map_err(|_| "set-fd")?;
    ctx.description = None;
    if Arc::strong_count(&description) != 2 {
        return Err("a bound device let go of its open file");
    }
    crate::wait_sync(node.ioctl_user(LOOP_CLR_FD, 0, &ctx)).map_err(|_| "clr-fd")?;
    if Arc::strong_count(&description) != 1 {
        return Err("an unbound device kept its open file");
    }
    Ok(())
}

fn smoke_loop_holds_the_open_file() -> TestResult {
    let result = holds_the_open_file();
    cleanup(218);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("filesystem/devfs_loop", smoke_loop_holds_the_open_file);

/// A file that keeps a request waiting until the device is unbound.
struct UnboundMeanwhile {
    file: TcbArc<RamFile>,
    seen: narf_lib::sync::IrqSafeSpinLock<Option<bool>>,
    description: narf_lib::sync::IrqSafeSpinLock<alloc::sync::Weak<()>>,
}

impl FileOps for UnboundMeanwhile {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> crate::FsFuture<'a, usize> {
        if let Some(device) = lookup_loop_file("loop219") {
            let ctx = TestContext::new(BTreeMap::new());
            let _ = crate::wait_sync(device.ioctl_user(LOOP_CLR_FD, 0, &ctx));
            let open = self.description.lock().strong_count() != 0;
            self.seen.lock().get_or_insert(open);
        }
        self.file.read(offset, buf)
    }
    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> crate::FsFuture<'a, usize> {
        self.file.write(offset, buf)
    }
    fn stat(&self) -> crate::Stat {
        self.file.stat()
    }
}

/// A request that runs while the device is unbound still has the open file.
fn a_request_holds_the_open_file() -> Result<(), &'static str> {
    cleanup(219);
    control_ioctl(LOOP_CTL_ADD, 219).map_err(|_| "add")?;
    let node = lookup_loop_file("loop219").ok_or("node missing")?;
    let description = Arc::new(());
    let file = TcbArc::new(UnboundMeanwhile {
        file: RamFile::new(64 * 1024, 0),
        seen: narf_lib::sync::IrqSafeSpinLock::new(None),
        description: narf_lib::sync::IrqSafeSpinLock::new(Arc::downgrade(&description)),
    });
    let mut files = BTreeMap::new();
    files.insert(5, file.clone() as TcbArc<dyn FileOps>);
    let mut ctx = TestContext::new(files);
    ctx.description = Some(description);
    crate::wait_sync(node.ioctl_user(LOOP_SET_FD, 5, &ctx)).map_err(|_| "set-fd")?;
    ctx.description = None;
    let device = narf_block::find_block_device("loop219").ok_or("not registered")?;
    let mut sector = [0u8; 512];
    let _ = device.read(0, 1, &mut sector);
    if *file.seen.lock() != Some(true) {
        return Err("a running request let go of the open file");
    }
    if file.description.lock().strong_count() != 0 {
        return Err("the open file outlived the last request");
    }
    Ok(())
}

fn smoke_loop_request_holds_the_open_file() -> TestResult {
    let result = a_request_holds_the_open_file();
    cleanup(219);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "filesystem/devfs_loop",
    smoke_loop_request_holds_the_open_file
);

/// A mount has the device open (`bdev_open_by_path`): neither closing the last
/// descriptor of an automatic device nor `LOOP_CLR_FD` unbinds it before the
/// unmount, which then does.
fn a_mount_holds_the_device() -> Result<(), &'static str> {
    const AT: &str = "/__narf_loop_mount";
    cleanup(220);
    control_ioctl(LOOP_CTL_ADD, 220).map_err(|_| "add")?;
    let auth = crate::bootstrap_mount_authority();
    for cleared in [false, true] {
        let last_write = Arc::new(AtomicBool::new(false));
        let node = lookup_loop_file("loop220").ok_or("node missing")?;
        let open = |node: &dyn FileOps| match node.open_instance_checked(true) {
            Ok(Some(open)) => Ok(open),
            _ => Err("open"),
        };
        let fd = open(&*node)?;
        let mut files = BTreeMap::new();
        files.insert(5, RamFile::new(64 * 1024, 0) as TcbArc<dyn FileOps>);
        let ctx = TestContext::new(files);
        crate::wait_sync(fd.ioctl_user(LOOP_SET_FD, 5, &ctx)).map_err(|_| "set-fd")?;
        let device = find_device(220).ok_or("device missing")?;
        let block = narf_block::find_block_device("loop220").ok_or("not registered")?;
        let fs: TcbArc<dyn crate::FsInstance> = TcbArc::new(OnDevice {
            files: crate::MemFs::new("ext4"),
            device: narf_block::SyncBlock::new(block),
            last_write: Arc::clone(&last_write),
        });
        let handle = crate::registry()
            .mount_arc_with_source(&auth, AT, fs, 0, Some("/dev/loop220"))
            .map_err(|_| "mount")?;
        let outcome = if cleared {
            crate::wait_sync(fd.ioctl_user(LOOP_CLR_FD, 0, &ctx))
                .map(|_| ())
                .map_err(|_| "LOOP_CLR_FD of a mounted device failed")
        } else {
            device.state.lock().flags |= LO_FLAGS_AUTOCLEAR;
            Ok(())
        };
        drop(fd);
        let mounted = device.is_bound();
        let _ = crate::registry().unmount(&handle, AT);
        outcome?;
        if !mounted {
            return Err("a device was unbound under its mount");
        }
        if device.is_bound() {
            return Err("the unmount did not unbind the device");
        }
        if !last_write.load(Ordering::Acquire) {
            return Err("the device was gone before the filesystem's last write");
        }
    }
    Ok(())
}

/// A filesystem on a disk that writes to it when the last user lets go, as
/// ext4 marks itself clean.
struct OnDevice {
    files: crate::MemFs,
    device: Arc<narf_block::SyncBlock>,
    last_write: Arc<AtomicBool>,
}

impl Drop for OnDevice {
    fn drop(&mut self) {
        let written = self.device.0.write(0, 1, &[0; 512]).is_ok();
        self.last_write.store(written, Ordering::Release);
    }
}

impl crate::FsInstance for OnDevice {
    fn root(&self) -> TcbArc<dyn crate::DirOps> {
        self.files.root()
    }
    fn name(&self) -> &str {
        "ext4"
    }
    fn fs_type(&self) -> &str {
        "narf-loop-test"
    }
}

fn smoke_loop_mount_holds_the_device() -> TestResult {
    let result = a_mount_holds_the_device();
    cleanup(220);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("filesystem/devfs_loop", smoke_loop_mount_holds_the_device);

/// `BLKPG` adds, resizes and deletes partitions of a loop device bound
/// without `LO_FLAGS_PARTSCAN`; `BLKRRPART` needs that flag.
fn partition_ioctls() -> Result<(), &'static str> {
    const BLKPG: u32 = 0x1269;
    const BLKRRPART: u32 = 0x125f;
    const REQUEST: u64 = 4096;
    const PARTITION: u64 = 4200;
    struct Capable(Option<fn(u32) -> bool>);
    impl Drop for Capable {
        fn drop(&mut self) {
            crate::__test_swap_caller_capable_hook(self.0);
        }
    }

    cleanup(213);
    control_ioctl(LOOP_CTL_ADD, 213).map_err(|_| "add")?;
    let node = lookup_loop_file("loop213").ok_or("node missing")?;
    let backing = RamFile::new(1024 * 1024, 0);
    {
        // One partition of 64 sectors at sector 128.
        let mut data = backing.0.lock();
        data[450] = 0x83;
        data[454..458].copy_from_slice(&128u32.to_le_bytes());
        data[458..462].copy_from_slice(&64u32.to_le_bytes());
        data[510..512].copy_from_slice(&[0x55, 0xaa]);
    }
    let mut files = BTreeMap::new();
    files.insert(5, backing as TcbArc<dyn FileOps>);
    let ctx = TestContext::new(files);
    crate::wait_sync(node.ioctl_user(LOOP_SET_FD, 5, &ctx)).map_err(|_| "set-fd")?;

    let on = |file: &dyn FileOps, op: u32, number: i32, start: i64, length: i64| {
        {
            let mut mem = ctx.mem.lock();
            put32(&mut mem, REQUEST as usize, op);
            put64(&mut mem, REQUEST as usize + 16, PARTITION);
            put64(&mut mem, PARTITION as usize, start as u64);
            put64(&mut mem, PARTITION as usize + 8, length as u64);
            put32(&mut mem, PARTITION as usize + 16, number as u32);
        }
        crate::wait_sync(file.ioctl_user(BLKPG, REQUEST, &ctx))
    };
    let pg = |op, number, start, length| on(&*node, op, number, start, length);
    let capable = Capable(crate::__test_swap_caller_capable_hook(Some(|_| false)));
    if !matches!(pg(1, 1, 65536, 32768), Err(FsError::PermissionDenied))
        || !matches!(
            crate::wait_sync(node.ioctl_user(BLKRRPART, 0, &ctx)),
            Err(FsError::PermissionDenied)
        )
    {
        return Err("partitions changed without CAP_SYS_ADMIN");
    }
    crate::__test_swap_caller_capable_hook(Some(|cap| cap == 21));

    pg(1, 1, 65536, 32768).map_err(|_| "BLKPG_ADD_PARTITION")?;
    let sysfs = |name: &str| {
        crate::sysfs::sysfs_root()
            .get_child("devices")
            .and_then(|d| d.get_child("virtual"))
            .and_then(|d| d.get_child("block"))
            .and_then(|d| d.get_child("loop213"))
            .and_then(|d| d.get_child(name))
    };
    let start = sysfs("loop213p1").and_then(|k| k.attr_show("start"));
    if start.as_deref() != Some("128\n") {
        return Err("sysfs of the added partition");
    }
    let part = crate::devfs_block::lookup_block_file("loop213p1").ok_or("partition node")?;
    if part.stat().size != 32768 {
        return Err("size of the added partition");
    }
    // The open node sees the new size.
    pg(3, 1, 65536, 65536).map_err(|_| "BLKPG_RESIZE_PARTITION")?;
    if part.stat().size != 65536 {
        return Err("size after BLKPG_RESIZE_PARTITION");
    }
    let refused = [
        (pg(1, 1, 262144, 4096), FsError::Busy, "number in use"),
        (pg(1, 2, 65536, 4096), FsError::Busy, "overlap"),
        (pg(1, 0, 262144, 4096), FsError::InvalidData, "number 0"),
        (pg(1, 2, 262144, 100), FsError::InvalidData, "unaligned"),
        (pg(1, 2, -512, 4096), FsError::InvalidData, "start below 0"),
        (pg(1, 2, 262144, 0), FsError::InvalidData, "no length"),
        (pg(1, 2, 1048576, 512), FsError::InvalidData, "past the end"),
        (pg(4, 2, 262144, 4096), FsError::InvalidData, "unknown op"),
        (pg(2, 9, 0, 0), FsError::NoDeviceAddress, "delete of none"),
        (pg(2, 1, 0, 0), FsError::Busy, "delete of an open one"),
        (
            on(&*part, 1, 1, 0, 512),
            FsError::InvalidData,
            "partition of a partition",
        ),
    ];
    for (result, expected, what) in refused {
        if result.err() != Some(expected) {
            return Err(what);
        }
    }
    // Whoever has the partition open has the device open: an open description
    // of its node, a filesystem, a mapped device.
    let device = find_device(213).ok_or("device")?;
    let opens = || device.opens.load(Ordering::Acquire);
    let window = narf_block::find_block_device("loop213p1").ok_or("partition")?;
    let entry = narf_block::block_devices()
        .into_iter()
        .find(|entry| entry.name == "loop213p1")
        .ok_or("partition entry")?;
    let before = opens();
    let description = match part.open_instance_checked(false) {
        Ok(Some(description)) => description,
        _ => return Err("open of the partition"),
    };
    if opens() != before + 1 || description.stat().size != 65536 {
        return Err("an open partition does not count as an opener");
    }
    let filesystem = narf_block::SyncBlock::new(window.clone());
    let table = narf_block::dm::TableDevice::new(window, entry.name, 0, entry.dev_id);
    if opens() != before + 3 {
        return Err("a filesystem or a mapped device does not count as an opener");
    }
    drop((description, filesystem, table, entry));
    if opens() != before {
        return Err("a user of the partition is still counted");
    }
    drop(part);
    pg(2, 1, 0, 0).map_err(|_| "BLKPG_DEL_PARTITION")?;
    if narf_block::find_block_device("loop213p1").is_some() || sysfs("loop213p1").is_some() {
        return Err("the deleted partition is still there");
    }

    let reread = || crate::wait_sync(node.ioctl_user(BLKRRPART, 0, &ctx));
    if !matches!(reread(), Err(FsError::InvalidData)) {
        return Err("BLKRRPART without LO_FLAGS_PARTSCAN");
    }
    find_device(213).ok_or("device")?.state.lock().flags |= LO_FLAGS_PARTSCAN;
    reread().map_err(|_| "BLKRRPART")?;
    let part = narf_block::find_block_device("loop213p1").ok_or("reread table")?;
    if part.capacity() != 64 || !matches!(reread(), Err(FsError::Busy)) {
        return Err("BLKRRPART with a partition in use");
    }
    drop(part);
    crate::wait_sync(node.ioctl_user(LOOP_CLR_FD, 0, &ctx)).map_err(|_| "clr-fd")?;
    if narf_block::find_block_device("loop213p1").is_some() {
        return Err("a partition outlived its device");
    }
    drop(capable);
    drop(node);
    control_ioctl(LOOP_CTL_REMOVE, 213).map_err(|_| "remove")?;
    Ok(())
}

fn smoke_loop_partition_ioctls() -> TestResult {
    let result = partition_ioctls();
    cleanup(213);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("filesystem/devfs_loop", smoke_loop_partition_ioctls);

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
    files.insert(3, backing as TcbArc<dyn FileOps>);
    files.insert(4, small as TcbArc<dyn FileOps>);
    // More by some sectors, and by less than one.
    files.insert(6, RamFile::new(513 * 1024, 0) as TcbArc<dyn FileOps>);
    files.insert(7, RamFile::new(512 * 1024 + 511, 0) as TcbArc<dyn FileOps>);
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
        mem[LOOP_CONFIG_INFO + 56..LOOP_CONFIG_INFO + 61].copy_from_slice(b"image");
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

    // CHANGE_FD takes only a file that gives the device the same number of
    // sectors, and what the device reports of itself stays.
    for fd in [4, 6] {
        if !matches!(
            crate::wait_sync(node.ioctl_user(LOOP_CHANGE_FD, fd, &ctx)),
            Err(FsError::InvalidData)
        ) {
            return Err("change to a file of another size not refused");
        }
    }
    for fd in [7, 3] {
        crate::wait_sync(node.ioctl_user(LOOP_CHANGE_FD, fd, &ctx)).map_err(|_| "change-fd")?;
        if node.stat().size != 512 * 1024 {
            return Err("change-fd changed the capacity");
        }
    }
    crate::wait_sync(node.ioctl_user(LOOP_GET_STATUS64, 0, &ctx)).map_err(|_| "get-status")?;
    if &ctx.mem.lock()[56..61] != b"image" {
        return Err("change-fd lost the file name");
    }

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

fn large_blocks() -> Result<(), &'static str> {
    cleanup(216);
    control_ioctl(LOOP_CTL_ADD, 216).map_err(|_| "add")?;
    cleanup(217);
    control_ioctl(LOOP_CTL_ADD, 217).map_err(|_| "add")?;
    let node = lookup_loop_file("loop216").ok_or("node missing")?;
    let backing = RamFile::new(256 * 1024 + 4096, 0x11);
    let mut files = BTreeMap::new();
    files.insert(3, backing.clone() as TcbArc<dyn FileOps>);
    let ctx = TestContext::new(files);
    let set = |size: u64| crate::wait_sync(node.ioctl_user(LOOP_SET_BLOCK_SIZE, size, &ctx));

    if !matches!(set(65536), Err(FsError::NoDeviceAddress)) {
        return Err("block size of an unbound device not ENXIO");
    }
    crate::wait_sync(node.ioctl_user(LOOP_SET_FD, 3, &ctx)).map_err(|_| "set-fd")?;
    let view = narf_block::find_block_device("loop216").ok_or("registry entry missing")?;
    if !matches!(set(65536), Err(FsError::Busy)) || view.lba_size() != 512 {
        return Err("block size of a claimed disk changed");
    }
    drop(view);
    for bad in [3, 1000, 1 << 17, 1 << 20, u64::MAX] {
        if !matches!(set(bad), Err(FsError::InvalidData)) {
            return Err("bad block size not refused");
        }
    }
    set(65536).map_err(|_| "64 KiB blocks refused")?;
    let view = narf_block::find_block_device("loop216").ok_or("registry entry missing")?;
    if (view.lba_size(), view.capacity()) != (65536, 4) {
        return Err("geometry with 64 KiB blocks");
    }
    view.write(1, 1, &alloc::vec![0x22; 65536])
        .map_err(|_| "block write")?;
    drop(view);
    // Parts of two blocks through the node leave the rest of both alone.
    let part = [0x33u8; 200];
    if crate::wait_sync(node.write(131072 - 100, &part)) != Ok(200) {
        return Err("write across a block boundary");
    }
    {
        let data = backing.0.lock();
        if data[65535] != 0x11
            || data[65536..131072 - 100].iter().any(|&b| b != 0x22)
            || data[131072 - 100..131072 + 100] != part
            || data[131072 + 100..].iter().any(|&b| b != 0x11)
        {
            return Err("large blocks were stored wrong");
        }
    }
    let limits = node.block_limits().ok_or("no limits")?;
    if (limits.logical, limits.io_min) != (65536, 65536) {
        return Err("limits with 64 KiB blocks");
    }
    // On this disk, a second loop device with small blocks: no direct I/O.
    let upper = lookup_loop_file("loop217").ok_or("second node missing")?;
    let mut files = BTreeMap::new();
    files.insert(3, node.clone());
    let upper_ctx = TestContext::new(files);
    let upper_ioctl =
        |cmd, arg| crate::wait_sync(upper.ioctl_user(cmd, arg, &upper_ctx)).map(|_| ());
    upper_ioctl(LOOP_SET_FD, 3).map_err(|_| "set-fd on the disk")?;
    if upper_ioctl(LOOP_SET_DIRECT_IO, 1) != Err(FsError::InvalidData) {
        return Err("direct I/O below the block of the disk underneath");
    }
    upper_ioctl(LOOP_SET_BLOCK_SIZE, 65536).map_err(|_| "large blocks on large blocks")?;
    upper_ioctl(LOOP_SET_DIRECT_IO, 1).map_err(|_| "aligned direct I/O refused")?;
    // It ends with an offset inside a block of the disk underneath.
    let set_offset = |offset: u64| {
        {
            let mut mem = upper_ctx.mem.lock();
            mem[..LOOP_INFO64_SIZE].fill(0);
            put64(&mut mem, 24, offset);
        }
        upper_ioctl(LOOP_SET_STATUS64, 0)
    };
    set_offset(4096).map_err(|_| "offset refused")?;
    if flags_of(&*upper, &upper_ctx)? & LO_FLAGS_DIRECT_IO != 0
        || upper_ioctl(LOOP_SET_DIRECT_IO, 1) != Err(FsError::InvalidData)
    {
        return Err("direct I/O from inside a block of the disk underneath");
    }
    set_offset(65536).map_err(|_| "offset of a block refused")?;
    upper_ioctl(LOOP_SET_DIRECT_IO, 1).map_err(|_| "direct I/O from a block refused")?;
    // 512-byte blocks need none of that, so the flag goes.
    upper_ioctl(LOOP_SET_BLOCK_SIZE, 512).map_err(|_| "small blocks again")?;
    if flags_of(&*upper, &upper_ctx)? & LO_FLAGS_DIRECT_IO != 0 {
        return Err("direct I/O kept with blocks too small for it");
    }
    upper_ioctl(LOOP_CLR_FD, 0).map_err(|_| "clr-fd of the second")?;
    // 0 asks for the default, as does the next binding.
    set(0).map_err(|_| "default block size")?;
    if node.stat().size != 260 * 1024 {
        return Err("capacity after the change back");
    }
    set(8192).map_err(|_| "8 KiB blocks refused")?;
    crate::wait_sync(node.ioctl_user(LOOP_CLR_FD, 0, &ctx)).map_err(|_| "clr-fd")?;
    crate::wait_sync(node.ioctl_user(LOOP_SET_FD, 3, &ctx)).map_err(|_| "second set-fd")?;
    let size = narf_block::find_block_device("loop216").map(|d| d.lba_size());
    if size != Some(512) {
        return Err("block size of an earlier binding kept");
    }
    Ok(())
}

fn smoke_loop_large_blocks() -> TestResult {
    let result = large_blocks();
    cleanup(217);
    cleanup(216);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("filesystem/devfs_loop", smoke_loop_large_blocks);

/// Flags of a bound device, as `LOOP_GET_STATUS64` reports them.
fn flags_of(node: &dyn FileOps, ctx: &TestContext) -> Result<u32, &'static str> {
    crate::wait_sync(node.ioctl_user(LOOP_GET_STATUS64, 0, ctx)).map_err(|_| "get-status")?;
    Ok(u32_at(&ctx.mem.lock(), 52))
}

/// A device is read-only unless its own node and the backing file are both
/// open for writing, and `LOOP_SET_STATUS64` does not change that.
fn read_only_binding() -> Result<(), &'static str> {
    cleanup(214);
    control_ioctl(LOOP_CTL_ADD, 214).map_err(|_| "add")?;
    let node = lookup_loop_file("loop214").ok_or("node missing")?;
    let backing = RamFile::new(64 * 1024, 0x5a);
    let mut files = BTreeMap::new();
    files.insert(3, backing.clone() as TcbArc<dyn FileOps>);
    let mut ctx = TestContext::new(files);

    for (writable, read_only) in [(true, Some(3)), (false, None)] {
        ctx.writable = writable;
        ctx.read_only = read_only;
        crate::wait_sync(node.ioctl_user(LOOP_SET_FD, 3, &ctx)).map_err(|_| "set-fd")?;
        if flags_of(&*node, &ctx)? != LO_FLAGS_READ_ONLY {
            return Err("the device was not made read-only");
        }
        // Ask for no flag but autoclear.
        ctx.mem.lock()[..LOOP_INFO64_SIZE].fill(0);
        put32(&mut ctx.mem.lock(), 52, LO_FLAGS_AUTOCLEAR);
        let set = crate::wait_sync(node.ioctl_user(LOOP_SET_STATUS64, 0, &ctx));
        if !writable {
            if !matches!(set, Err(FsError::OperationNotPermitted)) {
                return Err("set-status through a read-only node was not EPERM");
            }
        } else {
            set.map_err(|_| "set-status")?;
            if flags_of(&*node, &ctx)? != LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR {
                return Err("set-status changed the read-only flag");
            }
        }
        let view = narf_block::find_block_device("loop214").ok_or("registry entry")?;
        if !view.is_read_only()
            || view.write(0, 1, &[1u8; 512]).is_ok()
            || view.trim(0, 1).is_ok()
            || backing.0.lock().iter().any(|&byte| byte != 0x5a)
        {
            return Err("a read-only device took a write");
        }
        let mut sector = [0u8; 512];
        view.read(0, 1, &mut sector).map_err(|_| "read")?;
        if sector != [0x5a; 512] {
            return Err("data of a read-only device");
        }
        drop(view);
        crate::wait_sync(node.ioctl_user(LOOP_CLR_FD, 0, &ctx)).map_err(|_| "clr-fd")?;
    }

    // Only a read-only device takes another file.
    ctx.writable = true;
    ctx.read_only = None;
    crate::wait_sync(node.ioctl_user(LOOP_SET_FD, 3, &ctx)).map_err(|_| "set-fd rw")?;
    if flags_of(&*node, &ctx)? != 0 {
        return Err("a writable device got flags");
    }
    if !matches!(
        crate::wait_sync(node.ioctl_user(LOOP_CHANGE_FD, 3, &ctx)),
        Err(FsError::InvalidData)
    ) {
        return Err("change-fd of a writable device was not EINVAL");
    }
    crate::wait_sync(node.ioctl_user(LOOP_CLR_FD, 0, &ctx)).map_err(|_| "clr-fd rw")?;
    Ok(())
}

fn smoke_loop_read_only_binding() -> TestResult {
    let result = read_only_binding();
    cleanup(214);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("filesystem/devfs_loop", smoke_loop_read_only_binding);

/// Loop devices may stand on one another, but never in a ring.
fn stacking() -> Result<(), &'static str> {
    const FIRST: u32 = 220;
    const DEVICES: usize = 4;
    let mut files = BTreeMap::new();
    files.insert(0, RamFile::new(64 * 1024, 0x5a) as TcbArc<dyn FileOps>);
    let mut nodes = Vec::new();
    for number in (FIRST..).take(DEVICES) {
        cleanup(number);
        control_ioctl(LOOP_CTL_ADD, u64::from(number)).map_err(|_| "add")?;
        let node = lookup_loop_file(&format!("loop{number}")).ok_or("node missing")?;
        files.insert(number as i32, node.clone());
        nodes.push(node);
    }
    let mut ctx = TestContext::new(files);
    // Read-only, so that they take another file later.
    ctx.writable = false;
    let bind_to = |upper: usize, fd: u64| {
        crate::wait_sync(nodes[upper].ioctl_user(LOOP_SET_FD, fd, &ctx)).err()
    };
    if bind_to(0, u64::from(FIRST)) != Some(FsError::BadFd) {
        return Err("a device on itself was not EBADF");
    }
    if bind_to(0, u64::from(FIRST) + 1) != Some(FsError::InvalidData) {
        return Err("a device on an unbound one was not EINVAL");
    }
    if bind_to(0, 0).is_some() {
        return Err("bind to a file");
    }
    for upper in 1..DEVICES {
        if bind_to(upper, u64::from(FIRST) + upper as u64 - 1).is_some() {
            return Err("bind to the device below");
        }
    }
    let mut sector = [0u8; 512];
    let read = crate::wait_sync(nodes[DEVICES - 1].read(1024, &mut sector));
    if !matches!(read, Ok(512)) || sector != [0x5a; 512] {
        return Err("read through the whole stack");
    }
    let change = |device: usize, fd: u64| {
        crate::wait_sync(nodes[device].ioctl_user(LOOP_CHANGE_FD, fd, &ctx)).err()
    };
    for upper in 0..DEVICES as u64 {
        if change(0, u64::from(FIRST) + upper) != Some(FsError::BadFd) {
            return Err("a ring of devices was not EBADF");
        }
    }
    if change(DEVICES - 1, u64::from(FIRST)).is_some() {
        return Err("a device could not move to another one");
    }
    Ok(())
}

fn smoke_loop_stacking() -> TestResult {
    let result = stacking();
    // From the top, so that no device goes before the one on it.
    for number in (220..224).rev() {
        cleanup(number);
    }
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("filesystem/devfs_loop", smoke_loop_stacking);

const HIGH_STACK: core::ops::Range<u32> = 100..200;

/// Bind the devices of [`HIGH_STACK`] on one another, write, read and close.
/// Runs in a task that has a stack of its own.
fn high_stack() -> Result<(), &'static str> {
    let bottom = RamFile::new(64 * 1024, 0x5a);
    let mut lower: TcbArc<dyn FileOps> = bottom.clone();
    for number in HIGH_STACK {
        cleanup(number);
        control_ioctl(LOOP_CTL_ADD, u64::from(number)).map_err(|_| "add")?;
        let node = lookup_loop_file(&format!("loop{number}")).ok_or("node missing")?;
        let ctx = TestContext::new(BTreeMap::from([(3, lower)]));
        {
            let mut mem = ctx.mem.lock();
            put32(&mut mem, 0, 3);
            put32(&mut mem, LOOP_CONFIG_INFO + 52, LO_FLAGS_AUTOCLEAR);
        }
        crate::wait_sync(node.ioctl_user(LOOP_CONFIGURE, 0, &ctx)).map_err(|_| "configure")?;
        lower = node
            .open_instance_checked(true)
            .map_err(|_| "open")?
            .ok_or("no open instance")?;
    }
    if !matches!(crate::wait_sync(lower.write(1024, &[0xa5; 512])), Ok(512))
        || bottom.0.lock()[1024..1536] != [0xa5; 512]
    {
        return Err("write through the whole stack");
    }
    let mut data = [0u8; 1024];
    if !matches!(crate::wait_sync(lower.read(512, &mut data)), Ok(1024))
        || data[..512] != [0x5a; 512]
        || data[512..] != [0xa5; 512]
    {
        return Err("read through the whole stack");
    }
    let own = narf_scheduler::stackful::current_stack_range().map_or(0, |(bottom, _)| bottom);
    if own == 0 || READ_ON_STACK.load(Ordering::Relaxed) == own {
        return Err("one stack carried the request through every device");
    }
    // Nothing else uses the devices: each goes with the one on it.
    drop(lower);
    if HIGH_STACK.filter_map(find_device).any(|d| d.is_bound()) {
        return Err("autoclear stopped on the way down");
    }
    Ok(())
}

/// Run `test` in a task that has a stack of its own.
fn in_a_task(test: fn() -> Result<(), &'static str>) -> TestResult {
    static OUTCOME: IrqSafeSpinLock<Option<Result<(), &'static str>>> = IrqSafeSpinLock::new(None);
    *OUTCOME.lock() = None;
    narf_scheduler::spawn_stackful(async move {
        let result = test();
        *OUTCOME.lock() = Some(result);
    });
    let deadline = narf_time::monotonic_ns() + 60_000_000_000;
    loop {
        let outcome = OUTCOME.lock().take();
        match outcome {
            Some(Ok(())) => return TestResult::Pass,
            Some(Err(why)) => return TestResult::Fail(why),
            None if narf_time::monotonic_ns() >= deadline => {
                return TestResult::Fail("a request never came back");
            }
            None => {
                let _ = narf_scheduler::poll_one_round();
            }
        }
    }
}

/// A request reaches the bottom of any number of loop devices, and so does the
/// last close.
fn smoke_loop_high_stack() -> TestResult {
    in_a_task(|| {
        let result = high_stack();
        HIGH_STACK.rev().for_each(cleanup);
        result
    })
}
kernel_test_in!("filesystem/devfs_loop", smoke_loop_high_stack);

/// A file whose contents are those of another, as one of a filesystem on a
/// loop device has them from that device.
struct FileOn(IrqSafeSpinLock<Option<TcbArc<dyn FileOps>>>);

impl FileOps for FileOn {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let below = self.0.lock().clone();
        Box::pin(async move {
            match below {
                Some(below) => below.read(offset, buf).await,
                None => Err(FsError::NoDevice),
            }
        })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 64 * 1024,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                perms: 0o644,
            },
            mtime_cycles: 0,
        }
    }
}

/// Bind a device to a file whose contents come from that device.
fn ring_through_a_file(file: &TcbArc<FileOn>) -> Result<(), &'static str> {
    control_ioctl(LOOP_CTL_ADD, 216).map_err(|_| "add")?;
    let node = lookup_loop_file("loop216").ok_or("node missing")?;
    let backing: TcbArc<dyn FileOps> = file.clone();
    let ctx = TestContext::new(BTreeMap::from([(3, backing)]));
    {
        let mut mem = ctx.mem.lock();
        put32(&mut mem, 0, 3);
        put32(&mut mem, LOOP_CONFIG_INFO + 52, LO_FLAGS_READ_ONLY);
    }
    crate::wait_sync(node.ioctl_user(LOOP_CONFIGURE, 0, &ctx)).map_err(|_| "configure")?;
    *file.0.lock() = Some(node.clone());
    if crate::wait_sync(node.read(0, &mut [0u8; 512])).is_ok() {
        return Err("a request that goes round got an answer");
    }
    Ok(())
}

/// A request that goes round through files ends with an error.
fn smoke_loop_ring_through_a_file() -> TestResult {
    in_a_task(|| {
        cleanup(216);
        let file = TcbArc::new(FileOn(IrqSafeSpinLock::new(None)));
        let result = ring_through_a_file(&file);
        let node = file.0.lock().take();
        drop(node);
        cleanup(216);
        result
    })
}
kernel_test_in!("filesystem/devfs_loop", smoke_loop_ring_through_a_file);

/// The I/O of a request that is handed over is charged to the process that
/// submitted it, however often that happens.
#[cfg(feature = "cgroup-io")]
fn smoke_loop_handed_over_request_keeps_its_process() -> TestResult {
    in_a_task(|| {
        let request = HandedOver {
            times: 0,
            process: Some(4242),
        };
        let seen = request.run(|| {
            on_another_stack(|| {
                let first = submitting_process();
                on_another_stack(submitting_process).map(|second| (first, second))
            })
        });
        if !matches!(seen, Ok(Ok((Some(4242), Some(4242))))) {
            return Err("a request lost its process");
        }
        if submitting_process().is_some() {
            return Err("a task kept the process of a request");
        }
        Ok(())
    })
}
#[cfg(feature = "cgroup-io")]
kernel_test_in!(
    "filesystem/devfs_loop",
    smoke_loop_handed_over_request_keeps_its_process
);

/// An image of 4 MiB with one MBR partition of `sectors` sectors.
fn partitioned(sectors: u32) -> TcbArc<dyn FileOps> {
    let image = RamFile::new(4 * 1024 * 1024, 0);
    {
        let mut data = image.0.lock();
        data[446 + 4] = 0x83;
        data[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        data[446 + 12..446 + 16].copy_from_slice(&sectors.to_le_bytes());
        data[510..512].copy_from_slice(&[0x55, 0xaa]);
    }
    image
}

/// `LOOP_CHANGE_FD` of a device that shows its partitions shows those of the
/// new file.
fn change_fd_partitions() -> Result<(), &'static str> {
    cleanup(215);
    control_ioctl(LOOP_CTL_ADD, 215).map_err(|_| "add")?;
    let node = lookup_loop_file("loop215").ok_or("node missing")?;
    let ctx = TestContext::new(BTreeMap::from([
        (3, partitioned(4096)),
        (4, partitioned(1024)),
    ]));
    {
        let mut mem = ctx.mem.lock();
        put32(&mut mem, 0, 3);
        let flags = LO_FLAGS_PARTSCAN | LO_FLAGS_READ_ONLY;
        put32(&mut mem, LOOP_CONFIG_INFO + 52, flags);
    }
    crate::wait_sync(node.ioctl_user(LOOP_CONFIGURE, 0, &ctx)).map_err(|_| "configure")?;
    let partition = || narf_block::find_block_device("loop215p1").map(|p| p.capacity());
    if partition() != Some(4096) {
        return Err("partition of the first file");
    }
    crate::wait_sync(node.ioctl_user(LOOP_CHANGE_FD, 4, &ctx)).map_err(|_| "change-fd")?;
    if partition() != Some(1024) {
        return Err("partition of the second file");
    }
    Ok(())
}

fn smoke_loop_change_fd_partitions() -> TestResult {
    let result = change_fd_partitions();
    cleanup(215);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("filesystem/devfs_loop", smoke_loop_change_fd_partitions);
