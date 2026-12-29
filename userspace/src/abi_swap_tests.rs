// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: mm/swapfile.c, fs/namei.c (`may_delete`),
// mm/filemap.c (`generic_write_checks`).

//! `swapon(2)`, `swapoff(2)`, `/proc/swaps`, `sysinfo(2)`'s swap fields, and
//! what the kernel refuses to do to an active swap area.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_block::BlockIoError as Error;
use narf_drivers_fs_ext2::testing;
use narf_filesystem::{memfs, FileOps, FsError, FsInstance};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::{AddressSpace, PhysAddr, Region, RegionPerms, VirtAddr};

use crate::abi_test_support::*;

const PAGE: usize = 4096;
const AT_FDCWD: u64 = -100i64 as u64;
const O_RDWR: u64 = 0o2;
const O_EXCL: u64 = 0o200;
const O_TRUNC: u64 = 0o1000;
const SWAP_FLAG_PREFER: u64 = 0x8000;
const SWAP_FLAG_DISCARD: u64 = 0x10000;
/// No user address.
const BAD_PTR: u64 = 0x0001_0000_0000_0000;
/// Above every area the running kernel may have.
const HIGHEST: u64 = SWAP_FLAG_PREFER | 0x7fff;

/// A RAM disk that notes the ranges it is told to discard.
struct Disk {
    data: IrqSafeSpinLock<Vec<u8>>,
    trims: IrqSafeSpinLock<Vec<(u64, u64)>>,
}

impl Disk {
    fn new(data: Vec<u8>) -> narf_lib::tcb_arena::TcbArc<Self> {
        narf_lib::tcb_arena::TcbArc::new(Self {
            data: IrqSafeSpinLock::new(data),
            trims: IrqSafeSpinLock::new(Vec::new()),
        })
    }

    fn range(&self, lba: u64, blocks: u16, len: usize) -> Result<core::ops::Range<usize>, Error> {
        let start = lba as usize * 512;
        let end = start + usize::from(blocks) * 512;
        if end > self.data.lock().len() {
            return Err(Error::OutOfRange);
        }
        if len < end - start {
            return Err(Error::BufferTooSmall);
        }
        Ok(start..end)
    }
}

impl narf_block::BlockDeviceSync for Disk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        (self.data.lock().len() / 512) as u64
    }
    fn read(&self, lba: u64, blocks: u16, out: &mut [u8]) -> Result<(), Error> {
        let range = self.range(lba, blocks, out.len())?;
        let len = range.len();
        out[..len].copy_from_slice(&self.data.lock()[range]);
        Ok(())
    }
    fn write(&self, lba: u64, blocks: u16, data: &[u8]) -> Result<(), Error> {
        let range = self.range(lba, blocks, data.len())?;
        let len = range.len();
        self.data.lock()[range].copy_from_slice(&data[..len]);
        Ok(())
    }
    fn supports_trim(&self) -> bool {
        true
    }
    fn trim(&self, lba: u64, blocks: u64) -> Result<(), Error> {
        self.trims.lock().push((lba, blocks));
        Ok(())
    }
}

/// What `mkswap` writes for an area of `pages` pages, the header's included.
fn mkswap(pages: usize) -> Vec<u8> {
    let mut area = alloc::vec![0u8; pages * PAGE];
    area[1024..1028].copy_from_slice(&1u32.to_le_bytes());
    area[1028..1032].copy_from_slice(&(pages as u32 - 1).to_le_bytes());
    area[PAGE - 10..PAGE].copy_from_slice(b"SWAPSPACE2");
    area
}

fn cstr(text: &str) -> String {
    let mut text = String::from(text);
    text.push('\0');
    text
}

fn path_call(syscall: Syscall, path: &str, arg1: u64) -> i64 {
    let path = cstr(path);
    call(syscall.raw(), a1(path.as_ptr() as u64, arg1)).unwrap_or(i64::MIN)
}

fn swapon(path: &str, flags: u64) -> i64 {
    path_call(Syscall::Swapon, path, flags)
}

fn swapoff(path: &str) -> i64 {
    path_call(Syscall::Swapoff, path, 0)
}

fn open(path: &str, flags: u64) -> i64 {
    let path = cstr(path);
    call(
        Syscall::Openat.raw(),
        a3(AT_FDCWD, path.as_ptr() as u64, flags, 0),
    )
    .unwrap_or(i64::MIN)
}

fn close(fd: i64) {
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
}

fn pwrite(fd: i64, byte: u8, offset: u64) -> i64 {
    let data = [byte; 16];
    call(
        Syscall::Pwrite64.raw(),
        a3(fd as u64, data.as_ptr() as u64, data.len() as u64, offset),
    )
    .unwrap_or(i64::MIN)
}

/// The result of an asynchronous `pwrite` of 16 bytes at 0.
fn aio_pwrite(fd: i64) -> Result<i64, &'static str> {
    const IOCB_CMD_PWRITE: u16 = 1;
    let data = [0u8; 16];
    let mut iocb = [0u8; 64];
    iocb[16..18].copy_from_slice(&IOCB_CMD_PWRITE.to_le_bytes());
    iocb[20..24].copy_from_slice(&(fd as u32).to_le_bytes());
    iocb[24..32].copy_from_slice(&(data.as_ptr() as u64).to_le_bytes());
    iocb[32..40].copy_from_slice(&(data.len() as u64).to_le_bytes());
    let list = [iocb.as_ptr() as u64];
    let mut context = 0u64;
    let made = call(
        Syscall::IoSetup.raw(),
        a1(1, &mut context as *mut u64 as u64),
    );
    check(made == Some(0), "io_setup failed")?;
    let mut event = [0u8; 32];
    let submitted = call(
        Syscall::IoSubmit.raw(),
        a2(context, 1, list.as_ptr() as u64),
    );
    let reaped = call(
        Syscall::IoGetevents.raw(),
        a3(context, 1, 1, event.as_mut_ptr() as u64),
    );
    let _ = call(Syscall::IoDestroy.raw(), a0(context));
    check(
        submitted == Some(1) && reaped == Some(1),
        "the asynchronous write did not complete",
    )?;
    Ok(i64::from_le_bytes(event[16..24].try_into().unwrap()))
}

fn proc_swaps() -> Result<String, &'static str> {
    let fd = open("/proc/swaps", 0);
    if fd < 0 {
        return Err("open of /proc/swaps failed");
    }
    let mut buf = alloc::vec![0u8; PAGE];
    let n = call(
        Syscall::Read.raw(),
        a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
    );
    close(fd);
    buf.truncate(usize::try_from(n.unwrap_or(-1)).map_err(|_| "read of /proc/swaps failed")?);
    String::from_utf8(buf).map_err(|_| "/proc/swaps is not UTF-8")
}

/// `totalswap` and `freeswap`, in bytes.
fn swap_totals() -> Result<(u64, u64), &'static str> {
    let mut info = [0u8; 112];
    if call(Syscall::Sysinfo.raw(), a0(info.as_mut_ptr() as u64)) != Some(0) {
        return Err("sysinfo failed");
    }
    let field = |at: usize| u64::from_ne_bytes(info[at..at + 8].try_into().unwrap());
    Ok((field(64), field(72)))
}

fn check(ok: bool, message: &'static str) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err(message)
    }
}

/// Run `body` with a registered disk, which is unregistered afterwards.
fn with_disk(
    name: &'static str,
    data: Vec<u8>,
    body: impl FnOnce(&str, &Disk) -> Result<(), &'static str>,
) -> TestResult {
    with_setup(|| {
        let disk = Disk::new(data);
        narf_block::register_block_device(name, disk.clone());
        let device = alloc::format!("/dev/{name}");
        let outcome = body(&device, &disk);
        // Whatever the body left behind.
        let _ = swapoff(&device);
        narf_block::unregister_block_device(name);
        outcome
    })
}

static SPACES: IrqSafeSpinLock<Vec<Arc<AddressSpace>>> = IrqSafeSpinLock::new(Vec::new());

fn spaces() -> Vec<Arc<AddressSpace>> {
    SPACES.lock().clone()
}

/// Run `body` with an address space `swapoff` finds, holding one resident
/// private page per byte of `pages`, filled with it.
fn with_pages(
    base: u64,
    pages: &[u8],
    body: impl FnOnce(&AddressSpace) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    // SAFETY: kernel tests run with paging and the frame allocator live.
    let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no address space")?;
    let mut frames = Vec::new();
    for &byte in pages {
        let phys = narf_memory::alloc_frame()
            .map_err(|_| "no frame")?
            .start_address();
        // SAFETY: a fresh frame nothing else refers to.
        unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), byte, PAGE) };
        frames.push(phys);
    }
    space
        .map_region(Region {
            base: VirtAddr::new(base),
            len: (pages.len() * PAGE) as u64,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: frames.into(),
        })
        .map_err(|_| "fixture mapping")?;
    // SAFETY: the inactive root is live and owns the region just mapped.
    unsafe { space.materialize() }.map_err(|_| "materialize")?;
    let space = Arc::new(space);
    // A user, or `mmget_not_zero` takes it for one that has exited.
    space.scheduler_attach_user_task();
    SPACES.lock().push(space.clone());
    let saved = crate::handlers::__test_swap_all_address_spaces_lookup(Some(spaces));
    let outcome = body(&space);
    crate::handlers::__test_swap_all_address_spaces_lookup(saved);
    SPACES.lock().clear();
    let _ = space.scheduler_detach_user_task();
    outcome
}

/// The first byte of the page at `va`, if the page is resident.
fn resident(space: &AddressSpace, va: u64) -> Option<u8> {
    let region = space.lookup(VirtAddr::new(va))?;
    let index = ((va - region.base.as_u64()) as usize) / PAGE;
    let phys = *region.phys.get(index)?;
    // SAFETY: a frame of the fixture, read through its kernel alias.
    (phys.raw() != 0).then(|| unsafe { phys.kernel_ptr::<u8>().read() })
}

/// The checks before the area is looked at, in Linux's order.
fn smoke_abi_swapon_argument_errors() -> TestResult {
    with_setup(|| {
        check(
            swapon("/no/such/area", 0x80000) == EINVAL,
            "an unknown flag must be EINVAL before anything else",
        )?;
        check(
            swapon("/no/such/area", 0) == ENOENT,
            "a missing file must be ENOENT",
        )?;
        check(
            swapoff("/no/such/area") == ENOENT,
            "swapoff of a missing file must be ENOENT",
        )?;
        check(swapon("/proc", 0) == EISDIR, "a directory must be EISDIR")?;
        check(
            call(Syscall::Swapon.raw(), a1(BAD_PTR, 0)) == Some(EFAULT),
            "an unreadable path must be EFAULT",
        )?;
        drop_ipc_privilege(FAKE_TASK, 1000);
        let unprivileged = (
            swapon("/no/such/area", 0x80000),
            swapon("/no/such/area", 0),
            swapoff("/no/such/area"),
        );
        restore_ipc_privilege(FAKE_TASK);
        check(
            unprivileged == (EINVAL, EPERM, EPERM),
            "without CAP_SYS_ADMIN: EINVAL for the flags, then EPERM",
        )
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swapon_argument_errors);

/// A swap partition: it shows in `/proc/swaps` and `sysinfo`, takes pages,
/// and gives them back at `swapoff`.
fn smoke_abi_swap_partition_round_trip() -> TestResult {
    const BASE: u64 = 0x0000_0080_3500_0000;
    with_disk("abiswap0", mkswap(16), |device, disk| {
        let before = swap_totals()?;
        check(
            swapoff(device) == EINVAL,
            "swapoff of an inactive area must be EINVAL",
        )?;
        check(swapon(device, HIGHEST) == 0, "swapon of a partition failed")?;
        check(swapon(device, 0) == EBUSY, "a second swapon must be EBUSY")?;
        let after = swap_totals()?;
        check(
            after == (before.0 + 15 * PAGE as u64, before.1 + 15 * PAGE as u64),
            "sysinfo does not count the 15 pages of the area",
        )?;
        let row = alloc::format!("{device:<40}partition\t60\t\t0\t\t32767\n");
        check(
            proc_swaps()?.ends_with(&row),
            "/proc/swaps has no row for the area",
        )?;
        with_pages(BASE, &[0x51, 0x52, 0x53], |space| {
            // SAFETY: the fixture's live root and private resident run.
            let out = unsafe { space.swap_out_private_batch(VirtAddr::new(BASE), 3) };
            check(out == Ok(3), "nothing was swapped out")?;
            check(
                resident(space, BASE + PAGE as u64).is_none(),
                "a swapped page is still resident",
            )?;
            check(
                swap_totals()?.1 == after.1 - 3 * PAGE as u64,
                "freeswap did not go down by three pages",
            )?;
            check(
                disk.data.lock()[PAGE..]
                    .chunks_exact(PAGE)
                    .filter(|page| matches!(page[0], 0x51..=0x53))
                    .count()
                    == 3,
                "the pages are not on the disk",
            )?;
            // A signal that is blocked does not interrupt it.
            const SIG_SETMASK: u64 = 2;
            const SIGUSR1: u32 = 10;
            let blocked = 1u64 << (SIGUSR1 - 1);
            check(
                call(
                    Syscall::Sigprocmask.raw(),
                    a3(SIG_SETMASK, &blocked as *const u64 as u64, 0, 8),
                ) == Some(0)
                    && crate::handlers::__test_queue_signal(FAKE_TASK, SIGUSR1, 0, 0, 0).is_some(),
                "cannot queue a blocked signal",
            )?;
            check(swapoff(device) == 0, "swapoff failed")?;
            for (page, byte) in [0x51, 0x52, 0x53].into_iter().enumerate() {
                check(
                    resident(space, BASE + (page * PAGE) as u64) == Some(byte),
                    "swapoff lost a page",
                )?;
            }
            Ok(())
        })?;
        check(
            swap_totals()? == before,
            "sysinfo still counts the removed area",
        )?;
        check(
            !proc_swaps()?.contains(device),
            "/proc/swaps still lists the removed area",
        )
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swap_partition_round_trip);

/// The default priority, and the discard at swapon.
fn smoke_abi_swapon_flags() -> TestResult {
    with_disk("abiswap1", mkswap(8), |device, disk| {
        check(swapon(device, 0) == 0, "swapon failed")?;
        let row = alloc::format!("{device:<40}partition\t28\t\t0\t\t-1\n");
        check(
            proc_swaps()?.contains(&row),
            "the default priority must be -1",
        )?;
        check(swapoff(device) == 0, "swapoff failed")?;
        check(
            disk.trims.lock().is_empty(),
            "discarded without SWAP_FLAG_DISCARD",
        )?;
        check(
            swapon(device, SWAP_FLAG_DISCARD) == 0,
            "swapon with SWAP_FLAG_DISCARD failed",
        )?;
        check(
            *disk.trims.lock() == [(8, 56)],
            "swapon must discard all but the header page",
        )
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swapon_flags);

/// An active swap partition is claimed: no exclusive open, no write, no
/// mount. A device without a swap signature, or that is mounted, is refused.
fn smoke_abi_swap_partition_is_claimed() -> TestResult {
    let result = with_disk("abiswap2", mkswap(8), |device, disk| {
        check(swapon(device, 0) == 0, "swapon failed")?;
        check(
            open(device, O_RDWR | O_EXCL) == EBUSY,
            "O_EXCL of an active area must be EBUSY",
        )?;
        let fd = open(device, O_RDWR);
        check(fd >= 0, "an ordinary open of an active area failed")?;
        let write = pwrite(fd, 0, 0);
        let aio = aio_pwrite(fd);
        close(fd);
        check(
            write == ETXTBSY && aio == Ok(ETXTBSY),
            "a write to an active area must be ETXTBSY",
        )?;
        let target = cstr("/abi-swap-claimed");
        let (source, kind) = (cstr(device), cstr("ext2"));
        let mounted = call(
            Syscall::Mount.raw(),
            a4(
                source.as_ptr() as u64,
                target.as_ptr() as u64,
                kind.as_ptr() as u64,
                0,
                0,
            ),
        );
        check(
            mounted == Some(EBUSY),
            "a mount of an active area must be EBUSY",
        )?;
        check(swapoff(device) == 0, "swapoff failed")?;
        disk.data.lock()[PAGE - 1] = b'1';
        check(
            swapon(device, 0) == EINVAL,
            "an area without the signature must be EINVAL",
        )
    });
    if !matches!(result, TestResult::Pass) {
        return result;
    }
    with_disk(
        "abiswap3",
        testing::hard_link_image(b"mounted"),
        |device, _| {
            let target = "/abi-swap-mounted";
            mount_ext2(device, target)?;
            let refused = swapon(device, 0);
            umount(target);
            check(refused == EBUSY, "swapon of a mounted device must be EBUSY")
        },
    )
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swap_partition_is_claimed);

fn mount_ext2(device: &str, target: &str) -> Result<(), &'static str> {
    let (source, target, kind) = (cstr(device), cstr(target), cstr("ext2"));
    let mounted = call(
        Syscall::Mount.raw(),
        a4(
            source.as_ptr() as u64,
            target.as_ptr() as u64,
            kind.as_ptr() as u64,
            0,
            0,
        ),
    );
    check(mounted == Some(0), "mount of the ext2 image failed")
}

fn remount_read_only(target: &str) -> i64 {
    const MS_RDONLY: u64 = 1;
    const MS_REMOUNT: u64 = 32;
    let (none, target) = (cstr("none"), cstr(target));
    call(
        Syscall::Mount.raw(),
        a4(
            none.as_ptr() as u64,
            target.as_ptr() as u64,
            none.as_ptr() as u64,
            MS_REMOUNT | MS_RDONLY,
            0,
        ),
    )
    .unwrap_or(i64::MIN)
}

fn umount(target: &str) {
    let _ = path_call(Syscall::Umount2, target, 0);
}

/// A swap file on ext2: pages go to the file's own blocks, and until
/// `swapoff` the file can be neither changed nor removed.
fn smoke_abi_swap_file_on_ext2() -> TestResult {
    const BASE: u64 = 0x0000_0080_3510_0000;
    const TARGET: &str = "/abi-swap-file";
    let image = testing::hard_link_image(&mkswap(3));
    with_disk("abiswap4", image, |device, disk| {
        mount_ext2(device, TARGET)?;
        let file = alloc::format!("{TARGET}/data");
        let link = alloc::format!("{TARGET}/link");
        let outcome = (|| {
            check(swapon(&file, HIGHEST) == 0, "swapon of a file failed")?;
            check(
                swapon(&link, 0) == EBUSY,
                "another name of an active swap file must be EBUSY",
            )?;
            let row = alloc::format!("{file:<40}file\t\t8\t\t0\t\t32767\n");
            check(
                proc_swaps()?.ends_with(&row),
                "/proc/swaps has no row for the file",
            )?;
            for (refused, message) in [
                (
                    path_call(Syscall::Truncate, &file, 0) == ETXTBSY,
                    "shrinking an active swap file must be ETXTBSY",
                ),
                (
                    open(&file, O_RDWR | O_TRUNC) == ETXTBSY,
                    "O_TRUNC of an active swap file must be ETXTBSY",
                ),
                (
                    call_unlink(cstr(&file).as_ptr() as u64) == Some(EPERM),
                    "unlink of an active swap file must be EPERM",
                ),
                (
                    call_rename(
                        cstr(&file).as_ptr() as u64,
                        cstr(&alloc::format!("{TARGET}/other")).as_ptr() as u64,
                    ) == Some(EPERM),
                    "rename of an active swap file must be EPERM",
                ),
            ] {
                check(refused, message)?;
            }
            let fd = open(&file, O_RDWR);
            check(fd >= 0, "an ordinary open of an active swap file failed")?;
            let write = pwrite(fd, 0, 0);
            let aio = aio_pwrite(fd);
            close(fd);
            check(
                write == ETXTBSY && aio == Ok(ETXTBSY),
                "a write to an active swap file must be ETXTBSY",
            )?;
            // Without the VFS's own check the filesystem refuses.
            let ops = crate::handlers::resolve_file_absolute_ext(&file, true)
                .ok_or("cannot look the file up")?;
            check(
                crate::handlers::poll_blocking(ops.write(0, &[0; 16]))
                    == Some(Err(narf_filesystem::FsError::Busy))
                    && crate::handlers::poll_blocking(ops.truncate(0))
                        == Some(Err(narf_filesystem::FsError::Busy)),
                "the filesystem changed an active swap file",
            )?;
            // Growing it moves no block (`inode_newsize_ok`).
            check(
                path_call(Syscall::Truncate, &file, 5 * PAGE as u64) == 0,
                "an active swap file must be allowed to grow",
            )?;
            // A store through a mapping made before the swapon is a SIGBUS:
            // written back, the cached page would replace what is swapped.
            let frame = match crate::handlers::poll_blocking(ops.mmap_fault_async(0)) {
                Some(Ok(frame)) => frame,
                _ => return Err("cannot map a page of the file"),
            };
            let accepted = crate::mapped_file::shared_page_write_fault(frame);
            narf_filesystem::page_cache::release_mapped_folio(frame);
            check(
                !accepted,
                "a store to a mapped page of an active swap file was accepted",
            )?;
            check(
                remount_read_only(TARGET) == EBUSY,
                "a read-only remount under an active swap file must be EBUSY",
            )?;
            check(
                path_call(Syscall::Umount2, TARGET, 0) == EBUSY,
                "umount under an active swap file must be EBUSY",
            )?;
            check(
                open(device, O_RDWR | O_EXCL) == EBUSY,
                "O_EXCL of the device under a swap file must be EBUSY",
            )?;
            with_pages(BASE, &[0x61, 0x62], |space| {
                // SAFETY: the fixture's live root and private resident run.
                let out = unsafe { space.swap_out_private_batch(VirtAddr::new(BASE), 2) };
                check(out == Ok(2), "nothing was swapped out")?;
                // The slots follow the header page in the file's blocks.
                let at = testing::FILE_FIRST_BLOCK as usize * testing::BLOCK_SIZE + PAGE;
                let mut found = {
                    let data = disk.data.lock();
                    [data[at], data[at + PAGE]]
                };
                found.sort_unstable();
                check(found == [0x61, 0x62], "the pages are not in the file")?;
                check(swapoff(&file) == 0, "swapoff of a file failed")?;
                check(
                    resident(space, BASE) == Some(0x61)
                        && resident(space, BASE + PAGE as u64) == Some(0x62),
                    "swapoff lost a page",
                )
            })?;
            let fd = open(&file, O_RDWR);
            let write = pwrite(fd, 0, 0);
            close(fd);
            check(write == 16, "the file cannot be written after swapoff")?;
            check(
                call_unlink(cstr(&link).as_ptr() as u64) == Some(0),
                "a name of the file cannot be removed after swapoff",
            )
        })();
        let _ = swapoff(&file);
        umount(TARGET);
        outcome
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swap_file_on_ext2);

/// Swap on zram: it takes the pages in memory, compressed, and drops each as
/// soon as swap no longer needs it.
fn smoke_abi_swap_on_zram() -> TestResult {
    const BASE: u64 = 0x0000_0080_3520_0000;
    with_setup(|| {
        let number =
            narf_filesystem::devfs_zram::add().map_err(|_| "no zram device could be added")?;
        let name = alloc::format!("zram{number}");
        let device = alloc::format!("/dev/{name}");
        let outcome = (|| {
            let disk = ["devices", "virtual", "block", name.as_str()]
                .iter()
                .try_fold(narf_filesystem::sysfs::get_root(), |at, part| {
                    at.get_child(part)
                })
                .ok_or("the disk has no sysfs directory")?;
            let stored = || {
                disk.attr_show("mm_stat")
                    .and_then(|text| text.split_whitespace().next()?.parse::<u64>().ok())
                    .map(|bytes| bytes / PAGE as u64)
            };
            check(
                swapon(&device, 0) == EINVAL,
                "swapon of an unconfigured disk must be EINVAL",
            )?;
            check(
                disk.attr_store("disksize", b"64K") == Some(Ok(())),
                "disksize failed",
            )?;
            // The header alone, so that the disk holds nothing else.
            let area = &mkswap(16)[..PAGE];
            let fd = open(&device, O_RDWR);
            check(fd >= 0, "cannot open the disk")?;
            let written = call(
                Syscall::Pwrite64.raw(),
                a3(fd as u64, area.as_ptr() as u64, area.len() as u64, 0),
            );
            close(fd);
            check(written == Some(area.len() as i64), "cannot write the area")?;
            let empty = stored().ok_or("no mm_stat")?;
            check(swapon(&device, HIGHEST) == 0, "swapon of the disk failed")?;
            check(
                disk.attr_store("reset", b"1") == Some(Err(narf_filesystem::FsError::Busy)),
                "a reset under an active area must be EBUSY",
            )?;
            with_pages(BASE, &[0x71, 0x72, 0x73], |space| {
                // SAFETY: the fixture's live root and private resident run.
                let out = unsafe { space.swap_out_private_batch(VirtAddr::new(BASE), 3) };
                check(out == Ok(3), "nothing was swapped out")?;
                check(
                    stored() == Some(empty + 3),
                    "the pages are not on the zram disk",
                )?;
                check(swapoff(&device) == 0, "swapoff failed")?;
                for (page, byte) in [0x71, 0x72, 0x73].into_iter().enumerate() {
                    check(
                        resident(space, BASE + (page * PAGE) as u64) == Some(byte),
                        "swapoff lost a page",
                    )?;
                }
                check(
                    stored() == Some(empty),
                    "the disk still holds pages that swap has freed",
                )
            })
        })();
        let _ = swapoff(&device);
        let removed = narf_filesystem::devfs_zram::remove(number);
        outcome?;
        check(
            removed == Ok(()),
            "the disk cannot be removed after swapoff",
        )
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swap_on_zram);

/// A filesystem without fixed blocks cannot hold a swap file.
fn smoke_abi_swap_file_on_tmpfs() -> TestResult {
    const TARGET: &str = "/abi-swap-tmpfs";
    with_setup(|| {
        let (source, target) = (cstr("tmpfs"), cstr(TARGET));
        let mounted = call(
            Syscall::Mount.raw(),
            a4(
                source.as_ptr() as u64,
                target.as_ptr() as u64,
                source.as_ptr() as u64,
                0,
                0,
            ),
        );
        check(mounted == Some(0), "mount of a tmpfs failed")?;
        let file = alloc::format!("{TARGET}/area");
        let outcome = (|| {
            const O_CREAT: u64 = 0o100;
            let fd = open(&file, O_RDWR | O_CREAT);
            check(fd >= 0, "cannot create the file")?;
            let area = mkswap(4);
            let written = call(
                Syscall::Write.raw(),
                a2(fd as u64, area.as_ptr() as u64, area.len() as u64),
            );
            close(fd);
            check(written == Some(area.len() as i64), "cannot fill the file")?;
            check(
                swapon(&file, 0) == EINVAL,
                "a swap file on tmpfs must be EINVAL",
            )
        })();
        umount(TARGET);
        outcome
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swap_file_on_tmpfs);

// ── Shared memory ──────────────────────────────────────────────────────

/// Run `body` with a swap area that nothing else has pages in.
fn with_area(
    name: &'static str,
    body: impl FnOnce(&str) -> Result<(), &'static str>,
) -> TestResult {
    with_disk(name, mkswap(64), |device, _| {
        check(swapon(device, HIGHEST) == 0, "swapon failed")?;
        body(device)
    })
}

fn run<T>(future: narf_filesystem::FsFuture<'_, T>) -> Result<T, FsError> {
    crate::handlers::poll_blocking(future).unwrap_or(Err(FsError::Interrupted))
}

/// A memfd with a page full of each of `bytes`.
fn shmem_file(bytes: &[u8]) -> Result<narf_lib::tcb_arena::TcbArc<dyn FileOps>, &'static str> {
    let file = memfs::new_shmem_file();
    for (index, byte) in (0u64..).zip(bytes) {
        let page = alloc::vec![*byte; PAGE];
        check(
            run(file.write(index * PAGE as u64, &page)) == Ok(PAGE),
            "cannot fill the file",
        )?;
    }
    Ok(file)
}

/// The bytes of `file` at `offset`.
fn read(file: &dyn FileOps, offset: u64, len: usize) -> Result<Vec<u8>, FsError> {
    let mut bytes = alloc::vec![0xEE; len];
    let count = run(file.read(offset, &mut bytes))?;
    bytes.truncate(count);
    Ok(bytes)
}

/// How many pages `file` has in memory, and how many in swap.
fn usage(file: &dyn FileOps) -> (u64, u64) {
    file.cachestat_range(0, u64::MAX)
        .map_or((0, 0), |found| (found.nr_cache, found.nr_evicted))
}

/// Pages of a memfd go to swap and come back for a read, a write to a part of one and a
/// splice. The file has the same blocks, holes and data all the time.
fn smoke_abi_swap_takes_pages_of_a_memfd() -> TestResult {
    const SEEK_DATA: u32 = 3;
    const SEEK_HOLE: u32 = 4;
    with_area("shmswap0", |_| {
        let file = shmem_file(&[0x11, 0x22, 0x33, 0x44])?;
        check(
            run(file.truncate(6 * PAGE as u64)) == Ok(()),
            "cannot grow the file",
        )?;
        let (blocks, free) = (file.stat().blocks, swap_totals()?.1);
        check(memfs::write_out(&*file, 8) == 4, "the pages did not go")?;
        check(
            usage(&*file) == (0, 4) && swap_totals()?.1 == free - 4 * PAGE as u64,
            "the pages are not in swap",
        )?;
        check(
            file.stat().blocks == blocks
                && run(file.seek(0, SEEK_DATA)) == Ok(0)
                && run(file.seek(0, SEEK_HOLE)) == Ok(4 * PAGE as u64),
            "a page in swap is a hole",
        )?;
        let across = read(&*file, PAGE as u64 - 8, 16);
        check(
            across.is_ok_and(|bytes| bytes[..8] == [0x11; 8] && bytes[8..] == [0x22; 8]),
            "a read across two pages in swap is wrong",
        )?;
        check(
            usage(&*file) == (2, 2),
            "a page is not where it was read to",
        )?;
        check(
            run(file.write(2 * PAGE as u64 + 16, &[0x99; 16])) == Ok(16),
            "a write to a page in swap failed",
        )?;
        let page = read(&*file, 2 * PAGE as u64, PAGE).unwrap_or_default();
        check(
            page.len() == PAGE
                && page[..16] == [0x33; 16]
                && page[16..32] == [0x99; 16]
                && page[32..].iter().all(|byte| *byte == 0x33),
            "a write to a part of a page in swap lost the rest",
        )?;
        let spliced = file.splice_read_page(3 * PAGE as u64, PAGE);
        check(
            matches!(spliced, Ok(Some(_))) && usage(&*file) == (4, 0),
            "splice did not bring its page back",
        )?;
        check(
            memfs::write_out(&*file, 8) == 3 && usage(&*file) == (1, 3),
            "a page in a pipe went to swap",
        )?;
        drop(spliced);
        check(
            memfs::write_out(&*file, 8) == 1,
            "nobody has the page any more",
        )?;
        check(
            read(&*file, 3 * PAGE as u64, 4) == Ok(alloc::vec![0x44; 4]),
            "the page of the pipe has other contents",
        )?;
        drop(file);
        check(swap_totals()?.1 == free, "the file left slots behind")
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swap_takes_pages_of_a_memfd);

/// `truncate` and `fallocate` on pages in swap: a page of which a part goes comes back for
/// that, whole ones only free their slots, and preallocation keeps what there is.
fn smoke_abi_swap_truncate_and_fallocate_of_a_memfd() -> TestResult {
    const KEEP_SIZE: u32 = 0x01;
    const PUNCH_HOLE: u32 = 0x02;
    const SEEK_DATA: u32 = 3;
    with_area("shmswap1", |_| {
        let page = PAGE as u64;
        let free = swap_totals()?.1;
        let file = shmem_file(&[0x51, 0x52, 0x53, 0x54])?;
        check(memfs::write_out(&*file, 8) == 4, "the pages did not go")?;
        check(
            run(file.fallocate(PUNCH_HOLE | KEEP_SIZE, 100, 2 * page)) == Ok(()),
            "cannot punch a hole into pages in swap",
        )?;
        let bytes = read(&*file, 0, 4 * PAGE).unwrap_or_default();
        check(
            bytes.len() == 4 * PAGE
                && bytes[..100].iter().all(|byte| *byte == 0x51)
                && bytes[100..2 * PAGE + 100].iter().all(|byte| *byte == 0)
                && bytes[2 * PAGE + 100..3 * PAGE]
                    .iter()
                    .all(|byte| *byte == 0x53),
            "the hole does not lie where it was punched",
        )?;
        check(
            file.stat().blocks == 3 * (page / 512),
            "the page in the hole is still charged",
        )?;
        check(
            memfs::write_out(&*file, 8) == 3,
            "the pages did not go again",
        )?;
        check(
            run(file.truncate(3 * page + 7)) == Ok(()) && run(file.truncate(4 * page)) == Ok(()),
            "cannot truncate into a page in swap",
        )?;
        let tail = read(&*file, 3 * page, PAGE).unwrap_or_default();
        check(
            tail.len() == PAGE && tail[..7] == [0x54; 7] && tail[7..].iter().all(|byte| *byte == 0),
            "what was cut off is there again",
        )?;
        check(
            run(file.truncate(page)) == Ok(()) && swap_totals()?.1 == free - page,
            "the pages past the end keep their slots",
        )?;
        check(
            run(file.fallocate(0, 0, 3 * page)) == Ok(())
                && usage(&*file) == (3, 0)
                && read(&*file, 0, 4) == Ok(alloc::vec![0x51; 4]),
            "fallocate does not bring a page back as it was",
        )?;
        // Nobody wrote to the new ones, but in swap that is no longer known.
        check(
            run(file.seek(page, SEEK_DATA)) == Err(FsError::NoSpace)
                && memfs::write_out(&*file, 8) == 3
                && run(file.seek(page, SEEK_DATA)) == Ok(page)
                && read(&*file, page, 4) == Ok(alloc::vec![0; 4]),
            "a preallocated page is no page of zeros in swap",
        )?;
        drop(file);
        check(swap_totals()?.1 == free, "the file left slots behind")
    })
}
kernel_test_in!(
    "syscall_abi/swap",
    smoke_abi_swap_truncate_and_fallocate_of_a_memfd
);

/// Finds the address spaces of [`SPACES`], as reclaim does those of tasks.
struct FixtureSpaces;

impl narf_memory::migrate::AddressSpaceResolver for FixtureSpaces {
    fn resolve(&self, root: PhysAddr) -> Option<Arc<AddressSpace>> {
        SPACES
            .lock()
            .iter()
            .find(|space| space.root == root)
            .cloned()
    }
}

static FIXTURE_SPACES: FixtureSpaces = FixtureSpaces;

/// Run `body` with two address spaces that have the first page of `file` mapped at `base`, as
/// faults would map it.
fn with_mappings(
    base: u64,
    file: &dyn FileOps,
    body: impl FnOnce([&AddressSpace; 2]) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let map = || {
        // SAFETY: kernel tests run with paging and the frame allocator live.
        let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no address space")?;
        let phys = file.mmap_fault(0).map_err(|_| "the fault failed")?;
        let mapped = space.map_region(Region {
            base: VirtAddr::new(base),
            len: PAGE as u64,
            perms: RegionPerms::READ
                | RegionPerms::WRITE
                | RegionPerms::SHARED
                | RegionPerms::EXTERNAL_REFS
                | RegionPerms::FILE_DEMAND
                | RegionPerms::SHMEM,
            phys: alloc::vec![PhysAddr::new(phys)].into(),
        });
        // The mapping has taken its own.
        narf_memory::shmem::release_mapping(phys);
        mapped.map_err(|_| "fixture mapping")?;
        // SAFETY: the inactive root is live and owns the region just mapped.
        unsafe { space.materialize() }.map_err(|_| "materialize")?;
        let space = Arc::new(space);
        space.scheduler_attach_user_task();
        SPACES.lock().push(space.clone());
        Ok::<_, &'static str>(space)
    };
    let first = map();
    let second = map();
    narf_memory::migrate::register_address_space_resolver(&FIXTURE_SPACES);
    let outcome = match (&first, &second) {
        (Ok(first), Ok(second)) => body([first, second]),
        (Err(error), _) | (_, Err(error)) => Err(*error),
    };
    crate::migrate::install();
    SPACES.lock().clear();
    for space in [first, second].into_iter().flatten() {
        let _ = space.scheduler_detach_user_task();
    }
    outcome
}

/// A page of a memfd that two processes have mapped leaves both before it goes, with what was
/// stored through a mapping. While one has it locked it stays.
fn smoke_abi_swap_unmaps_a_shared_page_everywhere() -> TestResult {
    const BASE: u64 = 0x0000_0080_3560_0000;
    with_area("shmswap2", |_| {
        let file = shmem_file(&[0x61])?;
        with_mappings(BASE, &*file, |both| {
            let byte = resident(both[0], BASE);
            check(
                byte == Some(0x61) && resident(both[1], BASE) == byte,
                "the page is not mapped",
            )?;
            let region = both[0].lookup(VirtAddr::new(BASE)).ok_or("no mapping")?;
            let phys = *region.phys.first().ok_or("no page")?;
            // What a store through the mapping would do.
            // SAFETY: the mappings and the file have the frame.
            unsafe { phys.kernel_mut_ptr::<u8>().write_volatile(0x62) };

            both[1]
                .mlock_range_onfault(VirtAddr::new(BASE), PAGE as u64)
                .map_err(|_| "mlock failed")?;
            check(
                memfs::write_out(&*file, 1) == 0 && usage(&*file) == (1, 0),
                "a page that is locked went to swap",
            )?;
            both[1]
                .munlock_range(VirtAddr::new(BASE), PAGE as u64)
                .map_err(|_| "munlock failed")?;
            check(memfs::write_out(&*file, 1) == 1, "the page did not go")?;
            check(
                both.iter().all(|space| resident(space, BASE).is_none()),
                "a process still has the page mapped",
            )?;
            let shown = both.map(|space| {
                let region = narf_memory::RegionMetadata {
                    base: VirtAddr::new(BASE),
                    len: PAGE as u64,
                    perms: region.perms,
                    kernel_page_kb: 4,
                };
                crate::mapped_file::shmem_swap_usage(space, &region, &*file, 0)
            });
            check(shown == [1, 1], "smaps does not show the page as in swap")?;
            check(
                read(&*file, 0, 2) == Ok(alloc::vec![0x62, 0x61]),
                "a store through a mapping was lost",
            )
        })
    })
}
kernel_test_in!(
    "syscall_abi/swap",
    smoke_abi_swap_unmaps_a_shared_page_everywhere
);

/// A fork child that has not touched a page of shared memory does not keep it from going to
/// swap, nor does a mapping with a guard marker there.
fn smoke_abi_swap_takes_a_page_behind_a_fork_and_a_guard() -> TestResult {
    const BASE: u64 = 0x0000_0080_35a0_0000;
    with_area("shmswap6", |_| {
        let file = shmem_file(&[0x65])?;
        with_mappings(BASE, &*file, |both| {
            // SAFETY: the fixture's live root, in which no task runs.
            let child = unsafe { both[0].clone_for_fork() }.map_err(|_| "fork failed")?;
            both[1]
                .madvise_guard_install(VirtAddr::new(BASE), PAGE as u64)
                .map_err(|_| "no guard marker")?;
            check(
                resident(both[0], BASE) == Some(0x65)
                    && resident(both[1], BASE).is_none()
                    && resident(&child, BASE).is_none(),
                "not only the parent has the page",
            )?;
            check(
                memfs::write_out(&*file, 1) == 1 && usage(&*file) == (0, 1),
                "the page did not go",
            )
        })?;
        check(
            read(&*file, 0, 4) == Ok(alloc::vec![0x65; 4]),
            "the page came back with other contents",
        )
    })
}
kernel_test_in!(
    "syscall_abi/swap",
    smoke_abi_swap_takes_a_page_behind_a_fork_and_a_guard
);

/// `swapoff` brings the pages of shared memory back, though no process has them mapped.
fn smoke_abi_swapoff_brings_shared_memory_back() -> TestResult {
    with_area("shmswap3", |device| {
        let file = shmem_file(&[0x71, 0x72, 0x73])?;
        check(memfs::write_out(&*file, 8) == 3, "the pages did not go")?;
        check(swapoff(device) == 0, "swapoff failed")?;
        check(usage(&*file) == (3, 0), "a page is still in the area")?;
        for (index, byte) in (0u64..).zip([0x71, 0x72, 0x73]) {
            check(
                read(&*file, index * PAGE as u64, 4) == Ok(alloc::vec![byte; 4]),
                "swapoff lost a page",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/swap",
    smoke_abi_swapoff_brings_shared_memory_back
);

/// The pages of a tmpfs with `noswap` and of `memfd_secret` never go to swap.
fn smoke_abi_swap_leaves_noswap_files_alone() -> TestResult {
    with_area("shmswap4", |_| {
        let mount = narf_filesystem::TmpFs::from_options("noswap", 0, 0).map_err(|_| "no tmpfs")?;
        let file = run(mount.root().create("file")).map_err(|_| "cannot create a file")?;
        for (file, what) in [
            (file, "a page of a tmpfs without swap went"),
            (memfs::new_secret_file(), "a page of memfd_secret went"),
        ] {
            check(run(file.write(0, &[1; 64])) == Ok(64), "cannot write")?;
            check(
                memfs::write_out(&*file, 8) == 0 && usage(&*file) == (1, 0),
                what,
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swap_leaves_noswap_files_alone);

/// A page of shared anonymous memory leaves all processes that have it mapped before it goes to
/// swap, and the next fault, or `MADV_WILLNEED` before it, finds what was stored there.
fn smoke_abi_swap_takes_shared_anonymous_memory() -> TestResult {
    const BASE: u64 = 0x0000_0080_3580_0000;
    with_area("shmswap5", |_| {
        let free = swap_totals()?.1;
        // SAFETY: kernel tests run with paging and the frame allocator live.
        let owner = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no address space")?;
        let file = crate::mapped_file::new_anonymous_shared_file(PAGE as u64, false, &owner)
            .map_err(|_| "no shared memory")?;
        let write_out = || crate::mapped_file::__test_write_out_anonymous(&*file, 1);
        with_mappings(BASE, &*file, |both| {
            let region = both[1].lookup(VirtAddr::new(BASE)).ok_or("no mapping")?;
            let phys = *region.phys.first().ok_or("no page")?;
            // SAFETY: the mappings and the object have the frame.
            unsafe { phys.kernel_mut_ptr::<u8>().write_volatile(0x5C) };
            check(
                write_out() == 1 && usage(&*file) == (0, 1),
                "the page did not go",
            )?;
            check(
                both.iter().all(|space| resident(space, BASE).is_none()),
                "a process still has the page mapped",
            )
        })?;
        run(file.read_ahead(0, PAGE as u64, 0)).map_err(|_| "read-ahead failed")?;
        check(
            usage(&*file) == (0, 1),
            "read-ahead gave the object its page",
        )?;
        let phys = file.mmap_fault(0).map_err(|_| "the fault failed")?;
        // SAFETY: `mmap_fault` gave a reference to the frame.
        let byte = unsafe { PhysAddr::new(phys).kernel_ptr::<u8>().read_volatile() };
        narf_memory::shmem::release_mapping(phys);
        check(byte == 0x5C, "what was stored is gone")?;
        check(
            usage(&*file) == (1, 0) && swap_totals()?.1 == free,
            "the page is in memory and in swap",
        )
    })
}
kernel_test_in!(
    "syscall_abi/swap",
    smoke_abi_swap_takes_shared_anonymous_memory
);

/// "Turning off swap in unprivileged tmpfs mounts unsupported": `noswap` is `EINVAL` without
/// `CAP_SYS_ADMIN`, by `fsconfig` as by `mount`.
fn smoke_abi_swap_noswap_needs_privilege() -> TestResult {
    with_setup(|| {
        let with = crate::mount_api::may_turn_off_swap();
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        let without = crate::mount_api::may_turn_off_swap();
        check(with && !without, "who may mount a tmpfs without swap")
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swap_noswap_needs_privilege);
