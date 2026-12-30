// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/<pid>/{pagemap,clear_refs}` and the fields of `smaps`:
//! `fs/proc/task_mmu.c`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use narf_lib::tcb_arena::TcbArc;
use narf_memory::{
    pagemap, AddressSpace, ClearRefs, MemSizeStats, PageView, RegionPerms, VirtAddr,
};

use super::task_ops::{ops, BoundMm};
use super::ProcVma;
use crate::{FileOps, FileType, FsError, FsFuture, Mode, Stat};

/// `PM_ENTRY_BYTES`.
const ENTRY: usize = 8;
const PAGE: u64 = 4096;

/// `/proc/<pid>/pagemap`: the node a path leads to.
#[derive(Debug)]
pub(super) struct PagemapNode {
    /// The process whose credentials own the file.
    pub(super) pid: u64,
    pub(super) task: u64,
    pub(super) ino: u64,
}

/// An open one. It keeps the mm it was opened on.
#[derive(Debug)]
struct Pagemap {
    node: PagemapNode,
    mm: BoundMm,
    /// `file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN)`: "do not disclose
    /// physical addresses".
    show_pfn: bool,
}

const PAGEMAP_STAT: Stat = Stat {
    size: 0,
    blocks: 0,
    mode: Mode {
        file_type: FileType::File,
        perms: 0o400,
    },
    mtime_cycles: 0,
};

impl FileOps for PagemapNode {
    fn inode_key(&self) -> crate::InodeKey {
        super::process_inode_key(self.task, self.ino)
    }
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        let mm = BoundMm::new();
        mm.open(self.task)?;
        Ok(Some(TcbArc::new(Pagemap {
            node: PagemapNode { ..*self },
            mm,
            show_pfn: ops()?.sys_admin(),
        })))
    }
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::InvalidData) })
    }
    fn stat(&self) -> Stat {
        PAGEMAP_STAT
    }
    fn owners(&self) -> (u32, u32) {
        super::task_file_owners(self.pid)
    }
}

impl FileOps for Pagemap {
    fn inode_key(&self) -> crate::InodeKey {
        self.node.inode_key()
    }
    fn ino(&self) -> u64 {
        self.node.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            match self.mm.get(self.node.task) {
                Some(mm) => read_pagemap(&mm, offset, buf, self.show_pfn),
                None => Ok(0),
            }
        })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::InvalidData) })
    }
    fn stat(&self) -> Stat {
        PAGEMAP_STAT
    }
    fn owners(&self) -> (u32, u32) {
        self.node.owners()
    }
}

/// `pagemap_read`.
fn read_pagemap(
    mm: &AddressSpace,
    offset: u64,
    buf: &mut [u8],
    show_pfn: bool,
) -> Result<usize, FsError> {
    if offset % ENTRY as u64 != 0 || buf.len() % ENTRY != 0 {
        return Err(FsError::InvalidData);
    }
    let task_size = if mm.is_compat32_layout() {
        AddressSpace::COMPAT32_TASK_SIZE
    } else {
        AddressSpace::USER_HALF_END
    };
    let first = offset / ENTRY as u64;
    let left = (task_size / PAGE).saturating_sub(first);
    let count = (buf.len() / ENTRY).min(usize::try_from(left).unwrap_or(usize::MAX));
    let mut views = [PageView::default(); 64];
    let entries = buf[..count * ENTRY].chunks_mut(views.len() * ENTRY);
    for (chunk, out) in entries.enumerate() {
        let views = &mut views[..out.len() / ENTRY];
        let page = first + (chunk * 64) as u64;
        mm.page_views(VirtAddr::new(page * PAGE), views);
        for (entry, view) in out.chunks_exact_mut(ENTRY).zip(views.iter()) {
            entry.copy_from_slice(&pagemap::entry(view, show_pfn).to_ne_bytes());
        }
    }
    Ok(count * ENTRY)
}

/// `clear_refs_write`.
pub(super) fn write_clear_refs(task: u64, buf: &[u8]) -> Result<usize, FsError> {
    let (what, taken) = super::pid_ext::parse_numbuf(buf, 10)?;
    let what = match what {
        1 => ClearRefs::All,
        2 => ClearRefs::Anonymous,
        3 => ClearRefs::Mapped,
        4 => ClearRefs::SoftDirty,
        5 => ClearRefs::PeakRss,
        _ => return Err(FsError::InvalidData),
    };
    match ops()?.mm(task, false) {
        Ok(mm) => mm.clear_refs(what),
        // "if (mm)": a process that is gone, or is a kernel thread.
        Err(FsError::NoSuchProcess) if ops()?.exists(task) => {}
        Err(error) => return Err(error),
    }
    Ok(taken)
}

/// One mapping of `smaps`.
pub(super) struct Smap<'a> {
    pub(super) vma: &'a ProcVma,
    pub(super) perms: RegionPerms,
    pub(super) stats: MemSizeStats,
}

/// `smap_gather_stats` for each of `vmas`, which came from `mm`.
pub(super) fn smaps_of<'a>(mm: &AddressSpace, vmas: &'a [ProcVma]) -> Vec<Smap<'a>> {
    let regions = mm.regions_metadata_snapshot();
    vmas.iter()
        .map(|vma| {
            // They are in the order of their addresses.
            let after = regions.partition_point(|region| region.base.as_u64() <= vma.start);
            let region = after
                .checked_sub(1)
                .map(|index| &regions[index])
                .filter(|region| vma.end <= region.base.as_u64().saturating_add(region.len));
            let mut stats = region.map_or_else(MemSizeStats::default, |region| {
                mm.mem_size_stats(&narf_memory::RegionMetadata {
                    base: VirtAddr::new(vma.start),
                    len: vma.end - vma.start,
                    perms: region.perms,
                    kernel_page_kb: region.kernel_page_kb,
                })
            });
            // `smap_gather_stats` leaves them out of `SwapPss`.
            stats.swap += vma.shmem_swapped * PAGE;
            Smap {
                vma,
                perms: region.map_or(RegionPerms(0), |region| region.perms),
                stats,
            }
        })
        .collect()
}

fn kb(out: &mut String, name: &str, bytes: u64) {
    // SEQ_PUT_DEC: the colon is part of the name, and the number is 8 wide
    // after a column of 16.
    let _ = writeln!(out, "{name:<15} {:>8} kB", bytes / 1024);
}

/// `__show_smap`. `pss` are the three parts that only the rollup has.
fn show_smap(out: &mut String, stats: &MemSizeStats, pss: Option<[u64; 3]>) {
    let pss_kb = |bytes: u64| bytes >> MemSizeStats::PSS_SHIFT;
    kb(out, "Rss:", stats.resident);
    kb(out, "Pss:", pss_kb(stats.pss));
    kb(out, "Pss_Dirty:", pss_kb(stats.pss_dirty));
    if let Some([anon, file, shmem]) = pss {
        kb(out, "Pss_Anon:", pss_kb(anon));
        kb(out, "Pss_File:", pss_kb(file));
        kb(out, "Pss_Shmem:", pss_kb(shmem));
    }
    for (name, bytes) in [
        ("Shared_Clean:", stats.shared_clean),
        ("Shared_Dirty:", stats.shared_dirty),
        ("Private_Clean:", stats.private_clean),
        ("Private_Dirty:", stats.private_dirty),
        ("Referenced:", stats.referenced),
        ("Anonymous:", stats.anonymous),
        ("KSM:", stats.ksm),
        ("LazyFree:", stats.lazyfree),
        // NARF maps no transparent huge pages.
        ("AnonHugePages:", 0),
        ("ShmemPmdMapped:", 0),
        ("FilePmdMapped:", 0),
        ("Shared_Hugetlb:", stats.shared_hugetlb),
        ("Private_Hugetlb:", stats.private_hugetlb),
        ("Swap:", stats.swap),
        ("SwapPss:", pss_kb(stats.swap_pss)),
        ("Locked:", pss_kb(stats.pss_locked)),
    ] {
        kb(out, name, bytes);
    }
}

/// `show_smap_vma_flags`: the flags that NARF keeps, in the order of their bits.
fn show_vma_flags(out: &mut String, smap: &Smap<'_>) {
    let perms = smap.perms;
    let shared = perms.contains(RegionPerms::SHARED);
    let device = perms.contains(RegionPerms::LOCK_EXEMPT)
        && !perms.contains(RegionPerms::PINNABLE_RAM)
        && !perms.contains(RegionPerms::BPF_RAM)
        && !perms.contains(RegionPerms::SYSV_SHM);
    let vm_flags = smap.vma.vm_flags;
    let advised = |bit: u8| smap.vma.advice & (1 << bit) != 0;
    out.push_str("VmFlags: ");
    for (name, set) in [
        ("rd", perms.contains(RegionPerms::READ)),
        ("wr", perms.contains(RegionPerms::WRITE)),
        ("ex", perms.contains(RegionPerms::EXEC)),
        ("sh", shared),
        ("mr", true),
        ("mw", perms.may(RegionPerms::WRITE)),
        ("me", perms.may(RegionPerms::EXEC)),
        ("ms", shared),
        ("gd", perms.contains(RegionPerms::STACK_SEGMENT)),
        ("pf", device || vm_flags.pfn_map),
        ("lo", perms.contains(RegionPerms::LOCKED)),
        ("io", vm_flags.io),
        ("sr", advised(0) || perms.contains(RegionPerms::SEQ_READ)),
        ("rr", advised(1) || perms.contains(RegionPerms::RAND_READ)),
        (
            "dc",
            vm_flags.dont_copy || perms.contains(RegionPerms::DONT_FORK),
        ),
        ("de", vm_flags.dont_expand),
        ("lf", perms.contains(RegionPerms::LOCK_ONFAULT)),
        ("ac", perms.contains(RegionPerms::ACCOUNT)),
        ("nr", perms.contains(RegionPerms::NORESERVE)),
        ("ht", smap.vma.kernel_page_kb > 4),
        (
            "bt",
            cfg!(target_arch = "aarch64") && perms.contains(RegionPerms::GUARDED),
        ),
        ("wf", perms.contains(RegionPerms::WIPE_ON_FORK)),
        (
            "dd",
            vm_flags.dont_dump || perms.contains(RegionPerms::DONT_DUMP),
        ),
        // `clear_refs_test_walk` skips a `VM_PFNMAP` VMA, which so keeps the
        // `VM_SOFTDIRTY` every new VMA gets.
        (
            "sd",
            cfg!(target_arch = "x86_64")
                && (!perms.contains(RegionPerms::SOFT_CLEAN) || vm_flags.pfn_map),
        ),
        ("mm", perms.contains(RegionPerms::BPF_RAM)),
        ("hg", advised(2) || perms.contains(RegionPerms::HUGEPAGE)),
        ("nh", advised(3) || perms.contains(RegionPerms::NO_HUGEPAGE)),
        ("mg", perms.contains(RegionPerms::MERGEABLE)),
    ] {
        if set {
            out.push_str(name);
            out.push(' ');
        }
    }
    out.push('\n');
}

/// `show_smap` for every mapping.
pub(super) fn render_smaps(smaps: &[Smap<'_>]) -> String {
    let mut out = String::new();
    for smap in smaps {
        super::write_maps_line(&mut out, smap.vma);
        let page_kb = smap.vma.kernel_page_kb.max(4) * 1024;
        kb(&mut out, "Size:", smap.vma.end - smap.vma.start);
        kb(&mut out, "KernelPageSize:", page_kb);
        kb(&mut out, "MMUPageSize:", page_kb);
        show_smap(&mut out, &smap.stats, None);
        out.push_str("THPeligible:           0\n");
        if narf_memory::pkeys::max_keys() > 1 {
            let _ = writeln!(out, "ProtectionKey:  {:>8}", smap.perms.pkey());
        }
        show_vma_flags(&mut out, smap);
    }
    out
}

/// `show_smaps_rollup`: one block for all of them.
pub(super) fn render_smaps_rollup(smaps: &[Smap<'_>]) -> String {
    let mut total = MemSizeStats::default();
    let mut shmem = 0;
    for smap in smaps {
        total.add(&smap.stats);
        if smap.perms.contains(RegionPerms::SHMEM) || smap.perms.contains(RegionPerms::SYSV_SHM) {
            shmem += smap.stats.pss_file;
        }
    }
    let start = smaps.first().map_or(0, |smap| smap.vma.start);
    let end = smaps.last().map_or(0, |smap| smap.vma.end);
    let mut out = String::new();
    super::write_maps_line(
        &mut out,
        &ProcVma {
            start,
            end,
            label: "[rollup]",
            ..ProcVma::default()
        },
    );
    let pss = [total.pss_anon, total.pss_file - shmem, shmem];
    show_smap(&mut out, &total, Some(pss));
    out
}
