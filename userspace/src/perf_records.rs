// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The side-band records that are not about a sample: which files are mapped
//! where, which task runs, in which namespaces it is, which BPF programs there
//! are, what changes in the kernel's text, and the call chains that come after
//! their samples.
//!
//! # Linux references (GPL-2.0-or-later)
//!
//! - `kernel/events/core.c`: `perf_event_pid`, `perf_event_mmap_output`,
//!   `perf_event_switch_output`, `perf_event_namespaces_output`,
//!   `perf_event_ksymbol_output`, `perf_event_bpf_output`,
//!   `perf_event_text_poke_output`, `perf_callchain_deferred_output`
//! - `kernel/fork.c`, `kernel/nsproxy.c`: when a task's namespaces are told
//! - `lib/buildid.c`: `parse_build_id`, `get_build_id_64`
//! - `mm/mprotect.c`: `mprotect_fixup`

use super::{
    claim_pending_sample, context, current_task_id, deferred, perf_hook_idle, perf_task_identity,
    queue_sample_drain, record_event_loss, PerfEventFile, RecordIdentity, SampleIdTrailer,
    ACTIVE_PERF_EVENTS, PERF_EVENT_REGISTRY, SAMPLE_CPU_SLOTS,
};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use narf_filesystem::procfs::ProcVma;
use narf_filesystem::FileOps;
use narf_lib::sync::IrqSafeSpinLock;
use narf_linux_perf_uapi::{
    PerfEventAttr, PERF_ATTR_FLAG_BPF_EVENT, PERF_ATTR_FLAG_BUILD_ID,
    PERF_ATTR_FLAG_CONTEXT_SWITCH, PERF_ATTR_FLAG_KSYMBOL, PERF_ATTR_FLAG_MMAP,
    PERF_ATTR_FLAG_MMAP2, PERF_ATTR_FLAG_MMAP_DATA, PERF_ATTR_FLAG_NAMESPACES,
    PERF_ATTR_FLAG_TEXT_POKE, PERF_BPF_EVENT_PROG_LOAD, PERF_BPF_EVENT_PROG_UNLOAD,
    PERF_RECORD_BPF_EVENT, PERF_RECORD_CALLCHAIN_DEFERRED, PERF_RECORD_KSYMBOL,
    PERF_RECORD_KSYMBOL_FLAGS_UNREGISTER, PERF_RECORD_KSYMBOL_TYPE_BPF, PERF_RECORD_MISC_KERNEL,
    PERF_RECORD_MISC_MMAP_BUILD_ID, PERF_RECORD_MISC_MMAP_DATA, PERF_RECORD_MISC_SWITCH_OUT,
    PERF_RECORD_MISC_SWITCH_OUT_PREEMPT, PERF_RECORD_MISC_USER, PERF_RECORD_MMAP,
    PERF_RECORD_MMAP2, PERF_RECORD_NAMESPACES, PERF_RECORD_SWITCH, PERF_RECORD_SWITCH_CPU_WIDE,
    PERF_RECORD_TEXT_POKE,
};

const PROT_READ: u32 = 1;
const PROT_WRITE: u32 = 2;
const PROT_EXEC: u32 = 4;
const MAP_SHARED: u32 = 0x01;
const MAP_PRIVATE: u32 = 0x02;
const MAP_LOCKED: u32 = 0x2000;
const MAP_HUGETLB: u32 = 0x4_0000;

/// The kinds of records that the drain task has to write, or may have to.
pub(super) const DRAINED: u64 =
    PERF_ATTR_FLAG_CONTEXT_SWITCH | PERF_ATTR_FLAG_KSYMBOL | PERF_ATTR_FLAG_BPF_EVENT;

/// `BUILD_ID_SIZE_MAX`.
const BUILD_ID_SIZE_MAX: usize = 20;

/// A build id and how many of its bytes are used.
pub(super) type BuildId = ([u8; BUILD_ID_SIZE_MAX], u8);

/// `event->ns`: the pid namespace of the task that opened the event, in whose
/// numbers its records name tasks.
#[cfg(feature = "container")]
#[derive(Debug)]
pub(super) struct EventNs(Arc<crate::pid_ns::PidNamespace>);

/// Without namespaces every task has one number.
#[cfg(not(feature = "container"))]
#[derive(Debug)]
pub(super) struct EventNs(());

impl EventNs {
    /// `get_pid_ns(task_active_pid_ns(current))`
    pub(super) fn of(task: u64) -> Self {
        #[cfg(feature = "container")]
        {
            Self(crate::pid_ns::current_pid_ns(task))
        }
        #[cfg(not(feature = "container"))]
        {
            let _ = task;
            Self(())
        }
    }

    /// `__task_pid_nr_ns`: 0 for a task that is not in the namespace.
    pub(super) fn number(&self, outer: u32) -> u32 {
        #[cfg(feature = "container")]
        if outer != 0 {
            return (self.0.outer_to_inner(u64::from(outer))).map_or(0, |inner| inner as u32);
        }
        outer
    }
}

/// The namespace ids of a `PERF_RECORD_NAMESPACES`, as `(dev, ino)`: network,
/// UTS, IPC, PID, user, mount and cgroup (`NET_NS_INDEX` ...).
const NR_NAMESPACES: usize = 7;

/// A mapping, for `PERF_RECORD_MMAP` and `PERF_RECORD_MMAP2`.
pub(super) struct PerfMapping<'a> {
    pub(super) pid: u32,
    pub(super) tid: u32,
    pub(super) addr: u64,
    pub(super) len: u64,
    pub(super) pgoff: u64,
    /// In the encoding of `st_dev` (`new_encode_dev`).
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) prot: u32,
    pub(super) flags: u32,
    pub(super) filename: &'a str,
    pub(super) build_id: Option<BuildId>,
}

/// `MAJOR` and `MINOR` of a device number in the encoding of `st_dev`.
fn major_minor(dev: u64) -> (u32, u32) {
    (
        ((dev >> 8) & 0xfff) as u32,
        ((dev & 0xff) | ((dev >> 12) & 0xf_ff00)) as u32,
    )
}

/// `perf_event_mmap_match`: whether an event with `attr` is told of a mapping
/// with the protection `prot`.
fn mmap_match(attr: &PerfEventAttr, prot: u32) -> bool {
    let wanted = if prot & PROT_EXEC != 0 {
        PERF_ATTR_FLAG_MMAP | PERF_ATTR_FLAG_MMAP2
    } else {
        PERF_ATTR_FLAG_MMAP_DATA
    };
    attr.flags & wanted != 0
}

impl PerfEventFile {
    /// A side-band record from `perf_event_header__init` to `perf_output_end`:
    /// `body`, and the `sample_id_all` trailer for what `identity` says, on
    /// `cpu`.
    fn side_band(
        &self,
        record_type: u32,
        misc: u16,
        body: &[u8],
        identity: RecordIdentity,
        cpu: usize,
    ) -> bool {
        let RecordIdentity { pid, tid, now } = identity;
        let mut record = Vec::with_capacity(8 + body.len() + SampleIdTrailer::MAX);
        record.extend_from_slice(&record_type.to_ne_bytes());
        record.extend_from_slice(&[0; 4]);
        record.extend_from_slice(body);
        record.extend_from_slice(self.sample_id_trailer_of(pid, tid, now, cpu).bytes());
        Self::finish_record(&mut record, misc) && self.push_record(&record, identity)
    }

    /// `task` and the time now, as the event has them.
    fn identity_of(&self, task: u64) -> RecordIdentity {
        let (pid, tid) = perf_task_identity(task);
        let (pid, tid) = self.ids_in_ns(pid, tid);
        let now = self.clock.now();
        RecordIdentity { pid, tid, now }
    }

    /// `perf_event_mmap_output`
    pub(super) fn mmap_record(&self, mapping: &PerfMapping<'_>) -> bool {
        if !mmap_match(&self.attr, mapping.prot) {
            return false;
        }
        let (pid, tid) = self.ids_in_ns(mapping.pid, mapping.tid);
        let mut misc = PERF_RECORD_MISC_USER;
        let mut body = Vec::with_capacity(72 + mapping.filename.len());
        body.extend_from_slice(&pid.to_ne_bytes());
        body.extend_from_slice(&tid.to_ne_bytes());
        for word in [mapping.addr, mapping.len, mapping.pgoff] {
            body.extend_from_slice(&word.to_ne_bytes());
        }
        let mmap2 = self.attr.flags & PERF_ATTR_FLAG_MMAP2 != 0;
        if mmap2 {
            let build_id = mapping
                .build_id
                .filter(|_| self.attr.flags & PERF_ATTR_FLAG_BUILD_ID != 0);
            if let Some((id, size)) = build_id {
                misc |= PERF_RECORD_MISC_MMAP_BUILD_ID;
                body.extend_from_slice(&[size, 0, 0, 0]);
                body.extend_from_slice(&id);
            } else {
                let (major, minor) = major_minor(mapping.dev);
                body.extend_from_slice(&major.to_ne_bytes());
                body.extend_from_slice(&minor.to_ne_bytes());
                body.extend_from_slice(&mapping.ino.to_ne_bytes());
                // `i_generation`: no NARF filesystem has one.
                body.extend_from_slice(&0u64.to_ne_bytes());
            }
            body.extend_from_slice(&mapping.prot.to_ne_bytes());
            body.extend_from_slice(&mapping.flags.to_ne_bytes());
        }
        if mapping.prot & PROT_EXEC == 0 {
            misc |= PERF_RECORD_MISC_MMAP_DATA;
        }
        body.extend_from_slice(mapping.filename.as_bytes());
        let named = (body.len() + 1).next_multiple_of(8);
        body.resize(named, 0);
        let record_type = if mmap2 {
            PERF_RECORD_MMAP2
        } else {
            PERF_RECORD_MMAP
        };
        let now = self.clock.now();
        let identity = RecordIdentity { pid, tid, now };
        let cpu = narf_lib::percpu::current_cpu();
        self.side_band(record_type, misc, &body, identity, cpu)
    }

    /// `perf_event_switch_output` for `task`, which came to `source_cpu` or
    /// left it at `now`; `other` is who left it or came there.
    pub(super) fn switch_record(
        &self,
        task: u64,
        other: u64,
        misc: u16,
        now: u64,
        source_cpu: usize,
    ) -> bool {
        let (pid, tid) = perf_task_identity(task);
        let (pid, tid) = self.ids_in_ns(pid, tid);
        let identity = RecordIdentity { pid, tid, now };
        // "Only CPU-wide events are allowed to see next/prev pid/tid"
        if self.target_task() != u64::MAX && !self.is_cgroup_event() {
            return self.side_band(PERF_RECORD_SWITCH, misc, &[], identity, source_cpu);
        }
        let (other_pid, other_tid) = perf_task_identity(other);
        let (other_pid, other_tid) = self.ids_in_ns(other_pid, other_tid);
        let mut body = [0; 8];
        body[..4].copy_from_slice(&other_pid.to_ne_bytes());
        body[4..].copy_from_slice(&other_tid.to_ne_bytes());
        self.side_band(
            PERF_RECORD_SWITCH_CPU_WIDE,
            misc,
            &body,
            identity,
            source_cpu,
        )
    }

    /// `perf_event_namespaces_output` for `task`.
    fn namespaces_record(&self, task: u64, links: &[(u64, u64); NR_NAMESPACES]) -> bool {
        let (pid, tid) = perf_task_identity(task);
        let (pid, tid) = self.ids_in_ns(pid, tid);
        let mut body = Vec::with_capacity(16 + 16 * NR_NAMESPACES);
        body.extend_from_slice(&pid.to_ne_bytes());
        body.extend_from_slice(&tid.to_ne_bytes());
        body.extend_from_slice(&(NR_NAMESPACES as u64).to_ne_bytes());
        for (dev, ino) in links {
            body.extend_from_slice(&dev.to_ne_bytes());
            body.extend_from_slice(&ino.to_ne_bytes());
        }
        let identity = self.identity_of(current_task_id());
        let cpu = narf_lib::percpu::current_cpu();
        self.side_band(PERF_RECORD_NAMESPACES, 0, &body, identity, cpu)
    }

    /// `perf_event_ksymbol_output` and `perf_event_bpf_output` for a program
    /// that was loaded or goes.
    fn bpf_records(&self, note: &BpfNote) {
        let identity = self.identity_of(note.task);
        let cpu = narf_lib::percpu::current_cpu();
        let unload = note.event_type == PERF_BPF_EVENT_PROG_UNLOAD;
        if self.attr.flags & PERF_ATTR_FLAG_KSYMBOL != 0 {
            let flags = if unload {
                PERF_RECORD_KSYMBOL_FLAGS_UNREGISTER
            } else {
                0
            };
            let mut body = Vec::with_capacity(16 + note.name.len() + 8);
            body.extend_from_slice(&note.addr.to_ne_bytes());
            body.extend_from_slice(&note.len.to_ne_bytes());
            body.extend_from_slice(&PERF_RECORD_KSYMBOL_TYPE_BPF.to_ne_bytes());
            body.extend_from_slice(&flags.to_ne_bytes());
            body.extend_from_slice(note.name.as_bytes());
            let named = (body.len() + 1).next_multiple_of(8);
            body.resize(named, 0);
            let _ = self.side_band(PERF_RECORD_KSYMBOL, 0, &body, identity, cpu);
        }
        if self.attr.flags & PERF_ATTR_FLAG_BPF_EVENT != 0 {
            let mut body = [0; 16];
            body[..2].copy_from_slice(&note.event_type.to_ne_bytes());
            body[4..8].copy_from_slice(&note.id.to_ne_bytes());
            body[8..].copy_from_slice(&note.tag);
            let _ = self.side_band(PERF_RECORD_BPF_EVENT, 0, &body, identity, cpu);
        }
    }
}

/// The events that a side-band record about the current task goes to
/// (`perf_iterate_sb`) and that `wants` picks.
fn side_band_events(
    task: u64,
    cpu: usize,
    wants: impl Fn(&PerfEventAttr) -> bool,
) -> Vec<Arc<PerfEventFile>> {
    PERF_EVENT_REGISTRY
        .lock()
        .visible_to(task, cpu)
        .filter_map(Weak::upgrade)
        .filter(|event| wants(&event.attr) && event.takes_sideband(task, cpu))
        .collect()
}

// ── mappings ─────────────────────────────────────────────────────

/// `parse_build_id` for the notes in `data`: the first GNU build id.
fn parse_notes(data: &[u8]) -> Option<BuildId> {
    const NT_GNU_BUILD_ID: u32 = 3;
    let mut rest = data;
    while rest.len() >= 12 {
        let word =
            |at: usize| u32::from_le_bytes([rest[at], rest[at + 1], rest[at + 2], rest[at + 3]]);
        let (name_len, desc_len) = (word(0) as usize, word(4) as usize);
        let desc_at = 12usize.checked_add(name_len.checked_next_multiple_of(4)?)?;
        let next = desc_at.checked_add(desc_len.checked_next_multiple_of(4)?)?;
        if word(8) == NT_GNU_BUILD_ID
            && rest.get(12..16) == Some(&b"GNU\0"[..])
            && name_len == 4
            && (1..=BUILD_ID_SIZE_MAX).contains(&desc_len)
        {
            let mut id = [0; BUILD_ID_SIZE_MAX];
            id[..desc_len].copy_from_slice(rest.get(desc_at..desc_at + desc_len)?);
            return Some((id, desc_len as u8));
        }
        rest = rest.get(next..)?;
    }
    None
}

/// Where the notes of the ELF image that starts with `head` are in its file, as
/// (offset, length): its `PT_NOTE` headers (`get_build_id_64`,
/// `get_build_id_32`).
fn note_segments(head: &[u8]) -> Vec<(u64, usize)> {
    const PT_NOTE: u32 = 4;
    const ELFCLASS32: u8 = 1;
    /// What is read of one segment. Build ids lie at the start of theirs.
    const NOTES_MAX: u64 = 4096;
    let mut found = Vec::new();
    if head.get(..4) != Some(&b"\x7fELF"[..]) {
        return found;
    }
    let small = head.get(4) == Some(&ELFCLASS32);
    let number = |at: usize, len: usize| -> u64 {
        let bytes = at.checked_add(len).and_then(|end| head.get(at..end));
        bytes.map_or(0, |bytes| {
            (bytes.iter().rev()).fold(0, |value, &byte| (value << 8) | u64::from(byte))
        })
    };
    // e_phoff, e_phentsize, e_phnum; p_offset and p_filesz in an entry.
    let (table, entry, count, offset_at, size_at, width) = if small {
        (number(0x1c, 4), 0x20, number(0x2c, 2), 4, 0x10, 4)
    } else {
        (number(0x20, 8), 0x38, number(0x38, 2), 8, 0x20, 8)
    };
    for index in 0..count {
        let Some(at) = usize::try_from(table)
            .ok()
            .and_then(|table| table.checked_add(index as usize * entry))
            .filter(|at| at.checked_add(entry).is_some_and(|end| end <= head.len()))
        else {
            break;
        };
        if number(at, 4) as u32 == PT_NOTE {
            let len = number(at + size_at, width).min(NOTES_MAX) as usize;
            found.push((number(at + offset_at, width), len));
        }
    }
    found
}

/// `build_id_parse_nofault`: the build id of the ELF file `file`. May wait for
/// the disk.
pub(super) fn build_id_of(file: &dyn FileOps) -> Option<BuildId> {
    let read = |offset: u64, len: usize| {
        let mut data = alloc::vec![0u8; len];
        let got = crate::handlers::poll_blocking(file.read(offset, &mut data))?.ok()?;
        data.truncate(got);
        Some(data)
    };
    let head = read(0, 4096)?;
    note_segments(&head)
        .into_iter()
        .find_map(|(offset, len)| parse_notes(&read(offset, len)?))
}

/// Whether some event wants the build ids of the files that `task` maps.
fn wants_build_ids(task: u64, cpu: usize) -> bool {
    !side_band_events(task, cpu, |attr| attr.flags & PERF_ATTR_FLAG_BUILD_ID != 0).is_empty()
}

/// The mapping of the process `pid` that starts at `addr`, as
/// `/proc/<pid>/maps` has it.
fn mapping_at(pid: u32, addr: u64) -> Option<ProcVma> {
    let query = narf_filesystem::procfs::TaskInfoQuery::MapsChunk {
        from: addr,
        limit: 1,
    };
    crate::handlers::proc_task_info(u64::from(pid), query)?
        .vmas
        .into_iter()
        .find(|vma| vma.start == addr)
}

/// The name of a mapping without a file (`perf_event_mmap_event`).
fn anonymous_name(label: &str) -> &str {
    if label.is_empty() {
        "//anon"
    } else {
        label
    }
}

/// `perf_event_mmap` for a mapping that the current task `task` made with
/// `mmap`, after it is in place.
pub(crate) fn on_mmap(task: u64, fd: i32, addr: u64, len: u64, pgoff: u64, prot: u32, flags: u32) {
    // This hook is called after every successful mmap. With no perf event that
    // it can concern, skip before anything is allocated or looked up.
    if perf_hook_idle(task) {
        return;
    }
    let cpu = narf_lib::percpu::current_cpu();
    if side_band_events(task, cpu, |attr| mmap_match(attr, prot)).is_empty() {
        return;
    }
    let (pid, tid) = perf_task_identity(task);
    let file = if fd >= 0 {
        crate::fd::with_table(task, |table| {
            let path = table
                .description(fd as u32)
                .and_then(|description| description.name())
                .map(|name| String::from(&*name.path));
            table
                .get(fd as u32)
                .map(|entry| (Arc::clone(&entry.ops), path))
        })
        .flatten()
    } else {
        None
    };
    let placed = mapping_at(pid, addr);
    let (dev, ino, filename) = match (&file, placed) {
        // d_path of the file as the mapping holds it.
        (
            _,
            Some(ProcVma {
                device,
                inode,
                pathname: Some(path),
                ..
            }),
        ) => (device, inode, path),
        (Some((ops, path)), _) => (
            ops.inode_attrs().dev,
            ops.ino(),
            path.clone().unwrap_or_else(|| String::from("//unknown")),
        ),
        (None, placed) => {
            let label = placed.map_or("", |vma| vma.label);
            (0, 0, String::from(anonymous_name(label)))
        }
    };
    let build_id = match &file {
        Some((ops, _)) if wants_build_ids(task, cpu) => build_id_of(&**ops),
        _ => None,
    };
    let sharing = if flags & MAP_SHARED != 0 {
        MAP_SHARED
    } else {
        MAP_PRIVATE
    };
    output_mapping(
        task,
        &PerfMapping {
            pid,
            tid,
            addr,
            len,
            pgoff,
            dev,
            ino,
            prot,
            // Of the request only what stays with the mapping.
            flags: sharing | (flags & (MAP_LOCKED | MAP_HUGETLB)),
            filename: &filename,
            build_id,
        },
    );
}

/// Give `mapping` of the current task `task` to every event that is told of it.
fn output_mapping(task: u64, mapping: &PerfMapping<'_>) {
    // What was sampled before the mapping comes before its record.
    super::drain_irq_samples();
    let cpu = narf_lib::percpu::current_cpu();
    for event in side_band_events(task, cpu, |attr| mmap_match(attr, mapping.prot)) {
        let _ = event.mmap_record(mapping);
    }
}

/// The protection of what is mapped in a range, before `mprotect` changes it.
pub(crate) struct ProtectionChange {
    before: Vec<narf_memory::RegionMetadata>,
    start: u64,
    len: u64,
}

impl ProtectionChange {
    /// Before the current task's `mprotect` of the `len` bytes from `start`.
    /// `None` while no event can want to know.
    pub(crate) fn begin(space: &narf_memory::AddressSpace, start: u64, len: u64) -> Option<Self> {
        if perf_hook_idle(current_task_id()) {
            return None;
        }
        let base = narf_memory::VirtAddr::new(start);
        Some(Self {
            before: space.regions_metadata_intersecting(base, len),
            start,
            len,
        })
    }

    /// `mprotect_fixup`: "perf_event_mmap(vma)" for every mapping whose
    /// protection is another one now.
    pub(crate) fn finish(self, space: &narf_memory::AddressSpace) {
        let base = narf_memory::VirtAddr::new(self.start);
        let changed = |region: &narf_memory::RegionMetadata| {
            let (from, to) = (region.base.as_u64(), region.base.as_u64() + region.len);
            self.before.iter().any(|old| {
                old.base.as_u64() < to
                    && from < old.base.as_u64() + old.len
                    && old.perms.prot_only() != region.perms.prot_only()
            })
        };
        let task = current_task_id();
        let (pid, tid) = perf_task_identity(task);
        for region in space.regions_metadata_intersecting(base, self.len) {
            if !changed(&region) {
                continue;
            }
            let Some(vma) = mapping_at(pid, region.base.as_u64()) else {
                continue;
            };
            report_vma(task, pid, tid, &vma, region.perms);
        }
    }
}

/// `perf_event_mmap` of the mapping `vma` of the current task.
fn report_vma(task: u64, pid: u32, tid: u32, vma: &ProcVma, perms: narf_memory::RegionPerms) {
    let mut prot = 0;
    for (has, bit) in [
        (vma.readable, PROT_READ),
        (vma.writable, PROT_WRITE),
        (vma.executable, PROT_EXEC),
    ] {
        if has {
            prot |= bit;
        }
    }
    let mut flags = if vma.shared { MAP_SHARED } else { MAP_PRIVATE };
    if perms.contains(narf_memory::RegionPerms::LOCKED) {
        flags |= MAP_LOCKED;
    }
    let cpu = narf_lib::percpu::current_cpu();
    if side_band_events(task, cpu, |attr| mmap_match(attr, prot)).is_empty() {
        return;
    }
    let build_id = vma
        .pathname
        .as_deref()
        .filter(|_| wants_build_ids(task, cpu))
        .and_then(|path| build_id_of(&*file_at(task, path)?));
    let filename = match &vma.pathname {
        Some(path) => path.as_str(),
        None => anonymous_name(vma.label),
    };
    output_mapping(
        task,
        &PerfMapping {
            pid,
            tid,
            addr: vma.start,
            len: vma.end - vma.start,
            pgoff: vma.file_offset,
            dev: vma.device,
            ino: vma.inode,
            prot,
            flags,
            filename,
            build_id,
        },
    );
}

/// The file at `path` as `task` sees it.
pub(super) fn file_at(task: u64, path: &str) -> Option<Arc<dyn FileOps>> {
    let path = crate::handlers::resolve_from_pin(task, path);
    narf_filesystem::registry()
        .resolve_absolute(&path, |fs, rel| {
            crate::handlers::poll_blocking(narf_filesystem::resolve_async(fs.root(), rel))
        })
        .flatten()
        .and_then(Result::ok)
}

// ── context switches ─────────────────────────────────────────────

/// Registered events with `attr.context_switch` (`nr_switch_events`).
pub(super) static SWITCH_EVENTS: AtomicUsize = AtomicUsize::new(0);

/// Who left a CPU last, while it is not known who comes next. Only the CPU
/// itself writes its entry.
struct Departure {
    /// The scheduler's id of the task and 1 more; 0 when nobody is noted.
    task: AtomicU64,
    time: AtomicU64,
    monotonic: AtomicU64,
    /// The `misc` bits of its record.
    misc: AtomicU32,
    /// How long the CPU had been idle in all then.
    idle_ns: AtomicU64,
}

static DEPARTURES: [Departure; narf_lib::percpu::MAX_CPUS] = [const {
    Departure {
        task: AtomicU64::new(0),
        time: AtomicU64::new(0),
        monotonic: AtomicU64::new(0),
        misc: AtomicU32::new(0),
        idle_ns: AtomicU64::new(0),
    }
}; narf_lib::percpu::MAX_CPUS];

/// The idle task's id.
const IDLE: u64 = 0;

/// One end of a context switch: `task` left its CPU, or came there, and `other`
/// is on the other side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SwitchEnd {
    task: u64,
    other: u64,
    out: bool,
}

/// The switches between a task `prev` that left a CPU and `next` that came
/// there. If the CPU was idle in between, that is a switch to the idle task and
/// one from it. Each end comes with whether it was when `prev` left.
fn switch_ends(prev: u64, next: u64, idled: bool) -> [Option<(bool, SwitchEnd)>; 4] {
    let end =
        |then: bool, task: u64, other: u64, out: bool| Some((then, SwitchEnd { task, other, out }));
    if idled {
        [
            end(true, prev, IDLE, true),
            end(true, IDLE, prev, false),
            end(false, IDLE, next, true),
            end(false, next, IDLE, false),
        ]
    } else {
        [
            end(true, prev, next, true),
            end(false, next, prev, false),
            None,
            None,
        ]
    }
}

/// `perf_event_switch`: `task` leaves the current CPU, `cpu`, or comes to it
/// (`running`). A record of an event of a task is made at once. Who comes next
/// is known when it comes, so those of a CPU's events about `task` leaving
/// follow then, with the time it left.
pub(super) fn on_switch(task: u64, running: bool, cpu: usize) {
    if SWITCH_EVENTS.load(Ordering::Acquire) == 0 {
        return;
    }
    let now = (narf_time::local_clock(), narf_time::monotonic_ns());
    let misc = if running {
        0
    } else if narf_scheduler::stackful::perf_switch_preempted() {
        PERF_RECORD_MISC_SWITCH_OUT | PERF_RECORD_MISC_SWITCH_OUT_PREEMPT
    } else {
        PERF_RECORD_MISC_SWITCH_OUT
    };
    let own = SwitchEnd {
        task,
        other: IDLE,
        out: !running,
    };
    let mut staged = stage_for(cpu, own, misc, now, |event| event.owns_task_ctx(task));
    let departure = &DEPARTURES[cpu];
    let idle_ns = narf_scheduler::cpu_idle_ns(cpu);
    if running {
        let prev = departure.task.swap(0, Ordering::AcqRel);
        if prev != 0 {
            let then = (
                departure.time.load(Ordering::Relaxed),
                departure.monotonic.load(Ordering::Relaxed),
            );
            let left = departure.misc.load(Ordering::Relaxed) as u16;
            let idled = departure.idle_ns.load(Ordering::Relaxed) != idle_ns;
            let ends = switch_ends(prev - 1, task, idled);
            for (before, end) in ends.into_iter().flatten() {
                let time = if before { then } else { now };
                let misc = match (end.out, end.task == IDLE) {
                    (false, _) => 0,
                    // The idle task goes on whenever nobody else runs.
                    (true, true) => {
                        PERF_RECORD_MISC_SWITCH_OUT | PERF_RECORD_MISC_SWITCH_OUT_PREEMPT
                    }
                    (true, false) => left,
                };
                // No cgroup has the idle task.
                staged |= stage_for(cpu, end, misc, time, |event| {
                    !event.owns_task_ctx(end.task) && (end.task != IDLE || !event.is_cgroup_event())
                });
            }
        }
    } else {
        departure.time.store(now.0, Ordering::Relaxed);
        departure.monotonic.store(now.1, Ordering::Relaxed);
        departure.misc.store(u32::from(misc), Ordering::Relaxed);
        departure.idle_ns.store(idle_ns, Ordering::Relaxed);
        departure.task.store(task + 1, Ordering::Release);
    }
    if staged {
        queue_sample_drain(cpu.min(SAMPLE_CPU_SLOTS - 1));
    }
}

/// Stage `end` for the events with `attr.context_switch` that `takes` picks.
/// Nothing is allocated here, in the middle of a switch, and the registry is not
/// locked.
fn stage_for(
    cpu: usize,
    end: SwitchEnd,
    misc: u16,
    time: (u64, u64),
    takes: impl Fn(&PerfEventFile) -> bool,
) -> bool {
    let mut staged = false;
    let contexts = context::lock(cpu, end.task);
    for event in contexts.all() {
        // The record of a departure is made when the next task arrives.
        if event.attr.flags & PERF_ATTR_FLAG_CONTEXT_SWITCH != 0
            && event.was_enabled_at(time.0)
            && takes(event)
            && event.takes_sideband(end.task, cpu)
        {
            stage(cpu, event.id, end, misc, time);
            staged = true;
        }
    }
    staged
}

/// Stage a switch record for the event `event_id` in the order of the samples of
/// `cpu`. `time` is that of the switch on the CPU's clock and on
/// CLOCK_MONOTONIC.
fn stage(cpu: usize, event_id: u64, end: SwitchEnd, misc: u16, time: (u64, u64)) {
    let Some(pending) = claim_pending_sample(cpu) else {
        record_event_loss(cpu, event_id);
        return;
    };
    pending.task.store(end.task, Ordering::Relaxed);
    pending.ip.store(end.other, Ordering::Relaxed);
    pending.time.store(time.0, Ordering::Relaxed);
    pending.clock_time.store(time.1, Ordering::Relaxed);
    pending.counters.store(u32::from(misc), Ordering::Relaxed);
    pending.event_ids[0].store(event_id, Ordering::Relaxed);
    pending
        .record_type
        .store(PERF_RECORD_SWITCH, Ordering::Relaxed);
    pending.state.store(2, Ordering::Release);
}

// ── namespaces ───────────────────────────────────────────────────

/// `perf_fill_ns_link_info` for each namespace of `task`.
#[cfg(feature = "container")]
fn namespace_links(task: u64) -> [(u64, u64); NR_NAMESPACES] {
    use crate::namespaces::NsFlavour;
    [
        NsFlavour::Net,
        NsFlavour::Uts,
        NsFlavour::Ipc,
        NsFlavour::Pid,
        NsFlavour::User,
        NsFlavour::Mnt,
        NsFlavour::Cgroup,
    ]
    .map(|flavour| {
        crate::handlers::namespace_fd_for_task(task, flavour)
            .map_or((0, 0), |ns| (ns.inode_attrs().dev, ns.ino()))
    })
}

/// Without namespaces there is none to name (`ns_get_path` fails).
#[cfg(not(feature = "container"))]
fn namespace_links(_task: u64) -> [(u64, u64); NR_NAMESPACES] {
    [(0, 0); NR_NAMESPACES]
}

/// `perf_event_namespaces`: `task` was made by the current task, or changed its
/// namespaces.
pub(crate) fn on_namespaces(task: u64) {
    let current = current_task_id();
    if perf_hook_idle(current) {
        return;
    }
    let cpu = narf_lib::percpu::current_cpu();
    let wants = |attr: &PerfEventAttr| attr.flags & PERF_ATTR_FLAG_NAMESPACES != 0;
    let events = side_band_events(current, cpu, wants);
    if events.is_empty() {
        return;
    }
    let links = namespace_links(task);
    for event in events {
        let _ = event.namespaces_record(task, &links);
    }
}

// ── BPF programs ─────────────────────────────────────────────────

/// A program that was loaded or goes (`perf_event_bpf_event`).
struct BpfNote {
    event_type: u16,
    id: u32,
    tag: [u8; 8],
    /// Its native code: `prog->bpf_func`, `prog->jited_len`.
    addr: u64,
    len: u32,
    /// `prog->aux->ksym.name`; empty for a program without native code.
    name: String,
    task: u64,
}

/// What happened to programs while the events could not be looked up. The last
/// reference to a program can go in the middle of a walk over them.
static BPF_NOTES: IrqSafeSpinLock<Vec<BpfNote>> = IrqSafeSpinLock::new(Vec::new());

/// `bpf_prog_ksym_set_name`: `bpf_prog_<tag>_<name>`.
fn bpf_symbol(tag: &[u8; 8], name: &str) -> String {
    use core::fmt::Write;
    let mut symbol = String::from("bpf_prog_");
    for byte in tag {
        let _ = write!(symbol, "{byte:02x}");
    }
    if !name.is_empty() {
        symbol.push('_');
        symbol.push_str(name);
    }
    symbol
}

/// `perf_event_bpf_event`
fn on_bpf_prog(prog: &narf_bpf::prog::BpfProg, event_type: u16) {
    if ACTIVE_PERF_EVENTS.load(Ordering::Relaxed) == 0 {
        return;
    }
    let code = prog.jited_bytes();
    let (addr, name) = if code.is_empty() {
        (0, String::new())
    } else {
        (code.as_ptr() as u64, bpf_symbol(&prog.tag(), &prog.name))
    };
    BPF_NOTES.lock().push(BpfNote {
        event_type,
        id: prog.id,
        tag: prog.tag(),
        addr,
        len: code.len() as u32,
        name,
        task: current_task_id(),
    });
    if !output_bpf_notes() {
        queue_sample_drain(narf_lib::percpu::current_cpu().min(SAMPLE_CPU_SLOTS - 1));
    }
}

/// A program was loaded.
pub(crate) fn on_bpf_load(prog: &narf_bpf::prog::BpfProg) {
    on_bpf_prog(prog, PERF_BPF_EVENT_PROG_LOAD);
}

/// The last reference to a program goes.
pub(crate) fn on_bpf_unload(prog: &narf_bpf::prog::BpfProg) {
    on_bpf_prog(prog, PERF_BPF_EVENT_PROG_UNLOAD);
}

/// Give the events what [`BPF_NOTES`] has. `false` if they are being walked.
pub(super) fn output_bpf_notes() -> bool {
    const WANTED: u64 = PERF_ATTR_FLAG_BPF_EVENT | PERF_ATTR_FLAG_KSYMBOL;
    let cpu = narf_lib::percpu::current_cpu();
    let Some(registry) = PERF_EVENT_REGISTRY.try_lock() else {
        return false;
    };
    let notes = core::mem::take(&mut *BPF_NOTES.lock());
    for note in &notes {
        for event in registry
            .visible_to(note.task, cpu)
            .filter_map(Weak::upgrade)
        {
            if event.attr.flags & WANTED != 0 && event.takes_sideband(note.task, cpu) {
                event.bpf_records(note);
            }
        }
    }
    true
}

/// Tell the events that are open what happened to programs meanwhile, if it is
/// not told yet.
pub(super) fn flush_bpf_notes() {
    if !BPF_NOTES.lock().is_empty() {
        let _ = output_bpf_notes();
    }
}

// ── call chains that come later ──────────────────────────────────

/// `perf_unwind_deferred_callback`: the user's `frames` that samples of the
/// running task `task` with `cookie` refer to.
pub(super) fn on_deferred_callchain(task: u64, cookie: u64, frames: &[u64]) {
    let cpu = narf_lib::percpu::current_cpu();
    let events = side_band_events(task, cpu, deferred::wants_output);
    if events.is_empty() {
        return;
    }
    let mut body = Vec::with_capacity(16 + 8 * frames.len());
    body.extend_from_slice(&cookie.to_ne_bytes());
    body.extend_from_slice(&(frames.len() as u64).to_ne_bytes());
    for frame in frames {
        body.extend_from_slice(&frame.to_ne_bytes());
    }
    for event in events {
        // `pmu_sb_events` has a CPU's event only if it is one of side-band
        // records of another kind (`is_sb_event`).
        let of_task = event.target_task() != u64::MAX && !event.is_cgroup_event();
        if of_task || deferred::is_side_band(&event.attr) {
            let _ = event.side_band(
                PERF_RECORD_CALLCHAIN_DEFERRED,
                PERF_RECORD_MISC_USER,
                &body,
                event.identity_of(task),
                cpu,
            );
        }
    }
}

// ── kernel text ──────────────────────────────────────────────────

/// Registered events with `attr.text_poke` (`nr_text_poke_events`).
static TEXT_POKE_EVENTS: AtomicUsize = AtomicUsize::new(0);

/// An event with `attr.text_poke` is there from now on, or (`opened` is false)
/// no longer.
pub(super) fn count_text_poke_event(opened: bool) {
    if opened {
        narf_tracing::install_text_poke_observer(on_text_poke);
        TEXT_POKE_EVENTS.fetch_add(1, Ordering::Release);
    } else {
        TEXT_POKE_EVENTS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// `perf_event_text_poke`: the kernel's text at `addr` changes from `old` to
/// `new`. In process context, with no lock held.
fn on_text_poke(addr: u64, old: &[u8], new: &[u8]) {
    if TEXT_POKE_EVENTS.load(Ordering::Acquire) == 0 {
        return;
    }
    let task = current_task_id();
    let cpu = narf_lib::percpu::current_cpu();
    let body = text_poke_body(addr, old, new);
    let wants = |attr: &PerfEventAttr| attr.flags & PERF_ATTR_FLAG_TEXT_POKE != 0;
    for event in side_band_events(task, cpu, wants) {
        let _ = event.side_band(
            PERF_RECORD_TEXT_POKE,
            PERF_RECORD_MISC_KERNEL,
            &body,
            event.identity_of(task),
            cpu,
        );
    }
}

/// `perf_event_text_poke_output` between the header and the sample id: the
/// address, both lengths, both texts and zeros up to a whole word.
fn text_poke_body(addr: u64, old: &[u8], new: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(20 + old.len() + new.len());
    body.extend_from_slice(&addr.to_ne_bytes());
    body.extend_from_slice(&(old.len() as u16).to_ne_bytes());
    body.extend_from_slice(&(new.len() as u16).to_ne_bytes());
    body.extend_from_slice(old);
    body.extend_from_slice(new);
    let padded = body.len().next_multiple_of(8);
    body.resize(padded, 0);
    body
}

/// [`on_text_poke`] as the running code of a test.
#[cfg(feature = "kernel-test")]
pub(crate) fn text_poke_for_test(addr: u64, old: &[u8], new: &[u8]) {
    on_text_poke(addr, old, new);
}

/// `parse_build_id`: the first GNU build id of an ELF image's notes, past notes
/// of other owners and types.
fn smoke_perf_records_build_ids() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let note = |name: &[u8], kind: u32, desc: &[u8]| {
        let mut out = Vec::new();
        for word in [name.len() as u32, desc.len() as u32, kind] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        for part in [name, desc] {
            out.extend_from_slice(part);
            out.resize(out.len().next_multiple_of(4), 0);
        }
        out
    };
    let id = [7u8; 20];
    let mut notes = note(b"stapsdt\0", 3, &[1; 5]);
    notes.extend(note(b"GNU\0", 1, &[2; 16]));
    notes.extend(note(b"GNU\0", 3, &id));
    if parse_notes(&notes) != Some((id, 20)) {
        return TestResult::Fail("the build id was not found among the notes");
    }
    if parse_notes(&notes[..notes.len() - 4]).is_some() || parse_notes(&[0xff; 32]).is_some() {
        return TestResult::Fail("a build id was read past the notes");
    }
    // An ELF64 image with one PT_NOTE header.
    let mut image = alloc::vec![0u8; 0x40 + 2 * 0x38];
    image[..5].copy_from_slice(b"\x7fELF\x02");
    image[0x20] = 0x40; // e_phoff
    image[0x38] = 2; // e_phnum
    let entry = 0x40 + 0x38;
    image[entry] = 4; // PT_NOTE
    image[entry + 9] = 0x02; // p_offset
    image[entry + 0x20] = 0x24; // p_filesz
    if note_segments(&image) != [(0x200, 0x24)] || !note_segments(&image[1..]).is_empty() {
        return TestResult::Fail("the notes of an ELF image were not found");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("syscall_abi/perf_records", smoke_perf_records_build_ids);

/// The two halves of a device number, and who a switch is between when the CPU
/// was idle and when it was not.
fn smoke_perf_records_devices_and_switches() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // new_encode_dev(MKDEV(8, 1)) and a minor past 8 bits.
    if major_minor(0x801) != (8, 1) || major_minor(0x1034_0056) != (0x400, 0x1_0356) {
        return TestResult::Fail("a device number was taken apart wrongly");
    }
    let end = |then, task, other, out| Some((then, SwitchEnd { task, other, out }));
    let direct = [end(true, 5, 6, true), end(false, 6, 5, false), None, None];
    let idled = [
        end(true, 5, IDLE, true),
        end(true, IDLE, 5, false),
        end(false, IDLE, 6, true),
        end(false, 6, IDLE, false),
    ];
    if switch_ends(5, 6, false) != direct || switch_ends(5, 6, true) != idled {
        return TestResult::Fail("a switch has the wrong ends");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "syscall_abi/perf_records",
    smoke_perf_records_devices_and_switches
);
