// SPDX-License-Identifier: MIT OR Apache-2.0
//! CRIU mapped files — `reg-files.img` / `ghost-file-<id>.img` decode
//! and the mapped-file restore plan (#4261, remainder of #4054/#4157).
//!
//! The mm decoder ([`crate::mm_core`]) already carries each VMA's
//! backing status, `shmid`, and `pgoff`, and the pagemap planner
//! ([`crate::pagemap`]) already accounts present pages — but until now
//! nothing resolved a file-backed VMA's `shmid` to a file, checked
//! that private/shared status agrees with `MAP_PRIVATE`/`MAP_SHARED`,
//! or distinguished how a present page must land depending on its
//! backing. Those distinctions are the hard part of mapped-file
//! restore, and getting them wrong is silent corruption:
//!
//! - **File-private** (`FILE_PRIVATE` + `MAP_PRIVATE`): clean pages
//!   come from the file; present pagemap pages are dirty COW copies
//!   overlaid *after* mapping. Writing them into the file would
//!   corrupt it for every other mapper.
//! - **File-shared** (`FILE_SHARED` + `MAP_SHARED`): present pages
//!   must be written *through* the shared mapping (or into the file
//!   before mapping), so they are visible to every mapper of the same
//!   file and reach writeback. Private-copying them would give the
//!   restored task a snapshot nobody else sees and lose the writes.
//! - **Shared identity**: every VMA naming the same file id (and,
//!   in later slices, every task) must map the same inode through
//!   one open description. The plan groups shared VMAs by file id
//!   so the executor opens once and maps many times.
//! - **Deleted-but-open**: a file unlinked while mapped/open has no
//!   path to reopen; CRIU carries its contents in a ghost image.
//!   Reopening the recorded path would resurrect a *different*
//!   inode (or fail). [`plan_mapped_files`] therefore refuses
//!   ghost-backed VMAs by name; they pass only through the seam
//!   wiring (`restore::extend_with_mapped_files_sockets_and_seams`),
//!   where the ghost payload carried here is materialised
//!   unlinked by [`crate::mapped_exec`] and the recorded path
//!   is opened by no operation.
//! - **External files** (`ext = true`, state held outside the
//!   image) refuse by name, like EXT fds.
//!
//! This module decodes and plans; execution (open, identity
//! verification, map, populate, ghost materialisation, unwind)
//! is [`crate::mapped_exec`]. Every refusal here is decidable
//! before any tree is built.
//!
//! Format grounding: upstream CRIU `images/regfile.proto`
//! (`reg_file_entry { id = 1, flags = 2, pos = 3, fown = 5,
//! name = 6, mnt_id = 7, size = 8, ext = 9, mode = 10,
//! build_id = 11, checksum = 12..14 }`) and
//! `images/ghost-file.proto` (`ghost_file_entry { uid = 1,
//! gid = 2, mode = 3, dev = 4, ino = 5, rdev = 6, atim = 7,
//! mtim = 8, chunks = 9, size = 10, symlnk_target = 11 }`, raw
//! file contents after the entry, or `ghost_chunk_entry` records
//! when `chunks` is set), checkpoint-restore/criu @ b4ebcc721708
//! (the slice-0 pin). `vma_entry.pgoff` is in pages (`vm_pgoff`).
//! Nothing is guessed; unknown fields refuse (refuse-unknown).

use alloc::string::String;
use alloc::vec::Vec;

use crate::mm_core::{vma_status, MmEntry, MAP_PRIVATE, MAP_SHARED};
use crate::pagemap::{PageRun, PopulationPlan};
use crate::{
    as_bool, as_str, as_u32, as_u64, expect_kind, ImageKind, Refusal, Result, Value, Wire,
};

/// Cap for untrusted reg-file input (see crate-level caps).
pub const MAX_REG_FILES: usize = 65_536;
/// Cap on a ghost payload this slice accounts (64 MiB); larger
/// deleted-but-open files refuse by name rather than being
/// materialised unbounded by a later slice.
pub const MAX_GHOST_BYTES: u64 = 64 * 1024 * 1024;
/// Base page size `pgoff` is scaled by in the pinned x86_64 subset.
pub const PAGE_SIZE: u64 = 4096;

fn unsupported(what: String) -> Refusal {
    Refusal::UnsupportedImage { what }
}

fn invalid(what: String) -> Refusal {
    Refusal::InvalidImage { what }
}

fn required<T>(v: Option<T>, message: &'static str, field: u32) -> Result<T> {
    v.ok_or(Refusal::MissingField { message, field })
}

/// One decoded `reg_file_entry`: an open/mapped regular file the
/// image references by `id` (fdinfo ids and file-VMA `shmid`s both
/// resolve here).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegFileEntry {
    pub id: u32,
    /// Open flags at dump (`rfile.flags`); carried for the executor.
    pub flags: u32,
    /// File offset of the open description at dump.
    pub pos: u64,
    pub name: String,
    pub mnt_id: Option<i32>,
    /// Recorded file size, when the dumper stored it.
    pub size: Option<u64>,
    /// State held outside the image (external file).
    pub ext: bool,
    pub mode: Option<u32>,
    /// Recorded ELF build-id words (`build_id`, repeated
    /// uint32: the build-id bytes memcpy'd into a zero-padded
    /// word array upstream), empty when not recorded. The
    /// executor verifies it against the reopened file's
    /// `NT_GNU_BUILD_ID` note before mapping.
    pub build_id: Vec<u32>,
}

/// Decode `reg-files.img`.
pub fn parse_reg_files(bytes: &[u8]) -> Result<Vec<RegFileEntry>> {
    let image = expect_kind(bytes, ImageKind::RegFiles)?;
    if image.entries.len() > MAX_REG_FILES {
        return Err(Refusal::TooManyEntries);
    }
    let mut out = Vec::with_capacity(image.entries.len());
    for entry in image.entries {
        let mut wire = Wire::new(entry);
        let (mut id, mut flags, mut pos, mut name) = (None, None, None, None);
        let (mut mnt_id, mut size, mut ext, mut mode) = (None, None, false, None);
        let mut build_id: Vec<u32> = Vec::new();
        let mut seen_fown = false;
        while let Some((field, value)) = wire.next()? {
            match field {
                1 => id = Some(as_u32("reg_file_entry", field, value)?),
                2 => flags = Some(as_u32("reg_file_entry", field, value)?),
                3 => pos = Some(as_u64("reg_file_entry", field, value)?),
                // 5 fown_entry: required submessage, wire-validated;
                // ownership restore is the executor's cred slice.
                5 => match value {
                    Value::Bytes(_) => seen_fown = true,
                    _ => {
                        return Err(Refusal::UnknownField {
                            message: "reg_file_entry",
                            field,
                        })
                    }
                },
                6 => name = Some(String::from(as_str("reg_file_entry", field, value)?)),
                7 => {
                    mnt_id = Some(as_u64("reg_file_entry", field, value)? as i64 as i32);
                }
                8 => size = Some(as_u64("reg_file_entry", field, value)?),
                9 => ext = as_bool("reg_file_entry", field, value)?,
                10 => mode = Some(as_u32("reg_file_entry", field, value)?),
                // 11 build_id (repeated uint32, packed or not):
                // carried for executor identity verification
                // against the reopened file (#4261).
                11 => match value {
                    Value::Varint(v) => {
                        build_id.push(u32::try_from(v).map_err(|_| Refusal::BadWire {
                            reason: "reg_file_entry build_id word overflows",
                        })?);
                    }
                    Value::Bytes(packed) => {
                        let mut inner = Wire::new(packed);
                        while inner.at < packed.len() {
                            let v = inner.varint()?;
                            build_id.push(u32::try_from(v).map_err(|_| Refusal::BadWire {
                                reason: "reg_file_entry build_id word overflows",
                            })?);
                        }
                    }
                    _ => {
                        return Err(Refusal::UnknownField {
                            message: "reg_file_entry",
                            field,
                        })
                    }
                },
                // 12..14 checksum config: the dumper recorded a
                // content checksum the executor cannot yet
                // verify against the reopened file. Dropping it
                // would map a replaced file the image itself
                // could have caught, so refuse by name until
                // checksum verification lands (#4261).
                12..=14 => {
                    return Err(unsupported(alloc::format!(
                        "reg-file entry carries checksum field {field}; \
                         checksum verification against the reopened \
                         file is not in this slice"
                    )))
                }
                _ => {
                    return Err(Refusal::UnknownField {
                        message: "reg_file_entry",
                        field,
                    })
                }
            }
        }
        if !seen_fown {
            return Err(Refusal::MissingField {
                message: "reg_file_entry",
                field: 5,
            });
        }
        let entry = RegFileEntry {
            id: required(id, "reg_file_entry", 1)?,
            flags: required(flags, "reg_file_entry", 2)?,
            pos: required(pos, "reg_file_entry", 3)?,
            name: required(name, "reg_file_entry", 6)?,
            mnt_id,
            size,
            ext,
            mode,
            build_id,
        };
        if out.iter().any(|e: &RegFileEntry| e.id == entry.id) {
            return Err(invalid(alloc::format!(
                "reg-files image carries file id {} twice",
                entry.id
            )));
        }
        out.push(entry);
    }
    Ok(out)
}

/// Decoded `ghost_file_entry` head plus the accounted payload
/// length. The payload itself is not copied here; the executor
/// remainder materialises it as an unlinked file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhostFile {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub ino: Option<u64>,
    pub size: Option<u64>,
    pub symlnk_target: Option<String>,
    /// Bytes of file content following the entry in the image.
    pub payload_len: u64,
    /// The deleted file's contents, carried so the executor
    /// can materialise it unlinked without reopening the
    /// recorded path. `payload.len() == payload_len` for any
    /// ghost `parse_ghost_file` returns; the seam planner
    /// re-checks it for hand-built ghosts.
    pub payload: Vec<u8>,
}

/// Decode one `ghost-file-<id>.img`: common+ghost magics, one
/// size-prefixed `ghost_file_entry`, then raw contents to EOF.
/// Chunked ghosts (`chunks = true`, interleaved
/// `ghost_chunk_entry` records for sparse files) refuse by name.
/// A recorded `size` must match the payload exactly — a truncated
/// ghost must not silently restore a short deleted file.
pub fn parse_ghost_file(bytes: &[u8]) -> Result<GhostFile> {
    // Ghost images carry extra payload after the entry, so the
    // generic entry splitter (which refuses unaccounted trailing
    // bytes) cannot frame them; frame by hand.
    let word = |at: usize| -> Result<u32> {
        let end = at.checked_add(4).ok_or(Refusal::Truncated {
            needed: usize::MAX,
            have: bytes.len(),
        })?;
        let b = bytes.get(at..end).ok_or(Refusal::Truncated {
            needed: end,
            have: bytes.len(),
        })?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    if word(0)? != crate::IMG_COMMON_MAGIC {
        return Err(Refusal::BadHeadMagic { got: word(0)? });
    }
    let magic = word(4)?;
    if magic != ImageKind::GhostFile.magic() {
        return Err(Refusal::WrongKind {
            expected: ImageKind::GhostFile,
            got: ImageKind::from_magic(magic).ok_or(Refusal::UnknownMagic { got: magic })?,
        });
    }
    let entry_len = word(8)? as usize;
    if entry_len > crate::MAX_ENTRY_BYTES {
        return Err(Refusal::EntryTooLarge { size: entry_len });
    }
    let entry_end = 12usize
        .checked_add(entry_len)
        .ok_or(Refusal::EntryTooLarge { size: entry_len })?;
    let entry = bytes.get(12..entry_end).ok_or(Refusal::Truncated {
        needed: entry_end,
        have: bytes.len(),
    })?;
    let payload_len = (bytes.len() - entry_end) as u64;

    let mut wire = Wire::new(entry);
    let (mut uid, mut gid, mut mode) = (None, None, None);
    let (mut ino, mut chunks, mut size, mut symlnk_target) = (None, false, None, None);
    while let Some((field, value)) = wire.next()? {
        match field {
            1 => uid = Some(as_u32("ghost_file_entry", field, value)?),
            2 => gid = Some(as_u32("ghost_file_entry", field, value)?),
            3 => mode = Some(as_u32("ghost_file_entry", field, value)?),
            // 4 dev, 6 rdev, 7 atim, 8 mtim: known, wire-validated,
            // carried by the materialisation remainder, not here.
            4 | 6..=8 => {}
            5 => ino = Some(as_u64("ghost_file_entry", field, value)?),
            9 => chunks = as_bool("ghost_file_entry", field, value)?,
            10 => size = Some(as_u64("ghost_file_entry", field, value)?),
            11 => {
                symlnk_target = Some(String::from(as_str("ghost_file_entry", field, value)?));
            }
            _ => {
                return Err(Refusal::UnknownField {
                    message: "ghost_file_entry",
                    field,
                })
            }
        }
    }
    let ghost = GhostFile {
        uid: required(uid, "ghost_file_entry", 1)?,
        gid: required(gid, "ghost_file_entry", 2)?,
        mode: required(mode, "ghost_file_entry", 3)?,
        ino,
        size,
        symlnk_target,
        payload_len,
        payload: bytes[entry_end..].to_vec(),
    };
    // A ghost is the contents of a deleted-but-open regular
    // file. A symlink target or a non-regular mode is a
    // different object the materialisation remainder must not
    // recreate as a regular file (or worse, follow).
    if ghost.symlnk_target.is_some() {
        return Err(unsupported(String::from(
            "ghost file is a symlink (symlnk_target present); \
             only deleted-but-open regular files are in this slice",
        )));
    }
    const S_IFMT: u32 = 0o170_000;
    const S_IFREG: u32 = 0o100_000;
    if ghost.mode & S_IFMT != 0 && ghost.mode & S_IFMT != S_IFREG {
        return Err(unsupported(alloc::format!(
            "ghost file mode {:#o} is not a regular file; \
             only deleted-but-open regular files are in this slice",
            ghost.mode
        )));
    }
    if chunks {
        return Err(unsupported(String::from(
            "chunked ghost file (sparse deleted-but-open file); \
             ghost materialisation is not in this slice",
        )));
    }
    if payload_len > MAX_GHOST_BYTES {
        return Err(unsupported(alloc::format!(
            "ghost file payload of {payload_len} bytes over the \
             {MAX_GHOST_BYTES}-byte cap of this slice"
        )));
    }
    if let Some(size) = ghost.size {
        if size != payload_len {
            return Err(invalid(alloc::format!(
                "ghost file records size {size} but carries {payload_len} \
                 payload bytes; refusing a truncated deleted file"
            )));
        }
    }
    Ok(ghost)
}

/// How one VMA is backed, after cross-checking status against
/// `MAP_*` flags and resolving file ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmaBacking {
    /// `[vdso]`/`[vvar]`/`[vsyscall]`: kernel-provided, executor
    /// maps nothing.
    KernelProvided,
    AnonPrivate,
    /// `MAP_SHARED|MAP_ANONYMOUS`; `shmid` groups VMAs sharing
    /// the same anon-shmem object.
    AnonShared {
        shmid: u64,
    },
    FilePrivate {
        file_id: u32,
    },
    FileShared {
        file_id: u32,
    },
}

/// One VMA in the mapped-file plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedVma {
    pub start: u64,
    pub end: u64,
    pub backing: VmaBacking,
    /// Resolved path for file-backed VMAs.
    pub path: Option<String>,
    /// Byte offset into the file (`pgoff * PAGE_SIZE`); for
    /// anon-shared, the offset into the shared object; 0 for
    /// anon-private/kernel-provided.
    pub file_offset: u64,
    /// Recorded `PROT_*` bits; the executor maps writable
    /// only long enough to populate, then protects to this.
    pub prot: u32,
    /// Recorded `MAP_*` bits from `vma_entry.flags`.
    pub flags: u32,
    /// Recorded reg-file size, when the dumper stored it.
    /// The executor refuses a reopened file whose size
    /// disagrees (replaced/truncated since the dump).
    pub file_size: Option<u64>,
    /// Recorded reg-file mode, when stored; verified the
    /// same way as `file_size`.
    pub file_mode: Option<u32>,
    /// Recorded ELF build-id words; empty when the image
    /// recorded none. Verified by the executor before mapping.
    pub build_id: Vec<u32>,
}

/// VMAs that must share one mapping object: same file id mapped
/// `MAP_SHARED` more than once, or same anon-shmem id. The
/// executor opens/creates the object once for the whole group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedGroup {
    pub backing: VmaBacking,
    pub vma_starts: Vec<u64>,
}

/// The complete mapped-file plan for one task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedFilePlan {
    pub vmas: Vec<MappedVma>,
    pub shared_groups: Vec<SharedGroup>,
}

/// Cross-check `mm` VMAs against the reg-files image and build the
/// mapped-file plan, or refuse naming why not.
///
/// `ghost_file_ids` names reg-file ids whose contents live in a
/// ghost image (deleted-but-open): any VMA backed by one refuses
/// by name in this slice rather than reopening its recorded path.
pub fn plan_mapped_files(
    mm: &MmEntry,
    reg_files: &[RegFileEntry],
    ghost_file_ids: &[u32],
) -> Result<MappedFilePlan> {
    let mut vmas = Vec::with_capacity(mm.vmas.len());
    for vma in &mm.vmas {
        if vma.is_kernel_provided() {
            vmas.push(MappedVma {
                start: vma.start,
                end: vma.end,
                backing: VmaBacking::KernelProvided,
                path: None,
                file_offset: 0,
                prot: vma.prot,
                flags: vma.flags,
                file_size: None,
                file_mode: None,
                build_id: Vec::new(),
            });
            continue;
        }
        let backing_bits = vma.status
            & (vma_status::FILE_PRIVATE
                | vma_status::FILE_SHARED
                | vma_status::ANON_PRIVATE
                | vma_status::ANON_SHARED);
        // Exactly one backing class: zero means the executor does
        // not know what to map, two means a corrupt/hostile image.
        if backing_bits.count_ones() != 1 {
            return Err(invalid(alloc::format!(
                "VMA [{:#x}, {:#x}) has backing status {:#x}, not exactly \
                 one of file-private/file-shared/anon-private/anon-shared",
                vma.start,
                vma.end,
                backing_bits
            )));
        }
        let shared_flag = vma.flags & MAP_SHARED != 0;
        let private_flag = vma.flags & MAP_PRIVATE != 0;
        let expect_shared = backing_bits & (vma_status::FILE_SHARED | vma_status::ANON_SHARED) != 0;
        if expect_shared != shared_flag || expect_shared == private_flag {
            return Err(invalid(alloc::format!(
                "VMA [{:#x}, {:#x}) backing status {:#x} disagrees with \
                 MAP flags {:#x} (shared/private mismatch)",
                vma.start,
                vma.end,
                vma.status,
                vma.flags
            )));
        }
        let is_file = backing_bits & (vma_status::FILE_PRIVATE | vma_status::FILE_SHARED) != 0;
        if !is_file {
            if backing_bits == vma_status::ANON_PRIVATE && vma.shmid != 0 {
                return Err(invalid(alloc::format!(
                    "anon-private VMA [{:#x}, {:#x}) carries shmid {}; \
                     private anon has no shared object",
                    vma.start,
                    vma.end,
                    vma.shmid
                )));
            }
            if backing_bits == vma_status::ANON_SHARED && vma.shmid == 0 {
                return Err(invalid(alloc::format!(
                    "anon-shared VMA [{:#x}, {:#x}) has shmid 0; \
                     shared identity is unresolvable",
                    vma.start,
                    vma.end
                )));
            }
            // Anon-shared `pgoff` is the offset into the
            // shared object: two VMAs of one shmid at
            // different pgoffs must not collapse onto offset
            // 0. Anon-private maps at offset 0 by definition.
            let file_offset = if expect_shared {
                vma.pgoff.checked_mul(PAGE_SIZE).ok_or_else(|| {
                    invalid(alloc::format!(
                        "anon-shared VMA [{:#x}, {:#x}) pgoff {} overflows a byte offset",
                        vma.start,
                        vma.end,
                        vma.pgoff
                    ))
                })?
            } else {
                0
            };
            vmas.push(MappedVma {
                start: vma.start,
                end: vma.end,
                backing: if expect_shared {
                    VmaBacking::AnonShared { shmid: vma.shmid }
                } else {
                    VmaBacking::AnonPrivate
                },
                path: None,
                file_offset,
                prot: vma.prot,
                flags: vma.flags,
                file_size: None,
                file_mode: None,
                build_id: Vec::new(),
            });
            continue;
        }
        // File-backed: shmid is the reg-file id and must resolve.
        let file_id = u32::try_from(vma.shmid).map_err(|_| {
            invalid(alloc::format!(
                "file VMA [{:#x}, {:#x}) shmid {} overflows a reg-file id",
                vma.start,
                vma.end,
                vma.shmid
            ))
        })?;
        if file_id == 0 {
            return Err(invalid(alloc::format!(
                "file VMA [{:#x}, {:#x}) has shmid 0; no file to map",
                vma.start,
                vma.end
            )));
        }
        let reg = reg_files.iter().find(|e| e.id == file_id).ok_or_else(|| {
            invalid(alloc::format!(
                "file VMA [{:#x}, {:#x}) references reg-file id {file_id} \
                 absent from reg-files image",
                vma.start,
                vma.end
            ))
        })?;
        if reg.ext {
            return Err(unsupported(alloc::format!(
                "file VMA [{:#x}, {:#x}) backed by external file {} \
                 (reg-file id {file_id}, ext=true); its state is not \
                 in the image",
                vma.start,
                vma.end,
                reg.name
            )));
        }
        if ghost_file_ids.contains(&file_id) {
            return Err(unsupported(alloc::format!(
                "file VMA [{:#x}, {:#x}) backed by deleted-but-open file {} \
                 (reg-file id {file_id}, ghost image); ghost \
                 materialisation is not in this slice and the recorded \
                 path must not be reopened",
                vma.start,
                vma.end,
                reg.name
            )));
        }
        if !reg.name.starts_with('/') {
            return Err(invalid(alloc::format!(
                "reg-file id {file_id} name {:?} is not an absolute path",
                reg.name
            )));
        }
        let file_offset = vma.pgoff.checked_mul(PAGE_SIZE).ok_or_else(|| {
            invalid(alloc::format!(
                "file VMA [{:#x}, {:#x}) pgoff {} overflows a byte offset",
                vma.start,
                vma.end,
                vma.pgoff
            ))
        })?;
        if let Some(size) = reg.size {
            // The mapping may cover the final partial page past
            // EOF, but may not start at/past the page-rounded EOF:
            // that is a truncated or replaced file, and every
            // access would SIGBUS in the restored task.
            let rounded_eof = size
                .checked_add(PAGE_SIZE - 1)
                .map(|s| s & !(PAGE_SIZE - 1))
                .ok_or_else(|| invalid(String::from("reg-file size overflows")))?;
            // The whole mapping, not just its start: a VMA
            // extending past the page-rounded EOF would SIGBUS
            // on the tail pages in the restored task and means
            // the file was truncated/replaced since the dump.
            let map_end = file_offset
                .checked_add(vma.end - vma.start)
                .ok_or_else(|| invalid(String::from("file VMA length overflows")))?;
            if size == 0 || file_offset >= rounded_eof || map_end > rounded_eof {
                return Err(invalid(alloc::format!(
                    "file VMA [{:#x}, {:#x}) maps {} at offset {file_offset} \
                     but the recorded file size is {size}",
                    vma.start,
                    vma.end,
                    reg.name
                )));
            }
        }
        vmas.push(MappedVma {
            start: vma.start,
            end: vma.end,
            backing: if expect_shared {
                VmaBacking::FileShared { file_id }
            } else {
                VmaBacking::FilePrivate { file_id }
            },
            path: Some(reg.name.clone()),
            file_offset,
            prot: vma.prot,
            flags: vma.flags,
            file_size: reg.size,
            file_mode: reg.mode,
            build_id: reg.build_id.clone(),
        });
    }

    // Group shared VMAs by identity object; a group of one still
    // records that the executor must map it shared, not copy it.
    let mut shared_groups: Vec<SharedGroup> = Vec::new();
    for vma in &vmas {
        if matches!(
            vma.backing,
            VmaBacking::FileShared { .. } | VmaBacking::AnonShared { .. }
        ) {
            match shared_groups.iter_mut().find(|g| g.backing == vma.backing) {
                Some(group) => group.vma_starts.push(vma.start),
                None => shared_groups.push(SharedGroup {
                    backing: vma.backing,
                    vma_starts: alloc::vec![vma.start],
                }),
            }
        }
    }
    Ok(MappedFilePlan {
        vmas,
        shared_groups,
    })
}

/// How one present pagemap run must be populated, by backing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunDispositionKind {
    /// Anon (private or shared): copy pages into the mapping.
    AnonCopy,
    /// File-private: overlay dirty COW pages after mapping;
    /// never write them into the file.
    CowOverlay,
    /// File-shared: write through the shared mapping so the
    /// pages are visible to all mappers and reach writeback;
    /// never private-copy them.
    WriteThroughShared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunDisposition {
    pub run: PageRun,
    pub kind: RunDispositionKind,
}

/// Classify every run of a validated [`PopulationPlan`] against
/// the mapped-file plan. Runs were already checked to lie inside
/// one non-kernel, non-guard VMA by [`crate::pagemap::plan_population`];
/// this re-derives the owner so a mismatched plan pair refuses
/// instead of populating through the wrong backing.
pub fn classify_population_runs(
    plan: &MappedFilePlan,
    population: &PopulationPlan,
) -> Result<Vec<RunDisposition>> {
    // Revalidate the population plan's own invariants so a
    // hand-built plan cannot classify a zero-stride, zero-page,
    // or overlapping run set into dispositions the executor
    // would copy twice (or at the wrong stride).
    if !population.page_size.is_power_of_two() || population.page_size < PAGE_SIZE {
        return Err(invalid(alloc::format!(
            "population plan page size {} is not a base page size",
            population.page_size
        )));
    }
    let mut out = Vec::with_capacity(population.runs.len());
    let mut prev_end = 0u64;
    for run in &population.runs {
        if run.nr_pages == 0 {
            return Err(invalid(alloc::format!(
                "population run at {:#x} covers zero pages",
                run.vaddr
            )));
        }
        if run.vaddr < prev_end {
            return Err(invalid(alloc::format!(
                "population run at {:#x} overlaps or precedes the previous run \
                 ending at {prev_end:#x}",
                run.vaddr
            )));
        }
        let end = run
            .nr_pages
            .checked_mul(population.page_size)
            .and_then(|bytes| run.vaddr.checked_add(bytes))
            .ok_or_else(|| invalid(String::from("population run overflows")))?;
        let owner = plan
            .vmas
            .iter()
            .find(|vma| run.vaddr >= vma.start && end <= vma.end)
            .ok_or_else(|| {
                invalid(alloc::format!(
                    "population run [{:#x}, {end:#x}) lies outside every \
                     VMA in the mapped-file plan",
                    run.vaddr
                ))
            })?;
        prev_end = end;
        let kind = match owner.backing {
            VmaBacking::KernelProvided => {
                return Err(invalid(alloc::format!(
                    "population run [{:#x}, {end:#x}) lies in a \
                     kernel-provided VMA the executor does not map",
                    run.vaddr
                )))
            }
            VmaBacking::AnonPrivate | VmaBacking::AnonShared { .. } => RunDispositionKind::AnonCopy,
            VmaBacking::FilePrivate { .. } => RunDispositionKind::CowOverlay,
            VmaBacking::FileShared { .. } => RunDispositionKind::WriteThroughShared,
        };
        out.push(RunDisposition { run: *run, kind });
    }
    Ok(out)
}
