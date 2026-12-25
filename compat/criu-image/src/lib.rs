//! CRIU image parser — slice 0 of checkpoint/restore translation (#4054).
//!
//! Decision (issue #4054 lean 1/2/3): a CRIU-compatible subset, parsed on
//! the userspace/restorer side, restore-first. This crate parses,
//! classifies, plans, and sequences the single-static-process restore
//! ([`executor`]), executes the mapped-file seams against a real
//! OS binding ([`mapped_exec`]: open/identity-verify/map/populate,
//! ghost materialisation, shared write-through vs file-private COW
//! overlay, unwind), executes the socket seams the same way
//! ([`socket_exec`]: create at the exact fd, v6only, bind,
//! sockname verification, listen, recorded shutdown, unwind),
//! builds the restorer blob's sigreturn frame
//! ([`restorer`]), and resumes the process for real through
//! the production backend ([`production`]: fork a stopped
//! child, drive it step-by-step over a control pipe —
//! stdio, mapped-file phases, sockets, signals — then a
//! restorer blob that sets FS/GS and `rt_sigreturn`s into
//! the checkpointed RIP, kill+reap on any failure). The
//! acceptance fixture is generated in code ([`synthetic`]:
//! a pinned-subset image set for a static process that
//! prints its state digest on resume); a real `criu dump`
//! fixture set is a follow-on validation, not claimed.
//!
//! Format grounding: upstream CRIU `criu/include/magic.h`,
//! `criu/image.c` (`img_check_magic`/`img_write_magic`), and
//! `images/{inventory,pstree,fdinfo,regfile,sk-inet,ext-file,mm,vma,
//! core,core-x86,creds,sa}.proto` and `criu/include/image.h`
//! (checkpoint-restore/criu @ b4ebcc721708, 2026-12-14). Every magic and
//! field number below is transcribed from those files; nothing is guessed.
//!
//! Framing: every image starts with a little-endian `u32` magic (CRIU reads
//! raw native `u32`s; the pinned subset is x86_64-first per lean 8, so
//! little-endian). Since images v1.1 (`img_version == 2`) every image
//! except `inventory.img` is headed by `IMG_COMMON_MAGIC` followed by the
//! per-type magic. Protobuf payloads follow as entries, each preceded by a
//! `u32` entry size not including the size word itself.
//!
//! Pinned subset / refuse policy (lean 1, 5, 9): only `img_version == 2`
//! (v1.1) is accepted. v1 (no common magic) and v1.2 (compressed pages,
//! `img_version == 3`) refuse by name. Unknown magics, unknown protobuf
//! fields in the messages this crate decodes, unknown fd types, and
//! truncated/oversized entries all refuse — an image is untrusted input to
//! a privileged restorer, so every count/offset is bounds-checked and
//! capped. Device/GPU fds, io_uring rings, BPF map fds, and connected TCP
//! sockets refuse with the fd named ([`Refusal`]); no support for them is
//! scoped here (io_uring/BPF are standing skips, Daniel 2026-12-14/16).

#![no_std]

extern crate alloc;

pub mod checkpoint_plan;
pub mod criu_refusals;
pub mod executor;
pub mod mapped_exec;
pub mod mapped_files;
pub mod mm_core;
pub mod pagemap;
pub mod production;
pub mod restore;
pub mod restore_order;
pub mod restore_seams;
pub mod restorer;
pub mod socket_exec;
pub mod sockets;
pub mod synthetic;
pub mod tree_restore;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// `IMG_COMMON_MAGIC` — head magic of every non-inventory image (v1.1+).
pub const IMG_COMMON_MAGIC: u32 = 0x5456_4319;
/// `IMG_SERVICE_MAGIC` — service files (stats etc.), not process images.
pub const IMG_SERVICE_MAGIC: u32 = 0x5510_5940;
/// `CRTOOLS_IMAGES_V1_1` — the only pinned `img_version`.
pub const IMG_VERSION_V1_1: u32 = 2;

/// Caps for untrusted input. Generous vs. any real single tree, small
/// enough that a hostile image cannot force unbounded allocation.
pub const MAX_ENTRY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 1_000_000;
pub const MAX_THREADS_PER_TASK: usize = 65_536;

/// Image kinds in the pinned subset. Magics transcribed from `magic.h`;
/// kinds beyond the ones decoded here are recognised so a later slice (or
/// a refusal) can name them, but their payloads are not decoded yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    Inventory,
    Pstree,
    Core,
    Mm,
    Pagemap,
    Fdinfo,
    Files,
    RegFiles,
    Fs,
    Ids,
    Sigact,
    Pipes,
    PipesData,
    UnixSk,
    InetSk,
    TcpStream,
    Eventfd,
    Eventpoll,
    Signalfd,
    Timerfd,
    Inotify,
    Seccomp,
    Cgroup,
    Rlimit,
    GhostFile,
    ExtFiles,
}

impl ImageKind {
    /// Per-type magic from `magic.h`.
    pub const fn magic(self) -> u32 {
        match self {
            Self::Inventory => 0x5831_3116,
            Self::Pstree => 0x5027_3030,
            Self::Core => 0x5505_3847,
            Self::Mm => 0x5749_2820,
            Self::Pagemap => 0x5608_4025,
            Self::Fdinfo => 0x5621_3732,
            Self::Files => 0x5630_3138,
            Self::RegFiles => 0x5036_3636,
            Self::Fs => 0x5140_3912,
            Self::Ids => 0x5443_2030,
            Self::Sigact => 0x5534_4201,
            Self::Pipes => 0x5651_3555,
            Self::PipesData => 0x5645_3709,
            Self::UnixSk => 0x5437_3943,
            Self::InetSk => 0x5644_3851,
            Self::TcpStream => 0x5146_5506,
            Self::Eventfd => 0x4452_3722,
            Self::Eventpoll => 0x4502_3858,
            Self::Signalfd => 0x5732_3820,
            Self::Timerfd => 0x5049_3712,
            Self::Inotify => 0x4842_4431,
            Self::Seccomp => 0x6441_3049,
            Self::Cgroup => 0x5938_3330,
            Self::Rlimit => 0x5711_3925,
            Self::GhostFile => 0x5258_3605,
            Self::ExtFiles => 0x5925_5641,
        }
    }

    pub fn from_magic(magic: u32) -> Option<Self> {
        const ALL: &[ImageKind] = &[
            ImageKind::Inventory,
            ImageKind::Pstree,
            ImageKind::Core,
            ImageKind::Mm,
            ImageKind::Pagemap,
            ImageKind::Fdinfo,
            ImageKind::Files,
            ImageKind::RegFiles,
            ImageKind::Fs,
            ImageKind::Ids,
            ImageKind::Sigact,
            ImageKind::Pipes,
            ImageKind::PipesData,
            ImageKind::UnixSk,
            ImageKind::InetSk,
            ImageKind::TcpStream,
            ImageKind::Eventfd,
            ImageKind::Eventpoll,
            ImageKind::Signalfd,
            ImageKind::Timerfd,
            ImageKind::Inotify,
            ImageKind::Seccomp,
            ImageKind::Cgroup,
            ImageKind::Rlimit,
            ImageKind::GhostFile,
            ImageKind::ExtFiles,
        ];
        ALL.iter().copied().find(|k| k.magic() == magic)
    }

    /// Canonical file stem, e.g. `pstree` in `pstree.img`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Inventory => "inventory",
            Self::Pstree => "pstree",
            Self::Core => "core",
            Self::Mm => "mm",
            Self::Pagemap => "pagemap",
            Self::Fdinfo => "fdinfo",
            Self::Files => "files",
            Self::RegFiles => "reg-files",
            Self::Fs => "fs",
            Self::Ids => "ids",
            Self::Sigact => "sigact",
            Self::Pipes => "pipes",
            Self::PipesData => "pipes-data",
            Self::UnixSk => "unixsk",
            Self::InetSk => "inetsk",
            Self::TcpStream => "tcp-stream",
            Self::Eventfd => "eventfd",
            Self::Eventpoll => "eventpoll",
            Self::Signalfd => "signalfd",
            Self::Timerfd => "timerfd",
            Self::Inotify => "inotify",
            Self::Seccomp => "seccomp",
            Self::Cgroup => "cgroup",
            Self::Rlimit => "rlimit",
            Self::GhostFile => "ghost-file",
            Self::ExtFiles => "ext-files",
        }
    }
}

/// Why an image (or one fd in it) was refused. Refusals name the thing
/// refused; restore is all-or-nothing, so any refusal aborts the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Fewer bytes than the framing requires.
    Truncated { needed: usize, have: usize },
    /// Head magic is not the common magic (or inventory magic).
    BadHeadMagic { got: u32 },
    /// Per-type magic outside the pinned subset.
    UnknownMagic { got: u32 },
    /// Magic does not match the image the caller asked to parse.
    WrongKind { expected: ImageKind, got: ImageKind },
    /// `img_version` outside the pinned subset (1 = v1, 3 = v1.2
    /// compressed pages; both refuse by name, never best-effort).
    UnsupportedImgVersion { got: u32 },
    /// Inventory declares page compression (`compress != 0`).
    CompressedPages { mode: u32 },
    /// Inventory names dump plugins (e.g. GPU plugins) — plugin state is
    /// not in the subset and must not be silently dropped.
    PluginsPresent { plugins: Vec<String> },
    /// Entry size exceeds the cap or the remaining bytes.
    EntryTooLarge { size: usize },
    /// More entries than the cap.
    TooManyEntries,
    /// Malformed protobuf wire data.
    BadWire { reason: &'static str },
    /// A field number this subset does not know, in a decoded message.
    /// Refuse-unknown (lean 1): a newer CRIU field must not be dropped.
    UnknownField { message: &'static str, field: u32 },
    /// A required proto2 field was absent.
    MissingField { message: &'static str, field: u32 },
    /// Single-entry image carried zero or several entries.
    EntryCount { message: &'static str, got: usize },
    /// `fd_types` value outside `fdinfo.proto`'s enum.
    UnknownFdType { fd: u32, got: u32 },
    /// An fd restore must refuse, with the fd and the reason named:
    /// GPU/device fds, io_uring rings, BPF maps, connected TCP.
    UnsupportedFd { fd: u32, what: String },
    /// A decoded mm/core feature outside the slice-1 subset, named
    /// (seccomp filter, rseq, AIO ring, CET, non-x86_64 march, …).
    UnsupportedImage { what: String },
    /// Semantically invalid mm/core image (overlapping VMAs, RIP/SP
    /// outside any VMA, creds wider than the caller's, XSAVE state
    /// wider than the CPU, …). Named, never approximated.
    InvalidImage { what: String },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, have } => {
                write!(f, "truncated image: need {needed} bytes, have {have}")
            }
            Self::BadHeadMagic { got } => write!(f, "bad head magic {got:#010x}"),
            Self::UnknownMagic { got } => {
                write!(f, "image magic {got:#010x} outside pinned CRIU subset")
            }
            Self::WrongKind { expected, got } => write!(
                f,
                "expected {} image, got {} image",
                expected.name(),
                got.name()
            ),
            Self::UnsupportedImgVersion { got } => write!(
                f,
                "img_version {got} unsupported (pinned subset is v1.1, img_version {IMG_VERSION_V1_1})"
            ),
            Self::CompressedPages { mode } => {
                write!(f, "compressed pages (compress={mode}) unsupported")
            }
            Self::PluginsPresent { plugins } => {
                write!(f, "dump plugins present, unsupported: {}", plugins.join(", "))
            }
            Self::EntryTooLarge { size } => write!(f, "entry of {size} bytes too large"),
            Self::TooManyEntries => write!(f, "more than {MAX_ENTRIES} entries"),
            Self::BadWire { reason } => write!(f, "malformed protobuf: {reason}"),
            Self::UnknownField { message, field } => {
                write!(f, "unknown field {field} in {message} (refuse-unknown)")
            }
            Self::MissingField { message, field } => {
                write!(f, "required field {field} missing in {message}")
            }
            Self::EntryCount { message, got } => {
                write!(f, "{message} must have exactly one entry, got {got}")
            }
            Self::UnknownFdType { fd, got } => {
                write!(f, "fd {fd}: unknown fd_types value {got}")
            }
            Self::UnsupportedFd { fd, what } => {
                write!(f, "fd {fd}: refusing to restore {what}")
            }
            Self::UnsupportedImage { what } => {
                write!(f, "refusing to restore {what}")
            }
            Self::InvalidImage { what } => write!(f, "invalid image: {what}"),
        }
    }
}

pub type Result<T> = core::result::Result<T, Refusal>;

fn read_u32_le(bytes: &[u8], at: usize) -> Result<u32> {
    let end = at.checked_add(4).ok_or(Refusal::Truncated {
        needed: usize::MAX,
        have: bytes.len(),
    })?;
    let word = bytes.get(at..end).ok_or(Refusal::Truncated {
        needed: end,
        have: bytes.len(),
    })?;
    Ok(u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
}

/// A framed image: its kind plus the raw protobuf entry payloads.
/// Extra per-entry payloads (e.g. pipe bytes) are *not* split out here —
/// only kinds without extra payload are decoded by this slice, and the
/// entry splitter refuses trailing bytes it cannot account for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image<'a> {
    pub kind: ImageKind,
    pub entries: Vec<&'a [u8]>,
}

/// Split an image file into kind + entry payloads, validating magics.
/// Inventory has no common-magic head; every other kind must carry it
/// (that is what pinning v1.1 means at the framing layer).
pub fn parse_image(bytes: &[u8]) -> Result<Image<'_>> {
    let head = read_u32_le(bytes, 0)?;
    let (kind, mut at) = if head == ImageKind::Inventory.magic() {
        (ImageKind::Inventory, 4)
    } else if head == IMG_COMMON_MAGIC {
        let magic = read_u32_le(bytes, 4)?;
        let kind = ImageKind::from_magic(magic)
            .filter(|k| *k != ImageKind::Inventory)
            .ok_or(Refusal::UnknownMagic { got: magic })?;
        (kind, 8)
    } else {
        return Err(Refusal::BadHeadMagic { got: head });
    };
    let mut entries = Vec::new();
    while at < bytes.len() {
        if entries.len() >= MAX_ENTRIES {
            return Err(Refusal::TooManyEntries);
        }
        let size = read_u32_le(bytes, at)? as usize;
        at += 4;
        if size > MAX_ENTRY_BYTES {
            return Err(Refusal::EntryTooLarge { size });
        }
        let end = at
            .checked_add(size)
            .ok_or(Refusal::EntryTooLarge { size })?;
        let payload = bytes.get(at..end).ok_or(Refusal::Truncated {
            needed: end,
            have: bytes.len(),
        })?;
        entries.push(payload);
        at = end;
    }
    Ok(Image { kind, entries })
}

pub(crate) fn expect_kind<'a>(bytes: &'a [u8], expected: ImageKind) -> Result<Image<'a>> {
    let image = parse_image(bytes)?;
    if image.kind != expected {
        return Err(Refusal::WrongKind {
            expected,
            got: image.kind,
        });
    }
    Ok(image)
}

/// Minimal protobuf wire reader: varint / 64-bit / length-delimited /
/// 32-bit fields. Groups (wire 3/4) and reserved wire types refuse.
pub(crate) struct Wire<'a> {
    bytes: &'a [u8],
    at: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Value<'a> {
    Varint(u64),
    Fixed64(u64),
    Bytes(&'a [u8]),
    Fixed32(u32),
}

impl<'a> Wire<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    pub(crate) fn varint(&mut self) -> Result<u64> {
        let mut value: u64 = 0;
        for i in 0..10 {
            let byte = *self.bytes.get(self.at).ok_or(Refusal::BadWire {
                reason: "varint runs past end of entry",
            })?;
            self.at += 1;
            if i == 9 && byte > 1 {
                return Err(Refusal::BadWire {
                    reason: "varint overflows u64",
                });
            }
            value |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Refusal::BadWire {
            reason: "varint longer than 10 bytes",
        })
    }

    /// Next `(field_number, value)`, or `None` at a clean entry end.
    pub(crate) fn next(&mut self) -> Result<Option<(u32, Value<'a>)>> {
        if self.at >= self.bytes.len() {
            return Ok(None);
        }
        let tag = self.varint()?;
        let field = u32::try_from(tag >> 3).map_err(|_| Refusal::BadWire {
            reason: "field number overflows u32",
        })?;
        if field == 0 {
            return Err(Refusal::BadWire {
                reason: "field number 0",
            });
        }
        let value = match tag & 7 {
            0 => Value::Varint(self.varint()?),
            1 => {
                let end = self.at.checked_add(8).ok_or(Refusal::BadWire {
                    reason: "fixed64 runs past end of entry",
                })?;
                let word = self.bytes.get(self.at..end).ok_or(Refusal::BadWire {
                    reason: "fixed64 runs past end of entry",
                })?;
                self.at = end;
                Value::Fixed64(u64::from_le_bytes(word.try_into().unwrap()))
            }
            2 => {
                let len = usize::try_from(self.varint()?).map_err(|_| Refusal::BadWire {
                    reason: "length overflows usize",
                })?;
                let end = self.at.checked_add(len).ok_or(Refusal::BadWire {
                    reason: "length-delimited field runs past end of entry",
                })?;
                let payload = self.bytes.get(self.at..end).ok_or(Refusal::BadWire {
                    reason: "length-delimited field runs past end of entry",
                })?;
                self.at = end;
                Value::Bytes(payload)
            }
            5 => {
                let end = self.at.checked_add(4).ok_or(Refusal::BadWire {
                    reason: "fixed32 runs past end of entry",
                })?;
                let word = self.bytes.get(self.at..end).ok_or(Refusal::BadWire {
                    reason: "fixed32 runs past end of entry",
                })?;
                self.at = end;
                Value::Fixed32(u32::from_le_bytes(word.try_into().unwrap()))
            }
            _ => {
                return Err(Refusal::BadWire {
                    reason: "group or reserved wire type",
                })
            }
        };
        Ok(Some((field, value)))
    }
}

pub(crate) fn as_u32(message: &'static str, field: u32, value: Value<'_>) -> Result<u32> {
    match value {
        Value::Varint(v) => u32::try_from(v).map_err(|_| Refusal::BadWire {
            reason: "uint32 field overflows",
        }),
        _ => Err(Refusal::UnknownField { message, field }),
    }
}

pub(crate) fn as_u64(message: &'static str, field: u32, value: Value<'_>) -> Result<u64> {
    match value {
        Value::Varint(v) => Ok(v),
        _ => Err(Refusal::UnknownField { message, field }),
    }
}

pub(crate) fn as_bool(message: &'static str, field: u32, value: Value<'_>) -> Result<bool> {
    Ok(as_u64(message, field, value)? != 0)
}

pub(crate) fn as_str<'a>(message: &'static str, field: u32, value: Value<'a>) -> Result<&'a str> {
    match value {
        Value::Bytes(b) => core::str::from_utf8(b).map_err(|_| Refusal::BadWire {
            reason: "string field is not UTF-8",
        }),
        _ => Err(Refusal::UnknownField { message, field }),
    }
}

/// Decoded `inventory_entry` (fields this slice acts on; known-but-inert
/// fields are validated for wire shape and dropped, unknown fields
/// refuse). Field numbers from `inventory.proto`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inventory {
    pub img_version: u32,
    pub fdinfo_per_id: bool,
    pub ns_per_id: bool,
    /// LSM the dump was taken under (0 none, 1 SELinux, 2 AppArmor).
    /// Carried, not acted on: restore must not end up less confined than
    /// the image says (#4054 security), a later slice's seam.
    pub lsm_type: u32,
    pub dump_uptime: Option<u64>,
    pub tcp_close: bool,
}

pub fn parse_inventory(bytes: &[u8]) -> Result<Inventory> {
    let image = expect_kind(bytes, ImageKind::Inventory)?;
    let [entry] = image.entries.as_slice() else {
        return Err(Refusal::EntryCount {
            message: "inventory_entry",
            got: image.entries.len(),
        });
    };
    let mut wire = Wire::new(entry);
    let mut img_version = None;
    let mut inventory = Inventory {
        img_version: 0,
        fdinfo_per_id: false,
        ns_per_id: false,
        lsm_type: 0,
        dump_uptime: None,
        tcp_close: false,
    };
    while let Some((field, value)) = wire.next()? {
        match field {
            1 => img_version = Some(as_u32("inventory_entry", field, value)?),
            2 => inventory.fdinfo_per_id = as_bool("inventory_entry", field, value)?,
            // 3 root_ids (task_kobj_ids_entry), 5 root_cg_set,
            // 9 pre_dump_mode, 11 network_lock_method, 13 dump_criu_run_id,
            // 14 allow_uprobes, 16 compress_block_size: known, inert here.
            3 | 13 => {
                as_str_or_bytes("inventory_entry", field, value)?;
            }
            4 => inventory.ns_per_id = as_bool("inventory_entry", field, value)?,
            5 | 9 | 11 | 16 => {
                as_u32("inventory_entry", field, value)?;
            }
            6 => inventory.lsm_type = as_u32("inventory_entry", field, value)?,
            8 => inventory.dump_uptime = Some(as_u64("inventory_entry", field, value)?),
            10 => inventory.tcp_close = as_bool("inventory_entry", field, value)?,
            12 => {
                // plugins_entry { repeated string plugins = 12 }
                let Value::Bytes(inner) = value else {
                    return Err(Refusal::UnknownField {
                        message: "inventory_entry",
                        field,
                    });
                };
                let plugins = parse_plugins(inner)?;
                if !plugins.is_empty() {
                    return Err(Refusal::PluginsPresent { plugins });
                }
            }
            14 => {
                as_bool("inventory_entry", field, value)?;
            }
            15 => {
                let mode = as_u32("inventory_entry", field, value)?;
                if mode != 0 {
                    return Err(Refusal::CompressedPages { mode });
                }
            }
            _ => {
                return Err(Refusal::UnknownField {
                    message: "inventory_entry",
                    field,
                })
            }
        }
    }
    inventory.img_version = img_version.ok_or(Refusal::MissingField {
        message: "inventory_entry",
        field: 1,
    })?;
    if inventory.img_version != IMG_VERSION_V1_1 {
        return Err(Refusal::UnsupportedImgVersion {
            got: inventory.img_version,
        });
    }
    Ok(inventory)
}

fn as_str_or_bytes<'a>(message: &'static str, field: u32, value: Value<'a>) -> Result<&'a [u8]> {
    match value {
        Value::Bytes(b) => Ok(b),
        _ => Err(Refusal::UnknownField { message, field }),
    }
}

fn parse_plugins(bytes: &[u8]) -> Result<Vec<String>> {
    let mut wire = Wire::new(bytes);
    let mut plugins = Vec::new();
    while let Some((field, value)) = wire.next()? {
        if field != 12 {
            return Err(Refusal::UnknownField {
                message: "plugins_entry",
                field,
            });
        }
        plugins.push(String::from(as_str("plugins_entry", field, value)?));
    }
    Ok(plugins)
}

/// One `pstree_entry` (`pstree.proto`): pid/ppid/pgid/sid + thread ids.
/// `threads` is proto2 repeated uint32, so both packed and unpacked
/// encodings are accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PstreeEntry {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub threads: Vec<u32>,
}

pub fn parse_pstree(bytes: &[u8]) -> Result<Vec<PstreeEntry>> {
    let image = expect_kind(bytes, ImageKind::Pstree)?;
    let mut out = Vec::with_capacity(image.entries.len());
    for entry in image.entries {
        let mut wire = Wire::new(entry);
        let (mut pid, mut ppid, mut pgid, mut sid) = (None, None, None, None);
        let mut threads = Vec::new();
        while let Some((field, value)) = wire.next()? {
            match field {
                1 => pid = Some(as_u32("pstree_entry", field, value)?),
                2 => ppid = Some(as_u32("pstree_entry", field, value)?),
                3 => pgid = Some(as_u32("pstree_entry", field, value)?),
                4 => sid = Some(as_u32("pstree_entry", field, value)?),
                5 => match value {
                    Value::Varint(v) => {
                        threads.push(u32::try_from(v).map_err(|_| Refusal::BadWire {
                            reason: "thread id overflows u32",
                        })?);
                    }
                    Value::Bytes(packed) => {
                        let mut inner = Wire::new(packed);
                        while inner.at < packed.len() {
                            let v = inner.varint()?;
                            threads.push(u32::try_from(v).map_err(|_| Refusal::BadWire {
                                reason: "thread id overflows u32",
                            })?);
                        }
                    }
                    _ => {
                        return Err(Refusal::UnknownField {
                            message: "pstree_entry",
                            field,
                        })
                    }
                },
                _ => {
                    return Err(Refusal::UnknownField {
                        message: "pstree_entry",
                        field,
                    })
                }
            }
            if threads.len() > MAX_THREADS_PER_TASK {
                return Err(Refusal::TooManyEntries);
            }
        }
        let required = |v: Option<u32>, field: u32| {
            v.ok_or(Refusal::MissingField {
                message: "pstree_entry",
                field,
            })
        };
        out.push(PstreeEntry {
            pid: required(pid, 1)?,
            ppid: required(ppid, 2)?,
            pgid: required(pgid, 3)?,
            sid: required(sid, 4)?,
            threads,
        });
    }
    Ok(out)
}

/// `fd_types` from `fdinfo.proto`. Note what is absent: there is no
/// io_uring or GPU/device type — CRIU cannot represent those fds, so on
/// Linux they surface as `EXT` (external/plugin) or fail the dump. Either
/// way restore refuses them by name; see [`classify_fd`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdType {
    Und,
    Reg,
    Pipe,
    Fifo,
    InetSk,
    UnixSk,
    Eventfd,
    Eventpoll,
    Inotify,
    Signalfd,
    PacketSk,
    Tty,
    Fanotify,
    NetlinkSk,
    Ns,
    Tun,
    Ext,
    Timerfd,
    Memfd,
    BpfMap,
    Pidfd,
}

impl FdType {
    pub fn from_raw(fd: u32, raw: u32) -> Result<Self> {
        Ok(match raw {
            0 => Self::Und,
            1 => Self::Reg,
            2 => Self::Pipe,
            3 => Self::Fifo,
            4 => Self::InetSk,
            5 => Self::UnixSk,
            6 => Self::Eventfd,
            7 => Self::Eventpoll,
            8 => Self::Inotify,
            9 => Self::Signalfd,
            10 => Self::PacketSk,
            11 => Self::Tty,
            12 => Self::Fanotify,
            13 => Self::NetlinkSk,
            14 => Self::Ns,
            15 => Self::Tun,
            16 => Self::Ext,
            17 => Self::Timerfd,
            18 => Self::Memfd,
            19 => Self::BpfMap,
            20 => Self::Pidfd,
            got => return Err(Refusal::UnknownFdType { fd, got }),
        })
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Und => "UND",
            Self::Reg => "REG",
            Self::Pipe => "PIPE",
            Self::Fifo => "FIFO",
            Self::InetSk => "INETSK",
            Self::UnixSk => "UNIXSK",
            Self::Eventfd => "EVENTFD",
            Self::Eventpoll => "EVENTPOLL",
            Self::Inotify => "INOTIFY",
            Self::Signalfd => "SIGNALFD",
            Self::PacketSk => "PACKETSK",
            Self::Tty => "TTY",
            Self::Fanotify => "FANOTIFY",
            Self::NetlinkSk => "NETLINKSK",
            Self::Ns => "NS",
            Self::Tun => "TUNF",
            Self::Ext => "EXT",
            Self::Timerfd => "TIMERFD",
            Self::Memfd => "MEMFD",
            Self::BpfMap => "BPFMAP",
            Self::Pidfd => "PIDFD",
        }
    }
}

/// One `fdinfo_entry` (`fdinfo.proto`): which open-file description
/// (`id`) sits at which fd number, of what type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdinfoEntry {
    pub id: u32,
    pub flags: u32,
    pub fd_type: FdType,
    pub fd: u32,
}

pub fn parse_fdinfo(bytes: &[u8]) -> Result<Vec<FdinfoEntry>> {
    let image = expect_kind(bytes, ImageKind::Fdinfo)?;
    let mut out = Vec::with_capacity(image.entries.len());
    for entry in image.entries {
        let mut wire = Wire::new(entry);
        let (mut id, mut flags, mut raw_type, mut fd) = (None, None, None, None);
        while let Some((field, value)) = wire.next()? {
            match field {
                1 => id = Some(as_u32("fdinfo_entry", field, value)?),
                2 => flags = Some(as_u32("fdinfo_entry", field, value)?),
                3 => raw_type = Some(as_u32("fdinfo_entry", field, value)?),
                4 => fd = Some(as_u32("fdinfo_entry", field, value)?),
                // 5 xattr_security_selinux: a per-fd LSM label.
                // Restoring the fd without it leaves it less
                // confined than the image says (same rule as
                // inventory lsm_type), and no label-restore seam
                // exists, so a non-empty label refuses by name
                // instead of being dropped as inert.
                5 => {
                    let label = as_str("fdinfo_entry", field, value)?;
                    if !label.is_empty() {
                        return Err(Refusal::UnsupportedImage {
                            what: alloc::format!(
                                "fdinfo SELinux label {label:?}; no label-restore seam, \
                                 refusing rather than restoring less confined"
                            ),
                        });
                    }
                }
                _ => {
                    return Err(Refusal::UnknownField {
                        message: "fdinfo_entry",
                        field,
                    })
                }
            }
        }
        let required = |v: Option<u32>, field: u32| {
            v.ok_or(Refusal::MissingField {
                message: "fdinfo_entry",
                field,
            })
        };
        let fd = required(fd, 4)?;
        out.push(FdinfoEntry {
            id: required(id, 1)?,
            flags: required(flags, 2)?,
            fd_type: FdType::from_raw(fd, required(raw_type, 3)?)?,
            fd,
        });
    }
    Ok(out)
}

/// The subset of `inet_sk_entry` (`sk-inet.proto`) the refusal policy
/// needs: protocol + socket state. `state` is the Linux TCP state
/// (`TCP_ESTABLISHED = 1`, `TCP_LISTEN = 10`, as in NARF's net stack).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InetSkHead {
    pub id: u32,
    pub family: u32,
    pub sock_type: u32,
    pub proto: u32,
    pub state: u32,
    pub src_port: u32,
    pub dst_port: u32,
}

/// `IPPROTO_TCP` (Linux; `userspace/src/socket.rs`).
pub const IPPROTO_TCP: u32 = 6;
/// Linux `TCP_ESTABLISHED`.
pub const TCP_ESTABLISHED: u32 = 1;
/// Linux `TCP_LISTEN`.
pub const TCP_LISTEN: u32 = 10;
/// Linux `TCP_CLOSE` (unconnected).
pub const TCP_CLOSE: u32 = 7;

/// Decode the head fields of one `inet_sk_entry` payload. Remaining known
/// fields are wire-validated and dropped; unknown fields refuse.
pub fn parse_inet_sk_head(entry: &[u8]) -> Result<InetSkHead> {
    let mut wire = Wire::new(entry);
    let mut head = InetSkHead {
        id: 0,
        family: 0,
        sock_type: 0,
        proto: 0,
        state: 0,
        src_port: 0,
        dst_port: 0,
    };
    let (mut seen_id, mut seen_state) = (false, false);
    while let Some((field, value)) = wire.next()? {
        match field {
            1 => {
                head.id = as_u32("inet_sk_entry", field, value)?;
                seen_id = true;
            }
            3 => head.family = as_u32("inet_sk_entry", field, value)?,
            4 => head.sock_type = as_u32("inet_sk_entry", field, value)?,
            5 => head.proto = as_u32("inet_sk_entry", field, value)?,
            6 => {
                head.state = as_u32("inet_sk_entry", field, value)?;
                seen_state = true;
            }
            7 => head.src_port = as_u32("inet_sk_entry", field, value)?,
            8 => head.dst_port = as_u32("inet_sk_entry", field, value)?,
            // Known fields (ino, flags, backlog, addrs, fown, opts,
            // v6only, ip_opts, ifname, ns_id, shutdown, tcp_opts, uid):
            // wire shape is already validated by Wire::next.
            2 | 9..=21 => {}
            _ => {
                return Err(Refusal::UnknownField {
                    message: "inet_sk_entry",
                    field,
                })
            }
        }
    }
    if !seen_id {
        return Err(Refusal::MissingField {
            message: "inet_sk_entry",
            field: 1,
        });
    }
    if !seen_state {
        return Err(Refusal::MissingField {
            message: "inet_sk_entry",
            field: 6,
        });
    }
    Ok(head)
}

/// Restore disposition for one fd, decided before any tree is built
/// (all-or-nothing: a refusal anywhere aborts restore).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FdDisposition {
    /// A later slice knows how to recreate this fd type.
    Restorable,
    /// Refuse, naming the fd and what it is.
    Refuse(Refusal),
}

/// Classify one fd for restore.
///
/// - `EXT`: external/plugin fd — this is where GPU/device fds
///   (`/dev/dri/*`, vfio, RDMA) and io_uring rings land, since CRIU has
///   no type for them. `ext_name` is the descriptor the restorer resolved
///   for the fd (e.g. `"io_uring ring"`, `"/dev/dri/card0"`); it is
///   carried into the refusal so the fd is refused *by name*. io_uring
///   support is not scoped (standing skip).
/// - `BPFMAP`: BPF is a standing skip; refuse by name.
/// - `INETSK` connected TCP (`proto == IPPROTO_TCP` and state neither
///   LISTEN nor CLOSE with no peer): refuse until a TCP-repair seam
///   exists (lean 5). Listening TCP and UDP are restorable in the
///   socket slice ([`crate::sockets`]). An INETSK fd with no resolved
///   inet head refuses: it cannot be identified, let alone recreated.
/// - `UND`: undefined type in a real image is corrupt; refuse.
pub fn classify_fd(
    entry: &FdinfoEntry,
    inet: Option<&InetSkHead>,
    ext_name: Option<&str>,
) -> FdDisposition {
    let refuse =
        |what: String| FdDisposition::Refuse(Refusal::UnsupportedFd { fd: entry.fd, what });
    match entry.fd_type {
        FdType::Ext => refuse(match ext_name {
            Some(name) => alloc::format!("external/device fd ({name})"),
            None => String::from(
                "external/device fd (EXT; GPU/io_uring/device state is not in the image)",
            ),
        }),
        FdType::BpfMap => refuse(String::from("BPF map fd (BPFMAP)")),
        FdType::Und => refuse(String::from("fd with undefined type (UND)")),
        // No resolved inet head: the socket cannot be identified,
        // let alone recreated — refuse, never approximate (#4262).
        FdType::InetSk => match inet {
            None => refuse(String::from(
                "inet socket with no inet_sk_entry in the image set",
            )),
            // Connected TCP refuse-by-name v1 stands: any state
            // other than LISTEN, or CLOSE with no peer, is a live
            // connection whatever the recorded ports claim.
            Some(head)
                if head.proto == IPPROTO_TCP
                    && head.state != TCP_LISTEN
                    && !(head.state == TCP_CLOSE && head.dst_port == 0) =>
            {
                refuse(alloc::format!(
                    "connected TCP socket (state {}, {} -> {}); no TCP-repair seam yet",
                    head.state,
                    head.src_port,
                    head.dst_port
                ))
            }
            Some(_) => FdDisposition::Restorable,
        },
        _ => FdDisposition::Restorable,
    }
}

/// Classify a whole fd table; returns the first refusal, if any.
pub fn classify_fd_table(
    fdinfo: &[FdinfoEntry],
    inet_by_id: &dyn Fn(u32) -> Option<InetSkHead>,
    ext_name_by_id: &dyn Fn(u32) -> Option<String>,
) -> Result<()> {
    for entry in fdinfo {
        let inet = inet_by_id(entry.id);
        let ext_name = ext_name_by_id(entry.id);
        if let FdDisposition::Refuse(refusal) =
            classify_fd(entry, inet.as_ref(), ext_name.as_deref())
        {
            return Err(refusal);
        }
    }
    Ok(())
}
