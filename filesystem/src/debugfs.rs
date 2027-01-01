// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Minimal debugfs — runtime kernel-debug knobs under `/sys/kernel/debug`.
//!
//! Linux exposes scheduler tunables at `/sys/kernel/debug/sched/` (`features`,
//! `latency_ns`, …). NARF mirrors that layout with a small synthetic tree
//! driven by a KNOB TABLE rather than hardcoded files, so the surface is
//! registration-shaped: today the core executor contributes the entries below;
//! a future seam can let the *active* pluggable `Scheduler` / `StealStrategy`
//! contribute its own knobs (appearing/disappearing on `install_*`).
//!
//! `sched/` entries:
//! - `wake_next` (rw) — a CORE executor feature flag (à la Linux
//!   `SCHED_FEAT(NEXT_BUDDY)`): whether a just-woken task is dispatched ahead
//!   of the tasks already queued in front of it (its home CPU's "next buddy").
//!   Off by default (favors latency over strict-FIFO fairness).
//! - `wake_preempt` (rw) — a CORE executor feature flag (à la Linux
//!   `wakeup_preempt`/`resched_curr`): whether a wake asks the running task to
//!   cede at its next syscall exit so the wakee runs promptly instead of after a
//!   fair quantum. On by default (Linux parity: `SCHED_FEAT(WAKEUP_PREEMPTION,
//!   true)` at torvalds/linux v7.4-rc5). Collapses producer/consumer handoff
//!   latency (stress-ng `--futex`) at some cost to batching.
//! - `policy` (rw) — the installed [`Scheduler`] name, bracketed first among
//!   the five built-ins, Linux block-scheduler style
//!   (`[class] eevdf boost fifo priority`), so the file is both the value and
//!   the option list. Writing one of the five names installs that built-in
//!   (`scheduling-policies.md` §6; Linux `sched_features` likewise takes a
//!   name and rejects unknown ones); anything else is `EINVAL`.
//! - `quantum_unit` (rw) — the active scheduling unit, same bracketed
//!   treatment (`[nanos] cycles instructions`). Writing a unit
//!   overrides it live, validated as at policy install (hardware that
//!   cannot honour it is `EINVAL`, no silent downgrade); the next
//!   policy install re-resolves it from the policy's declaration.
//! - `steal_strategy` (rw) — the installed `StealStrategy` name, same
//!   bracketed treatment (`[numa-aware] llc-aware pick2 random`).
//!   Writing one of the four names installs that built-in live;
//!   anything else is `EINVAL`.
//! - `classes` (rw) — the `SchedClass` set in rank order with the
//!   default class for new kernel tasks bracketed
//!   (`deadline realtime interactive [default] batch idle`), under a policy that
//!   dispatches classes (class, eevdf and boost). Under a policy that
//!   dispatches no `SchedClass` (fifo/priority/external) it reads
//!   `(none)` and writes are `EINVAL` with no state change — the read
//!   and the write must agree about whether the knob is live. Writing a
//!   class name sets the default an unspecified kernel spawn gets
//!   (user tasks keep their Linux policy class); `realtime` is
//!   `EINVAL` — realtime is admission-only, as in Linux, never a
//!   default. The bracket is the default class, NOT the highest rank.
//!   Kept separate from `policy` so the policy name and the class set
//!   are never conflated in one read.
//! - `features`, `base_slice_ns`, `tunable_scaling`, `migration_cost_ns`,
//!   `nr_migrate` (rw) — the Linux knobs NARF honours (`sched_linux`).
//! - `llc_size_bias_pct` (rw) — how much the size of a last-level cache counts
//!   when a new thread is placed on a machine whose caches differ in size
//!   (`narf_scheduler::tunables`): 0, off, to 100, else `EINVAL`. NARF's own.
//! - `boost/` — a directory with the values of the boost policy that can be
//!   tuned (`sched_boost`).
//! - `llc_balancing/` — Linux's directory for cache-aware scheduling
//!   (`sched_llc`).
//! - `fair_server/` — the runtime and the period of each CPU's deadline server
//!   (`sched_server`).
//!
//! Drivers build their directories and files with the entry tree
//! ([`DebugDir`], [`DebugFile`]: Linux `debugfs_create_dir` /
//! `debugfs_create_file` with a `single_open` show, `debugfs_create_symlink`,
//! `debugfs_remove_recursive`), or place a hand-written `DirOps` at the root
//! with [`register_dir`] (Linux `debugfs_create_dir(name, NULL)`). Entries
//! take inode numbers from [`alloc_ino`] and the superblock identity of
//! [`attrs`], as Linux's `debugfs_get_inode` numbers every entry from
//! `get_next_ino()` on the one superblock.

use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat};
use alloc::boxed::Box;
use alloc::string::String;
use narf_lib::tcb_arena::TcbArc;

mod blk_mq;
mod sched_boost;
mod sched_linux;
mod sched_llc;
mod sched_server;
mod tree;
pub use sched_linux::sched_base_slice_ns;
pub use tree::{
    copy_at, CaptureFn, DebugDir, DebugFile, ReadAtFn, ShowAsyncFn, ShowFn, StoreFn, WriteAtFn,
};

/// A `sched/` knob's write handler: takes the written bytes and reports
/// its own errors (`policy` rejects an unknown name with `EINVAL`).
type SchedKnobWrite = fn(&[u8]) -> Result<(), FsError>;

/// One observable/tunable exposed under `sched/`. `read` renders the current
/// value (freshly, from live kernel state); `write` is `None` for read-only
/// knobs (the file is then mode 0444 and writes fail EPERM). A writable
/// knob's `write` reports its own errors (unknown names/values are
/// `EINVAL`, never a lenient no-op).
#[derive(Debug)]
struct SchedKnob {
    name: &'static str,
    read: fn() -> String,
    write: Option<SchedKnobWrite>,
}

/// Render a choice reflector, Linux block-scheduler style: the current
/// value bracketed first, then the remaining options of the fixed set, one
/// line — e.g. `[class] eevdf boost fifo priority`. A current value outside the
/// known set (e.g. `(none)` before any policy is installed) is still
/// bracketed first, so the bracketed token is always the live value.
fn bracketed(current: &str, options: &[&str]) -> String {
    let mut s = String::from("[");
    s.push_str(current);
    s.push(']');
    for opt in options {
        if *opt != current {
            s.push(' ');
            s.push_str(opt);
        }
    }
    s.push('\n');
    s
}

/// A boolean knob write, Linux `debugfs_create_bool` shape
/// (`kstrtobool`): `1/y/Y/t/T` on, `0/n/N/f/F` off, anything else
/// `EINVAL` and no state change — never a lenient no-op that reports
/// success for a value it ignored.
fn bool_knob_write(buf: &[u8], enable: fn(), disable: fn()) -> Result<(), FsError> {
    match buf.iter().find(|b| !b.is_ascii_whitespace()) {
        Some(b'1' | b'y' | b'Y' | b't' | b'T') => enable(),
        Some(b'0' | b'n' | b'N' | b'f' | b'F') => disable(),
        _ => return Err(FsError::InvalidData),
    }
    Ok(())
}

/// Trim ASCII whitespace both ends (the choice-knob write shape).
fn trim_ascii(mut text: &[u8]) -> &[u8] {
    while text.first().is_some_and(|b| b.is_ascii_whitespace()) {
        text = &text[1..];
    }
    while text.last().is_some_and(|b| b.is_ascii_whitespace()) {
        text = &text[..text.len() - 1];
    }
    text
}

/// The core executor's `sched/` knob table. Read-only reflectors surface the
/// active pluggable policy; `wake_next` / `wake_preempt` are core
/// feature flags.
static SCHED_KNOBS: &[SchedKnob] = &[
    SchedKnob {
        name: "wake_next",
        read: || {
            if narf_scheduler::wake_next_enabled() {
                String::from("1\n")
            } else {
                String::from("0\n")
            }
        },
        write: Some(|buf| {
            bool_knob_write(
                buf,
                narf_scheduler::enable_wake_next,
                narf_scheduler::disable_wake_next,
            )
        }),
    },
    SchedKnob {
        name: "wake_preempt",
        read: || {
            if narf_scheduler::wake_preempt_enabled() {
                String::from("1\n")
            } else {
                String::from("0\n")
            }
        },
        write: Some(|buf| {
            bool_knob_write(
                buf,
                narf_scheduler::enable_wake_preempt,
                narf_scheduler::disable_wake_preempt,
            )
        }),
    },
    SchedKnob {
        name: "policy",
        read: || {
            let name = narf_scheduler::current_scheduler_name().unwrap_or("(none)");
            bracketed(name, &["eevdf", "boost", "class", "fifo", "priority"])
        },
        // Linux `sched_feat_write` (`kernel/sched/debug.c`): the whole
        // stripped input must name one known feature; unknown names fail.
        // Same here: the trimmed input must be exactly one of the five
        // built-in names the read path reports — no lenient no-op.
        write: Some(|buf| {
            let mut text = buf;
            while text.first().is_some_and(|b| b.is_ascii_whitespace()) {
                text = &text[1..];
            }
            while text.last().is_some_and(|b| b.is_ascii_whitespace()) {
                text = &text[..text.len() - 1];
            }
            let name = match text {
                b"eevdf" => "eevdf",
                b"boost" => "boost",
                b"class" => "class",
                b"fifo" => "fifo",
                b"priority" => "priority",
                _ => return Err(FsError::InvalidData),
            };
            narf_scheduler::install_builtin_policy(name).map_err(|err| match err {
                // A lost install race: the write did not take effect; retry.
                narf_scheduler::SchedulerError::Superseded => FsError::Busy,
                // Unknown names and the (unreachable for the Nanos
                // built-ins) mode errors are EINVAL.
                _ => FsError::InvalidData,
            })
        }),
    },
    SchedKnob {
        name: "quantum_unit",
        read: || {
            // The unit the installed policy schedules the slice in (Linux is
            // always ns; NARF makes it first-class). See `QuantumUnit`.
            let unit = match narf_scheduler::current_scheduler_quantum_unit() {
                narf_scheduler::QuantumUnit::Nanos => "nanos",
                narf_scheduler::QuantumUnit::Cycles => "cycles",
                narf_scheduler::QuantumUnit::Instructions => "instructions",
            };
            bracketed(unit, &["nanos", "cycles", "instructions"])
        },
        write: Some(|buf| {
            let unit = match trim_ascii(buf) {
                b"nanos" => narf_scheduler::QuantumUnit::Nanos,
                b"cycles" => narf_scheduler::QuantumUnit::Cycles,
                b"instructions" => narf_scheduler::QuantumUnit::Instructions,
                _ => return Err(FsError::InvalidData),
            };
            // Validated as at install: hardware that cannot honour
            // the unit refuses the write, never a silent downgrade.
            narf_scheduler::set_quantum_unit(unit).map_err(|_| FsError::InvalidData)
        }),
    },
    SchedKnob {
        name: "steal_strategy",
        read: || {
            let name = narf_scheduler::current_steal_strategy_name().unwrap_or("(none)");
            bracketed(name, &["numa-aware", "llc-aware", "pick2", "random"])
        },
        // Same contract as `policy`: the trimmed input must name one
        // built-in exactly; the swap is live on the next steal
        // snapshot on every CPU.
        write: Some(|buf| {
            let mut text = buf;
            while text.first().is_some_and(|b| b.is_ascii_whitespace()) {
                text = &text[1..];
            }
            while text.last().is_some_and(|b| b.is_ascii_whitespace()) {
                text = &text[..text.len() - 1];
            }
            let name = match text {
                b"numa-aware" => "numa-aware",
                b"llc-aware" => "llc-aware",
                b"pick2" => "pick2",
                b"random" => "random",
                _ => return Err(FsError::InvalidData),
            };
            narf_scheduler::install_builtin_steal_strategy(name).map_err(|_| FsError::InvalidData)
        }),
    },
    SchedKnob {
        name: "classes",
        read: || {
            // The classes the installed policy dispatches, highest rank
            // first, with the class new kernel tasks get bracketed.
            // Class and EEVDF both dispatch `SchedClass` (EEVDF orders
            // by class before virtual deadline); any other policy reads
            // `(none)`. The bracket must NOT mark the highest rank:
            // `[realtime] ...` read as "tasks are realtime by default",
            // when new tasks are `Default` and realtime requires
            // explicit admission.
            if narf_scheduler::current_scheduler_dispatches_classes() {
                let mut s = String::new();
                for class in [
                    narf_scheduler::SchedClass::Deadline,
                    narf_scheduler::SchedClass::Realtime,
                    narf_scheduler::SchedClass::Interactive,
                    narf_scheduler::SchedClass::Default,
                    narf_scheduler::SchedClass::Batch,
                    narf_scheduler::SchedClass::Idle,
                ] {
                    if !s.is_empty() {
                        s.push(' ');
                    }
                    if class == narf_scheduler::tunables::default_class() {
                        s.push('[');
                        s.push_str(class.as_str());
                        s.push(']');
                    } else {
                        s.push_str(class.as_str());
                    }
                }
                s.push('\n');
                s
            } else {
                String::from("(none)\n")
            }
        },
        write: Some(|buf| {
            // Refuse where the read is `(none)`: a write that silently
            // reclassed new spawns under a policy reporting no classes
            // was the incoherence this knob must not have.
            if !narf_scheduler::current_scheduler_dispatches_classes() {
                return Err(FsError::InvalidData);
            }
            let class = match trim_ascii(buf) {
                b"interactive" => narf_scheduler::SchedClass::Interactive,
                b"default" => narf_scheduler::SchedClass::Default,
                b"batch" => narf_scheduler::SchedClass::Batch,
                b"idle" => narf_scheduler::SchedClass::Idle,
                // `realtime`/`deadline` included: admission-only, never a default.
                _ => return Err(FsError::InvalidData),
            };
            if narf_scheduler::tunables::set_default_class(class) {
                Ok(())
            } else {
                Err(FsError::InvalidData)
            }
        }),
    },
    SchedKnob {
        name: "features",
        read: sched_linux::features_read,
        write: Some(sched_linux::features_write),
    },
    SchedKnob {
        name: "base_slice_ns",
        read: sched_linux::base_slice_read,
        write: Some(sched_linux::base_slice_write),
    },
    SchedKnob {
        name: "tunable_scaling",
        read: sched_linux::tunable_scaling_read,
        write: Some(sched_linux::tunable_scaling_write),
    },
    SchedKnob {
        name: "migration_cost_ns",
        read: sched_linux::migration_cost_read,
        write: Some(sched_linux::migration_cost_write),
    },
    SchedKnob {
        name: "nr_migrate",
        read: sched_linux::nr_migrate_read,
        write: Some(sched_linux::nr_migrate_write),
    },
    // Not in Linux, which takes last-level caches of any size as equal.
    SchedKnob {
        name: "llc_size_bias_pct",
        read: || alloc::format!("{}\n", narf_scheduler::tunables::llc_size_bias_pct()),
        write: Some(|buf| {
            let pct = sched_linux::attr_write(buf)?;
            let set = u32::try_from(pct).is_ok_and(narf_scheduler::tunables::set_llc_size_bias_pct);
            set.then_some(()).ok_or(FsError::InvalidData)
        }),
    },
];

/// `wakeup_sources_init` (`drivers/base/power/wakeup.c`):
/// `/sys/kernel/debug/wakeup_sources` (0444) over `narf_bus::wakeup`.
fn create_wakeup_sources() {
    DebugDir::root().ensure_file("wakeup_sources", || {
        DebugFile::show(0o444, |out| {
            out.push_str(&narf_bus::wakeup::wakeup_sources_stats_text());
            Ok(())
        })
    });
}

pub(crate) fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Fs, "debugfs-wakeup-sources", || {
        create_wakeup_sources();
        InitResult::Ok
    });
    narf_init::register(Stage::Fs, "debugfs-blk-mq", || {
        blk_mq::init();
        InitResult::Ok
    });
}

/// The debugfs instance mounted at `/sys/kernel/debug` (`mount -t debugfs`).
#[derive(Debug, Default)]
pub struct DebugFs;

impl DebugFs {
    /// Construct a fresh debugfs. The tree is stateless (every knob reads/writes
    /// live kernel state), so instances are interchangeable.
    pub fn new() -> Self {
        DebugFs
    }
}

impl crate::FsInstance for DebugFs {
    fn root(&self) -> TcbArc<dyn DirOps> {
        TcbArc::new(DebugRoot)
    }
    fn name(&self) -> &str {
        "debugfs"
    }
    fn inode_identity(&self) -> usize {
        crate::shared_inodes::DEBUGFS
    }
}

// Inode identity. Linux debugfs is one superblock (`get_tree_single`) whose
// root is `simple_fill_super`'s inode 1 (fs/libfs.c) and whose entries take
// `get_next_ino()` numbers when created (`debugfs_get_inode`,
// fs/debugfs/inode.c). NARF's tree is fixed, so the numbers are assigned by
// position in creation order: root 1, `sched/` 2, knob `i` 3 + i, and
// `sched/boost/`, `sched/fair_server/` and `sched/llc_balancing/` and their files
// from the `INO` of `sched_boost`, `sched_server` and `sched_llc`.
const DEBUGFS_ROOT_INO: u64 = 1;
const DEBUGFS_SCHED_INO: u64 = 2;
static DEBUGFS_DEV: crate::inode_id::LazyAnonDev = crate::inode_id::LazyAnonDev::new();

fn debugfs_attrs() -> crate::InodeAttrs {
    crate::InodeAttrs {
        dev: DEBUGFS_DEV.get(),
        ..Default::default()
    }
}

/// The superblock identity every debugfs inode carries, for a registered
/// directory's entries.
pub fn attrs() -> crate::InodeAttrs {
    debugfs_attrs()
}

/// The first inode number [`alloc_ino`] hands out: past the fixed tree.
const DYNAMIC_INO_BASE: u64 = 1 << 20;
static NEXT_INO: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(DYNAMIC_INO_BASE);

/// `get_next_ino()` for an entry of a registered directory: unique on this
/// superblock, never one of the fixed tree's numbers.
pub fn alloc_ino() -> u64 {
    alloc_ino_range(1)
}

/// `count` consecutive [`alloc_ino`] numbers, for a directory whose
/// entries are made on lookup and need stable numbers; the first.
pub fn alloc_ino_range(count: u64) -> u64 {
    NEXT_INO.fetch_add(count.max(1), core::sync::atomic::Ordering::Relaxed)
}

/// `debugfs_create_dir(name, NULL)` for a hand-written directory: `dir`
/// appears as `/sys/kernel/debug/<name>` in every debugfs mount. A name
/// already present (or `sched` or `tracing`) is `AlreadyExists`.
pub fn register_dir(name: &'static str, dir: TcbArc<dyn DirOps>) -> Result<(), FsError> {
    narf_memory::debug_assert_shared(&*dir);
    DebugDir::root().mount(name, dir)
}

/// `debugfs_remove` of a top-level entry; nothing if it is absent.
pub fn unregister_dir(name: &str) {
    DebugDir::root().remove(name)
}

/// The directory that shows [`crate::tracefs`].
const TRACING: &str = "tracing";

/// `/sys/kernel/debug` — `sched/`, `tracing/`, then the entry tree's root
/// entries.
#[derive(Debug)]
struct DebugRoot;

impl DebugRoot {
    fn tree() -> tree::TreeDir {
        tree::TreeDir(tree::root_node())
    }
}

impl DirOps for DebugRoot {
    fn ino(&self) -> u64 {
        DEBUGFS_ROOT_INO
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        debugfs_attrs()
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        if name == "sched" || name == TRACING {
            return None;
        }
        Self::tree().lookup(name)
    }
    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        if name == "sched" {
            return Some(TcbArc::new(SchedDir) as TcbArc<dyn DirOps>);
        }
        // trace_automount: tracefs, where it was before it had its own place.
        if name == TRACING {
            return Some(crate::tracefs::root());
        }
        Self::tree().lookup_dir(name)
    }
    fn entry_ino(&self, name: &str) -> Option<u64> {
        if name == "sched" {
            return Some(DEBUGFS_SCHED_INO);
        }
        if name == TRACING {
            return Some(crate::tracefs::root().ino());
        }
        Self::tree().entry_ino(name)
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        let mut entries = alloc::vec::Vec::from(["sched", TRACING].map(|name| DirEntry {
            name: name.into(),
            file_type: FileType::Dir,
        }));
        entries.extend(
            Self::tree()
                .list()
                .into_iter()
                .map(|(name, file_type)| DirEntry {
                    name: name.into(),
                    file_type,
                }),
        );
        Box::new(entries.into_iter())
    }
}

/// `/sys/kernel/debug/sched` — enumerates [`SCHED_KNOBS`], then `boost/`,
/// `fair_server/` and `llc_balancing/`.
#[derive(Debug)]
struct SchedDir;

impl DirOps for SchedDir {
    fn ino(&self) -> u64 {
        DEBUGFS_SCHED_INO
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        debugfs_attrs()
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        SCHED_KNOBS
            .iter()
            .find(|k| k.name == name)
            .map(|k| TcbArc::new(KnobFile { knob: k }) as TcbArc<dyn FileOps>)
    }
    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        match name {
            "boost" => Some(TcbArc::new(sched_boost::BoostDir)),
            "fair_server" => Some(TcbArc::new(sched_server::ServerDir)),
            sched_llc::NAME => Some(TcbArc::new(sched_llc::LlcDir)),
            _ => None,
        }
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        let knobs = SCHED_KNOBS.iter().map(|k| DirEntry {
            name: k.name.into(),
            file_type: FileType::File,
        });
        let dirs = ["boost", "fair_server", sched_llc::NAME];
        let dirs = dirs.into_iter().map(|name| DirEntry {
            name: name.into(),
            file_type: FileType::Dir,
        });
        Box::new(knobs.chain(dirs))
    }
}

/// A file backed by one [`SchedKnob`]: read renders the live value, write
/// (when the knob is writable) applies it.
#[derive(Debug)]
struct KnobFile {
    knob: &'static SchedKnob,
}

impl FileOps for KnobFile {
    fn ino(&self) -> u64 {
        let index = SCHED_KNOBS
            .iter()
            .position(|k| core::ptr::eq(k, self.knob))
            .unwrap_or(0);
        DEBUGFS_SCHED_INO + 1 + index as u64
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        debugfs_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let value = (self.knob.read)();
        let bytes = value.as_bytes();
        let start = (offset as usize).min(bytes.len());
        let n = core::cmp::min(buf.len(), bytes.len() - start);
        buf[..n].copy_from_slice(&bytes[start..start + n]);
        Box::pin(async move { Ok(n) })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let result = match self.knob.write {
            // A writable knob reports its own errors (unknown names and
            // values are EINVAL); success consumes the whole write so a
            // `> file` redirect completes.
            Some(apply) => apply(buf).map(|()| buf.len()),
            None => Err(FsError::PermissionDenied),
        };
        Box::pin(async move { result })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 2,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                // Writable knobs 0644; read-only reflectors 0444.
                perms: if self.knob.write.is_some() {
                    0o644
                } else {
                    0o444
                },
            },
            mtime_cycles: 0,
        }
    }
}
