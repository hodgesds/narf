// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2009 Red Hat Inc, Steven Rostedt <srostedt@redhat.com>
// Linux sources for portions of this file:
// - kernel/trace/trace_events.c (GPL-2.0)
// - kernel/trace/trace.c (GPL-2.0)
// - kernel/trace/ring_buffer.c (GPL-2.0)
// - fs/tracefs/inode.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The names, modes and texts of the files
// (event_create_dir, create_event_toplevel_files,
// ring_buffer_print_page_header, ring_buffer_print_entry_header) are adapted
// from those files. NARF's tracepoints go to perf events alone, so what is here
// describes them and there is no trace buffer to read or to configure.

//! tracefs: what the kernel's static tracepoints are called and how their
//! records look (`mount -t tracefs`, usually at `/sys/kernel/tracing`, and
//! `tracing` in every debugfs mount).
//!
//! - `available_events`: every event, as `system:event`.
//! - `events/<system>/<event>/id`: `attr.config` of a `PERF_TYPE_TRACEPOINT`
//!   event.
//! - `events/<system>/<event>/format`: the layout of its records.
//! - `events/header_page`, `events/header_event`, `events/ftrace/`,
//!   `printk_formats`, `saved_cmdlines`: what `perf record` copies into its file.
//!   The last three are empty as they are in Linux while only perf traces: no
//!   format is kept apart from its record, and names come with `PERF_RECORD_COMM`.
//! - `available_tracers`, `current_tracer`: `nop`.
//!
//! LINUX-GAP: no trace buffer, and so neither the files that read or control it
//! (`trace`, `trace_pipe`, `tracing_on`, `per_cpu/`, `instances/`) nor those that
//! have events or functions write to it (`enable`, `filter`, `trigger`,
//! `set_event`, `set_ftrace_filter`). No kprobes and uprobes, as in a kernel
//! without `CONFIG_KPROBE_EVENTS` and `CONFIG_UPROBE_EVENTS`: `kprobe_events`,
//! `uprobe_events` and `dynamic_events` are not there.

use crate::debugfs::copy_at;
use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tracepoint::filter::Symbol;
use narf_lib::tracepoint::format as trace_format;
use narf_lib::tracepoint::{ids, syscalls, EVENTS};

/// `TRACEFS_DEFAULT_MODE`.
const ROOT_MODE: u16 = 0o700;
/// The mode that eventfs and `create_trace_option_files` give directories.
const DIR_MODE: u16 = 0o750;
/// `TRACE_MODE_READ`.
const READ_MODE: u16 = 0o440;
/// `TRACE_MODE_WRITE`.
const WRITE_MODE: u16 = 0o640;

const ROOT_INO: u64 = 1;
const EVENTS_INO: u64 = 2;
const FTRACE_INO: u64 = 3;
/// The inode numbers of the files come after this one.
const FILES_INO: u64 = 0x10;
/// Those of the systems' directories.
const SYSTEMS_INO: u64 = 0x100;
/// Those of the events' directories, four for each event: the directory and its
/// files.
const EVENT_INOS: u64 = 0x1_0000;

static TRACEFS_DEV: crate::inode_id::LazyAnonDev = crate::inode_id::LazyAnonDev::new();

fn attrs() -> crate::InodeAttrs {
    crate::InodeAttrs {
        dev: TRACEFS_DEV.get(),
        ..Default::default()
    }
}

/// `kallsyms_lookup_name` and `kallsyms_lookup_size_offset`, for the filter of an
/// event: where the function starts and ends.
pub fn kernel_function(symbol: Symbol<'_>) -> Option<(u64, u64)> {
    use narf_observability::kallsyms;
    let mut name = kallsyms::NameBuf::new();
    let address = match symbol {
        Symbol::Address(address) => address,
        Symbol::Name(wanted) => {
            let table = kallsyms::table().ok()?;
            let entry = table.iter().find(|entry| {
                table.name(entry.name_index, &mut name).is_ok() && name.as_str() == Some(wanted)
            })?;
            kallsyms::address(&entry)
        }
    };
    let (entry, _, size) = kallsyms::lookup(address, &mut name)?;
    let start = kallsyms::address(&entry);
    Some((start, start + u64::from(size.unwrap_or(0))))
}

/// The files, by what they say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum File {
    AvailableEvents,
    AvailableTracers,
    CurrentTracer,
    PrintkFormats,
    SavedCmdlines,
    HeaderPage,
    HeaderEvent,
    /// Of the event with this id.
    Id(u16),
    Format(u16),
}

const ROOT_FILES: [(&str, File); 5] = [
    ("available_events", File::AvailableEvents),
    ("available_tracers", File::AvailableTracers),
    ("current_tracer", File::CurrentTracer),
    ("printk_formats", File::PrintkFormats),
    ("saved_cmdlines", File::SavedCmdlines),
];
const EVENTS_FILES: [(&str, File); 2] = [
    ("header_page", File::HeaderPage),
    ("header_event", File::HeaderEvent),
];

impl File {
    fn ino(self) -> u64 {
        match self {
            Self::AvailableEvents => FILES_INO,
            Self::AvailableTracers => FILES_INO + 1,
            Self::CurrentTracer => FILES_INO + 2,
            Self::PrintkFormats => FILES_INO + 3,
            Self::SavedCmdlines => FILES_INO + 4,
            Self::HeaderPage => FILES_INO + 5,
            Self::HeaderEvent => FILES_INO + 6,
            Self::Id(id) => event_ino(id) + 1,
            Self::Format(id) => event_ino(id) + 2,
        }
    }

    fn mode(self) -> u16 {
        if self == Self::CurrentTracer {
            WRITE_MODE
        } else {
            READ_MODE
        }
    }

    fn text(self) -> String {
        match self {
            // t_show.
            Self::AvailableEvents => ids()
                .filter_map(trace_format::name_of)
                .map(|(system, name)| format!("{system}:{name}\n"))
                .collect(),
            Self::AvailableTracers | Self::CurrentTracer => String::from("nop\n"),
            Self::PrintkFormats | Self::SavedCmdlines => String::new(),
            Self::HeaderPage => String::from(HEADER_PAGE),
            Self::HeaderEvent => String::from(HEADER_EVENT),
            Self::Id(id) => format!("{id}\n"),
            Self::Format(id) => {
                trace_format::describe(id).map_or_else(String::new, |format| format.text())
            }
        }
    }

    fn write(self, data: &[u8]) -> Result<(), FsError> {
        // tracing_set_trace_write, tracing_set_tracer: "if (!t) return -EINVAL;".
        // `vfs_write` answers the same for a file without `->write`.
        if self == Self::CurrentTracer && data.trim_ascii_end() == b"nop" {
            Ok(())
        } else {
            Err(FsError::InvalidData)
        }
    }
}

/// `ring_buffer_print_page_header`: `struct buffer_data_page`.
const HEADER_PAGE: &str = "\tfield: u64 timestamp;\toffset:0;\tsize:8;\tsigned:0;\n\
     \tfield: local_t commit;\toffset:8;\tsize:8;\tsigned:1;\n\
     \tfield: char overwrite;\toffset:8;\tsize:1;\tsigned:0;\n\
     \tfield: char data;\toffset:16;\tsize:4080;\tsigned:0;\n";

/// `ring_buffer_print_entry_header`.
const HEADER_EVENT: &str = "# compressed entry header\n\
     \ttype_len    :    5 bits\n\
     \ttime_delta  :   27 bits\n\
     \tarray       :   32 bits\n\
     \n\
     \tpadding     : type == 29\n\
     \ttime_extend : type == 30\n\
     \ttime_stamp : type == 31\n\
     \tdata max type_len  == 28\n";

fn event_ino(id: u16) -> u64 {
    EVENT_INOS + 4 * u64::from(id)
}

/// The systems that have events, each once.
fn systems() -> Vec<&'static str> {
    let mut systems = Vec::new();
    for event in EVENTS {
        if !systems.contains(&event.system) {
            systems.push(event.system);
        }
    }
    systems.push("syscalls");
    systems
}

/// The directories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dir {
    Root,
    Events,
    /// The records of the function tracers, of which there are none.
    Ftrace,
    System(&'static str),
    Event(u16),
}

impl Dir {
    /// Its files and directories, in the order that they are listed.
    fn entries(self) -> Vec<(String, Node)> {
        let files = |files: &[(&str, File)]| -> Vec<(String, Node)> {
            files
                .iter()
                .map(|&(name, file)| (String::from(name), Node::File(file)))
                .collect()
        };
        match self {
            Self::Root => {
                let mut entries = files(&ROOT_FILES);
                entries.push((String::from("events"), Node::Dir(Self::Events)));
                entries
            }
            Self::Events => {
                let mut entries = files(&EVENTS_FILES);
                entries.push((String::from("ftrace"), Node::Dir(Self::Ftrace)));
                entries.extend(
                    systems()
                        .into_iter()
                        .map(|system| (String::from(system), Node::Dir(Self::System(system)))),
                );
                entries
            }
            Self::Ftrace => Vec::new(),
            Self::System(system) => ids()
                .filter(|&id| (system == "syscalls") == syscalls::is_id(id))
                .filter_map(|id| Some((id, trace_format::name_of(id)?)))
                .filter(|(_, (of, _))| *of == system)
                .map(|(id, (_, name))| (name, Node::Dir(Self::Event(id))))
                .collect(),
            Self::Event(id) => files(&[("id", File::Id(id)), ("format", File::Format(id))]),
        }
    }

    fn find(self, name: &str) -> Option<Node> {
        if let Self::System(system) = self {
            return trace_format::find(system, name).map(|id| Node::Dir(Self::Event(id)));
        }
        self.entries()
            .into_iter()
            .find(|(entry, _)| entry == name)
            .map(|(_, node)| node)
    }

    fn number(self) -> u64 {
        match self {
            Self::Root => ROOT_INO,
            Self::Events => EVENTS_INO,
            Self::Ftrace => FTRACE_INO,
            Self::System(system) => {
                let index = systems().iter().position(|known| *known == system);
                SYSTEMS_INO + index.unwrap_or(0) as u64
            }
            Self::Event(id) => event_ino(id),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Node {
    File(File),
    Dir(Dir),
}

impl Node {
    fn ino(self) -> u64 {
        match self {
            Self::File(file) => file.ino(),
            Self::Dir(dir) => dir.number(),
        }
    }
}

impl DirOps for Dir {
    fn ino(&self) -> u64 {
        self.number()
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        attrs()
    }
    fn dcache_identity(&self) -> (usize, u64, u64) {
        (attrs().dev as usize, 0, self.number())
    }
    fn dir_mode(&self) -> u16 {
        if *self == Self::Root {
            ROOT_MODE
        } else {
            DIR_MODE
        }
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        match self.find(name)? {
            Node::File(file) => Some(TcbArc::new(TraceFile(file))),
            Node::Dir(_) => None,
        }
    }
    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        match self.find(name)? {
            Node::Dir(dir) => Some(TcbArc::new(dir)),
            Node::File(_) => None,
        }
    }
    fn entry_ino(&self, name: &str) -> Option<u64> {
        self.find(name).map(Node::ino)
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(self.entries().into_iter().map(|(name, node)| DirEntry {
            name: name.into(),
            file_type: match node {
                Node::File(_) => FileType::File,
                Node::Dir(_) => FileType::Dir,
            },
        }))
    }
}

/// One open file. Its text does not change while the kernel runs.
#[derive(Debug)]
struct TraceFile(File);

impl FileOps for TraceFile {
    fn ino(&self) -> u64 {
        self.0.ino()
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let copied = copy_at(self.0.text().as_bytes(), offset, buf);
        Box::pin(async move { Ok(copied) })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let written = self.0.write(buf).map(|()| buf.len());
        Box::pin(async move { written })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                perms: self.0.mode(),
            },
            mtime_cycles: 0,
        }
    }
}

/// `/sys/kernel/tracing`. Every mount shows the one superblock.
#[derive(Debug, Default)]
pub struct TraceFs;

impl TraceFs {
    pub fn new() -> Self {
        Self
    }
}

impl crate::FsInstance for TraceFs {
    fn root(&self) -> TcbArc<dyn DirOps> {
        root()
    }
    fn name(&self) -> &str {
        "tracefs"
    }
    fn inode_identity(&self) -> usize {
        crate::shared_inodes::TRACEFS
    }
}

/// The root directory, for `trace_automount` in debugfs too.
pub(crate) fn root() -> TcbArc<dyn DirOps> {
    TcbArc::new(Dir::Root)
}

// ── Tests ───────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// The text of the file at `path`, below the root.
fn read_path(path: &[&str]) -> Option<String> {
    let (name, dirs) = path.split_last()?;
    let mut dir = root();
    for name in dirs {
        dir = dir.lookup_dir(name)?;
    }
    let file = dir.lookup(name)?;
    let mut text = Vec::new();
    // Read on as perf does, in pieces.
    let mut piece = [0u8; 100];
    loop {
        let mut read = file.read(text.len() as u64, &mut piece);
        let waker = core::task::Waker::noop();
        let polled = read
            .as_mut()
            .poll(&mut core::task::Context::from_waker(waker));
        let core::task::Poll::Ready(Ok(got)) = polled else {
            return None;
        };
        drop(read);
        if got == 0 {
            return String::from_utf8(text).ok();
        }
        text.extend_from_slice(&piece[..got]);
    }
}

/// What the perf tool looks for: every system and event, each with its id, and
/// the files that it copies.
fn smoke_tracefs_lists_the_tracepoints() -> TestResult {
    use narf_lib::tracepoint::Tp;
    let switch = Tp::SchedSwitch.id();
    let dir = ["events", "sched", "sched_switch"];
    if read_path(&[dir[0], dir[1], dir[2], "id"]) != Some(format!("{switch}\n")) {
        return TestResult::Fail("sched_switch has the wrong id");
    }
    let Some(text) = read_path(&[dir[0], dir[1], dir[2], "format"]) else {
        return TestResult::Fail("sched_switch has no format");
    };
    if !text.starts_with(&format!("name: sched_switch\nID: {switch}\nformat:\n"))
        || !text.contains("\tfield:pid_t next_pid;\toffset:56;\tsize:4;\tsigned:1;\n")
    {
        return TestResult::Fail("the format of sched_switch is wrong");
    }
    let read = trace_format::find("syscalls", "sys_enter_read").map(|id| format!("{id}\n"));
    if read.is_none() || read_path(&["events", "syscalls", "sys_enter_read", "id"]) != read {
        return TestResult::Fail("the entry of read() has the wrong id");
    }
    for (path, begins) in [
        (&["events", "header_page"][..], "\tfield: u64 timestamp;\t"),
        (
            &["events", "header_event"][..],
            "# compressed entry header\n\ttype_len    :    5 bits\n",
        ),
        (&["printk_formats"][..], ""),
        (&["saved_cmdlines"][..], ""),
        (&["current_tracer"][..], "nop\n"),
        (&["available_events"][..], "raw_syscalls:sys_enter\n"),
    ] {
        if !read_path(path).is_some_and(|text| text.starts_with(begins)) {
            return TestResult::Fail("a file that the perf tool copies is wrong");
        }
    }
    // Everything that is listed can be looked up, with the same inode.
    let mut dirs = alloc::vec![root()];
    let mut events = 0;
    while let Some(dir) = dirs.pop() {
        for entry in dir.iter() {
            let ino = dir.entry_ino(&entry.name);
            let found = match entry.file_type {
                FileType::Dir => dir.lookup_dir(&entry.name).map(|child| {
                    let ino = child.ino();
                    dirs.push(child);
                    ino
                }),
                _ => dir.lookup(&entry.name).map(|file| file.ino()),
            };
            if found.is_none() || found != ino {
                return TestResult::Fail("an entry of tracefs cannot be looked up");
            }
            events += usize::from(&*entry.name == "format");
        }
    }
    if events != ids().count() || dir_exists("kprobes") {
        return TestResult::Fail("tracefs lists other events than there are");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/tracefs", smoke_tracefs_lists_the_tracepoints);

fn dir_exists(system: &str) -> bool {
    Dir::Events.find(system).is_some()
}

fn smoke_tracefs_current_tracer_takes_nop_only() -> TestResult {
    if File::CurrentTracer.write(b"nop\n") != Ok(())
        || File::CurrentTracer.write(b"function\n") != Err(FsError::InvalidData)
        || File::AvailableEvents.write(b"nop\n") != Err(FsError::InvalidData)
    {
        return TestResult::Fail("a write to tracefs was not answered as in Linux");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/tracefs",
    smoke_tracefs_current_tracer_takes_nop_only
);

/// `kallsyms_lookup_name` finds what `kallsyms_lookup_size_offset` names.
fn smoke_tracefs_finds_kernel_functions() -> TestResult {
    let address = kernel_function as *const () as u64;
    let Some((start, end)) = kernel_function(Symbol::Address(address)) else {
        return TestResult::Skip("the image has no symbol table");
    };
    let mut name = narf_observability::kallsyms::NameBuf::new();
    let known = narf_observability::kallsyms::lookup(address, &mut name).is_some();
    let Some(name) = name.as_str().filter(|_| known) else {
        return TestResult::Fail("a function has no name");
    };
    if start != address || end <= start {
        return TestResult::Fail("a function starts or ends elsewhere");
    }
    if kernel_function(Symbol::Name(name)).is_none()
        || kernel_function(Symbol::Name("no such function")).is_some()
    {
        return TestResult::Fail("a function is not found by its name");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/tracefs", smoke_tracefs_finds_kernel_functions);
