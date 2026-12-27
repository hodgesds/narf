// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/pstore/platform.c, fs/pstore/inode.c,
// include/linux/pstore.h, drivers/firmware/efi/efi-pstore.c

//! pstore: the end of the kernel log, kept across a restart.
//!
//! When the kernel panics or takes a fatal exception, [`register`]'s dumper
//! writes the last [`KMSG_BYTES`] of the log into EFI variables, in the format
//! of Linux's `efi-pstore` ([`efi`]). After the restart the `pstore`
//! filesystem ([`fs`]) shows each record as a file, and deleting the file
//! erases the variable. The format is Linux's in both directions: a Linux on
//! the same machine reads what NARF saved, and NARF reads what Linux saved.
//!
//! A record is deflated, so that it holds more of the log than its variable
//! has bytes. What the compressor needs is allocated by [`register`]. A block
//! that does not shrink is written as it is, and so are all of them with
//! `pstore.compress=none`.
//!
//! | parameter | effect |
//! | --- | --- |
//! | `pstore.backend=` | the backend to use; any other than `efi_pstore` turns saving off |
//! | `pstore.kmsg_bytes=` | how many bytes to save, 10240 by default |
//! | `pstore.compress=` | `none` turns compression off |
//! | `pstore.update_ms=` | kept only, see [`UPDATE_MS`] |
//! | `efi_pstore.pstore_disable=` | do not use EFI variables |
//! | `efi_pstore.record_size=` | bytes per variable, 1024 by default and at least |
//! | `printk.always_kmsg_dump=` | save on an orderly restart too |

mod efi;
mod fs;
mod tests;

pub(crate) use fs::mount;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::Layout;
use core::fmt::{self, Write as _};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};

use miniz_oxide::deflate::core::{compress_to_output, CompressorOxide, TDEFLFlush, TDEFLStatus};
use miniz_oxide::DataFormat;
use narf_console::klog;
use narf_console::kmsg_dump::{self, KmsgDumpReason, KmsgDumper};
use narf_efi::runtime::{self, EfiStatus};
use narf_lib::sync::SharedRegistryLock;

use crate::efivarfs::efivars_writable;
use crate::fsopts::kstrtouint;
use crate::sysfs;
use efi::EfiVars;

/// The backend's name, which is part of every file name.
const BACKEND: &str = "efi_pstore";

/// `CONFIG_PSTORE_DEFAULT_KMSG_BYTES`
const DEFAULT_KMSG_BYTES: u32 = 10240;
/// The smallest `efi_pstore.record_size`, and its default.
const MIN_RECORD_SIZE: u32 = 1024;
/// `KMALLOC_MAX_SIZE`: Linux gets no buffer for a larger record.
const MAX_RECORD_SIZE: u32 = 4 << 20;
/// `DMESG_COMP_PERCENT`: a log is expected to shrink to this at worst.
const COMPRESSED_PERCENT: usize = 60;
/// What zlib takes `Z_DEFAULT_COMPRESSION` for.
const DEFLATE_LEVEL: u8 = 6;

/// `pstore_type_names`
const TYPE_NAMES: [&str; 9] = [
    "dmesg",
    "mce",
    "console",
    "ftrace",
    "rtas",
    "powerpc-ofw",
    "powerpc-common",
    "pmsg",
    "powerpc-opal",
];
const TYPE_DMESG: u32 = 0;

/// `kmsg_bytes`: how much of the log a dump saves.
static KMSG_BYTES: AtomicU32 = AtomicU32::new(DEFAULT_KMSG_BYTES);
/// `record_size`
static RECORD_SIZE: AtomicU32 = AtomicU32::new(MIN_RECORD_SIZE);
/// `oopscount`: tags the records of one dump.
static DUMP_COUNT: AtomicI32 = AtomicI32::new(0);
/// Whether the EFI backend is in use (`psinfo`).
static REGISTERED: AtomicBool = AtomicBool::new(false);
/// Whether a failed write was reported (`pr_err_once`).
static ERROR_REPORTED: AtomicBool = AtomicBool::new(false);
/// `pstore_update_ms`: how often Linux looks for records that an oops left while
/// the system ran on. Here an oops always ends in a panic, so no record appears
/// under a mounted pstore, and there is nothing to look for.
static UPDATE_MS: AtomicI32 = AtomicI32::new(-1);
/// Made by [`register`]: a dump must not allocate.
static BUFFER: SharedRegistryLock<Option<Buffers>> = SharedRegistryLock::new(None);

/// What a dump writes into.
struct Buffers {
    /// `psinfo->buf`: one record as it goes to the firmware.
    record: Box<[u8]>,
    compressor: Option<Compressor>,
}

/// `compress_workspace` and `big_oops_buf`.
struct Compressor {
    deflate: Box<CompressorOxide>,
    /// The text of one record before it is compressed.
    text: Box<[u8]>,
}

impl Compressor {
    fn new(record_size: usize) -> Option<Self> {
        let text = zeroed_buffer(record_size * 100 / COMPRESSED_PERCENT)?;
        let mut deflate = Self::deflate_state()?;
        deflate.set_format_and_level(DataFormat::Raw, DEFLATE_LEVEL);
        Some(Self { deflate, text })
    }

    /// The state of a deflate stream, or `None` without memory. 64 KiB of it
    /// are one array, for which the stack has no room. `Box::default` was seen
    /// to build it there first (ci 51677768021); written to an allocation made
    /// here, it is built in place.
    #[inline(never)]
    fn deflate_state() -> Option<Box<CompressorOxide>> {
        let layout = Layout::new::<CompressorOxide>();
        // SAFETY: the type is not zero-sized.
        let state = unsafe { alloc::alloc::alloc(layout) }.cast::<CompressorOxide>();
        if state.is_null() {
            return None;
        }
        // SAFETY: `state` is a new allocation with the layout of the type, and
        // is initialized before the box, its only owner, is made of it.
        unsafe {
            state.write(CompressorOxide::default());
            Some(Box::from_raw(state))
        }
    }

    /// `pstore_compress`: put the first `len` bytes of the text into `out` as
    /// one raw deflate stream and return its length, or `None` when it does
    /// not fit. Does not allocate.
    fn compress(&mut self, len: usize, out: &mut [u8]) -> Option<usize> {
        /// An empty last block. It ends the stream in place of
        /// `TDEFLFlush::Finish`, after which the state would have to be reset,
        /// and `CompressorOxide::reset` may put 64 KiB on the stack. A full
        /// flush leaves the state as good as new and the output at a byte.
        const END: [u8; 2] = [3, 0];
        let text = &self.text[..len];
        let mut size = 0;
        let mut fits = true;
        let (status, used) =
            compress_to_output(&mut self.deflate, text, TDEFLFlush::Full, |bytes| {
                // Go on after an overflow too, to empty the compressor.
                match out.get_mut(size..size + bytes.len()) {
                    Some(room) if fits => {
                        room.copy_from_slice(bytes);
                        size += bytes.len();
                    }
                    _ => fits = false,
                }
                true
            });
        if status != TDEFLStatus::Okay || used != len || !fits {
            return None;
        }
        let end = out.get_mut(size..size + END.len())?;
        end.copy_from_slice(&END);
        Some(size + END.len())
    }
}

/// `pstore_dumper`
static DUMPER: KmsgDumper = KmsgDumper {
    dump,
    max_reason: None,
};

/// One saved record, as the backend read it (`struct pstore_record`).
#[derive(Debug)]
struct Record {
    /// `enum pstore_type_id`
    kind: u32,
    id: u64,
    /// When it was saved, in seconds since the epoch; 0 when unknown.
    time: i64,
    /// Whether `data` is still compressed.
    compressed: bool,
    /// The variable that holds it.
    variable: String,
    data: Vec<u8>,
}

impl Record {
    /// The name `pstore_mkfile` gives the record's file.
    fn file_name(&self) -> String {
        let kind = usize::try_from(self.kind)
            .ok()
            .and_then(|kind| TYPE_NAMES.get(kind))
            .unwrap_or(&"unknown");
        let suffix = if self.compressed { ".enc.z" } else { "" };
        format!("{kind}-{BACKEND}-{}{suffix}", self.id)
    }

    /// `decompress_record`: put the text in place of a compressed log record.
    /// One that does not inflate stays as it is.
    fn decompress(&mut self, record_size: usize) {
        if !self.compressed || self.kind != TYPE_DMESG {
            return;
        }
        if let Some(text) = inflate_raw(&self.data, 3 * record_size.max(self.data.len())) {
            self.data = text;
            self.compressed = false;
        }
    }
}

/// Decode a raw deflate stream (no zlib header) of at most `max_out` bytes.
fn inflate_raw(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
    use miniz_oxide::inflate::TINFLStatus;
    let mut out = alloc::vec![0u8; max_out];
    // SAFETY: `DecompressorOxide` (miniz_oxide 0.8.9) holds integers, arrays
    // of them, also inside `HuffmanTable`, and the `State` enum, whose `Start`
    // variant is 0, so zero bytes are the value `Default::default()` makes.
    let mut inflater = unsafe { narf_lib::zeroed::zeroed_box::<DecompressorOxide>() };
    let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let (status, _, len) = decompress(&mut inflater, src, &mut out, 0, flags);
    (status == TINFLStatus::Done).then(|| {
        out.truncate(len);
        out
    })
}

/// Writes text into a fixed buffer and drops what does not fit (`snprintf`).
struct FixedText<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl fmt::Write for FixedText<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let room = &mut self.buf[self.len..];
        let len = text.len().min(room.len());
        room[..len].copy_from_slice(&text.as_bytes()[..len]);
        self.len += len;
        Ok(())
    }
}

/// Format `args` into `buf` and return the length. Does not allocate.
fn format_into(buf: &mut [u8], args: fmt::Arguments<'_>) -> usize {
    let mut text = FixedText { buf, len: 0 };
    let _ = text.write_fmt(args);
    text.len
}

/// What a dump saves: `pstore_dump`'s loop, without its sources.
struct Dump {
    reason: &'static str,
    count: i32,
    /// Seconds since the epoch.
    time: i64,
    kmsg_bytes: u32,
}

impl Dump {
    /// Write the log to `vars`, one record per block that `next_block` puts
    /// into the buffer it is given, until `kmsg_bytes` are saved or there is no
    /// block left. `next_block` gives the newest block first, so part 1 holds
    /// the end of the log. A failed write does not stop the others; the first
    /// error is returned.
    fn save(
        &self,
        vars: &mut dyn EfiVars,
        buffers: &mut Buffers,
        mut next_block: impl FnMut(&mut [u8]) -> Option<usize>,
    ) -> Result<(), EfiStatus> {
        let Buffers { record, compressor } = buffers;
        let mut result = Ok(());
        let mut saved = 0u64;
        let mut part = 1;
        while saved < u64::from(self.kmsg_bytes) {
            let text = match compressor {
                Some(compressor) => &mut compressor.text,
                None => &mut *record,
            };
            let header = format_into(
                text,
                format_args!("{}#{} Part{part}\n", self.reason, self.count),
            );
            let Some(body) = next_block(&mut text[header..]) else {
                break;
            };
            let len = header + body;
            let (size, compressed) = match compressor {
                None => (len, false),
                Some(compressor) => match compressor.compress(len, record) {
                    Some(size) => (size, true),
                    None => {
                        // As much as fits of what does not shrink.
                        let size = len.min(record.len());
                        record[..size].copy_from_slice(&compressor.text[..size]);
                        (size, false)
                    }
                },
            };
            let id = efi::RecordId {
                part,
                count: self.count,
                time: self.time,
                compressed,
            };
            result = result.and(efi::write(vars, id, &record[..size]));
            saved += size as u64;
            part += 1;
        }
        result
    }
}

/// Whether the disk policy lets EFI variables be written.
fn may_write() -> bool {
    efivars_writable(narf_block::disk_policy::policy(), false)
}

/// `pstore_dump`: save the end of the log. It runs while the kernel panics, so
/// it does not allocate and does not wait for a lock.
fn dump(reason: KmsgDumpReason) {
    if !may_write() {
        let _ = writeln!(
            narf_console::Writer,
            "pstore: no EFI variable is written under narf.disks={}",
            narf_block::disk_policy::policy().as_str()
        );
        return;
    }
    let Some(mut buffer) = BUFFER.try_lock() else {
        let _ = writeln!(
            narf_console::Writer,
            "pstore: dump skipped in {} path because of concurrent dump",
            reason.name()
        );
        return;
    };
    let Some(buffers) = buffer.as_mut() else {
        return;
    };
    let mut iter = klog::kmsg_dump_rewind();
    let dump = Dump {
        reason: reason.name(),
        count: DUMP_COUNT.fetch_add(1, Ordering::Relaxed).wrapping_add(1),
        time: narf_time::now_wall().secs,
        kmsg_bytes: KMSG_BYTES.load(Ordering::Relaxed),
    };
    let result = dump.save(&mut efi::Firmware, buffers, |block| {
        klog::kmsg_dump_get_buffer(&mut iter, block)
    });
    drop(buffer);
    if let Err(status) = result {
        if !ERROR_REPORTED.swap(true, Ordering::Relaxed) {
            let _ = writeln!(
                narf_console::Writer,
                "pstore: backend ({BACKEND}) writing error ({})",
                efi::status_to_errno(status)
            );
        }
    }
}

/// The boot parameters, as `param_set_*` stores them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Params {
    backend: Option<String>,
    compress: Option<String>,
    kmsg_bytes: u32,
    record_size: u32,
    disabled: bool,
}

impl Params {
    fn parse(cmdline: &str) -> Self {
        let uint = |module, param, default| {
            last_value(cmdline, module, param, |v| kstrtouint(v?, 0)).unwrap_or(default)
        };
        Self {
            backend: last_value(cmdline, "pstore", "backend", |v| v.map(String::from)),
            compress: last_value(cmdline, "pstore", "compress", |v| v.map(String::from)),
            kmsg_bytes: uint("pstore", "kmsg_bytes", DEFAULT_KMSG_BYTES),
            record_size: uint("efi_pstore", "record_size", MIN_RECORD_SIZE).max(MIN_RECORD_SIZE),
            disabled: last_value(cmdline, "efi_pstore", "pstore_disable", |v| {
                sysfs::param_set_bool(v.unwrap_or("").as_bytes()).ok()
            })
            .unwrap_or(false),
        }
    }
}

impl Params {
    /// Whether to compress records: any value but `none` means `deflate`.
    fn compresses(&self) -> bool {
        self.compress.as_deref() != Some("none")
    }
}

/// The last value of `module.param` on the command line that `parse` accepts.
fn last_value<'a, T>(
    cmdline: &'a str,
    module: &str,
    param: &str,
    parse: impl Fn(Option<&'a str>) -> Option<T>,
) -> Option<T> {
    sysfs::cmdline_param_values(cmdline, module, param)
        .into_iter()
        .rev()
        .find_map(parse)
}

/// Read the parameters and, where EFI variables can be used, start saving the
/// log to them (`efivars_pstore_init`, `pstore_register`).
pub(crate) fn register() {
    let params = Params::parse(narf_boot::cmdline());
    KMSG_BYTES.store(params.kmsg_bytes, Ordering::Relaxed);
    RECORD_SIZE.store(params.record_size, Ordering::Relaxed);
    let registered = !params.disabled && runtime::is_available() && register_efi(&params);
    REGISTERED.store(registered, Ordering::Release);
    add_params(&params, registered);
}

/// `efi_pstore_probe`'s part of [`register`]: whether EFI variables are the
/// backend now.
fn register_efi(params: &Params) -> bool {
    if let Some(backend) = params.backend.as_deref().filter(|b| *b != BACKEND) {
        let _ = writeln!(
            narf_console::Writer,
            "pstore: backend '{backend}' already in use: ignoring '{BACKEND}'"
        );
        return false;
    }
    let Some(record) = record_buffer(params.record_size) else {
        let _ = writeln!(
            narf_console::Writer,
            "pstore: no memory for records of {} bytes",
            params.record_size
        );
        return false;
    };
    let compressor = params
        .compresses()
        .then(|| allocate_compressor(params, record.len()))
        .flatten();
    *BUFFER.lock() = Some(Buffers { record, compressor });
    kmsg_dump::kmsg_dump_register(&DUMPER);
    let _ = writeln!(
        narf_console::Writer,
        "pstore: Registered {BACKEND} as persistent store backend"
    );
    true
}

/// `allocate_buf_for_compression`. Without it records are written as they are.
fn allocate_compressor(params: &Params, record_size: usize) -> Option<Compressor> {
    if let Some(other) = params.compress.as_deref().filter(|c| *c != "deflate") {
        let _ = writeln!(
            narf_console::PriorityWriter::<3>,
            "pstore: Unsupported compression '{other}', falling back to deflate"
        );
    }
    let compressor = Compressor::new(record_size);
    let _ = writeln!(
        narf_console::Writer,
        "pstore: {}",
        match &compressor {
            Some(_) => "Using crash dump compression: deflate",
            None => "no memory to compress records",
        }
    );
    compressor
}

/// A zeroed buffer for one record, or `None` where `kmalloc` fails.
fn record_buffer(record_size: u32) -> Option<Box<[u8]>> {
    if record_size > MAX_RECORD_SIZE {
        return None;
    }
    zeroed_buffer(usize::try_from(record_size).ok()?)
}

fn zeroed_buffer(len: usize) -> Option<Box<[u8]>> {
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(len).ok()?;
    buffer.resize(len, 0);
    Some(buffer.into_boxed_slice())
}

/// The parameters under `/sys/module`, with the modes Linux gives them.
fn add_params(params: &Params, registered: bool) {
    let backend = if registered {
        Some(BACKEND)
    } else {
        params.backend.as_deref()
    };
    // `param_get_charp` prints an unset string this way.
    let backend = format!("{}\n", backend.unwrap_or("(null)"));
    sysfs::add_builtin_param("pstore", "backend", 0o444, move || backend.clone());
    // Registering replaces an unknown value by `deflate`, and `none` by no
    // string at all.
    let compress = match (registered, params.compresses()) {
        (true, true) => "deflate",
        (true, false) => "(null)",
        (false, _) => params.compress.as_deref().unwrap_or("deflate"),
    };
    let compress = format!("{compress}\n");
    sysfs::add_builtin_param("pstore", "compress", 0o444, move || compress.clone());
    sysfs::add_builtin_param_rw(
        "pstore",
        "update_ms",
        0o600,
        || format!("{}\n", UPDATE_MS.load(Ordering::Relaxed)),
        |value| {
            UPDATE_MS.store(sysfs::param_set_int(value)?, Ordering::Relaxed);
            Ok(())
        },
    );
    sysfs::add_builtin_param("pstore", "kmsg_bytes", 0o444, || {
        format!("{}\n", KMSG_BYTES.load(Ordering::Relaxed))
    });
    sysfs::add_builtin_param("efi_pstore", "record_size", 0o444, || {
        format!("{}\n", RECORD_SIZE.load(Ordering::Relaxed))
    });
    let disabled = params.disabled;
    sysfs::add_builtin_param("efi_pstore", "pstore_disable", 0o444, move || {
        sysfs::param_bool_text(disabled)
    });
    sysfs::add_builtin_param_rw(
        "printk",
        "always_kmsg_dump",
        0o644,
        || sysfs::param_bool_text(kmsg_dump::always_kmsg_dump()),
        |value| {
            kmsg_dump::set_always_kmsg_dump(sysfs::param_set_bool(value)?);
            Ok(())
        },
    );
}
