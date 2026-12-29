// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/md/dm-table.c, drivers/md/dm-target.c,
// drivers/md/dm.c (clone_endio, __split_and_process_bio), v6.8.
// Linux kernel credits: see LICENSES.md.

//! Device-mapper tables: the targets of a mapped device and the mapping of
//! its I/O onto the devices below.
//!
//! A [`Table`] is what one `DM_TABLE_LOAD` describes: a run of targets that
//! together cover the mapped device from sector 0 without a gap. It is built
//! with a [`TableBuilder`], which applies `dm_table_add_target`'s checks and
//! runs each target's constructor, and is immutable afterwards. The control
//! interface (`/dev/mapper/control`, names, suspend and resume, the block
//! registry entry) lives in `narf_filesystem::device_mapper`; this module has
//! no notion of a mapped device beyond the table bound to it.
//!
//! | target | constructor | maps |
//! | --- | --- | --- |
//! | `linear` ([`linear`]) | `<dev> <start>` | a contiguous range of a device |
//! | `striped` ([`striped`]) | `<n> <chunk> [<dev> <start>]+` | chunks round-robin over devices |
//! | `zero` ([`zero`]) | none | reads as zeroes, drops writes |
//! | `error` ([`error`]) | none, or `<dev> <start>` | fails every request |
//! | `crypt` ([`crypt`]) | [`crate::dm_crypt`] | encrypts onto a device |
//! | `verity` ([`verity`]) | a hash tree and its root | checks what it reads |
//!
//! All sector numbers are 512-byte sectors, as in Linux. I/O is synchronous
//! ([`crate::BlockDeviceSync`]): a request is cut at target and chunk
//! boundaries and its pieces go to the devices in order; the first failure is
//! the request's result.

use alloc::boxed::Box;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::{shared_arc, IrqSafeSpinLock};

use crate::dm_crypt::{errno, CtrError, DEVICE_LOOKUP};
use crate::encrypted::EncryptedBlockDevice;
use crate::registry::{BlockCaps, BlockDeviceSync, BlockIoError};

pub mod crypt;
mod device;
pub mod error;
mod limits;
pub mod linear;
pub mod striped;
mod tests;
pub mod verity;
pub mod zero;

pub use device::{devt_text, TableDevice};
pub use limits::Limits;

/// Bytes per sector.
pub const SECTOR: usize = 512;

/// What a status request asks a target for (`status_type_t`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusType {
    /// Runtime state (`STATUSTYPE_INFO`).
    Info,
    /// The constructor arguments (`STATUSTYPE_TABLE`).
    Table,
}

/// Which discards a target takes (`num_discard_bios`,
/// `discards_supported`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Discards {
    /// None.
    Never,
    /// Those all its devices take.
    Devices,
    /// Any, whatever its devices do.
    Always,
}

/// A range of a device a target maps (`iterate_devices`).
#[derive(Clone, Debug)]
pub struct Span<'a> {
    /// The device.
    pub device: &'a TcbArc<TableDevice>,
    /// First sector of the range.
    pub start: u64,
    /// Length in sectors.
    pub len: u64,
}

/// One target of a table. Sectors are relative to the target's start and
/// every range lies inside the target.
pub trait Target: Send + Sync {
    /// The type's name.
    fn name(&self) -> &'static str;
    /// Fill `out` from `sector`.
    fn read(&self, sector: u64, out: &mut [u8]) -> Result<(), BlockIoError>;
    /// Write `data` at `sector`, durably when `fua`.
    fn write(&self, sector: u64, data: &[u8], fua: bool) -> Result<(), BlockIoError>;
    /// Discard `sectors` from `sector`.
    fn discard(&self, sector: u64, sectors: u64) -> Result<(), BlockIoError>;
    /// The target's status line.
    fn status(&self, kind: StatusType) -> String;
    /// The device ranges it maps.
    fn spans(&self) -> Vec<Span<'_>> {
        Vec::new()
    }
    /// Whether [`Self::spans`] is an answer (the type has an
    /// `iterate_devices`).
    fn lists_devices(&self) -> bool {
        true
    }
    /// Which discards it takes.
    fn discards(&self) -> Discards {
        Discards::Never
    }
    /// Whether a flush of the mapped device reaches its devices
    /// (`num_flush_bios`).
    fn flushes(&self) -> bool {
        true
    }
    /// Adjust the limits stacked from its devices (`io_hints`).
    fn io_hints(&self, _limits: &mut Limits) {}
    /// The device was suspended: nothing is in the target now
    /// (`postsuspend`).
    fn postsuspend(&self) {}
    /// Handle a message (`dmsetup message`): the reply, if it has one. The
    /// error is a positive errno.
    fn message(&self, _argv: &[String]) -> Result<Option<String>, i32> {
        Err(errno::EINVAL)
    }
    /// The encrypted device of a `crypt` target.
    fn as_crypt(&self) -> Option<&EncryptedBlockDevice> {
        None
    }
}

/// Receives a bound table's events (`dm_table_event_callback`).
pub trait EventSink: Send + Sync {
    /// A target reported a change of state worth waking waiters for.
    fn table_event(&self);
    /// A target announces `key=value` in a CHANGE uevent of the device.
    fn uevent(&self, _key: &str, _value: &str) {}
}

/// Where a table's targets report events (`dm_table_event`). Events of a
/// table that is not bound go nowhere.
pub struct TableEvent(IrqSafeSpinLock<Option<TcbWeak<dyn EventSink>>>);

impl core::fmt::Debug for TableEvent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TableEvent").finish_non_exhaustive()
    }
}

impl Default for TableEvent {
    fn default() -> Self {
        Self(IrqSafeSpinLock::new(None))
    }
}

impl TableEvent {
    fn sink(&self) -> Option<TcbArc<dyn EventSink>> {
        self.0.lock().as_ref().and_then(TcbWeak::upgrade)
    }

    /// Report an event.
    pub fn trigger(&self) {
        if let Some(sink) = self.sink() {
            sink.table_event();
        }
    }

    /// Announce `key=value` in a CHANGE uevent of the device.
    pub fn uevent(&self, key: &str, value: &str) {
        if let Some(sink) = self.sink() {
            sink.uevent(key, value);
        }
    }
}

/// What a target's constructor works with (`struct dm_target`).
pub struct TargetContext<'a> {
    /// Length in sectors.
    pub len: u64,
    /// The table was loaded read-only.
    pub read_only: bool,
    /// Where the target reports events.
    pub event: Arc<TableEvent>,
    devices: &'a mut Vec<TcbArc<TableDevice>>,
    lookup: DeviceLookup<'a>,
}

impl core::fmt::Debug for TargetContext<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TargetContext")
            .field("len", &self.len)
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

/// Opens the device a table names, with the table's mode; the error is a
/// positive errno.
pub type DeviceLookup<'a> = &'a dyn Fn(&str) -> Result<TcbArc<TableDevice>, i32>;

impl TargetContext<'_> {
    /// `dm_get_device`: the table's handle on the device `path` names.
    pub fn get_device(&mut self, path: &str) -> Result<TcbArc<TableDevice>, i32> {
        let device = (self.lookup)(path)?;
        if let Some(known) = self.devices.iter().find(|d| d.devt == device.devt) {
            return Ok(known.clone());
        }
        // `list_add`: the newest device heads the list.
        self.devices.insert(0, device.clone());
        Ok(device)
    }

    /// [`Self::get_device`] with the message most targets give.
    fn device(&mut self, path: &str) -> Result<TcbArc<TableDevice>, CtrError> {
        self.get_device(path)
            .map_err(|errno| CtrError::new(DEVICE_LOOKUP, errno))
    }
}

/// A target's constructor: its context and parameter string.
type Ctr = fn(&mut TargetContext<'_>, &str) -> Result<Box<dyn Target>, CtrError>;

/// A target type (`struct target_type`).
pub struct TargetType {
    /// Name, as tables spell it.
    pub name: &'static str,
    /// Version, as `dmsetup targets` lists it.
    pub version: [u32; 3],
    /// May not be mixed with other types, nor replaced by another
    /// (`DM_TARGET_IMMUTABLE`).
    immutable: bool,
    /// May stand in for any type (`DM_TARGET_WILDCARD`).
    wildcard: bool,
    ctr: Ctr,
}

impl core::fmt::Debug for TargetType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TargetType")
            .field("name", &self.name)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// Every target type.
pub static TARGET_TYPES: &[TargetType] = &[
    // First: what `Table::from_crypt` refers to.
    TargetType {
        name: "crypt",
        version: [1, 17, 0],
        immutable: false,
        wildcard: false,
        ctr: crypt::ctr,
    },
    TargetType {
        name: "striped",
        version: [1, 6, 0],
        immutable: false,
        wildcard: false,
        ctr: striped::ctr,
    },
    TargetType {
        name: "linear",
        version: [1, 4, 0],
        immutable: false,
        wildcard: false,
        ctr: linear::ctr,
    },
    TargetType {
        name: "zero",
        version: [1, 2, 0],
        immutable: false,
        wildcard: false,
        ctr: zero::ctr,
    },
    TargetType {
        name: "error",
        version: [1, 7, 0],
        immutable: false,
        wildcard: true,
        ctr: error::ctr,
    },
    TargetType {
        name: "verity",
        version: [1, 10, 0],
        immutable: true,
        wildcard: false,
        ctr: verity::ctr,
    },
];

/// The target type called `name` (`dm_get_target_type`).
pub fn target_type(name: &str) -> Option<&'static TargetType> {
    TARGET_TYPES.iter().find(|t| t.name == name)
}

/// Why a table was refused: what dm logs after `device-mapper: table:
/// <dev>: `, and the errno the load fails with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableError {
    /// The target type at fault, when one was named.
    pub target: Option<String>,
    /// The message.
    pub message: &'static str,
    /// Positive errno.
    pub errno: i32,
}

impl core::fmt::Display for TableError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if let Some(target) = &self.target {
            write!(f, "{target}: ")?;
        }
        write!(f, "{} (-{})", self.message, self.errno)
    }
}

/// `dm_split_args`: split at white space, a backslash quoting the next
/// character.
pub fn split_args(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = input.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_ascii_whitespace()).is_some() {}
        if chars.peek().is_none() {
            return out;
        }
        let mut arg = String::new();
        while let Some(c) = chars.next_if(|c| !c.is_ascii_whitespace()) {
            // A trailing backslash stands for itself.
            let quotes = c == '\\' && chars.peek().is_some();
            arg.push(if quotes { chars.next().unwrap_or(c) } else { c });
        }
        out.push(arg);
    }
}

/// `sscanf(s, "%llu%c") == 1`: decimal digits and nothing else.
pub(crate) fn parse_sector(s: &str) -> Option<u64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

struct Slot {
    begin: u64,
    len: u64,
    ty: &'static TargetType,
    target: Box<dyn Target>,
}

/// Assembles a [`Table`] target by target.
pub struct TableBuilder<'a> {
    lookup: DeviceLookup<'a>,
    read_only: bool,
    slots: Vec<Slot>,
    devices: Vec<TcbArc<TableDevice>>,
    event: Arc<TableEvent>,
}

impl core::fmt::Debug for TableBuilder<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TableBuilder")
            .field("targets", &self.slots.len())
            .finish_non_exhaustive()
    }
}

/// `LLONG_MAX >> SECTOR_SHIFT`: the largest mapped device.
const MAX_SECTORS: u64 = (i64::MAX as u64) >> 9;

impl<'a> TableBuilder<'a> {
    /// An empty table (`dm_table_create`).
    pub fn new(read_only: bool, lookup: DeviceLookup<'a>) -> Self {
        Self {
            lookup,
            read_only,
            slots: Vec::new(),
            devices: Vec::new(),
            event: shared_arc(TableEvent::default()),
        }
    }

    /// Append a target of type `kind` over `len` sectors at `begin`
    /// (`dm_table_add_target`).
    pub fn add_target(
        &mut self,
        kind: &str,
        begin: u64,
        len: u64,
        params: &str,
    ) -> Result<(), TableError> {
        // A table is loaded in the domain of the control device and used in
        // that of every reader and writer of the mapped one.
        let _shared = SharedAllocScope::enter();
        let bare = |message| TableError {
            target: None,
            message,
            errno: errno::EINVAL,
        };
        if len == 0 {
            return Err(bare("zero-length target"));
        }
        if begin.checked_add(len).is_none_or(|end| end > MAX_SECTORS) {
            return Err(bare("too large device"));
        }
        let of_type = |message, errno| TableError {
            target: Some(kind.to_string()),
            message,
            errno,
        };
        let ty = target_type(kind).ok_or_else(|| of_type("unknown target type", errno::EINVAL))?;
        // The table's immutable type, or this one, mixed with another.
        if let Some(first) = self.slots.first() {
            if (first.ty.immutable || ty.immutable) && first.ty.name != ty.name {
                return Err(of_type(
                    "immutable target type cannot be mixed with other target types",
                    errno::EINVAL,
                ));
            }
        }
        if begin != self.sectors() {
            return Err(of_type("Gap in table", errno::EINVAL));
        }
        let mut context = TargetContext {
            len,
            read_only: self.read_only,
            event: self.event.clone(),
            devices: &mut self.devices,
            lookup: self.lookup,
        };
        let target = (ty.ctr)(&mut context, params).map_err(|e| of_type(e.message, e.errno))?;
        self.slots.push(Slot {
            begin,
            len,
            ty,
            target,
        });
        Ok(())
    }

    fn sectors(&self) -> u64 {
        self.slots.last().map_or(0, |s| s.begin + s.len)
    }

    /// The finished table (`dm_table_complete`).
    pub fn complete(self) -> Result<Table, TableError> {
        if self.slots.is_empty() {
            return Err(TableError {
                target: None,
                message: "no targets specified",
                errno: errno::EINVAL,
            });
        }
        Ok(Table {
            slots: self.slots,
            devices: self.devices,
            read_only: self.read_only,
            event: self.event,
        })
    }
}

/// A mapped device's table. See the module docs.
pub struct Table {
    /// The targets, in sector order.
    slots: Vec<Slot>,
    devices: Vec<TcbArc<TableDevice>>,
    read_only: bool,
    event: Arc<TableEvent>,
}

impl core::fmt::Debug for Table {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Table")
            .field("targets", &self.slots.len())
            .field("sectors", &self.sectors())
            .field("devices", &self.devices)
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

/// One target as status and table listings show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetStatus {
    /// First sector.
    pub begin: u64,
    /// Length in sectors.
    pub len: u64,
    /// Target type.
    pub name: &'static str,
    /// The status line.
    pub text: String,
}

impl Table {
    /// A table of one `crypt` target: the already opened `crypt`, which
    /// maps `device`.
    pub fn from_crypt(crypt: EncryptedBlockDevice, device: TcbArc<TableDevice>) -> Self {
        let _shared = SharedAllocScope::enter();
        let target = crypt::CryptTarget::new(crypt, device.clone());
        Self {
            slots: alloc::vec![Slot {
                begin: 0,
                len: target.sectors(),
                ty: &TARGET_TYPES[0],
                target: Box::new(target),
            }],
            devices: alloc::vec![device],
            read_only: false,
            event: Arc::new(TableEvent::default()),
        }
    }

    /// Size in sectors (`dm_table_get_size`).
    pub fn sectors(&self) -> u64 {
        self.slots.last().map_or(0, |s| s.begin + s.len)
    }

    /// Number of targets.
    pub fn target_count(&self) -> usize {
        self.slots.len()
    }

    /// The table was loaded read-only.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// The devices the table uses, each once, the last opened first.
    pub fn devices(&self) -> &[TcbArc<TableDevice>] {
        &self.devices
    }

    /// The encrypted device, for a table that is one `crypt` target.
    pub fn as_crypt(&self) -> Option<&EncryptedBlockDevice> {
        match self.slots.as_slice() {
            [slot] => slot.target.as_crypt(),
            _ => None,
        }
    }

    /// The immutable type the table is made of
    /// (`dm_table_get_immutable_target_type`).
    pub fn immutable_type(&self) -> Option<&'static str> {
        let ty = self.slots.first()?.ty;
        ty.immutable.then_some(ty.name)
    }

    /// Whether the table may replace one of the immutable type `ty`:
    /// it is of that type, or has a target that stands in for any.
    pub fn may_replace(&self, ty: &str) -> bool {
        self.immutable_type() == Some(ty) || self.slots.iter().any(|s| s.ty.wildcard)
    }

    /// The device holding the table was suspended.
    pub fn postsuspend(&self) {
        for slot in &self.slots {
            slot.target.postsuspend();
        }
    }

    /// Some target encrypts.
    pub fn has_crypt(&self) -> bool {
        self.slots.iter().any(|s| s.target.as_crypt().is_some())
    }

    /// Deliver the targets' events to `sink` from now on, or to nobody.
    pub fn set_event_sink(&self, sink: Option<TcbWeak<dyn EventSink>>) {
        *self.event.0.lock() = sink;
    }

    /// Every target's status.
    pub fn status(&self, kind: StatusType) -> Vec<TargetStatus> {
        self.slots
            .iter()
            .map(|s| TargetStatus {
                begin: s.begin,
                len: s.len,
                name: s.target.name(),
                text: s.target.status(kind),
            })
            .collect()
    }

    /// Hand a message to the target at `sector` (`target_message`).
    pub fn message(&self, sector: u64, argv: &[String]) -> Result<Option<String>, i32> {
        let slot = self.slot_at(sector).ok_or(errno::EINVAL)?;
        slot.target.message(argv)
    }

    /// `dm_calculate_queue_limits`: the limits of the mapped device, or why
    /// the table cannot be bound.
    pub fn calculate_limits(&self) -> Result<Limits, TableError> {
        let refuse = |slot: &Slot, message| TableError {
            target: Some(slot.target.name().to_string()),
            message,
            errno: errno::EINVAL,
        };
        let mut limits = Limits::default();
        let mut each = Vec::with_capacity(self.slots.len());
        for slot in &self.slots {
            let mut own = Limits::default();
            let spans = slot.target.spans();
            for span in &spans {
                let (device, at) = Limits::of_device(&**span.device);
                // Only its alignment counts here, and a start past the end
                // of the device is refused below.
                own.stack(&device, at.wrapping_add(span.start));
            }
            // The devices' block size, before the target's own hints: what
            // `validate_hardware_logical_block_alignment` looks at.
            each.push(own.logical_block_size);
            slot.target.io_hints(&mut own);
            for span in &spans {
                area_is_valid(span, own.logical_block_size).map_err(|m| refuse(slot, m))?;
            }
            limits.stack(&own, 0);
        }
        self.check_block_alignment(&limits, &each)
            .map_err(|slot| refuse(slot, "table line not aligned to h/w logical block size"))?;
        Ok(limits)
    }

    /// `validate_hardware_logical_block_alignment`: a request aligned to the
    /// mapped device's block size must split at target boundaries into
    /// pieces aligned to each target's (`each`). Returns the target that
    /// breaks it.
    fn check_block_alignment(&self, limits: &Limits, each: &[u32]) -> Result<(), &Slot> {
        let device_sectors = u64::from(limits.logical_block_size / 512);
        let mut next_start = 0u64;
        let mut remaining = 0u64;
        let mut last = None;
        for (slot, lbs) in self.slots.iter().zip(each) {
            last = Some(slot);
            if remaining < slot.len && remaining % u64::from(lbs / 512) != 0 {
                return Err(slot);
            }
            next_start = (next_start + slot.len) % device_sectors;
            remaining = (device_sectors - next_start) % device_sectors;
        }
        match last {
            Some(slot) if remaining != 0 => Err(slot),
            _ => Ok(()),
        }
    }

    /// `dm_table_has_no_data_devices`: every target says which devices it
    /// uses, and none uses any.
    pub fn has_no_data_devices(&self) -> bool {
        self.slots
            .iter()
            .all(|s| s.target.lists_devices() && s.target.spans().is_empty())
    }

    /// `dm_table_supports_discards`.
    pub fn supports_discards(&self) -> bool {
        self.slots.iter().all(|s| match s.target.discards() {
            Discards::Never => false,
            Discards::Always => true,
            Discards::Devices => {
                let spans = s.target.spans();
                !spans.is_empty() && spans.iter().all(|s| s.device.supports_trim())
            }
        })
    }

    /// Some device rotates (`device_is_rotational`).
    pub fn is_rotational(&self) -> bool {
        self.devices.iter().any(|d| d.topology().rotational)
    }

    /// The devices a flush reaches, each once.
    fn flushed(&self) -> Vec<&TcbArc<TableDevice>> {
        let mut out: Vec<&TcbArc<TableDevice>> = Vec::new();
        for slot in self.slots.iter().filter(|s| s.target.flushes()) {
            for span in slot.target.spans() {
                if !out.iter().any(|d| TcbArc::ptr_eq(d, span.device)) {
                    out.push(span.device);
                }
            }
        }
        out
    }

    /// The cache model (`dm_table_supports_flush`): volatile when any
    /// device's is. FUA is native only when every such device has it and no
    /// target transforms the data on its way.
    pub fn capabilities(&self) -> BlockCaps {
        let caps: Vec<BlockCaps> = self
            .flushed()
            .iter()
            .map(|d| d.capabilities())
            .filter(|c| c.volatile_cache)
            .collect();
        BlockCaps {
            volatile_cache: !caps.is_empty(),
            fua: !caps.is_empty()
                && caps.iter().all(|c| c.fua)
                && self.slots.iter().all(|s| s.target.as_crypt().is_none()),
        }
    }

    /// Whether every volatile cache below is really drained by
    /// [`Self::flush`].
    pub fn has_real_flush(&self) -> bool {
        let volatile: Vec<bool> = self
            .flushed()
            .iter()
            .filter(|d| d.capabilities().volatile_cache)
            .map(|d| d.has_real_flush())
            .collect();
        !volatile.is_empty() && volatile.iter().all(|real| *real)
    }

    /// Flush every device below; all are flushed even when one fails.
    pub fn flush(&self) -> Result<(), BlockIoError> {
        self.flushed()
            .iter()
            .map(|d| d.flush())
            .fold(Ok(()), Result::and)
    }

    /// The index of the target holding `sector` (`dm_table_find_target`).
    fn index_at(&self, sector: u64) -> Option<usize> {
        let next = self.slots.partition_point(|s| s.begin <= sector);
        let at = next.checked_sub(1)?;
        let slot = self.slots.get(at)?;
        (sector < slot.begin + slot.len).then_some(at)
    }

    fn slot_at(&self, sector: u64) -> Option<&Slot> {
        self.slots.get(self.index_at(sector)?)
    }

    /// Cut `sectors` from `sector` at target boundaries:
    /// `io(target, sector in it, sectors, sectors done)` for each piece.
    fn split(
        &self,
        sector: u64,
        sectors: u64,
        mut io: impl FnMut(&dyn Target, u64, u64, u64) -> Result<(), BlockIoError>,
    ) -> Result<(), BlockIoError> {
        let end = sector
            .checked_add(sectors)
            .ok_or(BlockIoError::OutOfRange)?;
        if end > self.sectors() {
            return Err(BlockIoError::OutOfRange);
        }
        let mut done = 0;
        while done < sectors {
            let at = sector + done;
            let slot = self.slot_at(at).ok_or(BlockIoError::OutOfRange)?;
            let inside = at - slot.begin;
            let n = (slot.len - inside).min(sectors - done);
            io(&*slot.target, inside, n, done)?;
            done += n;
        }
        Ok(())
    }

    /// Fill `out` (whole sectors) from `sector`.
    pub fn read(&self, sector: u64, out: &mut [u8]) -> Result<(), BlockIoError> {
        self.split(sector, (out.len() / SECTOR) as u64, |t, at, n, done| {
            let from = done as usize * SECTOR;
            t.read(at, &mut out[from..from + n as usize * SECTOR])
        })
    }

    /// Write `data` (whole sectors) at `sector`, durably when `fua`.
    pub fn write(&self, sector: u64, data: &[u8], fua: bool) -> Result<(), BlockIoError> {
        self.split(sector, (data.len() / SECTOR) as u64, |t, at, n, done| {
            let from = done as usize * SECTOR;
            t.write(at, &data[from..from + n as usize * SECTOR], fua)
        })
    }

    /// Discard `sectors` from `sector`.
    pub fn discard(&self, sector: u64, sectors: u64) -> Result<(), BlockIoError> {
        self.split(sector, sectors, |t, at, n, _| t.discard(at, n))
    }
}

/// `device_area_is_invalid`, as the reason a range cannot be used. A device
/// of no size yet (a mapped device without a table) is let through.
fn area_is_valid(span: &Span<'_>, logical_block_size: u32) -> Result<(), &'static str> {
    let size = span.device.sectors();
    if size == 0 {
        return Ok(());
    }
    if span
        .start
        .checked_add(span.len)
        .is_none_or(|end| end > size)
    {
        return Err("device too small for target");
    }
    let block = u64::from(logical_block_size / 512);
    if span.start % block != 0 {
        return Err("start not aligned to h/w logical block size");
    }
    if span.len % block != 0 {
        return Err("len not aligned to h/w logical block size");
    }
    Ok(())
}
