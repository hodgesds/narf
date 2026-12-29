// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Who holds which physical register window (Linux `kernel/resource.c`,
//! the busy regions of `iomem_resource`).
//!
//! `ioremap` says how a range may be mapped and [`crate::ioremap_cap`] what
//! the range is. Neither says whose it is, so without this table two drivers
//! that firmware points at the same registers both get them.
//!
//! - [`reserve`] is `request_mem_region`: one holder per byte, and the
//!   refusal names the holder. The range is free again when the
//!   [`Reservation`] drops, which is what makes a failed probe repeatable.
//! - [`note_bar`] is `pci_request_region`: a function maps its own BAR as
//!   often as it likes, and nobody else may reserve registers inside it.
//! - [`note_fixed`] is for the windows the kernel itself runs on (interrupt
//!   controllers, configuration space), which are never given back.
//!
//! [`crate::ioport`] is the same for I/O ports, in a table of its own.
//!
//! The table is storage of the TCB: rows are plain data, in the arena of
//! [`narf_lib::tcb_arena`], so any protection domain can ask and no driver
//! owns a row. It grows with the lock released.

use core::fmt;
use core::task::Poll;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{tcb_arena_installed, TcbVec};
use narf_lib::waker_list::WakerList;

/// Longest holder name a row keeps.
const NAME_LEN: usize = 48;

/// The name of a holder, kept in the row itself. A name that is too long
/// loses its beginning: the end of a devicetree or ACPI path is the part that
/// tells two devices apart.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct HolderName {
    len: u8,
    bytes: [u8; NAME_LEN],
}

impl HolderName {
    pub fn new(name: &str) -> Self {
        let mut start = name.len().saturating_sub(NAME_LEN);
        while !name.is_char_boundary(start) {
            start += 1;
        }
        let tail = &name.as_bytes()[start..];
        let mut bytes = [0; NAME_LEN];
        bytes[..tail.len()].copy_from_slice(tail);
        Self {
            len: tail.len() as u8,
            bytes,
        }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or("<BAD>")
    }
}

impl fmt::Debug for HolderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for HolderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a range was not reserved.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReserveError {
    /// Empty, or past the end of the address space.
    BadRange,
    /// Somebody holds part of the range (`-EBUSY`).
    Busy(HolderName),
    /// The table could not grow.
    NoMemory,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Kind {
    /// One [`Reservation`].
    Claim,
    /// A [`Reservation`] that is given back soon, which another of its kind
    /// waits for (`IORESOURCE_MUXED`).
    Muxed,
    /// BAR `index` of the PCI function `owner`.
    Bar { owner: u64, index: u8 },
    /// A window of the kernel's own.
    Fixed,
}

impl Kind {
    /// Whether a driver has the range for itself alone.
    fn excludes(self) -> bool {
        matches!(self, Self::Claim | Self::Muxed)
    }
}

#[derive(Copy, Clone, Debug)]
struct Row {
    id: u64,
    start: u64,
    /// One past the last byte.
    end: u64,
    kind: Kind,
    name: HolderName,
}

#[derive(Debug)]
pub(crate) struct Table {
    rows: TcbVec<Row>,
    next: u64,
}

impl Table {
    pub(crate) const fn new() -> Self {
        Self {
            rows: TcbVec::new(),
            next: 0,
        }
    }

    /// The first row that keeps `kind` from having `start..end`. Only a
    /// claim excludes, and is excluded by, everything else. Two BARs do not:
    /// bus code hands out their addresses, and a function may have left an old
    /// one behind. Nor do a BAR and a window of the kernel: the configuration
    /// space below a VMD bridge lies in the BAR of the bridge. Two muxed
    /// claims exclude each other too, but only for as long as one of them is
    /// held, so that is no refusal ([`Self::muxed`]).
    fn conflict(&self, start: u64, end: u64, kind: Kind) -> Option<HolderName> {
        self.rows
            .iter()
            .filter(|row| kind.excludes() || row.kind.excludes())
            .filter(|row| (kind, row.kind) != (Kind::Muxed, Kind::Muxed))
            .find(|row| start < row.end && row.start < end)
            .map(|row| row.name)
    }

    /// Whether a muxed claim holds part of `start..end` now.
    fn muxed(&self, start: u64, end: u64) -> bool {
        self.rows
            .iter()
            .any(|row| row.kind == Kind::Muxed && start < row.end && row.start < end)
    }

    fn insert(&mut self, start: u64, end: u64, kind: Kind, name: HolderName) -> u64 {
        self.next += 1;
        self.rows.push(Row {
            id: self.next,
            start,
            end,
            kind,
            name,
        });
        self.next
    }
}

pub(crate) type Lock = IrqSafeSpinLock<Table>;

static TABLE: Lock = IrqSafeSpinLock::new(Table::new());

/// Run `edit` on the table with room for one more row. The room is made with
/// the lock released, because growing allocates.
///
/// The first rows are older than the arena, and a buffer from before it lies
/// in memory that only the frame may touch. The kernel's next own window
/// moves the rows over, long before a driver asks.
fn with_room<R>(table: &Lock, edit: impl FnOnce(&mut Table) -> R) -> Result<R, ReserveError> {
    // One attempt: an arena that is out of pages is no reason to go on.
    let mut may_move = tcb_arena_installed();
    loop {
        let wanted = {
            let mut held = table.lock();
            let capacity = held.rows.capacity();
            let full = held.rows.len() == capacity;
            if !full && (held.rows.is_arena_backed() || !may_move) {
                return Ok(edit(&mut held));
            }
            if full {
                capacity.saturating_mul(2).max(64)
            } else {
                capacity
            }
        };
        may_move = false;
        let mut other = TcbVec::new();
        other
            .try_reserve_exact(wanted)
            .map_err(|()| ReserveError::NoMemory)?;
        {
            let mut held = table.lock();
            let moves = other.is_arena_backed() && !held.rows.is_arena_backed();
            // Another CPU may have made the room first.
            if other.capacity() > held.rows.len() && (moves || held.rows.capacity() < wanted) {
                other.append(&mut held.rows);
                core::mem::swap(&mut held.rows, &mut other);
            }
        }
        // The old buffer goes back here, after the lock.
        drop(other);
    }
}

fn range(phys: u64, len: u64) -> Result<(u64, u64), ReserveError> {
    match phys.checked_add(len) {
        Some(end) if len != 0 => Ok((phys, end)),
        _ => Err(ReserveError::BadRange),
    }
}

/// The hold of one driver on one range. Dropping it gives the range back.
#[derive(Debug)]
#[must_use = "dropping the reservation gives the range back"]
pub struct Reservation {
    table: &'static Lock,
    id: u64,
    /// Of a muxed claim: who waits for it.
    waiting: Option<&'static WakerList>,
}

impl Reservation {
    /// Hold the range until the kernel stops: for a device that is bound for
    /// good, whose driver has no unbind.
    pub fn keep(self) {
        core::mem::forget(self);
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.table.lock().rows.retain(|row| row.id != self.id);
        if let Some(waiting) = self.waiting {
            waiting.wake_all();
        }
    }
}

/// Reserve `phys..phys + len` for `holder` alone (`request_mem_region`).
pub fn reserve(phys: u64, len: u64, holder: &str) -> Result<Reservation, ReserveError> {
    reserve_in(&TABLE, phys, len, holder)
}

pub(crate) fn reserve_in(
    table: &'static Lock,
    phys: u64,
    len: u64,
    holder: &str,
) -> Result<Reservation, ReserveError> {
    let (start, end) = range(phys, len)?;
    let name = HolderName::new(holder);
    let id = with_room(table, |t| match t.conflict(start, end, Kind::Claim) {
        Some(other) => Err(ReserveError::Busy(other)),
        None => Ok(t.insert(start, end, Kind::Claim, name)),
    })??;
    Ok(Reservation {
        table,
        id,
        waiting: None,
    })
}

/// Reserve the range for a moment, and wait while another muxed claim has
/// part of it. Any other holder is a refusal. `waiting` belongs to `table`.
pub(crate) async fn reserve_muxed_in(
    table: &'static Lock,
    waiting: &'static WakerList,
    start: u64,
    len: u64,
    holder: &str,
) -> Result<Reservation, ReserveError> {
    let (start, end) = range(start, len)?;
    let name = HolderName::new(holder);
    // `None`: a muxed claim is in the way.
    let attempt = || -> Result<Option<u64>, ReserveError> {
        with_room(table, |t| match t.conflict(start, end, Kind::Muxed) {
            Some(other) => Err(ReserveError::Busy(other)),
            None if t.muxed(start, end) => Ok(None),
            None => Ok(Some(t.insert(start, end, Kind::Muxed, name))),
        })?
    };
    let id = core::future::poll_fn(|cx| {
        let mut taken = attempt();
        if matches!(taken, Ok(None)) {
            waiting.add(cx.waker());
            // The holder may have left before this task was on the list.
            taken = attempt();
        }
        match taken {
            Ok(None) => Poll::Pending,
            Ok(Some(id)) => Poll::Ready(Ok(id)),
            Err(error) => Poll::Ready(Err(error)),
        }
    })
    .await?;
    Ok(Reservation {
        table,
        id,
        waiting: Some(waiting),
    })
}

/// Record that the PCI function `owner` maps its BAR `index` at
/// `phys..phys + len`. The function may map it again, and a BAR that was
/// moved replaces its old place. Refused when a driver of another kind
/// reserved part of it.
pub fn note_bar(
    owner: u64,
    index: u8,
    phys: u64,
    len: u64,
    function: &str,
) -> Result<(), ReserveError> {
    note_bar_in(&TABLE, owner, index, phys, len, function)
}

pub(crate) fn note_bar_in(
    table: &'static Lock,
    owner: u64,
    index: u8,
    phys: u64,
    len: u64,
    function: &str,
) -> Result<(), ReserveError> {
    let (start, end) = range(phys, len)?;
    let name = HolderName::new(function);
    let kind = Kind::Bar { owner, index };
    with_room(table, |t| {
        if let Some(other) = t.conflict(start, end, kind) {
            return Err(ReserveError::Busy(other));
        }
        if let Some(row) = t.rows.iter_mut().find(|row| row.kind == kind) {
            row.start = start;
            row.end = end;
        } else {
            t.insert(start, end, kind, name);
        }
        Ok(())
    })?
}

/// The PCI function `owner` left the bus: its BARs decode nothing any more.
pub fn forget_bars(owner: u64) {
    forget_bars_in(&TABLE, owner);
}

pub(crate) fn forget_bars_in(table: &'static Lock, owner: u64) {
    table
        .lock()
        .rows
        .retain(|row| !matches!(row.kind, Kind::Bar { owner: of, .. } if of == owner));
}

/// Record a window that the kernel itself runs on, for good. It is in use
/// whatever the table says, so this never fails. Recording it again changes
/// nothing.
pub fn note_fixed(phys: u64, len: u64, name: &str) {
    note_fixed_in(&TABLE, phys, len, name);
}

pub(crate) fn note_fixed_in(table: &'static Lock, phys: u64, len: u64, name: &str) {
    let Ok((start, end)) = range(phys, len) else {
        return;
    };
    let name = HolderName::new(name);
    let _ = with_room(table, |t| {
        // The same window again, or more of it (VT-d maps its first page, reads
        // how long the block is, and maps the whole).
        let known = t
            .rows
            .iter_mut()
            .find(|row| row.kind == Kind::Fixed && row.start <= start && start < row.end);
        if let Some(row) = known {
            row.end = row.end.max(end);
        } else {
            t.insert(start, end, Kind::Fixed, name);
        }
    });
}

/// One line of `/proc/iomem` or `/proc/ioports`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Region {
    pub start: u64,
    /// The last byte, as Linux prints it.
    pub last: u64,
    pub name: HolderName,
}

/// Every held range, by address.
pub fn snapshot() -> alloc::vec::Vec<Region> {
    snapshot_of(&TABLE)
}

pub(crate) fn snapshot_of(table: &Lock) -> alloc::vec::Vec<Region> {
    let mut regions = alloc::vec::Vec::new();
    loop {
        let rows = table.lock().rows.len();
        // Room first, because nothing may allocate under the lock.
        regions.reserve(rows);
        let held = table.lock();
        if held.rows.len() > regions.capacity() {
            continue;
        }
        regions.extend(held.rows.iter().map(|row| Region {
            start: row.start,
            last: row.end - 1,
            name: row.name,
        }));
        break;
    }
    // Of two that start together the larger comes first.
    regions.sort_unstable_by_key(|region| (region.start, core::cmp::Reverse(region.last)));
    regions
}

#[cfg(feature = "kernel-test")]
#[path = "iomem_tests.rs"]
mod tests;
