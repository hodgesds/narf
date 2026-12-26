// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID 1.11 §6.2.2 Report Descriptor parser.
//!
//! ## Item format (HID 1.11 §5.3 — "Generic Item Format")
//!
//! A descriptor is a flat byte sequence of *items*. There are two
//! item shapes:
//!
//! - **Short item**: 1 prefix byte followed by 0/1/2/4 bytes of
//!   little-endian data. The prefix encodes:
//!
//!   ```text
//!     bits[1:0]  bSize: 0 → 0 data bytes
//!                       1 → 1
//!                       2 → 2
//!                       3 → 4
//!     bits[3:2]  bType: 0=Main, 1=Global, 2=Local, 3=reserved
//!     bits[7:4]  bTag : item-specific opcode
//!   ```
//!
//! - **Long item**: tag 15 (prefix `0xFE`), `bDataSize` byte,
//!   `bLongItemTag`, then `bDataSize` data bytes. The spec reserves
//!   them, and a descriptor with one is refused as in Linux.
//!
//! ## State machine (HID 1.11 §6.2.2.4)
//!
//! Parsing maintains three state registers:
//!
//! - **Global state** — Usage Page, Logical Min/Max, Physical
//!   Min/Max, Unit, Unit Exponent, Report Size, Report ID, Report
//!   Count. Global items mutate this until overwritten or replaced
//!   by Push/Pop. Carries across Main items.
//! - **Local state** — Usage list, Usage Min/Max, Designator
//!   Min/Max/Index, String Min/Max/Index, Delimiter. Local items
//!   accumulate here, and the entire local block is *consumed and
//!   reset* on every Main item. (HID §6.2.2.8.)
//! - **Collection stack** — depth-tracked for diagnostics; each
//!   Main `Collection` item nests a level, `End Collection` pops
//!   one. Application-level collection identifiers are recorded so
//!   higher layers can pick reports by usage (e.g. "find the Touch
//!   Pad Application Collection").
//!
//! ## Output
//!
//! [`parse`] returns a [`ReportDescriptor`] holding an ordered
//! [`Field`] list. Each field captures one Main `Input` / `Output` /
//! `Feature` item with the global+local state at the point of that
//! item, plus the running bit offset within its report so a runtime
//! report decoder can pluck values out without re-walking the
//! descriptor.

extern crate alloc;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Error returned by [`parse`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DescriptorError {
    /// Item prefix says the item extends beyond the buffer end.
    Truncated,
    /// `End Collection` without a matching `Collection`.
    UnbalancedEndCollection,
    /// A collection still open at the end.
    UnclosedCollection,
    /// Push without a matching Pop, or Pop with empty stack.
    PushPopUnderflow,
    /// Push state stack exceeded [`MAX_PUSH_DEPTH`].
    PushTooDeep,
    /// A long item.
    LongItem,
    /// A Global item with a tag the specification does not have.
    UnknownGlobalItem,
    /// `Report ID` 0, or above 255.
    InvalidReportId,
    /// An Input, Output or Feature item whose logical maximum is below its
    /// minimum.
    InvalidLogicalRange,
    /// A delimited set within another, one closed that was not open, or one
    /// still open at the end.
    UnbalancedDelimiter,
    /// More than [`MAX_USAGES`] usages for one Main item.
    TooManyUsages,
    /// `Report Size` above [`MAX_REPORT_SIZE_BITS`], `Report Count`
    /// above [`MAX_USAGES`], or a report whose body is longer than
    /// [`MAX_REPORT_BYTES`].
    ReportTooLarge,
}

/// The outermost collections that [`Field::collection_path`] names. There may
/// be more, as in Linux; what devices have is 4 or 5.
const MAX_PATH: usize = 16;
/// `HID_GLOBAL_STACK_SIZE`.
const MAX_PUSH_DEPTH: usize = 4;
/// `HID_MAX_FIELDS`: of one report. Those past it only take their place in the
/// report.
const MAX_FIELDS: usize = 256;
/// The largest `Report Size`, in bits, that `hid_parser_global` takes.
const MAX_REPORT_SIZE_BITS: u32 = 256;
/// `HID_MAX_USAGES`: the largest `Report Count`, and the most usages that one
/// Main item has.
const MAX_USAGES: u32 = 12288;
/// Longest report body [`parse`] takes: `HID_MAX_BUFFER_SIZE`, less a byte
/// for the report id.
pub const MAX_REPORT_BYTES: u32 = 16384 - 1;

/// HID 1.11 §6.2.2.6 — `Collection` item types.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CollectionKind {
    Physical,
    Application,
    Logical,
    Report,
    NamedArray,
    UsageSwitch,
    UsageModifier,
    Vendor(u8),
}

impl CollectionKind {
    fn from_byte(b: u8) -> Self {
        match b {
            0x00 => CollectionKind::Physical,
            0x01 => CollectionKind::Application,
            0x02 => CollectionKind::Logical,
            0x03 => CollectionKind::Report,
            0x04 => CollectionKind::NamedArray,
            0x05 => CollectionKind::UsageSwitch,
            0x06 => CollectionKind::UsageModifier,
            other => CollectionKind::Vendor(other),
        }
    }
}

/// Which Main-item flavor a [`Field`] came from.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FieldKind {
    /// Device → host (Main `Input` item, prefix tag `0x80`).
    Input,
    /// Host → device (Main `Output` item, prefix tag `0x90`).
    Output,
    /// Device feature config (Main `Feature` item, prefix tag `0xB0`).
    Feature,
}

crate::bitflags_local! {
    /// HID 1.11 §6.2.2.5 — Main-item data bits (Input/Output/Feature).
    pub struct FieldFlags: u32 {
        /// Bit 0. 0 = Data, 1 = Constant (padding).
        const CONSTANT     = 1 << 0;
        /// Bit 1. 0 = Array, 1 = Variable.
        const VARIABLE     = 1 << 1;
        /// Bit 2. 0 = Absolute, 1 = Relative.
        const RELATIVE     = 1 << 2;
        /// Bit 3. 0 = NoWrap, 1 = Wrap.
        const WRAP         = 1 << 3;
        /// Bit 4. 0 = Linear, 1 = NonLinear.
        const NON_LINEAR   = 1 << 4;
        /// Bit 5. 0 = PreferredState, 1 = NoPreferred.
        const NO_PREFERRED = 1 << 5;
        /// Bit 6. 0 = NoNullPosition, 1 = NullState.
        const NULL_STATE   = 1 << 6;
        /// Bit 7. 0 = NonVolatile, 1 = Volatile (Output/Feature only).
        const VOLATILE     = 1 << 7;
        /// Bit 8. 0 = BitField, 1 = BufferedBytes.
        const BUFFERED     = 1 << 8;
    }
}

/// One Input / Output / Feature item with the resolved state at the
/// point that item appeared in the descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub kind: FieldKind,
    pub flags: FieldFlags,
    /// 0 if the descriptor declares no `Report ID` Global item; else
    /// the latest declared ID at this point in the walk.
    pub report_id: u8,
    pub usage_page: u16,
    /// Explicitly-listed usage IDs at this point in the local-state
    /// block, in declaration order. Each entry is `(page, id)` — the
    /// page can differ per usage if the descriptor used the 4-byte
    /// extended-usage form (HID §6.2.2.8).
    pub usages: Vec<(u16, u16)>,
    /// Inclusive `Usage Minimum` … `Usage Maximum` range, if either
    /// was set in this Main item's local-state block.
    pub usage_min: Option<(u16, u16)>,
    pub usage_max: Option<(u16, u16)>,
    pub logical_min: i32,
    pub logical_max: i32,
    pub physical_min: i32,
    pub physical_max: i32,
    pub unit: u32,
    pub unit_exp: i32,
    /// Bits per element.
    pub report_size: u32,
    /// Number of elements.
    pub report_count: u32,
    /// Offset (bits) within this field's report, *not counting* the
    /// optional 1-byte report-id prefix. Decoders skip that byte
    /// before applying the offset.
    pub bit_offset: u32,
    /// Application-level collection path leading to this field, in
    /// outer-to-inner order. Each entry is the `(usage_page,
    /// usage_id)` declared by the enclosing Collection's most-recent
    /// `Usage` Local item. Empty if the field lives at descriptor
    /// top level.
    pub collection_path: Vec<(u16, u16)>,
    /// The item as Linux reads it, where the members above do not.
    pub as_linux: Box<AsLinux>,
}

/// What Linux's `hid_parser_main` makes of an item. The members of
/// [`Field`] stay as the decoders written against them expect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsLinux {
    /// Every usage in the order declared, ranges included: page, first and
    /// last id. A `Usage Page` that came after the usages counts for them
    /// (`hid_concatenate_last_usage_page`).
    pub usage_ranges: Vec<(u16, u16, u16)>,
    /// Logical Minimum and Maximum. The maximum is unsigned, by the size of
    /// its own item, unless the minimum is negative;
    /// [`Field::logical_max`] is always the signed value.
    pub logical_range: (i32, i32),
    /// The same for the physical range.
    pub physical_range: (i32, i32),
    /// The usage of the innermost collection around the item of each kind
    /// (`hid_lookup_collection`), and `(0, 0)` without one.
    pub application: (u16, u16),
    pub physical: (u16, u16),
    pub logical: (u16, u16),
    /// Every Logical collection around the item, outermost first, by its
    /// place among all collections of the descriptor. Items in the same ones
    /// share the list, since a descriptor can have thousands of both.
    pub logical_collections: Arc<[u32]>,
}

/// Parsed report descriptor — the output of [`parse`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportDescriptor {
    pub fields: Vec<Field>,
    /// `true` iff the descriptor declared at least one `Report ID`
    /// Global item. When this is set, every report on the wire
    /// starts with a 1-byte report-id; field decoders must skip it.
    pub has_report_ids: bool,
    /// Top-level Application Collection identifiers, in declaration
    /// order. A modern PTP descriptor declares two: the Touch Pad
    /// (Digitizer / TouchPad) and the Mouse compatibility shim.
    pub top_level_apps: Vec<(u16, u16)>,
    /// Every `Usage` pending when a `Collection` item opened, in
    /// declaration order — one entry per pending Usage at each
    /// collection open, not just the first. This is the raw
    /// material Linux's `hid_scan_report()` inspects when it
    /// assigns a device group (`drivers/hid/hid-core.c`): the scan
    /// checks *each* pending Usage at each collection open, so a
    /// collection declared with several usages contributes all of
    /// them here. A collection with no pending Usage contributes
    /// nothing (matching Linux, whose scan then sees no usage for
    /// it); the collection's own usage as recorded on the
    /// [`Field::collection_path`] of enclosed fields is the first
    /// pending Usage instead.
    pub collections: Vec<(u16, u16)>,
    /// `true` iff some `Collection` opened with the global Usage
    /// Page in force equal to the Sensor page (0x20) and a
    /// Physical (0x00) or Application (0x01) kind. That is the
    /// exact predicate Linux's `hid_scan_collection()` uses to
    /// assign `HID_GROUP_SENSOR_HUB`
    /// (`drivers/hid/hid-core.c:862-870`, torvalds/linux
    /// v7.4-rc5): the page is the *global* page in force at the
    /// Collection open, not the collection usage's own page, and
    /// only Physical / Application kinds count (a Sensor Logical
    /// collection does not). Group assignment in Linux runs the
    /// whole scan first and only then promotes a still-Generic
    /// Synaptics device to RMI, so a sensor-hub device never
    /// takes the RMI group route. The group scan
    /// ([`crate::group::scan_group`]) reads this flag for its
    /// SensorHub branch.
    pub has_sensor_collection: bool,
}

impl ReportDescriptor {
    /// Iterate fields whose `report_id` matches `id`.
    pub fn fields_with_report_id(&self, id: u8) -> impl Iterator<Item = &Field> {
        self.fields.iter().filter(move |f| f.report_id == id)
    }

    /// Whether reports of `kind` start with an id
    /// (`report_enum->numbered`).
    pub fn is_numbered(&self, kind: FieldKind) -> bool {
        self.fields
            .iter()
            .any(|f| f.kind == kind && f.report_id != 0)
    }

    /// Whether every report is at most `max_report` bytes long without its
    /// id. [`parse`] holds all of them to [`MAX_REPORT_BYTES`]; this is for a
    /// transport that takes less (`hid_ll_driver.max_buffer_size`).
    pub fn within_limits(&self, max_report: u32) -> bool {
        let max_bits = max_report.saturating_mul(8);
        self.fields.iter().all(|f| {
            f.bit_offset
                .saturating_add(f.report_size.saturating_mul(f.report_count))
                <= max_bits
        })
    }

    /// `hid_find_max_report` with `hid_report_len`: the longest report of
    /// `kind` in bytes, with its id if it has one.
    pub fn max_report_len(&self, kind: FieldKind) -> usize {
        self.fields
            .iter()
            .filter(|f| f.kind == kind)
            .map(|f| {
                let end = f
                    .bit_offset
                    .saturating_add(f.report_size.saturating_mul(f.report_count));
                end.div_ceil(8) as usize + usize::from(f.report_id != 0)
            })
            .max()
            .unwrap_or(0)
    }

    /// Total bit length of the body of the report with the given
    /// report id (excluding the 1-byte report-id prefix). Useful for
    /// validating that a runtime report has at least the right
    /// length before extraction.
    pub fn report_body_bits(&self, id: u8, kind: FieldKind) -> u32 {
        let mut max_end = 0u32;
        for f in self
            .fields
            .iter()
            .filter(|f| f.report_id == id && f.kind == kind)
        {
            let end = f
                .bit_offset
                .saturating_add(f.report_size.saturating_mul(f.report_count));
            if end > max_end {
                max_end = end;
            }
        }
        max_end
    }
}

// ── Parser ───────────────────────────────────────────────────────

/// HID 1.11 §6.2.2.7 Global items — kept on the parser stack.
#[derive(Clone, Default, Debug)]
struct GlobalState {
    usage_page: u16,
    logical_min: i32,
    logical_max: i32,
    physical_min: i32,
    physical_max: i32,
    /// See [`AsLinux::logical_range`].
    logical_max_linux: i32,
    physical_max_linux: i32,
    unit: u32,
    unit_exp: i32,
    report_size: u32,
    report_count: u32,
    report_id: u8,
}

#[derive(Default, Debug)]
struct LocalState {
    usages: Vec<(u16, u16)>,
    usage_min: Option<(u16, u16)>,
    usage_max: Option<(u16, u16)>,
    ranges: Vec<UsageRange>,
    /// Usage Minimum as it stood in the item.
    minimum: u32,
    /// `usage_index`: how many usages `ranges` has.
    count: u32,
    /// A delimited set is open, and how many there were.
    delimited: bool,
    branches: u32,
}

/// A collection not yet closed.
#[derive(Debug)]
struct OpenCollection {
    kind: CollectionKind,
    /// For [`Field::collection_path`].
    usage: (u16, u16),
    /// `(0, 0)` if it was opened without one.
    declared: (u16, u16),
    /// How many were opened before it.
    number: u32,
}

/// `hid_lookup_collection`.
fn innermost(stack: &[OpenCollection], kind: CollectionKind) -> (u16, u16) {
    stack
        .iter()
        .rev()
        .find(|open| open.kind == kind)
        .map_or((0, 0), |open| open.declared)
}

/// See [`AsLinux::logical_collections`].
fn logical_collections(stack: &[OpenCollection]) -> Arc<[u32]> {
    stack
        .iter()
        .filter(|open| open.kind == CollectionKind::Logical)
        .map(|open| open.number)
        .collect()
}

/// See [`AsLinux::usage_ranges`].
#[derive(Debug)]
struct UsageRange {
    page: u16,
    first: u16,
    last: u16,
    /// The item named a page of its own.
    extended: bool,
}

impl LocalState {
    /// The loop over `hid_add_usage` in `hid_parser_local`: `first` to `last`
    /// as they stood in items of `size` bytes, the last one's.
    fn add_usages(
        &mut self,
        page: u16,
        first: u32,
        last: u32,
        size: usize,
    ) -> Result<(), DescriptorError> {
        let extended = size > 2;
        let mut last = last;
        // "ignoring exceeding usage max", also a maximum below the minimum.
        if last.wrapping_sub(first).wrapping_add(self.count) >= MAX_USAGES {
            last = (MAX_USAGES - self.count)
                .wrapping_add(first)
                .wrapping_sub(1);
            if last == 0 {
                return Err(DescriptorError::TooManyUsages);
            }
        }
        let mut next = first;
        while next <= last {
            // To the end of this page of 65536 ids.
            let end = last.min(next | 0xffff);
            let number = end - next + 1;
            if number > MAX_USAGES - self.count {
                return Err(DescriptorError::TooManyUsages);
            }
            self.count += number;
            self.ranges.push(UsageRange {
                page: if extended { (next >> 16) as u16 } else { page },
                first: next as u16,
                last: end as u16,
                extended,
            });
            let Some(after) = end.checked_add(1) else {
                break;
            };
            next = after;
        }
        Ok(())
    }

    /// Alternative usages, of a second delimited set on, are left out.
    fn alternative(&self) -> bool {
        self.branches > 1
    }

    /// `hid_concatenate_last_usage_page`: from the last usage back, those
    /// that named no page get `page`, up to one that has it already.
    fn usage_ranges(&self, page: u16) -> Vec<(u16, u16, u16)> {
        let mut ranges: Vec<_> = self
            .ranges
            .iter()
            .map(|r| (r.page, r.first, r.last))
            .collect();
        for (range, declared) in ranges.iter_mut().zip(&self.ranges).rev() {
            if declared.extended {
                continue;
            }
            if range.0 == page {
                break;
            }
            range.0 = page;
        }
        ranges
    }
}

/// Walk a HID Report Descriptor, returning the parsed structure.
///
/// The sizes in it are the device's word. What Linux's `hid_open_report`
/// refuses is refused, so that a caller may allocate by
/// [`ReportDescriptor::report_body_bits`] and [`Field::report_count`]. Devices
/// known to send such a descriptor have it corrected first
/// ([`crate::fixup::apply`]).
pub fn parse(blob: &[u8]) -> Result<ReportDescriptor, DescriptorError> {
    let mut fields: Vec<Field> = Vec::new();
    let mut top_level_apps: Vec<(u16, u16)> = Vec::new();
    let mut collections: Vec<(u16, u16)> = Vec::new();
    let mut has_sensor_collection = false;

    let mut global = GlobalState::default();
    let mut local = LocalState::default();
    let mut globals_stack: Vec<GlobalState> = Vec::new();
    let mut collection_stack: Vec<OpenCollection> = Vec::new();
    let mut opened = 0u32;
    // The Logical ones on the stack, once an item asked for them.
    let mut logical: Option<Arc<[u32]>> = None;
    // Bit offsets indexed by `report_id` — kept per (id, kind).
    // Kind is encoded as 0/1/2 for Input/Output/Feature.
    let mut bit_offsets: [Vec<(u8, u32)>; 3] = Default::default();
    let mut has_report_ids = false;

    if blob.is_empty() {
        return Err(DescriptorError::Truncated);
    }
    let mut i = 0usize;
    while i < blob.len() {
        let prefix = blob[i];
        // Tag 15 of any type is a long item (`fetch_item`).
        if prefix >> 4 == 0xF {
            return Err(DescriptorError::LongItem);
        }
        let size_code = prefix & 0x03;
        let size = match size_code {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 4,
            _ => unreachable!(),
        };
        if i + 1 + size > blob.len() {
            return Err(DescriptorError::Truncated);
        }
        let item_type = (prefix >> 2) & 0x03;
        let tag = (prefix >> 4) & 0x0F;
        // Read item data: little-endian; sign-extension is decided
        // per-item based on which item it is (logical/physical
        // min/max are signed; usage values are unsigned).
        let raw_u: u32 = match size {
            0 => 0,
            1 => blob[i + 1] as u32,
            2 => u16::from_le_bytes([blob[i + 1], blob[i + 2]]) as u32,
            4 => u32::from_le_bytes([blob[i + 1], blob[i + 2], blob[i + 3], blob[i + 4]]),
            _ => unreachable!(),
        };
        // Sign-extended view for items that take signed data.
        let raw_s: i32 = match size {
            0 => 0,
            1 => (raw_u as i8) as i32,
            2 => (raw_u as i16) as i32,
            4 => raw_u as i32,
            _ => unreachable!(),
        };

        match item_type {
            // ── Main items (HID §6.2.2.4) ─────────────────────
            0 => {
                match tag {
                    // Input
                    0x8 | 0x9 | 0xB => {
                        let kind = match tag {
                            0x8 => FieldKind::Input,
                            0x9 => FieldKind::Output,
                            _ => FieldKind::Feature,
                        };
                        let logical: &Arc<[u32]> =
                            logical.get_or_insert_with(|| logical_collections(&collection_stack));
                        emit_field(
                            &mut fields,
                            &global,
                            &local,
                            &collection_stack,
                            logical,
                            kind,
                            raw_u,
                            &mut bit_offsets,
                        )?;
                        local = LocalState::default();
                    }
                    // Collection
                    0xA => {
                        // Sensor-hub group signal (see
                        // `has_sensor_collection` on
                        // `ReportDescriptor`): Linux keys it on the
                        // global Usage Page in force here and the
                        // Collection kind, not on the pending
                        // Usage list.
                        if global.usage_page == crate::usage::sensor::PAGE
                            && matches!(
                                CollectionKind::from_byte(raw_u as u8),
                                CollectionKind::Physical | CollectionKind::Application
                            )
                        {
                            has_sensor_collection = true;
                        }
                        // Record every Usage pending at this
                        // Collection open (see `collections` on
                        // `ReportDescriptor`): the scan set Linux
                        // inspects for group assignment.
                        let kind = CollectionKind::from_byte(raw_u as u8);
                        collections.extend(local.usages.iter().copied());
                        let declared = local
                            .usage_ranges(global.usage_page)
                            .first()
                            .map(|&(page, id, _)| (page, id));
                        let usage = declared.unwrap_or((global.usage_page, 0));
                        if matches!(kind, CollectionKind::Application)
                            && collection_stack.is_empty()
                        {
                            top_level_apps.push(usage);
                        }
                        collection_stack.push(OpenCollection {
                            kind,
                            usage,
                            declared: declared.unwrap_or((0, 0)),
                            number: opened,
                        });
                        opened += 1;
                        logical = None;
                        local = LocalState::default();
                    }
                    // End Collection
                    0xC => {
                        if collection_stack.pop().is_none() {
                            return Err(DescriptorError::UnbalancedEndCollection);
                        }
                        logical = None;
                        local = LocalState::default();
                    }
                    _ => {
                        // Reserved / unknown main-item tag — discard local state per spec.
                        local = LocalState::default();
                    }
                }
            }
            // ── Global items (HID §6.2.2.7) ───────────────────
            1 => match tag {
                0x0 => global.usage_page = raw_u as u16,
                0x1 => global.logical_min = raw_s,
                0x2 => {
                    global.logical_max = raw_s;
                    global.logical_max_linux = if global.logical_min < 0 {
                        raw_s
                    } else {
                        raw_u as i32
                    };
                }
                0x3 => global.physical_min = raw_s,
                0x4 => {
                    global.physical_max = raw_s;
                    global.physical_max_linux = if global.physical_min < 0 {
                        raw_s
                    } else {
                        raw_u as i32
                    };
                }
                0x5 => global.unit_exp = decode_unit_exponent(raw_s),
                0x6 => global.unit = raw_u,
                0x7 => {
                    if raw_u > MAX_REPORT_SIZE_BITS {
                        return Err(DescriptorError::ReportTooLarge);
                    }
                    global.report_size = raw_u;
                }
                0x8 => {
                    global.report_id = u8::try_from(raw_u)
                        .ok()
                        .filter(|&id| id != 0)
                        .ok_or(DescriptorError::InvalidReportId)?;
                    has_report_ids = true;
                }
                0x9 => {
                    if raw_u > MAX_USAGES {
                        return Err(DescriptorError::ReportTooLarge);
                    }
                    global.report_count = raw_u;
                }
                0xA => {
                    if globals_stack.len() >= MAX_PUSH_DEPTH {
                        return Err(DescriptorError::PushTooDeep);
                    }
                    globals_stack.push(global.clone());
                }
                0xB => {
                    global = globals_stack
                        .pop()
                        .ok_or(DescriptorError::PushPopUnderflow)?;
                }
                _ => return Err(DescriptorError::UnknownGlobalItem),
            },
            // ── Local items (HID §6.2.2.8) ────────────────────
            2 => match tag {
                // Usage and Usage Minimum. 1- or 2-byte form: just the usage id,
                // page = current. 4-byte form: high 16 bits = page, low 16 =
                // usage.
                0x0 if !local.alternative() => {
                    if local.count >= MAX_USAGES {
                        return Err(DescriptorError::TooManyUsages);
                    }
                    local.usages.push(usage_of(&global, raw_u, size));
                    local.add_usages(global.usage_page, raw_u, raw_u, size)?;
                }
                0x1 if !local.alternative() => {
                    local.usage_min = Some(usage_of(&global, raw_u, size));
                    local.minimum = raw_u;
                }
                0x2 if !local.alternative() => {
                    local.usage_max = Some(usage_of(&global, raw_u, size));
                    let first = local.minimum;
                    local.add_usages(global.usage_page, first, raw_u, size)?;
                }
                // Delimiter: "we treat items before the first delimiter as
                // global to all usage sets", and take the first set.
                0xA => {
                    if local.delimited == (raw_u != 0) {
                        return Err(DescriptorError::UnbalancedDelimiter);
                    }
                    local.delimited = raw_u != 0;
                    local.branches += u32::from(local.delimited);
                }
                _ => { /* Designator/String — accepted but unused */ }
            },
            // ── Reserved (3) ──────────────────────────────────
            _ => {}
        }

        i += 1 + size;
    }
    if !collection_stack.is_empty() {
        return Err(DescriptorError::UnclosedCollection);
    }
    if local.delimited {
        return Err(DescriptorError::UnbalancedDelimiter);
    }

    Ok(ReportDescriptor {
        fields,
        has_report_ids,
        top_level_apps,
        collections,
        has_sensor_collection,
    })
}

/// The usage in a Local item of `size` bytes.
fn usage_of(global: &GlobalState, raw: u32, size: usize) -> (u16, u16) {
    if size == 4 {
        ((raw >> 16) as u16, raw as u16)
    } else {
        (global.usage_page, raw as u16)
    }
}

/// Decode a Unit Exponent global item (HID 1.11 §6.2.2.7).
///
/// The item is defined as a plain signed integer — exponent −7
/// stored as a byte is 0xF9 (−3 is 0xFD). In the field, though, many devices
/// store it as a two's-complement *nibble*, reusing the Unit
/// item's exponent code table (0x0D = −3, 0x0E = −2, 0x0F = −1):
/// the official HID Descriptor Tool writes that form, Microsoft's
/// sensor descriptors use it, and real firmware (Intel ISH sensor
/// hubs included) ships it. Linux hid-core accepts both, and so
/// do we: a value confined to the low nibble is read as a signed
/// nibble; anything wider is taken as the signed integer it is.
fn decode_unit_exponent(raw: i32) -> i32 {
    if raw & !0xF == 0 {
        if raw & 0x8 != 0 {
            raw - 16
        } else {
            raw
        }
    } else {
        raw
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_field(
    fields: &mut Vec<Field>,
    global: &GlobalState,
    local: &LocalState,
    collection_stack: &[OpenCollection],
    logical_collections: &Arc<[u32]>,
    kind: FieldKind,
    flag_bits: u32,
    bit_offsets: &mut [Vec<(u8, u32)>; 3],
) -> Result<(), DescriptorError> {
    let (min, max) = (global.logical_min, global.logical_max_linux);
    // "Handle both signed and unsigned cases properly"
    if (min < 0 && max < min) || (min >= 0 && (max as u32) < min as u32) {
        return Err(DescriptorError::InvalidLogicalRange);
    }
    let kind_idx = match kind {
        FieldKind::Input => 0,
        FieldKind::Output => 1,
        FieldKind::Feature => 2,
    };
    let bucket = &mut bit_offsets[kind_idx];
    let id = global.report_id;
    let cur = match bucket.iter_mut().find(|(rid, _)| *rid == id) {
        Some(slot) => slot.1,
        None => {
            bucket.push((id, 0));
            0
        }
    };
    let bits = global
        .report_size
        .checked_mul(global.report_count)
        .ok_or(DescriptorError::ReportTooLarge)?;
    let new_cur = cur
        .checked_add(bits)
        .filter(|&end| end <= MAX_REPORT_BYTES * 8)
        .ok_or(DescriptorError::ReportTooLarge)?;
    if let Some(slot) = bucket.iter_mut().find(|(rid, _)| *rid == id) {
        slot.1 = new_cur;
    }

    // Padding has no usages and does not count. "too many fields in report":
    // one past the limit is taken for padding.
    let known = fields
        .iter()
        .filter(|f| f.kind == kind && f.report_id == id && !f.as_linux.usage_ranges.is_empty())
        .count();
    let padding = LocalState::default();
    let (local, flag_bits) = if known >= MAX_FIELDS && !local.ranges.is_empty() {
        (&padding, flag_bits | FieldFlags::CONSTANT.bits())
    } else {
        (local, flag_bits)
    };
    fields.push(Field {
        kind,
        flags: FieldFlags(flag_bits),
        report_id: id,
        usage_page: global.usage_page,
        usages: local.usages.clone(),
        usage_min: local.usage_min,
        usage_max: local.usage_max,
        logical_min: global.logical_min,
        logical_max: global.logical_max,
        physical_min: global.physical_min,
        physical_max: global.physical_max,
        unit: global.unit,
        unit_exp: global.unit_exp,
        report_size: global.report_size,
        report_count: global.report_count,
        bit_offset: cur,
        collection_path: collection_stack
            .iter()
            .take(MAX_PATH)
            .map(|open| open.usage)
            .collect(),
        as_linux: Box::new(AsLinux {
            usage_ranges: local.usage_ranges(global.usage_page),
            logical_range: (global.logical_min, global.logical_max_linux),
            physical_range: (global.physical_min, global.physical_max_linux),
            application: innermost(collection_stack, CollectionKind::Application),
            physical: innermost(collection_stack, CollectionKind::Physical),
            logical: innermost(collection_stack, CollectionKind::Logical),
            logical_collections: Arc::clone(logical_collections),
        }),
    });
    Ok(())
}
