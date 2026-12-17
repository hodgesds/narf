// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AML OpRegion + Field accessors.
//!
//! Provides storage and read-only access for `OpRegion` and `Field`
//! declarations parsed from DSDT/SSDT AML tables.
//!
//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/acpica/exfield.c::acpi_ex_read_data_from_field and
//! exfldio.c::{acpi_ex_extract_from_field,acpi_ex_field_datum_io} for typed
//! wide fields and bit extraction. Independently implemented Rust; field-size
//! limits and supported region forms remain NARF policy.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::{full_path, AmlError, NameValue};
use crate::{read_name_string, read_pkg_length, try_read_simple_value, Parser};

#[path = "oregion_checked.rs"]
mod checked;
pub use checked::{read_field_checked, write_field_checked};
#[path = "ec_checked.rs"]
mod ec_checked;
#[cfg(feature = "kernel-test")]
#[path = "oregion_test_scope.rs"]
mod test_scope;
#[cfg(feature = "kernel-test")]
pub(crate) use test_scope::TestRegions;

// ── Public types ─────────────────────────────────────────────────────────────

/// Address-space kind for an OpRegion.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RegionSpace {
    SystemMemory,
    SystemIO,
    PciConfig,
    EmbeddedCtl,
    SmBus,
    SystemCmos,
    PciBarTarget,
    Ipmi,
    GeneralPurposeIO,
    GenericSerialBus,
    Pcc,
    /// Anything we don't decode.
    Other(u8),
}

impl RegionSpace {
    fn from_u8(b: u8) -> Self {
        match b {
            0 => RegionSpace::SystemMemory,
            1 => RegionSpace::SystemIO,
            2 => RegionSpace::PciConfig,
            3 => RegionSpace::EmbeddedCtl,
            4 => RegionSpace::SmBus,
            5 => RegionSpace::SystemCmos,
            6 => RegionSpace::PciBarTarget,
            7 => RegionSpace::Ipmi,
            8 => RegionSpace::GeneralPurposeIO,
            9 => RegionSpace::GenericSerialBus,
            10 => RegionSpace::Pcc,
            n => RegionSpace::Other(n),
        }
    }
}

/// One captured OpRegion.
///
/// `offset` and `length` are the already-evaluated TermArg results.
/// Only flat integer-literal TermArgs are captured at parse time;
/// computed expressions produce `offset=0, length=0` stubs.
#[derive(Clone, Debug)]
pub struct OpRegionInfo {
    pub path: String,
    pub space: RegionSpace,
    pub offset: u64,
    pub length: u64,
}

/// One Field item with its bit-extent inside the parent region.
#[derive(Clone, Debug)]
pub struct FieldInfo {
    /// Absolute path to the field name.
    pub path: String,
    /// Absolute path to the parent OpRegion (for plain Field) or
    /// the data register (for IndexField — the field's "region"
    /// is conceptually `_INDIRECT_`; reads/writes route through
    /// `index_field` below).
    pub region_path: String,
    pub bit_offset: u64,
    pub bit_length: u64,
    /// ACPI access-type: 0=AnyAcc 1=ByteAcc 2=WordAcc 3=DWordAcc 4=QWordAcc
    pub access_kind: u8,
    /// ACPI UpdateRule (FieldFlags bits 5..=6):
    ///   0 = Preserve     (read-modify-write, default)
    ///   1 = WriteAsOnes  (unmodified bits = 1)
    ///   2 = WriteAsZeros (unmodified bits = 0)
    pub update_rule: u8,
    /// FieldFlags bit4: requires the ACPI Global Lock. Checked accessors
    /// refuse it until that firmware lock owner is implemented.
    pub lock_rule: bool,
    /// `Some` when this field belongs to an IndexField (audit
    /// #7 full impl). Reads write the field's byte offset to the
    /// index register, then read the data register; writes write
    /// the offset then the value.
    pub index_field: Option<IndexFieldRef>,
    /// `Some` when this field belongs to a BankField. Each access
    /// first writes `bank_value` to the bank-selector register so
    /// that the parent region exposes the right bank window
    /// (ACPI 6.5 §19.6.8). Without this pre-write reads/writes
    /// land in whichever bank firmware happened to leave selected.
    pub bank_field: Option<BankFieldRef>,
}

/// Index/data register pair for an IndexField member.
#[derive(Clone, Debug)]
pub struct IndexFieldRef {
    pub index_reg_path: String,
    pub data_reg_path: String,
}

/// Bank-selector reference for a BankField member. Mirrors
/// ACPICA `ACPI_FIELD_INFO::Bank{RegisterObj,Value}` — before
/// each access the interpreter writes `bank_value` to the named
/// bank field to select the addressed bank window within the
/// parent OpRegion. See ACPICA `exfldio.c:AcpiExSetupRegion`.
#[derive(Clone, Debug)]
pub struct BankFieldRef {
    /// Absolute path of the bank-selector field.
    pub bank_reg_path: String,
    /// Constant value written before each access.
    pub bank_value: u64,
}

/// Errors from `read_field`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FieldAccessError {
    NoField,
    NoRegion,
    Unsupported,
    /// Field bit-length > 64. `read_field` returns `u64` only.
    TooWide,
    /// An EmbeddedControl transaction did not complete in time: the
    /// EC never cleared IBF / set OBF within `EC_TIMEOUT_MS`, or the
    /// EC's global lock could not be taken. Linux's
    /// `acpi_ec_space_handler` (drivers/acpi/ec.c) turns the
    /// transaction's `-ETIME` into `AE_TIME`, which aborts the AML
    /// method; this is that error, kept distinct from a missing EC
    /// (`Unsupported`) so a transient EC stall is not a zero read.
    Timeout,
}

// ── Static storage ────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct RegionArgs {
    path: String,
    scope: String,
    offset: core::ops::Range<usize>,
    length: core::ops::Range<usize>,
}
static DEFERRED_REGIONS: IrqSafeSpinLock<Vec<RegionArgs>> = IrqSafeSpinLock::new(Vec::new());
// Bound nested operand/Field cycles as well as concurrent unresolved accesses.
static REGION_RESOLUTIONS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
struct Resolution;
impl Drop for Resolution {
    fn drop(&mut self) {
        REGION_RESOLUTIONS.fetch_sub(1, Ordering::Release);
    }
}

static REGIONS: IrqSafeSpinLock<Vec<OpRegionInfo>> = IrqSafeSpinLock::new(Vec::new());

static FIELDS: IrqSafeSpinLock<Vec<FieldInfo>> = IrqSafeSpinLock::new(Vec::new());

/// The `Connection()` in force for a Field unit (ACPI 6.5 §19.6.15):
/// the resource template a GeneralPurposeIo / GenericSerialBus field
/// talks through, inline or as a reference to a named buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldConnection {
    /// `Connection(GpioIo(...){...})`: the template bytes.
    Inline(Vec<u8>),
    /// `Connection(NAME)`: absolute path of a Name holding the template.
    Named(String),
}

/// Connection of a Field unit, with the unit's pin index: its position
/// among the fields since that `Connection()` (ACPICA
/// `pin_number_index`, dsfield.c), which is what a GeneralPurposeIo
/// handler receives as the address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldConnectionInfo {
    pub connection: FieldConnection,
    pub pin_index: u16,
}

/// Field path -> connection, kept beside `FIELDS` so `FieldInfo`'s
/// shape is unchanged.
static FIELD_CONNECTIONS: IrqSafeSpinLock<Vec<(String, FieldConnectionInfo)>> =
    IrqSafeSpinLock::new(Vec::new());

/// A GeneralPurposeIo OpRegion handler (Linux
/// `acpi_gpio_adr_space_handler`): `region_path` names the region (its
/// scope is the GPIO controller device), `connection` is the decoded
/// template bytes, `pin_index`/`bits` select the pins, and `write` is
/// `Some(value)` for a write. Returns the value read (bit 0 = first
/// pin), or 0 for a write.
pub type GpioRegionHandler = fn(
    region_path: &str,
    connection: &[u8],
    pin_index: u16,
    bits: u16,
    write: Option<u64>,
) -> Result<u64, FieldAccessError>;

static GPIO_REGION_HANDLER: IrqSafeSpinLock<Option<GpioRegionHandler>> = IrqSafeSpinLock::new(None);

/// Install the GeneralPurposeIo OpRegion handler (the GPIO driver does
/// this once its controllers are registered).
pub fn register_gpio_region_handler(handler: GpioRegionHandler) {
    *GPIO_REGION_HANDLER.lock() = Some(handler);
}

/// The connection recorded for the Field unit at `path`.
pub fn field_connection(path: &str) -> Option<FieldConnectionInfo> {
    FIELD_CONNECTIONS
        .lock()
        .iter()
        .find(|(p, _)| p == path)
        .map(|(_, c)| c.clone())
}

/// The `AccessAs` attribute in force for a Field unit (ACPICA dsfield.c
/// `info->attribute` / `info->access_length`): the SMBus or
/// GenericSerialBus protocol (`AttribByte` = 0x06, `AttribBlock` = 0x0A,
/// ...) and, for `AttribBytes(n)` / `AttribRawBytes(n)`, the byte count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FieldAccessAttrib {
    pub attribute: u8,
    pub access_length: u8,
}

/// Field path -> `AccessAs` attribute, for units declared after an
/// `AccessAs` with a nonzero attribute. Kept beside `FIELDS` like
/// `FIELD_CONNECTIONS`.
static FIELD_ATTRIBS: IrqSafeSpinLock<Vec<(String, FieldAccessAttrib)>> =
    IrqSafeSpinLock::new(Vec::new());

/// The `AccessAs` attribute recorded for the Field unit at `path`.
pub fn field_access_attrib(path: &str) -> Option<FieldAccessAttrib> {
    FIELD_ATTRIBS
        .lock()
        .iter()
        .find(|(p, _)| p == path)
        .map(|(_, a)| *a)
}

/// Bytes in the SMBus field transfer buffer: Status, Length, Data[32]
/// (ACPICA acconfig.h `ACPI_SMBUS_BUFFER_SIZE`).
pub const SMBUS_BUFFER_SIZE: usize = 34;
/// Bytes in the IPMI field transfer buffer: Status, Length, Data[64]
/// (ACPICA acconfig.h `ACPI_IPMI_BUFFER_SIZE`).
pub const IPMI_BUFFER_SIZE: usize = 66;

/// One SMBus or IPMI field access, as ACPICA `acpi_ex_read_serial_bus` /
/// `acpi_ex_write_serial_bus` hand it to the region handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SerialAccess {
    /// `true` for a field write (`Store(BUFF, FLD)`).
    pub write: bool,
    /// Region offset plus the field's byte offset (ACPICA evregion.c
    /// `address`): SMBus target address in bits 15..8 and command in
    /// 7..0; IPMI NetFn in bits 15..8 and command in 7..0.
    pub address: u64,
    /// The field's `AccessAs` protocol (SMBus only; IPMI ignores it).
    pub attrib: FieldAccessAttrib,
}

/// An SMBus or IPMI OpRegion handler. `buffer` is the whole transfer
/// buffer (`SMBUS_BUFFER_SIZE` or `IPMI_BUFFER_SIZE` bytes): on a write it
/// holds the caller's request, and on return it holds the status byte,
/// length and data that AML reads back. An `Err` aborts the AML
/// operation, as an ACPICA handler failure does.
pub type SerialRegionHandler = fn(
    region: &OpRegionInfo,
    access: SerialAccess,
    buffer: &mut [u8],
) -> Result<(), FieldAccessError>;

static SMBUS_REGION_HANDLER: IrqSafeSpinLock<Option<SerialRegionHandler>> =
    IrqSafeSpinLock::new(None);
static IPMI_REGION_HANDLER: IrqSafeSpinLock<Option<SerialRegionHandler>> =
    IrqSafeSpinLock::new(None);

/// Install the SMBus OpRegion handler (the SMBus host driver does this
/// once its controller is up).
pub fn register_smbus_region_handler(handler: SerialRegionHandler) {
    *SMBUS_REGION_HANDLER.lock() = Some(handler);
}

/// Install the IPMI OpRegion handler (Linux `acpi_ipmi`; the BMC driver
/// does this once its system interface answers).
pub fn register_ipmi_region_handler(handler: SerialRegionHandler) {
    *IPMI_REGION_HANDLER.lock() = Some(handler);
}

fn serial_handler(space: RegionSpace) -> Option<(SerialRegionHandler, usize)> {
    match space {
        RegionSpace::SmBus => (*SMBUS_REGION_HANDLER.lock()).map(|h| (h, SMBUS_BUFFER_SIZE)),
        RegionSpace::Ipmi => (*IPMI_REGION_HANDLER.lock()).map(|h| (h, IPMI_BUFFER_SIZE)),
        _ => None,
    }
}

/// SMBus / IPMI field access (ACPICA exserial.c): bypass the byte-unit
/// field machinery and hand the handler a fixed-size buffer. A read
/// returns the buffer the handler filled; a write copies the source in
/// first (truncated or zero-padded to the buffer size) and returns the
/// same buffer, which the handler updated with status and response.
/// `None` when the field is not a plain Field of an SMBus or IPMI region
/// or no handler is installed, so the caller keeps its previous
/// behaviour (a stub that reads 0).
fn serial_field_access(
    field: &FieldInfo,
    region: &OpRegionInfo,
    write: Option<&[u8]>,
) -> Option<Result<Vec<u8>, FieldAccessError>> {
    if field.index_field.is_some() || field.bank_field.is_some() {
        return None;
    }
    let (handler, size) = serial_handler(region.space)?;
    let Some(address) = region.offset.checked_add(field.bit_offset / 8) else {
        return Some(Err(FieldAccessError::Unsupported));
    };
    let mut buffer = alloc::vec![0u8; size];
    if let Some(source) = write {
        let n = source.len().min(size);
        buffer[..n].copy_from_slice(&source[..n]);
    }
    let access = SerialAccess {
        write: write.is_some(),
        address,
        attrib: field_access_attrib(&field.path).unwrap_or_default(),
    };
    Some(handler(region, access, &mut buffer).map(|()| buffer))
}

/// `true` when `path` is a Field unit of an SMBus or IPMI region with a
/// handler installed: reads return the transfer buffer, writes need a
/// Buffer source and give the updated buffer back
/// (`write_serial_field`).
pub fn is_serial_field(path: &str) -> bool {
    let Some(field) = field_for(path) else {
        return false;
    };
    if field.index_field.is_some() || field.bank_field.is_some() {
        return false;
    }
    region_for(&field.region_path).is_some_and(|r| serial_handler(r.space).is_some())
}

/// Write `data` to an SMBus or IPMI field and return the transfer buffer
/// as the handler left it (ACPICA `acpi_ex_write_serial_bus`; AML reads it
/// back with `Store(Store(BUFF, FLD), BUFF)`). `None` when `path` is not
/// such a field (see `is_serial_field`).
pub fn write_serial_field(path: &str, data: &[u8]) -> Option<Result<Vec<u8>, FieldAccessError>> {
    let field = field_for(path)?;
    let region = region_for(&field.region_path)?;
    serial_field_access(&field, &region, Some(data))
}

// ── PCC regions (ACPICA dsfield.c / exfield.c) ──────────────────────────────

/// A PCC OpRegion handler (Linux `acpi_pcc_address_space_handler`).
/// `buffer` is the region's internal buffer, `region.length` bytes: the
/// handler sends it to the subspace `region.offset` names and leaves the
/// platform's answer in it.
pub type PccRegionHandler =
    fn(region: &OpRegionInfo, buffer: &mut [u8]) -> Result<(), FieldAccessError>;

static PCC_REGION_HANDLER: IrqSafeSpinLock<Option<PccRegionHandler>> = IrqSafeSpinLock::new(None);

/// Region path -> internal buffer. ACPICA gives each PCC region one
/// zeroed buffer of the region's length; field reads and writes go to it.
static PCC_BUFFERS: IrqSafeSpinLock<Vec<(String, Vec<u8>)>> = IrqSafeSpinLock::new(Vec::new());

/// Largest PCC region buffered; PCC regions are a subspace's
/// communication space, a page or so.
const PCC_MAX_REGION: u64 = 0x1_0000;

/// Install the PCC OpRegion handler (Linux `acpi_init_pcc`).
pub fn register_pcc_region_handler(handler: PccRegionHandler) {
    *PCC_REGION_HANDLER.lock() = Some(handler);
}

/// ACPICA `MASTER_SUBSPACE_COMMAND`: a write that touches the command
/// word (bytes 8..=11 after the signature) runs the handler.
fn pcc_is_command(byte_offset: usize) -> bool {
    (8..=11).contains(&byte_offset)
}

/// The region of a plain PCC Field unit.
fn pcc_region(field: &FieldInfo) -> Option<OpRegionInfo> {
    if field.index_field.is_some() || field.bank_field.is_some() {
        return None;
    }
    region_for(&field.region_path).filter(|r| r.space == RegionSpace::Pcc)
}

/// Byte offset and byte length of a PCC field: ACPICA uses the field's
/// base byte offset and its bit length rounded up to bytes.
fn pcc_span(field: &FieldInfo) -> (usize, usize) {
    (
        (field.bit_offset / 8) as usize,
        field.bit_length.div_ceil(8) as usize,
    )
}

/// Run `f` on the region's internal buffer, creating it on first use.
fn with_pcc_buffer<R>(
    region: &OpRegionInfo,
    f: impl FnOnce(&mut Vec<u8>) -> R,
) -> Result<R, FieldAccessError> {
    if region.length == 0 || region.length > PCC_MAX_REGION {
        return Err(FieldAccessError::Unsupported);
    }
    let mut buffers = PCC_BUFFERS.lock();
    let i = match buffers.iter().position(|(p, _)| *p == region.path) {
        Some(i) => i,
        None => {
            buffers.push((
                region.path.clone(),
                alloc::vec![0u8; region.length as usize],
            ));
            buffers.len() - 1
        }
    };
    Ok(f(&mut buffers[i].1))
}

/// `true` when `path` is a plain Field unit of a PCC region.
pub fn is_pcc_field(path: &str) -> bool {
    field_for(path).is_some_and(|f| pcc_region(&f).is_some())
}

/// Read a PCC field from the internal buffer (no handler call). `None`
/// when `path` is not a PCC field.
pub fn read_pcc_field(path: &str) -> Option<Result<Vec<u8>, FieldAccessError>> {
    let field = field_for(path)?;
    let region = pcc_region(&field)?;
    let (off, len) = pcc_span(&field);
    Some(
        with_pcc_buffer(&region, |buf| buf.get(off..off + len).map(<[u8]>::to_vec))
            .and_then(|b| b.ok_or(FieldAccessError::Unsupported)),
    )
}

/// Write a PCC field into the internal buffer; a write to the command
/// word then hands the whole buffer to the PCC handler and keeps what
/// it returns. `data` is cut or zero-extended to the field's length.
/// With no handler installed the write is only buffered.
pub fn write_pcc_field(path: &str, data: &[u8]) -> Option<Result<(), FieldAccessError>> {
    let field = field_for(path)?;
    let region = pcc_region(&field)?;
    Some(pcc_write(&field, &region, data))
}

fn pcc_write(
    field: &FieldInfo,
    region: &OpRegionInfo,
    data: &[u8],
) -> Result<(), FieldAccessError> {
    let (off, len) = pcc_span(field);
    let snapshot = with_pcc_buffer(region, |buf| {
        let dst = buf.get_mut(off..off + len)?;
        dst.fill(0);
        let n = data.len().min(len);
        dst[..n].copy_from_slice(&data[..n]);
        Some(buf.clone())
    })?
    .ok_or(FieldAccessError::Unsupported)?;
    if !pcc_is_command(off) {
        return Ok(());
    }
    let Some(handler) = *PCC_REGION_HANDLER.lock() else {
        return Ok(());
    };
    let mut buffer = snapshot;
    handler(region, &mut buffer)?;
    with_pcc_buffer(region, |buf| *buf = buffer)
}

/// Lengths of the region tables, for taking back a failed table load.
#[derive(Debug)]
pub(crate) struct RegionMark {
    regions: usize,
    fields: usize,
    deferred: usize,
}

pub(crate) fn region_mark() -> RegionMark {
    RegionMark {
        regions: REGIONS.lock().len(),
        fields: FIELDS.lock().len(),
        deferred: DEFERRED_REGIONS.lock().len(),
    }
}

/// Drop every region and field registered since `mark`.
pub(crate) fn region_rollback(mark: RegionMark) {
    REGIONS.lock().truncate(mark.regions);
    FIELDS.lock().truncate(mark.fields);
    DEFERRED_REGIONS.lock().truncate(mark.deferred);
    let fields = FIELDS.lock();
    FIELD_CONNECTIONS
        .lock()
        .retain(|(path, _)| fields.iter().any(|f| f.path == *path));
    FIELD_ATTRIBS
        .lock()
        .retain(|(path, _)| fields.iter().any(|f| f.path == *path));
    drop(fields);
    let regions = REGIONS.lock();
    PCC_BUFFERS
        .lock()
        .retain(|(path, _)| regions.iter().any(|r| r.path == *path));
}

// ── Registration ──────────────────────────────────────────────────────────────

/// Register an `OpRegion` declaration.
pub fn register_region(info: OpRegionInfo) {
    REGIONS.lock().push(info);
}

/// Register a `Field` declaration.
pub fn register_field(info: FieldInfo) {
    FIELDS.lock().push(info);
}

// ── Lookup ────────────────────────────────────────────────────────────────────

/// Look up an `OpRegion` by absolute path.
pub fn region_for(path: &str) -> Option<OpRegionInfo> {
    let mut region = REGIONS.lock().iter().find(|r| r.path == path).cloned()?;
    if region.length != 0 {
        return Some(region);
    }
    let args = DEFERRED_REGIONS
        .lock()
        .iter()
        .find(|r| r.path == path)
        .cloned()?;
    let active = REGION_RESOLUTIONS.fetch_add(1, Ordering::Acquire);
    let _resolution = Resolution;
    if active >= crate::MAX_METHOD_CALL_DEPTH as usize {
        return None;
    }
    let evaluate = |range: &core::ops::Range<usize>| match crate::eval::load_argument(
        &crate::load::bytes(range).ok()?,
        &args.scope,
    )
    .ok()?
    {
        crate::Value::Integer(value) => Some(value),
        _ => None,
    };
    let offset = evaluate(&args.offset)?;
    let length = evaluate(&args.length)?;
    if length == 0 || offset.checked_add(length).is_none() {
        return None;
    }
    region.offset = offset;
    region.length = length;
    // Publish only a complete evaluated pair; no region lock is held while
    // an address operand reads another field or resolves its parent region.
    if let Some(saved) = REGIONS.lock().iter_mut().find(|r| r.path == path) {
        *saved = region.clone();
    }
    Some(region)
}

/// Look up a `Field` by absolute path.
pub fn field_for(path: &str) -> Option<FieldInfo> {
    FIELDS.lock().iter().find(|f| f.path == path).cloned()
}

/// Call `f` on every registered `OpRegionInfo`.
pub fn for_each_region<F: FnMut(&OpRegionInfo)>(mut f: F) {
    let g = REGIONS.lock();
    for r in g.iter() {
        f(r);
    }
}

/// Call `f` on every registered `FieldInfo`.
pub fn for_each_field<F: FnMut(&FieldInfo)>(mut f: F) {
    let g = FIELDS.lock();
    for fi in g.iter() {
        f(fi);
    }
}

// ── Hardware read helpers ─────────────────────────────────────────────────────

/// Map a `SystemMemory` OperationRegion address for CPU access.
///
/// AML `SystemMemory` regions were reached by casting the physical address
/// straight to a pointer, which only worked because the kernel identity-mapped
/// low memory. Both architectures have now dropped that map — aarch64 kept
/// this passthrough until its boot identity window went away, and AML is evaluated at RUNTIME (EC
/// hotkeys, thermal zones) — potentially with a user CR3 active — so these
/// accesses must go through a mapping that exists in every address space.
///
/// Mapped `Device` (uncached): a SystemMemory region may be real MMIO, and
/// treating device registers as write-back cacheable would be wrong. A region
/// that is genuinely RAM is merely slower this way, which is the right trade
/// for a path evaluated a handful of times per event.
///
/// `ioremap` caches by range, so repeated evaluations of the same region reuse
/// one window rather than leaking VA space.
fn sysmem_ptr(phys: u64, width_bytes: usize) -> Option<*mut u8> {
    // SAFETY: the address comes from firmware's own OperationRegion
    // declaration; AML owns the window it describes.
    let mapping = unsafe {
        narf_memory::ioremap::ioremap(
            phys,
            width_bytes as u64,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .ok()?;
    Some(mapping.va() as *mut u8)
}

/// Read `out.len()` bytes of a `SystemMemory` region at `phys` a byte at a
/// time through the same uncached window as field access (ACPICA
/// `acpi_ex_region_read`, used by `Load` from an OpRegion). `false` when
/// the range cannot be mapped.
pub(crate) fn read_system_memory(phys: u64, out: &mut [u8]) -> bool {
    if out.is_empty() {
        return true;
    }
    if phys.checked_add(out.len() as u64).is_none() {
        return false;
    }
    let Some(base) = sysmem_ptr(phys, out.len()) else {
        return false;
    };
    for (i, b) in out.iter_mut().enumerate() {
        // SAFETY: `sysmem_ptr` mapped `[phys, phys + out.len())`.
        *b = unsafe { core::ptr::read_volatile(base.add(i)) };
    }
    true
}

/// MMIO read of `width_bytes` at physical address `phys`.
///
/// # Safety
/// `phys` must be a valid physical address; it is mapped here.
unsafe fn mmio_read(phys: u64, width_bytes: usize) -> u64 {
    // Unmappable region reads as all-ones — the ACPI convention for absent
    // hardware, and far better than dereferencing a raw physical address.
    let Some(base) = sysmem_ptr(phys, width_bytes) else {
        return u64::MAX;
    };
    let phys = base as u64;
    // SAFETY: caller guarantees mapping.
    unsafe {
        match width_bytes {
            1 => core::ptr::read_volatile(phys as *const u8) as u64,
            2 => core::ptr::read_volatile(phys as *const u16) as u64,
            4 => core::ptr::read_volatile(phys as *const u32) as u64,
            8 => core::ptr::read_volatile(phys as *const u64),
            _ => {
                // Byte-by-byte fallback for any other width.
                let mut val = 0u64;
                for i in 0..width_bytes.min(8) {
                    let b = core::ptr::read_volatile((phys + i as u64) as *const u8);
                    val |= (b as u64) << (i * 8);
                }
                val
            }
        }
    }
}

/// I/O port read for x86_64.
#[cfg(target_arch = "x86_64")]
unsafe fn io_in(port: u16, width_bytes: usize) -> u64 {
    // SAFETY: caller ensures port is a valid I/O port.
    unsafe {
        match width_bytes {
            1 => {
                let val: u8;
                core::arch::asm!(
                    "in al, dx",
                    in("dx") port,
                    out("al") val,
                    options(nomem, nostack)
                );
                val as u64
            }
            2 => {
                let val: u16;
                core::arch::asm!(
                    "in ax, dx",
                    in("dx") port,
                    out("ax") val,
                    options(nomem, nostack)
                );
                val as u64
            }
            _ => {
                let val: u32;
                core::arch::asm!(
                    "in eax, dx",
                    in("dx") port,
                    out("eax") val,
                    options(nomem, nostack)
                );
                val as u64
            }
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
unsafe fn io_in(_port: u16, _width_bytes: usize) -> u64 {
    0
}

/// MMIO write of `width_bytes` at physical address `phys`.
///
/// # Safety
/// `phys` must be a valid physical address; it is mapped here.
unsafe fn mmio_write(phys: u64, width_bytes: usize, val: u64) {
    // An unmappable region drops the write rather than scribbling on a raw
    // physical address.
    let Some(base) = sysmem_ptr(phys, width_bytes) else {
        return;
    };
    let phys = base as u64;
    // SAFETY: caller guarantees mapping.
    unsafe {
        match width_bytes {
            1 => core::ptr::write_volatile(phys as *mut u8, val as u8),
            2 => core::ptr::write_volatile(phys as *mut u16, val as u16),
            4 => core::ptr::write_volatile(phys as *mut u32, val as u32),
            8 => core::ptr::write_volatile(phys as *mut u64, val),
            _ => {
                for i in 0..width_bytes.min(8) {
                    let b = ((val >> (i * 8)) & 0xff) as u8;
                    core::ptr::write_volatile((phys + i as u64) as *mut u8, b);
                }
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn io_out(port: u16, width_bytes: usize, val: u64) {
    // SAFETY: caller ensures port is a valid I/O port.
    unsafe {
        match width_bytes {
            1 => core::arch::asm!(
                "out dx, al",
                in("dx") port,
                in("al") val as u8,
                options(nomem, nostack)
            ),
            2 => core::arch::asm!(
                "out dx, ax",
                in("dx") port,
                in("ax") val as u16,
                options(nomem, nostack)
            ),
            _ => core::arch::asm!(
                "out dx, eax",
                in("dx") port,
                in("eax") val as u32,
                options(nomem, nostack)
            ),
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
unsafe fn io_out(_port: u16, _width_bytes: usize, _val: u64) {}

// ── Embedded Controller (audit #4 real impl) ───────────────────────
//
// Per ACPI 6.5 §12. The EC provides a 256-byte address space
// accessed through two I/O ports: a command/status port and a
// data port (typically 0x66 + 0x62 on PC laptops). Field reads
// land in `read_ec_byte`/`write_ec_byte` against the byte offset
// declared by the AML Field {} block.
//
// Protocol:
//   READ:  write 0x80 to cmd  → wait IBF=0
//          write offset to data
//          wait OBF=1
//          read data port → returned byte
//   WRITE: write 0x81 to cmd  → wait IBF=0
//          write offset to data → wait IBF=0
//          write value to data → wait IBF=0
//
// Status bits (read from command port): bit 0 = OBF (EC has
// data ready for host), bit 1 = IBF (host wrote, EC hasn't
// drained yet).

#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const EC_CMD_READ: u8 = 0x80;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const EC_CMD_WRITE: u8 = 0x81;
/// `BE_EC = 0x82` — ACPI 6.5 §12.3.3. Burst-enable; the EC answers
/// with the 0x90 acknowledgement in the data register (OBF set).
#[allow(dead_code)] // x86_64-only port protocol
const EC_CMD_BURST_ENABLE: u8 = 0x82;
/// `BD_EC = 0x83` — ACPI 6.5 §12.3.4. Burst-disable; no data byte.
#[allow(dead_code)] // x86_64-only port protocol
const EC_CMD_BURST_DISABLE: u8 = 0x83;
/// `RD_EC = 0x84` — ACPI 6.5 §12.3.5. Host asks EC "what event
/// fired?" and the EC returns a single byte naming the _Qxx
/// handler (e.g. 0x33 → invoke `_Q33` from the EC's AML scope).
/// Issued from the SCI handler when SCI_EVT (bit 5 of EC status)
/// is asserted; the AML interpreter then runs the named query.
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const EC_CMD_QUERY: u8 = 0x84;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const EC_SC_OBF: u8 = 0x01;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const EC_SC_IBF: u8 = 0x02;
/// `EC_SC_BURST` (bit 4 of status) — the EC is in burst mode.
#[allow(dead_code)] // x86_64-only port protocol
const EC_SC_BURST: u8 = 1 << 4;
/// `EC_SC_SCI_EVT` (bit 5 of status) — set by the EC to signal
/// that one or more _Qxx events are pending; cleared when the
/// host issues EC_CMD_QUERY and drains the response.
pub const EC_SC_SCI_EVT: u8 = 1 << 5;
/// ACPI 6.5 §5.2.15: an EC command is bounded by T_EC (~10 ms
/// typical); 100 ms wedge threshold.
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const EC_TIMEOUT_MS: u64 = 100;

static EC_PORTS: narf_lib::sync::IrqSafeSpinLock<Option<(u16, u16)>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Configure the EC's (data, status_cmd) port addresses. Called
/// once during parse_namespace from `discover_ec_ports`.
pub fn set_ec_ports(data: u16, cmd: u16) {
    *EC_PORTS.lock() = Some((data, cmd));
}

/// Read the EC's (data, status_cmd) port addresses. `None` when
/// `discover_ec_ports` ran without finding two Io descriptors in
/// the EC's _CRS (or when no PNP0C09 was present).
pub fn ec_ports() -> Option<(u16, u16)> {
    *EC_PORTS.lock()
}

// ── Shared EC transaction gate (issue #913) ───────────────────────
//
// ONE gate for every multi-step EC command stream in the tree:
//   - this module's EmbeddedControl access units (`ec_read_unit` /
//     `ec_write_unit`, the checked Field path) and `ec_query`
//     (AML EmbeddedControl field access + the AML-side SCI drain),
//   - the `ec` facade's `read_byte` / `write_byte` / `query` /
//     `burst_enable` / `burst_disable`,
//   - the platform driver's `AcpiEc::{read_byte, write_byte, query}`
//     (which used to carry its own per-instance gate).
//
// Why shared: the EC has ONE command register and ONE data register
// (ACPI 6.5 §12.3) — there is no per-caller transaction context, so
// two command streams interleaved mid-sequence are necessarily
// interpreted against one state machine and corrupt each other.
// The platform gate alone could never exclude the AML paths, and
// the AML paths had no gate at all. On SMP the interleave is real:
// both paths spin (they never yield mid-transaction), so two CPUs
// can run two transactions concurrently.
//
// Semantics mirror the old platform gate: spin with interrupts
// ENABLED (transactions wait up to 100 ms per IBF/OBF step, and
// masking interrupts for a whole EC round-trip is what the old
// GLOBAL_EC lock did wrong). TASK CONTEXT ONLY — no IRQ handler
// may acquire it: an IRQ-context acquirer spinning while the
// interrupted task held the gate would deadlock a single CPU.
// That invariant already holds: the SCI ISR only records bits and
// wakes the drain task, and every EC transaction in-tree runs
// from task context.
//
// Scope notes:
// - Single port reads (`ec_status`, facade `status`) are NOT gated:
//   one read is already atomic; there is no sequence to interleave.
// - An EmbeddedControl OpRegion access unit is ONE span under this
//   gate, as in Linux's `acpi_ec_space_handler` (drivers/acpi/ec.c):
//   the gate is taken once for every byte of the unit, and a
//   multi-byte unit (`bits > 8`) is bracketed by BE_EC … BD_EC
//   ([`ec_unit_span`]). The strict checked Field path holds the gate
//   the same way across a whole Field ([`ec_burst_span`]).
// - The ec facade's standalone `burst_enable` / `burst_disable` take
//   the gate per call, so a span built from them is not atomic; the
//   OpRegion path above does not use them.
// - Nothing that can re-enter EC runs while the gate is held:
//   query-drain handlers and `_Qxx` methods run only after the query
//   transaction returns.
static EC_TXN_GATE: AtomicBool = AtomicBool::new(false);

/// Whether every EC transaction also takes the ACPI global lock: the EC
/// device's `_GLK` (`acpi_ec->global_lock`), set by the platform EC driver.
static EC_GLOBAL_LOCK: AtomicBool = AtomicBool::new(false);

/// `ACPI_EC_UDELAY_GLK`: `acpi_acquire_global_lock(1000, ..)`, milliseconds.
const EC_GLK_TIMEOUT_MS: u16 = 1000;

/// Make EC transactions take the global lock (`_GLK` = 1) or not.
pub fn set_ec_global_lock(on: bool) {
    EC_GLOBAL_LOCK.store(on, Ordering::Release);
}

/// Whether EC transactions take the global lock.
pub fn ec_global_lock() -> bool {
    EC_GLOBAL_LOCK.load(Ordering::Acquire)
}

/// An EC transaction could not take the global lock within
/// `ACPI_EC_UDELAY_GLK` (Linux fails it with -ENODEV).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EcGlobalLockTimeout;

/// RAII holder for [`EC_TXN_GATE`], and for the global lock when the EC
/// uses it. Only constructible via [`acquire_ec_txn_gate`] /
/// [`try_acquire_ec_txn_gate`].
#[derive(Debug)]
pub struct EcTxnGate {
    global_lock: bool,
}

impl Drop for EcTxnGate {
    fn drop(&mut self) {
        EC_TXN_GATE.store(false, Ordering::Release);
        if self.global_lock {
            let _ = crate::sync::release_global_lock();
        }
    }
}

/// Take the global lock when the EC uses it, then spin until the shared EC
/// transaction gate is ours (`acpi_ec_transaction`,
/// `acpi_ec_space_handler`). The global lock is taken first, never while
/// the gate is held: its wait may yield, and an AML method holding `\_GL`
/// takes the gate for an EC field with the lock already its own.
pub fn acquire_ec_txn_gate() -> Result<EcTxnGate, EcGlobalLockTimeout> {
    let global_lock = ec_global_lock();
    if global_lock && crate::sync::acquire_global_lock(EC_GLK_TIMEOUT_MS) != Ok(true) {
        return Err(EcGlobalLockTimeout);
    }
    while EC_TXN_GATE
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    Ok(EcTxnGate { global_lock })
}

/// Non-blocking attempt on the shared EC transaction gate (and the global
/// lock, when the EC uses it). `None` when another transaction holds
/// either. Test hook; production transactions use the blocking
/// [`acquire_ec_txn_gate`].
pub fn try_acquire_ec_txn_gate() -> Option<EcTxnGate> {
    let global_lock = ec_global_lock();
    if global_lock && crate::sync::acquire_global_lock(0) != Ok(true) {
        return None;
    }
    match EC_TXN_GATE.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed) {
        Ok(_) => Some(EcTxnGate { global_lock }),
        Err(_) => {
            if global_lock {
                let _ = crate::sync::release_global_lock();
            }
            None
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn ec_wait_ibf_clear() -> Result<(), FieldAccessError> {
    let (_data, cmd) = match *EC_PORTS.lock() {
        Some(p) => p,
        None => return Err(FieldAccessError::Unsupported),
    };
    // responsive_spin_until ticks sleep_pumps so cursor/FB stay
    // alive while the EC drains its input buffer.
    let done = narf_scheduler::responsive_spin_until(
        // SAFETY: cmd port owned by this driver, validated at EC
        // discovery time.
        // SAFETY: Valid memory or trusted environment
        || unsafe { io_in(cmd, 1) } as u8 & EC_SC_IBF == 0,
        narf_time::Deadline::after_ms(EC_TIMEOUT_MS),
    );
    if done {
        Ok(())
    } else {
        Err(FieldAccessError::Timeout)
    }
}

#[cfg(target_arch = "x86_64")]
fn ec_wait_obf_set() -> Result<(), FieldAccessError> {
    let (_data, cmd) = match *EC_PORTS.lock() {
        Some(p) => p,
        None => return Err(FieldAccessError::Unsupported),
    };
    // responsive_spin_until ticks sleep_pumps so cursor/FB stay
    // alive while the EC fills its output buffer.
    let done = narf_scheduler::responsive_spin_until(
        // SAFETY: same.
        || unsafe { io_in(cmd, 1) } as u8 & EC_SC_OBF != 0,
        narf_time::Deadline::after_ms(EC_TIMEOUT_MS),
    );
    if done {
        Ok(())
    } else {
        Err(FieldAccessError::Timeout)
    }
}

/// One EmbeddedControl read access unit: `width` RD_EC transactions
/// from EC offset `first`, run as a single gated (and, when multi-byte,
/// burst) span. See [`ec_unit_span`].
fn ec_read_unit(first: u64, width: usize) -> Result<u64, FieldAccessError> {
    ec_unit_span(
        width,
        ec_burst_enable_under_gate,
        ec_burst_disable_under_gate,
        || ec_unit_read(first, width, ec_read_byte_under_gate),
    )
}

/// One EmbeddedControl write access unit: `width` WR_EC transactions
/// from EC offset `first`, as one span. See [`ec_unit_span`].
fn ec_write_unit(first: u64, width: usize, val: u64) -> Result<(), FieldAccessError> {
    ec_unit_span(
        width,
        ec_burst_enable_under_gate,
        ec_burst_disable_under_gate,
        || ec_unit_write(first, width, val, ec_write_byte_under_gate),
    )
}

/// Run one EmbeddedControl access unit of `width` bytes as ONE span, as
/// Linux's `acpi_ec_space_handler` (drivers/acpi/ec.c) does: the shared
/// transaction gate (and the global lock, when the EC uses it) is taken
/// once and held across every byte transaction of the unit, so no other
/// EC command stream can slip between them, and a multi-byte unit is
/// bracketed by burst-enable / burst-disable ([`ec_burst_span`]).
///
/// `burst_enable` / `burst_disable` / `body` run with the gate held and
/// must not take it themselves. A gate (global-lock) timeout fails the
/// access with [`FieldAccessError::Timeout`] (-ENODEV in Linux).
pub(crate) fn ec_unit_span<T>(
    width: usize,
    burst_enable: impl FnOnce() -> Result<(), FieldAccessError>,
    burst_disable: impl FnOnce() -> Result<(), FieldAccessError>,
    body: impl FnOnce() -> Result<T, FieldAccessError>,
) -> Result<T, FieldAccessError> {
    let _gate = acquire_ec_txn_gate().map_err(|_| FieldAccessError::Timeout)?;
    ec_burst_span(width, burst_enable, burst_disable, body)
}

/// Bracket a `width`-byte EC span with burst mode when it is multi-byte
/// (`bits > 8` in Linux's `acpi_ec_space_handler`): BE_EC before the
/// first byte transaction, BD_EC after the last one — also when `body`
/// fails part-way, so the EC never stays in burst mode. A single-byte
/// span runs `body` alone. As in Linux, a burst-enable/-disable failure
/// does not fail the access: burst only shortens the EC's response
/// latency, and every byte transaction still polls IBF/OBF itself.
///
/// The caller holds the shared EC transaction gate across this call.
pub(crate) fn ec_burst_span<R>(
    width: usize,
    burst_enable: impl FnOnce() -> Result<(), FieldAccessError>,
    burst_disable: impl FnOnce() -> Result<(), FieldAccessError>,
    body: impl FnOnce() -> R,
) -> R {
    let burst = width > 1;
    if burst {
        let _ = burst_enable();
    }
    let result = body();
    if burst {
        let _ = burst_disable();
    }
    result
}

/// BE_EC under the held gate (Linux `acpi_ec_burst_enable`): issue the
/// command, then drain the EC's 0x90 acknowledgement so the next RD_EC
/// does not mistake it for the byte it asked for.
#[cfg(target_arch = "x86_64")]
fn ec_burst_enable_under_gate() -> Result<(), FieldAccessError> {
    let (data, cmd) = match *EC_PORTS.lock() {
        Some(p) => p,
        None => return Err(FieldAccessError::Unsupported),
    };
    ec_wait_ibf_clear()?;
    // SAFETY: ports owned by EC driver path; established at boot.
    unsafe {
        io_out(cmd, 1, EC_CMD_BURST_ENABLE as u64);
    }
    ec_wait_obf_set()?;
    // SAFETY: same. The value is the burst acknowledgement (0x90).
    let _ack = unsafe { io_in(data, 1) };
    Ok(())
}

/// BD_EC under the held gate (Linux `acpi_ec_burst_disable`): issued only
/// while the status register reports burst mode.
#[cfg(target_arch = "x86_64")]
fn ec_burst_disable_under_gate() -> Result<(), FieldAccessError> {
    let (_data, cmd) = match *EC_PORTS.lock() {
        Some(p) => p,
        None => return Err(FieldAccessError::Unsupported),
    };
    // SAFETY: ports owned by EC driver path; a status read has no
    // side effects.
    let status = unsafe { io_in(cmd, 1) } as u8;
    if status & EC_SC_BURST == 0 {
        return Ok(());
    }
    ec_wait_ibf_clear()?;
    // SAFETY: same.
    unsafe {
        io_out(cmd, 1, EC_CMD_BURST_DISABLE as u64);
    }
    ec_wait_ibf_clear()
}

#[cfg(target_arch = "x86_64")]
fn ec_read_byte_under_gate(offset: u8) -> Result<u8, FieldAccessError> {
    let (data, cmd) = match *EC_PORTS.lock() {
        Some(p) => p,
        None => return Err(FieldAccessError::Unsupported),
    };
    ec_wait_ibf_clear()?;
    // SAFETY: ports owned by EC driver path; established at boot.
    unsafe {
        io_out(cmd, 1, EC_CMD_READ as u64);
    }
    ec_wait_ibf_clear()?;
    // SAFETY: same.
    unsafe {
        io_out(data, 1, offset as u64);
    }
    ec_wait_obf_set()?;
    // SAFETY: same.
    Ok(unsafe { io_in(data, 1) } as u8)
}

#[cfg(target_arch = "x86_64")]
fn ec_write_byte_under_gate(offset: u8, val: u8) -> Result<(), FieldAccessError> {
    let (data, cmd) = match *EC_PORTS.lock() {
        Some(p) => p,
        None => return Err(FieldAccessError::Unsupported),
    };
    ec_wait_ibf_clear()?;
    // SAFETY: ports owned by EC driver path; established at boot.
    unsafe {
        io_out(cmd, 1, EC_CMD_WRITE as u64);
    }
    ec_wait_ibf_clear()?;
    // SAFETY: same.
    unsafe {
        io_out(data, 1, offset as u64);
    }
    ec_wait_ibf_clear()?;
    // SAFETY: same.
    unsafe {
        io_out(data, 1, val as u64);
    }
    ec_wait_ibf_clear()?;
    Ok(())
}

#[cfg(not(target_arch = "x86_64"))]
fn ec_read_byte_under_gate(_offset: u8) -> Result<u8, FieldAccessError> {
    Err(FieldAccessError::Unsupported)
}

#[cfg(not(target_arch = "x86_64"))]
fn ec_write_byte_under_gate(_offset: u8, _val: u8) -> Result<(), FieldAccessError> {
    Err(FieldAccessError::Unsupported)
}

#[cfg(not(target_arch = "x86_64"))]
fn ec_burst_enable_under_gate() -> Result<(), FieldAccessError> {
    Err(FieldAccessError::Unsupported)
}

#[cfg(not(target_arch = "x86_64"))]
fn ec_burst_disable_under_gate() -> Result<(), FieldAccessError> {
    Err(FieldAccessError::Unsupported)
}

// ── EC_QUERY (audit #4 / ACPI 6.5 §12.3.5) ─────────────────────────
//
// The SCI handler issues EC_CMD_QUERY when the EC asserts
// SCI_EVT in the status byte; the EC then drains one queued
// event from its FIFO and returns the _Qxx index. Index 0 means
// "no events left" (driver stops draining).

/// Read the EC status byte (status/command port). Caller checks
/// `EC_SC_SCI_EVT` to decide whether to issue [`ec_query`].
#[cfg(target_arch = "x86_64")]
pub fn ec_status() -> Result<u8, FieldAccessError> {
    let (_data, cmd) = match *EC_PORTS.lock() {
        Some(p) => p,
        None => return Err(FieldAccessError::Unsupported),
    };
    // SAFETY: ports owned by EC driver path.
    Ok(unsafe { io_in(cmd, 1) } as u8)
}

#[cfg(not(target_arch = "x86_64"))]
pub fn ec_status() -> Result<u8, FieldAccessError> {
    Err(FieldAccessError::Unsupported)
}

/// Drain one pending _Qxx event from the EC. Returns the query
/// code (0x00-0xFF) — the AML interpreter looks up `_Q{code:02X}`
/// in the EC's scope and invokes it. A return value of 0 means
/// "no more events"; the SCI handler stops draining at that point.
#[cfg(target_arch = "x86_64")]
pub fn ec_query() -> Result<u8, FieldAccessError> {
    // Shared gate (#913): the command → data sequence must not
    // interleave with any other EC transaction.
    let _gate = acquire_ec_txn_gate().map_err(|_| FieldAccessError::Timeout)?;
    let (data, cmd) = match *EC_PORTS.lock() {
        Some(p) => p,
        None => return Err(FieldAccessError::Unsupported),
    };
    ec_wait_ibf_clear()?;
    // SAFETY: ports owned by EC driver path.
    unsafe {
        io_out(cmd, 1, EC_CMD_QUERY as u64);
    }
    ec_wait_obf_set()?;
    // SAFETY: same.
    Ok(unsafe { io_in(data, 1) } as u8)
}

#[cfg(not(target_arch = "x86_64"))]
pub fn ec_query() -> Result<u8, FieldAccessError> {
    Err(FieldAccessError::Unsupported)
}

// ── GenericSerialBus dispatcher hook (audit #5 real impl) ──────────
//
// AML's OperationRegion(..., GenericSerialBus, ...) field reads /
// writes route through a fn-pointer registered at boot by the
// driver crate that owns the relevant bus (drivers/i2c for I2C-
// attached devices). aml can't depend on drivers/i2c directly
// without a cycle (i2c → aml for namespace walks); the hook
// inverts the dependency.
//
// The dispatcher receives the *OpRegion path* (which is enough
// for the dispatcher to walk back up to the parent device, read
// its I2cSerialBus / SpiSerialBus _CRS, and route to the right
// bus instance), the byte offset within the region, the access
// width, and Some(value) on writes / None on reads.
//
// Returns the read value (always 0 for writes).

/// Operation kind for the dispatcher.
#[derive(Copy, Clone, Debug)]
pub enum GsbOp {
    Read { width: usize },
    Write { width: usize, value: u64 },
}

/// Dispatcher signature. `region_path` lets the implementation
/// walk back to the parent device's _CRS. `byte_offset` is the
/// bit_offset/8 from the AML field declaration. Returns the
/// read value or 0 on write/error.
pub type GsbDispatcher = fn(region_path: &str, byte_offset: u64, op: GsbOp) -> u64;

static GSB_DISPATCHER: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Install the GenericSerialBus dispatcher. Boot-only — call
/// once during driver init. drivers/i2c registers the I2C
/// handler at Stage::Device after its bus registry is up.
pub fn set_gsb_dispatcher(d: GsbDispatcher) {
    GSB_DISPATCHER.store(d as usize, core::sync::atomic::Ordering::Release);
}

fn gsb_dispatch(region_path: &str, byte_offset: u64, op: GsbOp) -> u64 {
    let p = GSB_DISPATCHER.load(core::sync::atomic::Ordering::Acquire);
    if p == 0 {
        return 0;
    }
    // SAFETY: p was stored via `set_gsb_dispatcher` from a valid
    // GsbDispatcher fn pointer; static lifetime is the kernel's.
    // SAFETY: Valid memory or trusted environment
    let f: GsbDispatcher = unsafe { core::mem::transmute(p) };
    f(region_path, byte_offset, op)
}

// ── PciConfig ECAM address resolution ────────────────────────────────────────

/// Resolve a PciConfig OpRegion's effective ECAM byte address.
///
/// Walks the parent chain from `region.path` to recover
/// (segment, bus, device, function), then computes:
///
///   `ecam_base + ((segment << 28) | (bus << 20) | (device << 15) | (function << 12)) + region.offset`
///
/// Returns `None` when no `_ADR` ancestor is found, when the ECAM base is
/// unavailable, when the namespace lookup fails, or when the ECAM
/// address computation overflows (SEC-F5).
fn resolve_pci_config_addr(region: &OpRegionInfo) -> Option<u64> {
    // mcfg_ecam_base is segment-0's base; we default segment to 0.
    let ecam_base = narf_acpi::mcfg_ecam_base()?;

    // Strip the last segment of region.path to get the enclosing device scope.
    // e.g. "\\_SB.PCI0.GPP0.RGN0" → "\\_SB.PCI0.GPP0"
    let parent_path = {
        let p = &region.path;
        match p.rfind('.') {
            Some(dot) => &p[..dot],
            // Root-relative single-component path — no device ancestor possible.
            None => return None,
        }
    };

    // Walk the ancestor chain looking for Device nodes with _ADR / _BBN / _SEG.
    let mut adr_val: Option<u64> = None; // _ADR on the enclosing device
    let mut bbn_val: Option<u64> = None; // _BBN bus number
    let mut seg_val: u64 = 0; // _SEG segment, default 0

    let mut current = String::from(parent_path);
    loop {
        // Check if this node is a Device.
        let node = crate::find_node(&current)?;
        if node.kind == crate::NodeKind::Device {
            // Try to read _ADR from this device (first one found wins).
            if adr_val.is_none() {
                let mut adr_path = current.clone();
                adr_path.push_str("._ADR");
                if let Some(n) = crate::find_node(&adr_path) {
                    if let Some(crate::NameValue::Integer(v)) = n.value {
                        adr_val = Some(v);
                    }
                }
            }

            // Try to read _BBN (bus number) from this device.
            if bbn_val.is_none() {
                let mut bbn_path = current.clone();
                bbn_path.push_str("._BBN");
                if let Some(n) = crate::find_node(&bbn_path) {
                    if let Some(crate::NameValue::Integer(v)) = n.value {
                        bbn_val = Some(v);
                    }
                }
            }

            // Try to read _SEG (segment) from this device.
            {
                let mut seg_path = current.clone();
                seg_path.push_str("._SEG");
                if let Some(n) = crate::find_node(&seg_path) {
                    if let Some(crate::NameValue::Integer(v)) = n.value {
                        seg_val = v & 0xFFFF;
                    }
                }
            }

            // Done once we have both _ADR and _BBN.
            if adr_val.is_some() && bbn_val.is_some() {
                break;
            }
        }

        // Walk up one level.
        match current.rfind('.') {
            Some(dot) => {
                current = String::from(&current[..dot]);
            }
            None => {
                // Reached root — stop.
                break;
            }
        }
    }

    let adr = adr_val?;
    // _BBN may be absent for bridges that inherit bus 0.
    let bus = bbn_val.unwrap_or(0) & 0xFF;
    let device = (adr >> 16) & 0x1F;
    let func = adr & 0x7;

    // ECAM offset per PCIe spec: bus[27:20] | device[19:15] | func[14:12]
    let ecam_offset = (seg_val << 28) | (bus << 20) | (device << 15) | (func << 12);
    // Checked: a wrapping ECAM address would silently address the
    // wrong device's config space (SEC-F5 offset-overflow check).
    ecam_base
        .checked_add(ecam_offset)?
        .checked_add(region.offset)
}

// Index/data transactions run in task context. The data register is plain
// SystemIO/SystemMemory, so this gate cannot enclose an async bus transfer.
static INDEX_ACCESS: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());
fn index_read_write(fi: &FieldInfo, write: Option<u64>) -> Result<u64, FieldAccessError> {
    let idx = fi
        .index_field
        .as_ref()
        .ok_or(FieldAccessError::Unsupported)?;
    let data = field_for(&idx.data_reg_path).ok_or(FieldAccessError::NoField)?;
    let index = field_for(&idx.index_reg_path).ok_or(FieldAccessError::NoField)?;
    for register in [&data, &index] {
        if register.index_field.is_some() || register.bank_field.is_some() {
            return Err(FieldAccessError::Unsupported);
        }
        let region = region_for(&register.region_path).ok_or(FieldAccessError::NoRegion)?;
        if !matches!(
            region.space,
            RegionSpace::SystemIO | RegionSpace::SystemMemory
        ) {
            return Err(FieldAccessError::Unsupported);
        }
    }
    let bits = data.bit_length;
    if !matches!(bits, 8 | 16 | 32 | 64) || fi.bit_length == 0 || fi.bit_length > 64 {
        return Err(FieldAccessError::Unsupported);
    }
    let _gate = INDEX_ACCESS.lock();
    let first = fi.bit_offset / bits * (bits / 8);
    let shift = fi.bit_offset % bits;
    let count = (shift + fi.bit_length).div_ceil(bits);
    let mask = (1u128 << fi.bit_length) - 1;
    let mut value = 0u128;
    for unit in 0..count {
        write_field(&idx.index_reg_path, first + unit * (bits / 8))?;
        let previous = read_field(&idx.data_reg_path)?;
        value |= u128::from(previous) << (unit * bits);
        if let Some(write) = write {
            let unit_mask = ((mask << shift) >> (unit * bits)) as u64;
            let unit_value = ((u128::from(write) << shift) >> (unit * bits)) as u64;
            let old = match fi.update_rule {
                0 => previous,
                1 => u64::MAX,
                2 => 0,
                _ => return Err(FieldAccessError::Unsupported),
            };
            write_field(
                &idx.data_reg_path,
                (old & !unit_mask) | (unit_value & unit_mask),
            )?;
        }
    }
    Ok(((value >> shift) & mask) as u64)
}

// ── read_field ────────────────────────────────────────────────────────────────

/// Maximum returned Field buffer. A field must also fit its declared region;
/// this cap bounds allocations and transaction counts driven by firmware.
pub const MAX_FIELD_VALUE_BYTES: usize = 64 * 1024;

/// Read an AML Field as its actual AML data type (ACPICA exfield.c): a field
/// that fits the evaluator's 64-bit Integer is Integer, a larger one is Buffer.
/// The byte buffer is little-endian, packed from bit zero, with unused high
/// bits cleared. The existing scalar API continues to reject wide fields.
pub fn read_field_value(path: &str) -> Result<crate::Value, FieldAccessError> {
    let field = field_for(path).ok_or(FieldAccessError::NoField)?;
    // ACPICA exfield.c: a PCC field reads the internal buffer, as an
    // Integer when it fits in one.
    if let Some(bytes) = read_pcc_field(path) {
        let bytes = bytes?;
        if bytes.len() <= 8 {
            let v = bytes
                .iter()
                .enumerate()
                .fold(0u64, |v, (i, b)| v | (u64::from(*b) << (i * 8)));
            return Ok(crate::Value::Integer(v));
        }
        return Ok(crate::Value::Buffer(bytes));
    }
    if let Some(region) = region_for(&field.region_path) {
        if let Some(result) = serial_field_access(&field, &region, None) {
            return result.map(crate::Value::Buffer);
        }
    }
    if field.bit_length <= 64 {
        return read_field(path).map(crate::Value::Integer);
    }
    if field.index_field.is_some() {
        return Err(FieldAccessError::Unsupported);
    }
    if let Some(bank) = &field.bank_field {
        write_field(&bank.bank_reg_path, bank.bank_value)?;
    }
    let region = region_for(&field.region_path).ok_or(FieldAccessError::NoRegion)?;
    // Do not turn the compatibility stubs for unimplemented address spaces
    // into apparent string/data reads.
    if !matches!(
        region.space,
        RegionSpace::SystemMemory
            | RegionSpace::SystemIO
            | RegionSpace::PciConfig
            | RegionSpace::EmbeddedCtl
    ) {
        return Err(FieldAccessError::Unsupported);
    }
    read_region_field(&field, &region).map(crate::Value::Buffer)
}

fn read_region_field(
    field: &FieldInfo,
    region: &OpRegionInfo,
) -> Result<Vec<u8>, FieldAccessError> {
    let width = access_unit_bytes(field.access_kind);
    let access_bits = (width * 8) as u64;
    let first = field.bit_offset / access_bits * access_bits;
    let end = field
        .bit_offset
        .checked_add(field.bit_length)
        .ok_or(FieldAccessError::Unsupported)?;
    if field.bit_length != 0 {
        let last = (end - 1) / access_bits * width as u64;
        check_unit_bounds(region, first / 8, width)?;
        check_unit_bounds(region, last, width)?;
    }
    extract_field_bits(field.bit_offset, field.bit_length, width, |offset| {
        read_unit(region, offset, width)
    })
}

/// Copy each access unit's overlapping bits directly to the result. Packing
/// into a u64 accumulator loses the ninth byte of an unaligned 64-bit field
/// (and shifts by 64); this works for both scalar and arbitrary-width fields.
fn extract_field_bits(
    offset: u64,
    length: u64,
    width: usize,
    mut read: impl FnMut(u64) -> Result<u64, FieldAccessError>,
) -> Result<Vec<u8>, FieldAccessError> {
    if !matches!(width, 1 | 2 | 4 | 8) {
        return Err(FieldAccessError::Unsupported);
    }
    let bytes = length.checked_add(7).ok_or(FieldAccessError::TooWide)? / 8;
    if bytes > MAX_FIELD_VALUE_BYTES as u64 {
        return Err(FieldAccessError::TooWide);
    }
    let end = offset
        .checked_add(length)
        .ok_or(FieldAccessError::Unsupported)?;
    let bits = (width * 8) as u64;
    let first = offset / bits * bits;
    let mut out = alloc::vec![0; bytes as usize];
    let mut unit = first;
    while unit < end {
        let raw = read(unit / 8)?;
        let lo = offset.max(unit);
        let hi = end.min(
            unit.checked_add(bits)
                .ok_or(FieldAccessError::Unsupported)?,
        );
        for bit in lo..hi {
            let dest = bit - offset;
            out[(dest / 8) as usize] |= (((raw >> (bit - unit)) & 1) as u8) << (dest % 8);
        }
        unit = unit
            .checked_add(bits)
            .ok_or(FieldAccessError::Unsupported)?;
    }
    Ok(out)
}

/// GeneralPurposeIo field access (ACPICA `acpi_ex_read_gpio` /
/// `acpi_ex_write_gpio`): bypass the byte-unit field machinery and hand
/// the unit's connection, pin index and bit length to the GPIO handler.
/// `None` when the field is not a connected GeneralPurposeIo unit or no
/// handler is installed, so the caller keeps its previous behaviour.
fn gpio_field_access(
    field: &FieldInfo,
    region: &OpRegionInfo,
    write: Option<u64>,
) -> Option<Result<u64, FieldAccessError>> {
    if region.space != RegionSpace::GeneralPurposeIO {
        return None;
    }
    let conn = field_connection(&field.path)?;
    let handler = (*GPIO_REGION_HANDLER.lock())?;
    let Ok(bits) = u16::try_from(field.bit_length) else {
        return Some(Err(FieldAccessError::TooWide));
    };
    let template = match conn.connection {
        FieldConnection::Inline(bytes) => bytes,
        FieldConnection::Named(path) => match crate::eval::evaluate_object(&path, &[]) {
            Ok(crate::Value::Buffer(bytes)) => bytes,
            _ => return Some(Err(FieldAccessError::Unsupported)),
        },
    };
    let value = write.map(|v| {
        if bits >= 64 {
            v
        } else {
            v & ((1u64 << bits) - 1)
        }
    });
    Some(handler(
        &field.region_path,
        &template,
        conn.pin_index,
        bits,
        value,
    ))
}

/// Read a field that fits a u64. Larger Fields require read_field_value.
pub fn read_field(path: &str) -> Result<u64, FieldAccessError> {
    let field = field_for(path).ok_or(FieldAccessError::NoField)?;
    if field.bit_length > 64 {
        return Err(FieldAccessError::TooWide);
    }
    if field.index_field.is_some() {
        return index_read_write(&field, None);
    }
    if let Some(bank) = &field.bank_field {
        write_field(&bank.bank_reg_path, bank.bank_value)?;
    }
    let region = region_for(&field.region_path).ok_or(FieldAccessError::NoRegion)?;
    if let Some(result) = gpio_field_access(&field, &region, None) {
        return result;
    }
    let bytes = read_region_field(&field, &region)?;
    Ok(bytes
        .iter()
        .enumerate()
        .fold(0, |value, (i, byte)| value | (u64::from(*byte) << (i * 8))))
}

/// Write a field by absolute path. Read-modify-write per
/// access unit when the field doesn't cover the unit.
///
/// Audit #2/#3 fix — pre-fix there was no write path and AML
/// `Store(value, FIELDNAME)` against an OpRegion field silently
/// did nothing. DSDTs use this to drive GPIO state, EC
/// commands, PCI-config registers (touchpad reset toggling,
/// thermal-zone setpoints, etc.).
pub fn write_field(path: &str, value: u64) -> Result<(), FieldAccessError> {
    let fi = field_for(path).ok_or(FieldAccessError::NoField)?;
    if fi.bit_length > 64 {
        return Err(FieldAccessError::TooWide);
    }
    // Audit #7 IndexField: index←offset, data←value.
    if fi.index_field.is_some() {
        index_read_write(&fi, Some(value))?;
        return Ok(());
    }
    if let Some(ref bf) = fi.bank_field {
        let _ = write_field(&bf.bank_reg_path, bf.bank_value);
    }
    let region = region_for(&fi.region_path).ok_or(FieldAccessError::NoRegion)?;
    if region.space == RegionSpace::Pcc && fi.bank_field.is_none() {
        return pcc_write(&fi, &region, &value.to_le_bytes());
    }
    // ACPICA exserial.c: an SMBus/IPMI field takes only a Buffer
    // (`write_serial_field`); an Integer source is an operand-type error.
    if serial_handler(region.space).is_some() && fi.bank_field.is_none() {
        return Err(FieldAccessError::Unsupported);
    }
    if let Some(result) = gpio_field_access(&fi, &region, Some(value)) {
        return result.map(|_| ());
    }
    let access_bytes = access_unit_bytes(fi.access_kind);
    let access_bits = (access_bytes * 8) as u64;
    let first_unit_bit = (fi.bit_offset / access_bits) * access_bits;
    let bit_in_unit = fi.bit_offset - first_unit_bit;
    let units = (bit_in_unit + fi.bit_length).div_ceil(access_bits);
    let val_mask = if fi.bit_length >= 64 {
        u64::MAX
    } else {
        (1u64 << fi.bit_length) - 1
    };
    let masked_val = value & val_mask;
    // Compute aligned in-unit value bits per unit, RMW on each.
    for u in 0..units {
        let unit_byte_offset = (first_unit_bit / 8) + u * access_bytes as u64;
        // Slice of the field's masked value that lands in unit u.
        let slice_lo_bit = u * access_bits;
        let in_unit_bit = if u == 0 { bit_in_unit } else { 0 };
        let slice_hi_bit = ((u + 1) * access_bits).min(bit_in_unit + fi.bit_length);
        let slice_width = slice_hi_bit - slice_lo_bit - in_unit_bit;
        let unit_mask = if slice_width == 0 {
            continue;
        } else if slice_width >= access_bits {
            // All-bits write — no need to RMW.
            u64::MAX >> (64 - access_bits)
        } else {
            ((1u64 << slice_width) - 1) << in_unit_bit
        };
        let slice_val =
            (masked_val >> slice_lo_bit.saturating_sub(bit_in_unit)) & ((1u64 << slice_width) - 1);
        let new_bits = (slice_val << in_unit_bit) & unit_mask;
        // Apply UpdateRule to bits in this access unit that do NOT
        // belong to the field. ACPI 6.5 §19.6.31 / ACPICA
        // `exfldio.c:AcpiExFieldDatumIo`:
        //   Preserve(0)     — keep existing bits (RMW).
        //   WriteAsOnes(1)  — set non-field bits to 1.
        //   WriteAsZeros(2) — set non-field bits to 0.
        let final_unit = if slice_width >= access_bits {
            // Field fully covers the access unit — no RMW needed
            // regardless of update rule.
            new_bits
        } else {
            match fi.update_rule {
                // WriteAsOnes — non-field bits all 1.
                1 => {
                    let unit_max = if access_bits >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << access_bits) - 1
                    };
                    (!unit_mask & unit_max) | new_bits
                }
                // WriteAsZeros — non-field bits all 0.
                2 => new_bits,
                // Preserve (0) and any reserved value: RMW.
                _ => {
                    let cur = read_unit(&region, unit_byte_offset, access_bytes)?;
                    (cur & !unit_mask) | new_bits
                }
            }
        };
        write_unit(&region, unit_byte_offset, access_bytes, final_unit)?;
    }
    Ok(())
}

#[inline]
fn access_unit_bytes(access_kind: u8) -> usize {
    match access_kind {
        1 => 1, // ByteAcc
        2 => 2, // WordAcc
        3 => 4, // DWordAcc
        4 => 8, // QWordAcc
        _ => 1, // AnyAcc → byte
    }
}

/// SEC-F5: enforce one access unit's bounds against its OpRegion
/// before any hardware access runs.
///
/// - `byte_offset + width` must stay inside the declared
///   `region.length` (and must not overflow while being computed).
///   Regions registered with `length = 0` — e.g. OpRegions whose
///   offset/length TermArgs were computed expressions rather than
///   flat literals — therefore refuse every access, matching the
///   already-landed checked accessors (`oregion_checked.rs`).
/// - `region.offset + byte_offset` must not overflow: that sum is
///   the address the SystemMemory/SystemIO arms dereference.
/// - EmbeddedCtl accesses must additionally stay inside the
///   256-byte EC window. The EC offset is a `u8` on the wire, so
///   without this a field declared past the window (even inside a
///   region declared longer than 256 bytes) silently aliased to
///   `offset mod 256` via the old `as u8` cast.
///
/// Returns the existing `Unsupported` range error in all cases;
/// callers never touch hardware for a rejected unit.
fn check_unit_bounds(
    region: &OpRegionInfo,
    byte_offset_in_region: u64,
    width: usize,
) -> Result<(), FieldAccessError> {
    let width = width as u64;
    let end = byte_offset_in_region
        .checked_add(width)
        .ok_or(FieldAccessError::Unsupported)?;
    if end > region.length {
        return Err(FieldAccessError::Unsupported);
    }
    region
        .offset
        .checked_add(byte_offset_in_region)
        .ok_or(FieldAccessError::Unsupported)?;
    if region.space == RegionSpace::EmbeddedCtl && end > 256 {
        return Err(FieldAccessError::Unsupported);
    }
    Ok(())
}

/// Assemble one EmbeddedControl access unit from `width` byte reads
/// starting at EC offset `first`. An EC that times out fails the whole
/// access with [`FieldAccessError::Timeout`], as Linux's
/// `acpi_ec_space_handler` (drivers/acpi/ec.c) returns `AE_TIME` and the
/// method aborts: a stalled EC must not read as a live zero. Any other
/// byte failure — no EC discovered at boot, or a non-x86 build — keeps
/// the legacy zero read so non-EC platforms keep working.
pub(crate) fn ec_unit_read(
    first: u64,
    width: usize,
    mut read_byte: impl FnMut(u8) -> Result<u8, FieldAccessError>,
) -> Result<u64, FieldAccessError> {
    let mut acc = 0u64;
    for i in 0..width.min(8) {
        let byte = match read_byte((first + i as u64) as u8) {
            Ok(byte) => byte,
            Err(FieldAccessError::Timeout) => return Err(FieldAccessError::Timeout),
            Err(_) => 0,
        };
        acc |= (byte as u64) << (i * 8);
    }
    Ok(acc)
}

/// Write one EmbeddedControl access unit as `width` byte writes starting
/// at EC offset `first`. Same contract as [`ec_unit_read`]: a timed-out
/// EC fails the access (and stops the unit there); a missing EC is the
/// legacy silent no-op.
pub(crate) fn ec_unit_write(
    first: u64,
    width: usize,
    val: u64,
    mut write_byte: impl FnMut(u8, u8) -> Result<(), FieldAccessError>,
) -> Result<(), FieldAccessError> {
    for i in 0..width.min(8) {
        let byte = ((val >> (i * 8)) & 0xff) as u8;
        if write_byte((first + i as u64) as u8, byte) == Err(FieldAccessError::Timeout) {
            return Err(FieldAccessError::Timeout);
        }
    }
    Ok(())
}

fn read_unit(
    region: &OpRegionInfo,
    byte_offset_in_region: u64,
    width: usize,
) -> Result<u64, FieldAccessError> {
    check_unit_bounds(region, byte_offset_in_region, width)?;
    match region.space {
        RegionSpace::SystemMemory => {
            // SAFETY: AML table declared a valid address.
            Ok(unsafe { mmio_read(region.offset + byte_offset_in_region, width) })
        }
        RegionSpace::SystemIO => {
            let port = region.offset + byte_offset_in_region;
            if port > 0xFFFF {
                return Err(FieldAccessError::Unsupported);
            }
            // SAFETY: AML asserted port is valid.
            Ok(unsafe { io_in(port as u16, width) })
        }
        RegionSpace::PciConfig => match resolve_pci_config_addr(region) {
            Some(addr) => {
                let addr = addr
                    .checked_add(byte_offset_in_region)
                    .ok_or(FieldAccessError::Unsupported)?;
                // SAFETY: ECAM identity-mapped at boot.
                Ok(unsafe { mmio_read(addr, width) })
            }
            None => Err(FieldAccessError::Unsupported),
        },
        // EC: drive the firmware command/data-port protocol.
        // Reads 0 (instead of Unsupported) when EC ports weren't
        // discovered at boot, so non-EC platforms keep working; an
        // EC that times out fails the access (see `ec_unit_read`).
        // EC byte offsets fit in u8: `check_unit_bounds` above
        // already rejected any unit whose end exceeds the 256-byte
        // EC window, so `byte_offset + i` can never wrap (SEC-F5).
        // The whole unit is one gated (burst, when multi-byte) span:
        // see `ec_unit_span`.
        RegionSpace::EmbeddedCtl => ec_read_unit(byte_offset_in_region, width),
        // GenericSerialBus: route to the registered dispatcher.
        // The dispatcher (typically drivers/i2c installed at
        // Stage::Device) walks region.path → parent device →
        // I2cSerialBus _CRS → bus registry → block_on(transfer).
        // No dispatcher installed (test build, no I2C) → 0.
        RegionSpace::GenericSerialBus => Ok(gsb_dispatch(
            &region.path,
            byte_offset_in_region,
            GsbOp::Read { width },
        )),
        // SystemCmos: x86 legacy CMOS RAM behind ports 0x70/0x71
        // (index/data). The region's byte offset IS the CMOS
        // index — AML never sees the underlying port pair.
        // ACPI 6.5 §5.5.2.4.4 / Linux drivers/acpi/acpi_extlog.c
        // for the dispatch shape.
        RegionSpace::SystemCmos => Ok(cmos_read(byte_offset_in_region, width)),
        // PciBarTarget: address space behind a PCI BAR. We do
        // not currently resolve the parent device's BAR window
        // (would need to walk _ADR → enumerate PCI cfg space
        // → read BAR0..5 → bridge translate). Linux's
        // drivers/acpi/acpi_lpss.c is the canonical implementor
        // for the few platforms that actually expose this space
        // (Intel LPSS UART / I2C / SPI). Stub to 0 until those
        // drivers land. Returning 0 (vs Unsupported) keeps AML
        // methods that touch BAR-backed fields running rather
        // than aborting.
        RegionSpace::PciBarTarget => Ok(0),
        // Other rare spaces stubbed to 0 so AML flows through:
        //   GeneralPurposeIO — would need GPIO controller driver
        //                      that registers per-pin handlers.
        //   SmBus           — would need SMBus host adapter.
        //   Ipmi            — would need BMC / KCS interface.
        //   Pcc             — would need Platform Communication
        //                     Channel subspace handler.
        // None of these are exercised by current bring-up
        // targets (Zen2 Renoir + Phoenix HawkPoint1).
        RegionSpace::GeneralPurposeIO
        | RegionSpace::SmBus
        | RegionSpace::Ipmi
        | RegionSpace::Pcc => Ok(0),
        // Unknown / vendor-specific region kinds (RegionSpace 0x80..0xFF).
        RegionSpace::Other(_) => Err(FieldAccessError::Unsupported),
    }
}

fn write_unit(
    region: &OpRegionInfo,
    byte_offset_in_region: u64,
    width: usize,
    val: u64,
) -> Result<(), FieldAccessError> {
    check_unit_bounds(region, byte_offset_in_region, width)?;
    match region.space {
        RegionSpace::SystemMemory => {
            // SAFETY: AML table declared a valid address.
            unsafe {
                mmio_write(region.offset + byte_offset_in_region, width, val);
            }
            Ok(())
        }
        RegionSpace::SystemIO => {
            let port = region.offset + byte_offset_in_region;
            if port > 0xFFFF {
                return Err(FieldAccessError::Unsupported);
            }
            // SAFETY: AML asserted port is valid.
            unsafe {
                io_out(port as u16, width, val);
            }
            Ok(())
        }
        RegionSpace::PciConfig => match resolve_pci_config_addr(region) {
            Some(addr) => {
                // SAFETY: `addr` is the ECAM physical address for this PCI
                // config field, derived from the firmware MCFG base via
                // `resolve_pci_config_addr`; the ECAM window is identity-
                // mapped at boot, so the physical address is directly
                // accessible. `byte_offset_in_region` is the field's offset
                // within that device's 4 KiB config space and `width` is the
                // access-unit width (1/2/4/8) validated by the field decoder.
                // SAFETY: Valid memory or trusted environment
                let addr = addr
                    .checked_add(byte_offset_in_region)
                    .ok_or(FieldAccessError::Unsupported)?;
                // SAFETY: ECAM identity-mapped at boot; `addr` is the resolved config field address.
                unsafe {
                    mmio_write(addr, width, val);
                }
                Ok(())
            }
            None => Err(FieldAccessError::Unsupported),
        },
        // EC writes — drive the WR_EC protocol. The `as u8`
        // cast is in-range: `check_unit_bounds` rejected any
        // unit whose end exceeds the 256-byte EC window (SEC-F5).
        // A timed-out EC fails the write (see `ec_unit_write`).
        // One gated (burst, when multi-byte) span, as for reads.
        RegionSpace::EmbeddedCtl => ec_write_unit(byte_offset_in_region, width, val),
        RegionSpace::GenericSerialBus => {
            let _ = gsb_dispatch(
                &region.path,
                byte_offset_in_region,
                GsbOp::Write { width, value: val },
            );
            Ok(())
        }
        // SystemCmos write — see read_unit for the dispatch
        // shape. AML region offset IS the CMOS index.
        RegionSpace::SystemCmos => {
            cmos_write(byte_offset_in_region, width, val);
            Ok(())
        }
        // PciBarTarget write — see read_unit for rationale.
        RegionSpace::PciBarTarget => Ok(()),
        // See read_unit for the per-space rationale for the
        // stubs below.
        RegionSpace::GeneralPurposeIO
        | RegionSpace::SmBus
        | RegionSpace::Ipmi
        | RegionSpace::Pcc => Ok(()),
        RegionSpace::Other(_) => Err(FieldAccessError::Unsupported),
    }
}

// ── SystemCmos accessor ────────────────────────────────────────────
//
// Index/data port pair: writing the byte to 0x70 selects an
// internal location; the next read or write of 0x71 hits that
// location. NMI-disable bit (0x80) lives in the high bit of the
// index port — we preserve whatever value firmware had set so
// that AML's typical usage (read register N, modify, write)
// doesn't flip the NMI-mask state. Reference: Linux
// `arch/x86/kernel/rtc.c` and IBM PC AT spec.

#[cfg(target_arch = "x86_64")]
const CMOS_INDEX_PORT: u16 = 0x70;
#[cfg(target_arch = "x86_64")]
const CMOS_DATA_PORT: u16 = 0x71;

#[cfg(target_arch = "x86_64")]
fn cmos_read(offset: u64, width: usize) -> u64 {
    let mut acc = 0u64;
    for i in 0..width.min(8) {
        let idx = (offset + i as u64) as u8;
        // SAFETY: 0x70/0x71 are the legacy CMOS port pair, owned
        // by the firmware-CMOS handler (this code). NMI-disable
        // bit (0x80) on the index port is preserved by reading
        // back the current value and OR'ing in the new index.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            let cur_idx = io_in(CMOS_INDEX_PORT, 1) as u8;
            let nmi_bit = cur_idx & 0x80;
            io_out(CMOS_INDEX_PORT, 1, (nmi_bit | (idx & 0x7F)) as u64);
            let b = io_in(CMOS_DATA_PORT, 1) as u8;
            acc |= (b as u64) << (i * 8);
        }
    }
    acc
}

#[cfg(target_arch = "x86_64")]
fn cmos_write(offset: u64, width: usize, val: u64) {
    for i in 0..width.min(8) {
        let idx = (offset + i as u64) as u8;
        let b = ((val >> (i * 8)) & 0xff) as u8;
        // SAFETY: same as cmos_read.
        unsafe {
            let cur_idx = io_in(CMOS_INDEX_PORT, 1) as u8;
            let nmi_bit = cur_idx & 0x80;
            io_out(CMOS_INDEX_PORT, 1, (nmi_bit | (idx & 0x7F)) as u64);
            io_out(CMOS_DATA_PORT, 1, b as u64);
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn cmos_read(_offset: u64, _width: usize) -> u64 {
    0
}

#[cfg(not(target_arch = "x86_64"))]
fn cmos_write(_offset: u64, _width: usize, _val: u64) {}

// ── Test reset ────────────────────────────────────────────────────────────────

/// Clear all registered regions and fields. Test-only.
#[doc(hidden)]
pub fn __reset_for_test() {
    REGIONS.lock().clear();
    FIELDS.lock().clear();
    DEFERRED_REGIONS.lock().clear();
    FIELD_CONNECTIONS.lock().clear();
    FIELD_ATTRIBS.lock().clear();
    PCC_BUFFERS.lock().clear();
}

// ── AML parse helpers (pub(crate)) ────────────────────────────────────────────

/// Consume both bounded address operands without running them. Literal pairs
/// are immediately usable; named/computed pairs resolve only on explicit Field
/// access, after the namespace exists. An unresolved region never authorizes
/// address zero or a fabricated size.
pub(crate) fn parse_op_region_after_name(
    p: &mut Parser<'_>,
    path: String,
    scope: &str,
    end: usize,
    base: usize,
) -> Result<(), AmlError> {
    let space = RegionSpace::from_u8(p.read_u8()?);
    let offset = p.pos;
    crate::load::skip_arg(p, end, scope, 0)?;
    let middle = p.pos;
    crate::load::skip_arg(p, end, scope, 0)?;
    let stop = p.pos;
    let literal = |start, finish| {
        let mut operand = Parser::new(&p.buf[start..finish]);
        match try_read_simple_value(&mut operand, 1).ok()? {
            NameValue::Integer(v) if operand.pos == finish - start => Some(v),
            _ => None,
        }
    };
    let pair = literal(offset, middle).zip(literal(middle, stop));
    let (address, length) = match pair {
        Some((address, length)) if address.checked_add(length).is_some() => (address, length),
        Some(_) => return Err(AmlError::OperandValue),
        None => {
            DEFERRED_REGIONS.lock().push(RegionArgs {
                path: path.clone(),
                scope: scope.into(),
                offset: base + offset..base + middle,
                length: base + middle..base + stop,
            });
            (0, 0)
        }
    };
    register_region(OpRegionInfo {
        path,
        space,
        offset: address,
        length,
    });
    Ok(())
}

/// Parse the body of a `Field` declaration starting immediately after the
/// opcode bytes (`0x5B 0x81` already consumed).
///
/// Format (ACPI 6.5 §20.2.5.2):
///   PkgLength  NameString(region)  FieldFlags(u8)  FieldList…
pub(crate) fn parse_field_body(
    p: &mut Parser<'_>,
    parent: &str,
    pkg_end: usize,
) -> Result<(), AmlError> {
    // Region name that this Field references.
    let region_name = read_name_string(p, parent)?;
    let region_path = full_path(region_name, parent);
    parse_field_list(p, parent, &region_path, pkg_end, None)
}

/// Parse an IndexField body. Caller has already consumed the
/// IndexField extended opcode + PkgLength; this fn reads the
/// two register NameStrings + FieldFlags + FieldList and
/// registers each inner field with an IndexFieldRef so reads
/// drive index←offset, data→ value (audit #7 full impl).
pub(crate) fn parse_index_field_body(
    p: &mut Parser<'_>,
    parent: &str,
    pkg_end: usize,
) -> Result<(), AmlError> {
    let index_name = read_name_string(p, parent)?;
    let data_name = read_name_string(p, parent)?;
    let index_reg_path = full_path(index_name, parent);
    let data_reg_path = full_path(data_name, parent);
    parse_field_list(
        p,
        parent,
        "\\__INDIRECT__",
        pkg_end,
        Some(IndexFieldRef {
            index_reg_path,
            data_reg_path,
        }),
    )
}

/// Parse a BankField body. Format (ACPI 6.5 §20.2.5.2):
///   PkgLength  RegionName  BankName  BankValue(TermArg)
///   FieldFlags(u8)  FieldList…
///
/// Each inner field is registered with a [`BankFieldRef`] so
/// `read_field` / `write_field` issue the bank-selector write
/// before the actual access. Mirrors ACPICA's
/// `AcpiDsCreateField` → `AcpiExPrepFieldValue` chain that
/// stashes BankObj/BankValue alongside RegionObj.
pub(crate) fn parse_bank_field_body(
    p: &mut Parser<'_>,
    parent: &str,
    pkg_end: usize,
) -> Result<(), AmlError> {
    let region_name = read_name_string(p, parent)?;
    let bank_name = read_name_string(p, parent)?;
    // Decode the bank-value TermArg. Most DSDTs use a flat integer
    // literal here; complex expressions decode to 0 (best-effort,
    // matches existing OpRegion offset/length parsing).
    let bank_value = {
        let pre = p.pos;
        let decoded = crate::eval::decode_value(&p.buf[pre..pkg_end])
            .ok()
            .map(|v| match v {
                crate::Value::Integer(n) => n,
                _ => 0,
            })
            .unwrap_or(0);
        let _ = crate::eval::skip_term_arg(p.buf, &mut p.pos);
        decoded
    };
    let region_path = full_path(region_name, parent);
    let bank_reg_path = full_path(bank_name, parent);
    parse_field_list_full(
        p,
        parent,
        &region_path,
        pkg_end,
        None,
        Some(BankFieldRef {
            bank_reg_path,
            bank_value,
        }),
    )
}

/// Backwards-compat shim — old callers used this name.
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
pub(crate) fn parse_indirect_field_body(
    p: &mut Parser<'_>,
    parent: &str,
    pkg_end: usize,
) -> Result<(), AmlError> {
    parse_field_list(p, parent, "\\__INDIRECT__", pkg_end, None)
}

/// Read the DefBuffer of an inline `Connection()`: BufferOp, PkgLength,
/// a constant BufferSize, then the template bytes. Leaves the cursor at
/// the end of the buffer package.
fn read_connection_buffer(p: &mut Parser<'_>, list_end: usize) -> Result<Vec<u8>, AmlError> {
    p.read_u8()?; // BufferOp
    let pkg_start = p.pos;
    let pkg_len = read_pkg_length(p)?;
    let end = pkg_start
        .checked_add(pkg_len)
        .filter(|&e| e <= list_end && e <= p.buf.len())
        .ok_or(AmlError::Truncated)?;
    let size = match p.read_u8()? {
        0x00 => 0,
        0x01 => 1,
        0x0A => usize::from(p.read_u8()?),
        0x0B => usize::from(u16::from_le_bytes([p.read_u8()?, p.read_u8()?])),
        0x0C => {
            u32::from_le_bytes([p.read_u8()?, p.read_u8()?, p.read_u8()?, p.read_u8()?]) as usize
        }
        _ => {
            // A computed BufferSize has no place in a field list.
            p.pos = end;
            return Err(AmlError::UnsupportedOpcode);
        }
    };
    if p.pos > end {
        return Err(AmlError::Truncated);
    }
    let bytes = &p.buf[p.pos..end];
    // A template never needs zero fill past its initializer, so a
    // larger BufferSize keeps just the bytes the package holds.
    let out = bytes[..bytes.len().min(size)].to_vec();
    p.pos = end;
    Ok(out)
}

fn parse_field_list(
    p: &mut Parser<'_>,
    parent: &str,
    region_path: &str,
    pkg_end: usize,
    index_field: Option<IndexFieldRef>,
) -> Result<(), AmlError> {
    parse_field_list_full(p, parent, region_path, pkg_end, index_field, None)
}

fn parse_field_list_full(
    p: &mut Parser<'_>,
    parent: &str,
    region_path: &str,
    pkg_end: usize,
    index_field: Option<IndexFieldRef>,
    bank_field: Option<BankFieldRef>,
) -> Result<(), AmlError> {
    // FieldFlags: bits 0..=3 = access type, bit 4 = lock rule,
    //             bits 5..=6 = update rule.
    let flags = p.read_u8()?;
    let mut access_kind = flags & 0x0F;
    let update_rule = (flags >> 5) & 0x03;

    let mut bit_cursor: u64 = 0;
    // Connection() in force and the next unit's index after it.
    let mut connection: Option<FieldConnection> = None;
    let mut pin_index: u16 = 0;
    // AccessAs attribute in force (ACPICA dsfield.c `info->attribute`).
    let mut attrib = FieldAccessAttrib::default();

    while p.pos < pkg_end {
        let tag = p.read_u8()?;
        match tag {
            // NamedField: 4-byte NameSeg + PkgLength (bit length).
            b if b.is_ascii_uppercase() || b == b'_' => {
                // We already consumed the first byte of the 4-byte NameSeg.
                if p.pos + 3 > p.buf.len() {
                    return Err(AmlError::Truncated);
                }
                let mut seg = [b' '; 4];
                seg[0] = b;
                for slot in seg[1..].iter_mut() {
                    *slot = p.read_u8()?;
                }
                let bit_len = read_pkg_length(p)? as u64;

                // Build the field's absolute path as parent + '.' + NameSeg
                // (with trailing underscores stripped).
                let mut seg_end = 4;
                while seg_end > 0 && seg[seg_end - 1] == b'_' {
                    seg_end -= 1;
                }
                if seg_end == 0 {
                    seg_end = 1;
                }
                let seg_str: String = seg[..seg_end].iter().map(|&c| c as char).collect();

                let field_path = if parent == "\\" {
                    let mut s = String::from("\\");
                    s.push_str(&seg_str);
                    s
                } else {
                    let mut s = String::from(parent);
                    s.push('.');
                    s.push_str(&seg_str);
                    s
                };

                // Also push a namespace node so eval.rs find_node can
                // resolve the NameSeg and route Field reads through
                // oregion::read_field instead of falling through to 0.
                crate::push_field_node(field_path.clone());
                if let Some(conn) = &connection {
                    let mut table = FIELD_CONNECTIONS.lock();
                    table.retain(|(p, _)| *p != field_path);
                    table.push((
                        field_path.clone(),
                        FieldConnectionInfo {
                            connection: conn.clone(),
                            pin_index,
                        },
                    ));
                }
                pin_index = pin_index.saturating_add(1);
                if attrib != FieldAccessAttrib::default() {
                    let mut table = FIELD_ATTRIBS.lock();
                    table.retain(|(p, _)| *p != field_path);
                    table.push((field_path.clone(), attrib));
                }
                register_field(FieldInfo {
                    path: field_path,
                    region_path: alloc::string::String::from(region_path),
                    bit_offset: bit_cursor,
                    bit_length: bit_len,
                    access_kind,
                    update_rule,
                    lock_rule: flags & 0x10 != 0,
                    index_field: index_field.clone(),
                    bank_field: bank_field.clone(),
                });
                bit_cursor += bit_len;
            }
            // ReservedField: 0x00 + PkgLength (gap in bits).
            0x00 => {
                let gap = read_pkg_length(p)? as u64;
                bit_cursor += gap;
            }
            // AccessField: 0x01 + AccessType(1) + AccessAttrib(1).
            // ACPI 6.5 §20.2.5.2: switches the access type for
            // every subsequent NamedField in this list until
            // another AccessField appears. AccessType byte
            // layout: bits 0..=3 = access type, bits 6..=7 =
            // update rule (we keep the list-level update_rule).
            0x01 => {
                let access_byte = p.read_u8()?;
                // AccessAttrib: the SMBus/GenericSerialBus protocol
                // (ACPICA psargs.c / dsfield.c `info->attribute`).
                attrib = FieldAccessAttrib {
                    attribute: p.read_u8()?,
                    access_length: 0,
                };
                access_kind = access_byte & 0x0F;
            }
            // ConnectField: 0x02 + (NameString | BufferData), ACPI
            // 6.5 §20.2.5.2. ASL `Connection(GpioIo(...){pin})`
            // compiles to an inline DefBuffer; `Connection(NAME)` to a
            // NameString. It applies to every field after it until the
            // next Connection, and restarts the pin index (ACPICA
            // dsfield.c `AML_INT_CONNECTION_OP`). Serial-bus regions
            // still resolve the parent device's _CRS via
            // `gsb_dispatch`; GeneralPurposeIo fields use it.
            0x02 => {
                connection = Some(if p.peek() == Some(0x11) {
                    FieldConnection::Inline(read_connection_buffer(p, pkg_end)?)
                } else {
                    FieldConnection::Named(read_name_string(p, parent)?)
                });
                pin_index = 0;
            }
            // ExtendedAccessField: 0x03 + AccessType + AccessAttrib + AccessLength.
            0x03 => {
                let access_byte = p.read_u8()?;
                attrib = FieldAccessAttrib {
                    attribute: p.read_u8()?,
                    access_length: p.read_u8()?,
                };
                access_kind = access_byte & 0x0F;
            }
            // Anything else: bail gracefully.
            _ => {
                p.pos = pkg_end;
                break;
            }
        }
    }

    // Snap parser to pkg_end regardless.
    if p.pos < pkg_end {
        p.pos = pkg_end;
    }
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "oregion_value_tests.rs"]
mod value_tests;

#[cfg(feature = "kernel-test")]
#[path = "oregion_gpio_tests.rs"]
mod gpio_tests;

#[cfg(feature = "kernel-test")]
#[path = "oregion_pcc_tests.rs"]
mod pcc_tests;
#[cfg(feature = "kernel-test")]
#[path = "oregion_serial_tests.rs"]
mod serial_tests;
