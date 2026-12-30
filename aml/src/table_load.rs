// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: drivers/acpi/acpica/exconfig.c (acpi_ex_load_op,
// acpi_ex_load_table_op), tbinstal.c (acpi_tb_install_standard_table),
// tbdata.c (acpi_tb_verify_temp_table, acpi_tb_check_duplication,
// acpi_tb_load_table), tbfind.c (acpi_tb_find_table), nsload.c
// (acpi_ns_load_table) and utascii.c (acpi_ut_valid_nameseg).
// Linux kernel credits: see LICENSES.md.

//! Tables installed and loaded at run time: AML `Load` / `LoadTable`.
//!
//! ACPICA keeps one root table list: the firmware's RSDT/XSDT tables
//! (the FADT's DSDT and FACS right after the FADT), then every table AML
//! `Load` installs, in install order. Nothing is ever uninstalled. A table
//! is *installed* (in the list) and separately *loaded* (its objects are
//! in the namespace). This module keeps the installed list and the loaded
//! flags; the firmware part of the list is read from `narf_acpi` on demand.
//!
//! An install is reported once to the hook [`subscribe`] registered
//! (`acpi_install_table_handler`, `ACPI_TABLE_EVENT_INSTALL`): the
//! sysfs `tables/dynamic/` projection sits above this crate and registers
//! itself, so no crate depends on the other's internals.

use alloc::vec::Vec;

use narf_acpi::SdtHeader;
use narf_lib::sync::IrqSafeSpinLock;

use crate::interpreter::WAIT_MS;
use crate::sync::{execution_owner, wait_until, ExecutionOwner};
use crate::AmlError;
use narf_lib::tcb_arena::TcbArc;

/// `sizeof(struct acpi_table_header)`.
pub const TABLE_HEADER_LEN: usize = 36;

/// The install handler [`subscribe`] registers: called once per table
/// `Load` installs, with the table's bytes.
pub type LoadHook = fn(TcbArc<[u8]>);

#[derive(Debug)]
struct Installed {
    /// Arena-backed: `Load` runs inside a method evaluation in
    /// any domain and the table stays for later loads/reads.
    /// Snapshots handed to the hook / sysfs stay `TcbArc<[u8]>`.
    bytes: narf_lib::tcb_arena::TcbVec<u8>,
    loaded: bool,
}

#[derive(Debug)]
struct Registry {
    /// Tables `Load` installed, in install order.
    installed: narf_lib::tcb_arena::TcbVec<Installed>,
    /// Firmware tables (by physical address) whose objects are in the
    /// namespace: the DSDT and SSDTs `parse_namespace` walked, and those
    /// `LoadTable` loaded.
    root_loaded: narf_lib::tcb_arena::TcbVec<u64>,
    /// The install handler.
    hook: Option<LoadHook>,
}

static REGISTRY: IrqSafeSpinLock<Registry> = IrqSafeSpinLock::new(Registry {
    installed: narf_lib::tcb_arena::TcbVec::new(),
    root_loaded: narf_lib::tcb_arena::TcbVec::new(),
    hook: None,
});

/// One table load at a time (ACPICA's interpreter lock and
/// `ACPI_MTX_TABLES`): a failed load takes back what it added, which is
/// only sound when nothing else was added meanwhile. A cooperative gate,
/// not a spinlock: `LoadTable`'s parameter store may reach hardware.
/// Holds who is loading.
static LOADING: IrqSafeSpinLock<Option<ExecutionOwner>> = IrqSafeSpinLock::new(None);

#[derive(Debug)]
pub(crate) struct LoadSerial;

impl Drop for LoadSerial {
    fn drop(&mut self) {
        *LOADING.lock() = None;
        crate::sync::released();
    }
}

/// Whether `owner` is loading a table.
pub(crate) fn serial_held_by(owner: ExecutionOwner) -> bool {
    *LOADING.lock() == Some(owner)
}

/// Wait for a running load, which needs the interpreter to finish: this gives
/// it up meanwhile. Past [`WAIT_MS`] the evaluation is aborted.
pub(crate) fn serialize() -> Result<LoadSerial, AmlError> {
    serialize_until(narf_time::Deadline::after_ms(WAIT_MS))
}

fn serialize_until(deadline: narf_time::Deadline) -> Result<LoadSerial, AmlError> {
    let owner = execution_owner();
    // Made with the claim, so that it is given back when the wait fails after
    // it: the caller may not get the interpreter again.
    let mut serial = None;
    wait_until(u16::MAX, deadline, || {
        let mut loading = LOADING.lock();
        if loading.is_none() {
            *loading = Some(owner);
            serial = Some(LoadSerial);
        }
        Ok(serial.is_some())
    })?;
    serial.ok_or(AmlError::ExecutionLimit)
}

/// Register the install handler and return the tables installed before it,
/// in install order. Every install is reported exactly once: either in the
/// returned list or through `hook`, which runs outside every AML lock.
pub fn subscribe(hook: LoadHook) -> Vec<TcbArc<[u8]>> {
    let mut reg = REGISTRY.lock();
    reg.hook = Some(hook);
    reg.installed
        .iter()
        .map(|t| TcbArc::from_slice(t.bytes.as_slice()))
        .collect()
}

/// Every table `Load` installed, in install order.
pub fn installed_tables() -> Vec<TcbArc<[u8]>> {
    REGISTRY
        .lock()
        .installed
        .iter()
        .map(|t| TcbArc::from_slice(t.bytes.as_slice()))
        .collect()
}

/// `parse_namespace` dropped every object: nothing is loaded any more;
/// installed tables stay installed, as in ACPICA's list.
pub(crate) fn namespace_rebuilt() {
    let mut reg = REGISTRY.lock();
    reg.root_loaded.clear();
    for t in &mut reg.installed {
        t.loaded = false;
    }
}

/// `parse_namespace` loaded the firmware table at `phys`.
pub(crate) fn root_table_loaded(phys: u64) {
    REGISTRY.lock().root_loaded.push(phys);
}

/// A table in the root table list.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Found {
    /// A firmware table, by physical address.
    Root(u64),
    /// The n-th table `Load` installed.
    Installed(usize),
}

/// The checksummed firmware tables in root-table-list order: each
/// RSDT/XSDT entry, with the DSDT right after the FADT. The FACS has no
/// standard header and nothing to load, so it is left out.
fn root_tables() -> Vec<(u64, SdtHeader)> {
    let mut out = Vec::new();
    let Some(rsdp) = narf_acpi::cached_rsdp() else {
        return out;
    };
    // SAFETY: the RSDP narf_acpi validated and cached at boot; the walk
    // bounds every table read against the mapped window.
    let Ok(xsdt) = (unsafe { narf_acpi::parse_rsdp(rsdp) }) else {
        return out;
    };
    let dsdt = narf_acpi::dsdt_phys().and_then(|d| {
        // SAFETY: the FADT's DSDT pointer; the callee validates it against
        // the mapped window before any read.
        unsafe { narf_acpi::verify_table_checksum(d) }
            .ok()
            .map(|h| (d, h))
    });
    // SAFETY: as for `parse_rsdp`.
    let _ = unsafe {
        narf_acpi::walk_xsdt(xsdt, |phys, hdr| {
            out.push((phys, *hdr));
            if &hdr.signature == b"FACP" {
                out.extend(dsdt);
            }
        })
    };
    out
}

/// The bytes of a firmware table, checksummed and inside the mapped window.
fn root_bytes(phys: u64) -> Option<&'static [u8]> {
    // SAFETY: the callee validates `phys` and its declared length against
    // the mapped window before reading.
    let hdr = unsafe { narf_acpi::verify_table_checksum(phys) }.ok()?;
    let ptr = narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>();
    // SAFETY: validated just above; firmware tables are never handed to
    // the page allocator, so the bytes stay the firmware's.
    Some(unsafe { core::slice::from_raw_parts(ptr, hdr.length as usize) })
}

/// The source of a `Load` as ACPICA accepts it (`acpi_ex_load_op`): at
/// least a header, a declared length no larger than the source (the table
/// is that prefix), and — table validation being on at run time
/// (`acpi_reallocate_root_table`) — a zero checksum.
///
/// LINUX-GAP: ACPICA only warns about a bad checksum
/// (`ACPI_CHECKSUM_ABORT` is false) and loads the table anyway; NARF
/// refuses it, as it refuses a bad DSDT or SSDT at boot.
pub(crate) fn validate(mut source: Vec<u8>) -> Result<Vec<u8>, AmlError> {
    if source.len() < TABLE_HEADER_LEN {
        return Err(AmlError::TableLoad);
    }
    let length = u32::from_le_bytes([source[4], source[5], source[6], source[7]]) as usize;
    if length > source.len() || length < TABLE_HEADER_LEN {
        return Err(AmlError::TableLoad);
    }
    source.truncate(length);
    // acpi_ut_verify_checksum: the FACS and S3PT carry none.
    let unchecked = matches!(&source[..4], b"FACS" | b"S3PT");
    if !unchecked && source.iter().fold(0u8, |s, b| s.wrapping_add(*b)) != 0 {
        return Err(AmlError::TableLoad);
    }
    Ok(source)
}

fn is_loaded(found: Found) -> bool {
    let reg = REGISTRY.lock();
    match found {
        Found::Root(phys) => reg.root_loaded.contains(&phys),
        Found::Installed(i) => reg.installed.get(i).is_some_and(|t| t.loaded),
    }
}

/// `acpi_tb_check_duplication`: an identical table already in the list.
/// Loaded, it is `AE_ALREADY_EXISTS`; not loaded, it is reused rather
/// than installed again (`AE_CTRL_TERMINATE`).
fn duplicate(table: &[u8]) -> Result<Option<Found>, AmlError> {
    let mut hit = None;
    for (phys, hdr) in root_tables() {
        if hdr.length as usize == table.len() && root_bytes(phys) == Some(table) {
            hit = Some(Found::Root(phys));
            break;
        }
    }
    if hit.is_none() {
        let reg = REGISTRY.lock();
        hit = reg
            .installed
            .iter()
            .position(|t| t.bytes.as_slice() == table)
            .map(Found::Installed);
    }
    match hit {
        Some(found) if is_loaded(found) => Err(AmlError::TableLoad),
        other => Ok(other),
    }
}

/// `acpi_tb_install_standard_table`: append to the list. Returns the
/// index and the handler to tell, if one is registered.
fn install(bytes: &[u8]) -> (usize, Option<LoadHook>) {
    let mut stored = narf_lib::tcb_arena::TcbVec::new();
    stored.extend_from_slice(bytes);
    let mut reg = REGISTRY.lock();
    reg.installed.push(Installed {
        bytes: stored,
        loaded: false,
    });
    (reg.installed.len() - 1, reg.hook)
}

/// `acpi_tb_load_table` / `acpi_ns_load_table`: parse the table's AML
/// into the namespace under `parent`, taking back every object it added
/// when the parse fails. A loaded table is `AE_ALREADY_EXISTS`. The caller
/// holds [`serialize`].
pub(crate) fn load_found(found: Found, parent: &str) -> Result<crate::LoadMark, AmlError> {
    if is_loaded(found) {
        return Err(AmlError::TableLoad);
    }
    let bytes: Vec<u8> = match found {
        Found::Root(phys) => root_bytes(phys).ok_or(AmlError::TableLoad)?.to_vec(),
        Found::Installed(i) => REGISTRY
            .lock()
            .installed
            .get(i)
            .map(|t| t.bytes.as_slice().to_vec())
            .ok_or(AmlError::TableLoad)?,
    };
    let mark = crate::load_table_body(&bytes[TABLE_HEADER_LEN..], parent)?;
    set_loaded(found, true);
    Ok(mark)
}

/// Take a table back out of the namespace (`acpi_ex_unload_table` on
/// `LoadTable`'s failed parameter store). The caller holds [`serialize`].
pub(crate) fn unload(found: Found, mark: crate::LoadMark) {
    crate::namespace_rollback(mark);
    set_loaded(found, false);
}

fn set_loaded(found: Found, loaded: bool) {
    let mut reg = REGISTRY.lock();
    match found {
        Found::Root(phys) => {
            reg.root_loaded.retain(|p| *p != phys);
            if loaded {
                reg.root_loaded.push(phys);
            }
        }
        Found::Installed(i) => {
            if let Some(t) = reg.installed.get_mut(i) {
                t.loaded = loaded;
            }
        }
    }
}

/// `acpi_tb_install_and_load_table` for `Load`: reuse an identical
/// unloaded table or install this one, then load it at the root ("for
/// compatibility with other ACPI implementations"). New `_Lxx` / `_Exx`
/// methods get their GPE handlers (`acpi_ev_update_gpes`).
pub(crate) fn load(source: Vec<u8>) -> Result<(), AmlError> {
    let table = validate(source)?;
    let serial = serialize()?;
    let (found, report) = match duplicate(&table)? {
        Some(found) => (found, None),
        None => {
            let bytes: TcbArc<[u8]> = TcbArc::from_slice(table.as_slice());
            let (index, hook) = install(&table);
            (Found::Installed(index), hook.map(|h| (h, bytes)))
        }
    };
    let result = load_found(found, "\\").map(|_| ());
    drop(serial);
    // The table is installed whether or not its objects loaded.
    if let Some((hook, bytes)) = report {
        crate::interpreter::unlocked(|| hook(bytes))?;
    }
    if result.is_ok() {
        crate::gpe::table_loaded();
    }
    result
}

/// `acpi_ut_valid_nameseg`: `A-Z`, `0-9`, `_`, and `!` last.
fn valid_signature(sig: &[u8]) -> bool {
    sig.len() >= 4
        && sig[..4].iter().enumerate().all(|(i, &c)| {
            c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_' || (c == b'!' && i == 3)
        })
}

/// An OEM string as `acpi_tb_find_table` compares it: the bytes,
/// NUL-padded to the field. (ACPICA copies the NUL-terminated string into
/// a stack buffer and compares the whole field, so the bytes past the NUL
/// are whatever the stack held; NUL padding is the defined reading.)
fn oem_field<const N: usize>(s: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out[..s.len()].copy_from_slice(s);
    out
}

/// `acpi_tb_find_table` for `LoadTable`: the first table in the root
/// list with this signature and, when given, OEM ID and OEM table ID.
/// `Ok(None)` when there is none.
pub(crate) fn find(
    signature: &[u8],
    oem_id: &[u8],
    oem_table_id: &[u8],
) -> Result<Option<Found>, AmlError> {
    // AE_AML_STRING_LIMIT / AE_BAD_SIGNATURE.
    if oem_id.len() > 6 || oem_table_id.len() > 8 || !valid_signature(signature) {
        return Err(AmlError::TableLoad);
    }
    let sig = &signature[..4];
    let id: [u8; 6] = oem_field(oem_id);
    let table_id: [u8; 8] = oem_field(oem_table_id);
    let matches = |s: &[u8], o: &[u8], t: &[u8]| {
        s == sig && (oem_id.is_empty() || o == id) && (oem_table_id.is_empty() || t == table_id)
    };
    for (phys, hdr) in root_tables() {
        if matches(&hdr.signature, &hdr.oem_id, &hdr.oem_table_id) {
            return Ok(Some(Found::Root(phys)));
        }
    }
    let reg = REGISTRY.lock();
    Ok(reg
        .installed
        .iter()
        .position(|t| matches(&t.bytes[..4], &t.bytes[10..16], &t.bytes[16..24]))
        .map(Found::Installed))
}

/// After a `LoadTable`: GPE handlers for the new methods, as for `Load`.
pub(crate) fn loaded_table() {
    crate::gpe::table_loaded();
}

/// Scoped empty registry for kernel smokes: restores the live one (and its
/// hook) at drop.
#[cfg(feature = "kernel-test")]
#[derive(Debug)]
pub struct TestRegistry {
    saved: Option<Registry>,
}

/// Swap in an empty registry until the guard drops.
///
/// # Safety
/// Kernel tests only, serialized against every other table load.
#[cfg(feature = "kernel-test")]
pub unsafe fn __test_registry() -> TestRegistry {
    let mut reg = REGISTRY.lock();
    let saved = Registry {
        installed: core::mem::take(&mut reg.installed),
        root_loaded: core::mem::take(&mut reg.root_loaded),
        hook: reg.hook.take(),
    };
    TestRegistry { saved: Some(saved) }
}

#[cfg(feature = "kernel-test")]
impl Drop for TestRegistry {
    fn drop(&mut self) {
        if let Some(saved) = self.saved.take() {
            *REGISTRY.lock() = saved;
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::Value;
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    static INSTALLS: AtomicU32 = AtomicU32::new(0);

    /// Runs of the GPE table-load hook.
    static GPE_UPDATES: AtomicU32 = AtomicU32::new(0);

    fn count_gpe_update() {
        GPE_UPDATES.fetch_add(1, Ordering::AcqRel);
    }

    /// Counts the GPE updates loads ask for, and puts the live hook back.
    struct GpeHook(Option<fn()>);

    impl GpeHook {
        fn install() -> Self {
            GPE_UPDATES.store(0, Ordering::Release);
            Self(crate::gpe::__swap_load_hook_for_test(Some(
                count_gpe_update,
            )))
        }
    }

    impl Drop for GpeHook {
        fn drop(&mut self) {
            crate::gpe::__swap_load_hook_for_test(self.0);
        }
    }

    fn count_install(_: TcbArc<[u8]>) {
        INSTALLS.fetch_add(1, Ordering::AcqRel);
    }

    /// `op PkgLength body`, one- or two-byte PkgLength.
    fn package(op: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = op.to_vec();
        let length = body.len() + if body.len() + 1 < 64 { 1 } else { 2 };
        if length < 64 {
            out.push(length as u8);
        } else {
            out.extend_from_slice(&[0x40 | (length & 15) as u8, (length >> 4) as u8]);
        }
        out.extend_from_slice(body);
        out
    }

    fn method(name: &[u8; 4], code: &[u8]) -> Vec<u8> {
        let mut body = alloc::vec![b'\\'];
        body.extend_from_slice(name);
        body.push(0);
        body.extend_from_slice(code);
        package(&[0x14], &body)
    }

    fn name(name: &[u8; 4], value: &[u8]) -> Vec<u8> {
        let mut out = alloc::vec![0x08, b'\\'];
        out.extend_from_slice(name);
        out.extend_from_slice(value);
        out
    }

    fn buffer(bytes: &[u8]) -> Vec<u8> {
        let mut body = alloc::vec![0x0a, bytes.len() as u8];
        body.extend_from_slice(bytes);
        package(&[0x11], &body)
    }

    fn string(s: &[u8]) -> Vec<u8> {
        let mut out = alloc::vec![0x0d];
        out.extend_from_slice(s);
        out.push(0);
        out
    }

    /// An SSDT whose AML is `Method(\<method>) { Return(<value>) }`.
    fn ssdt(table_id: &[u8; 8], method_name: &[u8; 4], value: u8) -> Vec<u8> {
        let aml = method(method_name, &[0xa4, 0x0a, value]);
        let mut t = alloc::vec![0u8; TABLE_HEADER_LEN];
        t[..4].copy_from_slice(b"SSDT");
        t[4..8].copy_from_slice(&((TABLE_HEADER_LEN + aml.len()) as u32).to_le_bytes());
        t[8] = 2;
        t[10..16].copy_from_slice(b"NARF\0\0");
        t[16..24].copy_from_slice(table_id);
        t.extend_from_slice(&aml);
        let sum = t.iter().fold(0u8, |s, b| s.wrapping_add(*b));
        t[9] = 0u8.wrapping_sub(sum);
        t
    }

    /// The Integer a Method returns or a Name holds.
    fn eval(path: &str) -> Result<u64, AmlError> {
        match crate::eval::evaluate_object(path, &[])? {
            Value::Integer(v) => Ok(v),
            _ => Err(AmlError::TypeMismatch),
        }
    }

    /// `Load` from a Buffer installs (reported once), loads at the root and
    /// stores Ones; loading it again, or a bad checksum, aborts the method.
    /// A table taken back out (`unload`) loses its objects and can load
    /// again without a second install. `LoadTable` finds an installed
    /// table by its IDs, stores its parameter, returns Zero when nothing
    /// matches, and takes the table back when the parameter store fails.
    /// Every table that loaded has the GPEs updated, and no other.
    fn smoke_aml_load_and_load_table() -> TestResult {
        // SAFETY: serialized smoke; the scopes restore the live namespace
        // and table registry.
        let _ns = unsafe { crate::__test_namespace_scope() };
        // SAFETY: as above.
        let _reg = unsafe { __test_registry() };
        let _gpes = GpeHook::install();
        INSTALLS.store(0, Ordering::Release);
        let _ = subscribe(count_install);
        let a = ssdt(b"DYNTBLA\0", b"DYNA", 0x2a);
        let mut bad = ssdt(b"DYNTBLX\0", b"DYNX", 1);
        bad[9] ^= 1;
        let mut ns = name(b"TBL0", &buffer(&a));
        ns.extend(name(b"TBL1", &buffer(&bad)));
        ns.extend(name(b"HNDL", &[0x00]));
        ns.extend(name(b"PRM0", &[0x00]));
        // LDT0: Load(TBL0, HNDL) Return(HNDL); LDT1: Load(TBL1, Local0).
        ns.extend(method(
            b"LDT0",
            &[
                0x5b, 0x20, b'T', b'B', b'L', b'0', b'H', b'N', b'D', b'L', 0xa4, b'H', b'N', b'D',
                b'L',
            ],
        ));
        ns.extend(method(b"LDT1", &[0x5b, 0x20, b'T', b'B', b'L', b'1', 0x60]));
        let load_table = |name4: &[u8; 4], sig: &[u8], oem: &[u8], id: &[u8], param: &[u8]| {
            let mut code = alloc::vec![0xa4, 0x5b, 0x1f];
            for s in [sig, oem, id, b"" as &[u8], param] {
                code.extend(string(s));
            }
            code.extend_from_slice(&[0x0a, 0x55]);
            method(name4, &code)
        };
        ns.extend(load_table(b"LTB0", b"SSDT", b"NARF", b"DYNTBLB", b"PRM0"));
        ns.extend(load_table(b"LTB1", b"OEMX", b"", b"", b""));
        ns.extend(load_table(b"LTB2", b"SSDT", b"NARFNARF", b"", b""));
        ns.extend(load_table(b"LTB3", b"SSDT", b"NARF", b"DYNTBLC", b"DYNA"));
        if crate::__parse_body_for_test(&ns, "\\").is_err() {
            return TestResult::Fail("fixture namespace parse");
        }
        if eval("\\LDT0") != Ok(u64::MAX) || eval("\\DYNA") != Ok(0x2a) {
            return TestResult::Fail("Load must store Ones and load the table at the root");
        }
        if INSTALLS.load(Ordering::Acquire) != 1 || installed_tables().len() != 1 {
            return TestResult::Fail("a Load installs once and reports it once");
        }
        if eval("\\LDT0") != Err(AmlError::TableLoad) || eval("\\LDT1") != Err(AmlError::TableLoad)
        {
            return TestResult::Fail("a loaded or bad-checksum table must abort the Load");
        }
        if installed_tables().len() != 1 {
            return TestResult::Fail("a refused Load installs nothing");
        }
        // Install B and C without loading them, as after a rebuild.
        let Ok(serial) = serialize() else {
            return TestResult::Fail("no load is running, yet the serial was refused");
        };
        // A second load gives up instead of waiting for ever.
        if serialize_until(narf_time::Deadline::after_ms(1)).err() != Some(AmlError::ExecutionLimit)
        {
            return TestResult::Fail("a wait for the running load must end with an error");
        }
        let (b, _) = install(&ssdt(b"DYNTBLB\0", b"DYNB", 7));
        let (c, _) = install(&ssdt(b"DYNTBLC\0", b"DYNC", 8));
        let taken_back = match load_found(Found::Installed(b), "\\") {
            Ok(mark) => {
                let had = crate::find_node("\\DYNB").is_some();
                unload(Found::Installed(b), mark);
                had && crate::find_node("\\DYNB").is_none() && !is_loaded(Found::Installed(b))
            }
            Err(_) => false,
        };
        drop(serial);
        if !taken_back {
            return TestResult::Fail("unload must drop exactly the table's objects");
        }
        if eval("\\LTB0") != Ok(u64::MAX) || eval("\\DYNB") != Ok(7) || eval("\\PRM0") != Ok(0x55) {
            return TestResult::Fail("LoadTable must load by IDs and store ParameterData");
        }
        if eval("\\LTB0") != Err(AmlError::TableLoad) {
            return TestResult::Fail("LoadTable of a loaded table is AE_ALREADY_EXISTS");
        }
        if eval("\\LTB1") != Ok(0) || eval("\\LTB2") != Err(AmlError::TableLoad) {
            return TestResult::Fail("LoadTable: Zero when absent, error on an over-long OEM ID");
        }
        if eval("\\LTB3").is_ok()
            || crate::find_node("\\DYNC").is_some()
            || is_loaded(Found::Installed(c))
        {
            return TestResult::Fail("a failed parameter store must take the table back");
        }
        if INSTALLS.load(Ordering::Acquire) != 1 {
            return TestResult::Fail("LoadTable installs nothing");
        }
        if GPE_UPDATES.load(Ordering::Acquire) != 2 {
            return TestResult::Fail("each loaded table must have the GPEs updated once");
        }
        TestResult::Pass
    }
    kernel_test_in!("aml/table-load", smoke_aml_load_and_load_table);

    /// ACPICA's table checks before an install.
    fn smoke_aml_load_validation() -> TestResult {
        let good = ssdt(b"DYNTBLA\0", b"DYNA", 1);
        let mut longer = good.clone();
        longer.extend_from_slice(&[0xee; 5]);
        let mut short = good.clone();
        short[4..8].copy_from_slice(&20u32.to_le_bytes());
        let mut over = good.clone();
        over[4..8].copy_from_slice(&((good.len() + 1) as u32).to_le_bytes());
        let mut facs = alloc::vec![0u8; 64];
        facs[..4].copy_from_slice(b"FACS");
        facs[4] = 64;
        facs[9] = 1;
        if validate(longer).as_deref() != Ok(&good[..])
            || validate(good[..35].to_vec()).is_ok()
            || validate(short).is_ok()
            || validate(over).is_ok()
            || validate(facs).is_err()
        {
            return TestResult::Fail("Load table length / checksum checks differ from ACPICA");
        }
        if !valid_signature(b"SSDT")
            || !valid_signature(b"OEM!")
            || valid_signature(b"!SDT")
            || valid_signature(b"ssdt")
            || valid_signature(b"SSD")
        {
            return TestResult::Fail("signature check differs from acpi_ut_valid_nameseg");
        }
        TestResult::Pass
    }
    kernel_test_in!("aml/table-load", smoke_aml_load_validation);
}
