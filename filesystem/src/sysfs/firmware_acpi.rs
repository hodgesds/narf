// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux ACPI sysfs ABI: drivers/acpi/sysfs.c (acpi_tables_sysfs_init,
// acpi_table_attr_init, acpi_table_data_init, acpi_bert_data_init,
// acpi_ccel_data_init, acpi_data_show, pm_profile_show) and ACPICA's root
// table list (drivers/acpi/acpica/tbutils.c acpi_tb_parse_root_table,
// tbfadt.c acpi_tb_parse_fadt / acpi_tb_convert_fadt).
// Linux kernel credits: see LICENSES.md.

//! `/sys/firmware/acpi/tables/` and `/sys/firmware/acpi/pm_profile`.
//!
//! The ACPI crate hands over where the firmware's tables are (the
//! RSDT/XSDT entries and the DSDT it selected from the FADT); this module
//! rebuilds ACPICA's root table list from them — each XSDT entry in order,
//! with the FADT's DSDT, FACS and a 64-bit X_FACS installed right after
//! the FADT — and names one root-only binary file per table the way
//! `acpi_table_attr_init` does (`SSDT1`, `SSDT2`, … only when a signature
//! repeats). Reads go to the live table: the firmware owns the FACS and
//! changes it at run time. `tables/data/` carries the BERT error region
//! and the CCEL event log.
//!
//! Tables AML `Load` installs join the root table list after the
//! firmware's (`narf_aml::table_load`). Those installed before the
//! projection is first published are ordinary `tables/` entries, as in
//! Linux, where `acpi_tables_sysfs_init` lists everything installed by
//! then; later ones are reported through the install handler and land in
//! `tables/dynamic/` (`acpi_sysfs_table_handler`), named after every
//! earlier table of the same signature (`SSDT9` after eight SSDTs).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::{TcbArc, TcbVec};

use narf_lib::sync::IrqSafeSpinLock;

use super::{get_or_create_child, get_root, kobject_add_attr, kobject_add_sized_bin_attr, Kobject};

#[path = "firmware_acpi_bgrt.rs"]
mod bgrt;
#[path = "firmware_acpi_fpdt.rs"]
mod fpdt;

/// Reads physical memory: `false` when the range cannot be read.
pub type PhysRead = Arc<dyn Fn(u64, &mut [u8]) -> bool + Send + Sync>;

/// Read `buf.len()` bytes of physical memory at `phys` through the kernel's
/// direct map. Firmware pointers are untrusted: a range outside the mapped
/// window (or wrapping) is refused, as `narf_acpi`'s table walk refuses it.
pub fn direct_map_read(phys: u64, buf: &mut [u8]) -> bool {
    let Some(end) = phys.checked_add(buf.len() as u64) else {
        return false;
    };
    if phys == 0 || end > narf_memory::mapped_window_end() {
        return false;
    }
    let src = narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>();
    // SAFETY: `[phys, end)` lies inside the kernel's mapped physical window
    // and `buf` is a distinct kernel buffer; firmware tables are never
    // handed to the page allocator, so the bytes are the firmware's.
    unsafe { core::ptr::copy_nonoverlapping(src, buf.as_mut_ptr(), buf.len()) };
    true
}

/// What the ACPI crate found, kept so a sysfs rebuild can publish again.
#[derive(Clone)]
struct Source {
    xsdt_entries: TcbVec<u64>,
    dsdt: Option<u64>,
    read: PhysRead,
    /// Run-time tables installed before the first publication.
    early: TcbVec<TcbArc<[u8]>>,
    /// Run-time tables installed since, in install order.
    dynamic: TcbVec<TcbArc<[u8]>>,
}

static SOURCE: IrqSafeSpinLock<Option<Source>> = IrqSafeSpinLock::new(None);

/// Installs reported before [`publish_acpi_tables`] stored its source.
static PENDING: IrqSafeSpinLock<TcbVec<TcbArc<[u8]>>> = IrqSafeSpinLock::new(TcbVec::new());

/// Publish the firmware's ACPI tables: `xsdt_entries` are the RSDT/XSDT
/// child pointers in table order, `dsdt` the DSDT address chosen from the
/// FADT (`acpi_tb_select_address`), `early` the run-time tables installed
/// so far. Later installs go to [`table_installed`].
pub fn publish_acpi_tables(xsdt_entries: &[u64], dsdt: Option<u64>, early: Vec<TcbArc<[u8]>>) {
    publish_with(xsdt_entries, dsdt, Arc::new(direct_map_read), early);
    super::register_provider(super::SysfsProvider {
        name: "acpi-tables",
        populate: republish,
    });
}

/// The `ACPI_TABLE_EVENT_INSTALL` handler (`acpi_sysfs_table_handler`):
/// add `table` to `tables/dynamic/`.
pub fn table_installed(table: TcbArc<[u8]>) {
    let name = {
        let mut source = SOURCE.lock();
        let Some(s) = source.as_mut() else {
            PENDING.lock().push(table);
            return;
        };
        let name = dynamic_name(s, s.dynamic.len(), &table);
        s.dynamic.push(table.clone());
        name
    };
    // No lock is held across the sysfs calls.
    let tables = get_or_create_child(
        &get_or_create_child(&get_or_create_child(&get_root(), "firmware"), "acpi"),
        "tables",
    );
    add_bytes(&get_or_create_child(&tables, "dynamic"), &name, table);
}

/// `acpi_table_attr_init` for the `index`-th dynamic table: the instance
/// is one past every earlier table's of that signature, and a first
/// instance keeps the bare signature.
fn dynamic_name(s: &Source, index: usize, table: &[u8]) -> String {
    let sig = &table[..4];
    let earlier = root_table_list(s)
        .iter()
        .filter(|t| t.signature == sig)
        .count()
        + s.early.iter().filter(|t| &t[..4] == sig).count()
        + s.dynamic[..index].iter().filter(|t| &t[..4] == sig).count();
    let sig = String::from_utf8_lossy(sig).into_owned();
    match earlier {
        0 => sig,
        n => format!("{sig}{}", n + 1),
    }
}

fn republish() {
    let source = SOURCE.lock().clone();
    if let Some(s) = source {
        populate(&s);
    }
}

fn publish_with(xsdt_entries: &[u64], dsdt: Option<u64>, read: PhysRead, early: Vec<TcbArc<[u8]>>) {
    let source = {
        let mut slot = SOURCE.lock();
        let source = Source {
            xsdt_entries: xsdt_entries.iter().copied().collect(),
            dsdt,
            read,
            early: early.into_iter().collect(),
            dynamic: core::mem::take(&mut *PENDING.lock()),
        };
        *slot = Some(source.clone());
        source
    };
    populate(&source);
}

#[derive(Clone, Copy, Debug)]
struct Table {
    signature: [u8; 4],
    phys: u64,
    length: u32,
}

fn header(read: &PhysRead, phys: u64) -> Option<Table> {
    // Every table, the FACS included, starts with its signature and a
    // 32-bit length.
    let mut h = [0u8; 8];
    if phys == 0 || !read(phys, &mut h) {
        return None;
    }
    let length = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
    if length < 8 {
        return None;
    }
    Some(Table {
        signature: [h[0], h[1], h[2], h[3]],
        phys,
        length,
    })
}

fn read_u32(read: &PhysRead, t: &Table, off: u32) -> Option<u32> {
    if off.checked_add(4)? > t.length {
        return None;
    }
    let mut b = [0u8; 4];
    read(t.phys + u64::from(off), &mut b).then(|| u32::from_le_bytes(b))
}

fn read_u64(read: &PhysRead, t: &Table, off: u32) -> Option<u64> {
    if off.checked_add(8)? > t.length {
        return None;
    }
    let mut b = [0u8; 8];
    read(t.phys + u64::from(off), &mut b).then(|| u64::from_le_bytes(b))
}

fn read_u8(read: &PhysRead, t: &Table, off: u32) -> Option<u8> {
    if off >= t.length {
        return None;
    }
    let mut b = [0u8; 1];
    read(t.phys + u64::from(off), &mut b).then_some(b[0])
}

/// ACPICA's root table list: the RSDT/XSDT entries in order, the FADT's
/// DSDT and FACS / X_FACS appended when the FADT is installed. Early
/// table validation is off by default (`acpi_verify_table_checksum`), so
/// nothing is deduplicated; an entry whose header cannot be read is not
/// listed (`acpi_get_table_by_index` fails for it).
fn root_table_list(s: &Source) -> Vec<Table> {
    let mut list = Vec::new();
    for &phys in &s.xsdt_entries {
        let Some(t) = header(&s.read, phys) else {
            continue;
        };
        list.push(t);
        if &t.signature != b"FACP" {
            continue;
        }
        if let Some(dsdt) = s.dsdt.and_then(|p| header(&s.read, p)) {
            list.push(dsdt);
        }
        // FIRMWARE_CTRL (36) and X_FIRMWARE_CTRL (132): the local FADT
        // copy zero-fills fields past the firmware's table length.
        let facs = read_u32(&s.read, &t, 36).map(u64::from);
        let xfacs = read_u64(&s.read, &t, 132);
        for p in [facs, xfacs].into_iter().flatten() {
            if let Some(f) = header(&s.read, p) {
                list.push(f);
            }
        }
    }
    list
}

/// Filenames by `acpi_table_attr_init`: the signature, with the instance
/// number appended once a signature occurs twice.
fn table_names(list: &[[u8; 4]]) -> Vec<String> {
    let mut seen: BTreeMap<[u8; 4], u32> = BTreeMap::new();
    list.iter()
        .map(|signature| {
            let instance = seen.entry(*signature).or_insert(0);
            *instance += 1;
            let sig = String::from_utf8_lossy(signature).into_owned();
            let repeated = list.iter().filter(|o| *o == signature).count() > 1;
            if *instance > 1 || repeated {
                format!("{sig}{instance}")
            } else {
                sig
            }
        })
        .collect()
}

/// Attribute names are `&'static str`: keep one copy of each name ever
/// published.
pub(super) fn intern(name: &str) -> &'static str {
    static NAMES: IrqSafeSpinLock<
        crate::tcb_map::TcbMap<crate::tcb_map::ArenaString, &'static str>,
    > = IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new());
    let mut names = NAMES.lock();
    if let Some(&n) = names.get(name) {
        return n;
    }
    let leaked: &'static str = alloc::boxed::Box::leak(String::from(name).into_boxed_str());
    names.insert(crate::tcb_map::ArenaString::copy_from_str(name), leaked);
    leaked
}

/// A root-only binary file reading `[phys, phys + size)` on demand
/// (`acpi_table_show` / `acpi_data_show`).
fn add_region(dir: &Kobject, name: &str, phys: u64, size: u64, read: &PhysRead) {
    let read = read.clone();
    kobject_add_sized_bin_attr(
        dir,
        intern(name),
        0o400,
        size,
        Arc::new(move |offset: usize, buf: &mut [u8]| {
            let offset = offset as u64;
            if offset >= size {
                return 0;
            }
            let n = (size - offset).min(buf.len() as u64) as usize;
            match phys.checked_add(offset) {
                Some(at) if read(at, &mut buf[..n]) => n,
                _ => 0,
            }
        }),
    );
}

/// A root-only binary file holding a run-time table's own copy.
fn add_bytes(dir: &Kobject, name: &str, bytes: TcbArc<[u8]>) {
    let size = bytes.len() as u64;
    kobject_add_sized_bin_attr(
        dir,
        intern(name),
        0o400,
        size,
        Arc::new(move |offset: usize, buf: &mut [u8]| {
            let Some(rest) = bytes.get(offset..) else {
                return 0;
            };
            let n = rest.len().min(buf.len());
            buf[..n].copy_from_slice(&rest[..n]);
            n
        }),
    );
}

/// `acpi_data_objs`: the region a BERT or CCEL describes, if valid.
fn data_region(read: &PhysRead, t: &Table) -> Option<(u64, u64)> {
    match &t.signature {
        // struct acpi_table_bert (48 bytes); the region must hold a
        // struct acpi_bert_region (20 bytes).
        b"BERT" if t.length >= 48 => {
            let len = read_u32(read, t, 36)?;
            let addr = read_u64(read, t, 40)?;
            (len >= 20).then_some((addr, u64::from(len)))
        }
        // struct acpi_table_ccel (56 bytes): LAML at 40, LASA at 48.
        b"CCEL" if t.length >= 56 => {
            let len = read_u64(read, t, 40)?;
            let addr = read_u64(read, t, 48)?;
            (addr != 0 && len != 0).then_some((addr, len))
        }
        _ => None,
    }
}

/// FADT `preferred_profile` (offset 45) as ACPICA's local FADT holds it:
/// zero for a FADT no longer than `ACPI_FADT_V2_SIZE` (132 bytes) or
/// when there is none.
fn pm_profile(read: &PhysRead, list: &[Table]) -> u8 {
    list.iter()
        .find(|t| &t.signature == b"FACP")
        .filter(|t| t.length > 132)
        .and_then(|t| read_u8(read, t, 45))
        .unwrap_or(0)
}

fn populate(s: &Source) {
    let list = root_table_list(s);
    let root = get_root();
    let acpi = get_or_create_child(&get_or_create_child(&root, "firmware"), "acpi");
    acpi.remove_child("tables");
    let tables = get_or_create_child(&acpi, "tables");
    let data = get_or_create_child(&tables, "data");
    let dynamic = get_or_create_child(&tables, "dynamic");
    let signatures: Vec<[u8; 4]> = list
        .iter()
        .map(|t| t.signature)
        .chain(s.early.iter().map(|t| [t[0], t[1], t[2], t[3]]))
        .collect();
    let mut names = table_names(&signatures).into_iter();
    for (t, name) in list.iter().zip(names.by_ref()) {
        add_region(&tables, &name, t.phys, u64::from(t.length), &s.read);
        if let Some((addr, size)) = data_region(&s.read, t) {
            add_region(&data, &name, addr, size, &s.read);
        }
    }
    for (t, name) in s.early.iter().zip(names) {
        add_bytes(&tables, &name, t.clone());
    }
    for (i, t) in s.dynamic.iter().enumerate() {
        add_bytes(&dynamic, &dynamic_name(s, i, t), t.clone());
    }
    let profile = pm_profile(&s.read, &list);
    kobject_add_attr(&acpi, "pm_profile", move || format!("{profile}\n"));
    fpdt::populate(&acpi, &s.read, &list);
    bgrt::populate(&acpi, &s.read);
}

// ── Smoke tests ───────────────────────────────────────────────────────

/// A firmware image in a buffer: tables at fake physical addresses.
pub(super) fn fake_memory(regions: Vec<(u64, Vec<u8>)>) -> PhysRead {
    Arc::new(move |phys: u64, buf: &mut [u8]| {
        regions.iter().any(|(base, bytes)| {
            let Some(off) = phys.checked_sub(*base) else {
                return false;
            };
            let Some(src) = bytes.get(off as usize..off as usize + buf.len()) else {
                return false;
            };
            buf.copy_from_slice(src);
            true
        })
    })
}

fn fake_table(sig: &[u8; 4], len: usize, fill: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
    let mut t = alloc::vec![0u8; len];
    t[..4].copy_from_slice(sig);
    t[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    fill(&mut t);
    t
}

fn smoke_sysfs_acpi_tables() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let facp = fake_table(b"FACP", 276, |t| {
        t[36..40].copy_from_slice(&0x5000u32.to_le_bytes());
        t[45] = 2; // PM_PROFILE_MOBILE
    });
    let bert = fake_table(b"BERT", 48, |t| {
        t[36..40].copy_from_slice(&32u32.to_le_bytes());
        t[40..48].copy_from_slice(&0x9000u64.to_le_bytes());
    });
    let region: Vec<u8> = (0..32u8).collect();
    let read = fake_memory(alloc::vec![
        (0x1000, fake_table(b"APIC", 44, |_| {})),
        (0x2000, facp.clone()),
        (0x3000, fake_table(b"SSDT", 40, |t| t[39] = 1)),
        (0x4000, fake_table(b"DSDT", 64, |_| {})),
        (0x5000, fake_table(b"FACS", 64, |_| {})),
        (0x6000, fake_table(b"SSDT", 50, |t| t[39] = 2)),
        (0x7000, bert),
        (0x9000, region.clone()),
    ]);
    super::__reset_for_test();
    // 0x8000 has nothing readable: the list skips it.
    publish_with(
        &[0x1000, 0x2000, 0x3000, 0x8000, 0x6000, 0x7000],
        Some(0x4000),
        read,
        Vec::new(),
    );
    let result = (|| -> Result<(), &'static str> {
        let acpi = get_root()
            .get_child("firmware")
            .and_then(|f| f.get_child("acpi"))
            .ok_or("no /sys/firmware/acpi")?;
        let tables = acpi.get_child("tables").ok_or("no tables/")?;
        let mut names = tables.bin_attr_names();
        names.sort();
        if names != ["APIC", "BERT", "DSDT", "FACP", "FACS", "SSDT1", "SSDT2"] {
            return Err("table filenames differ from acpi_table_attr_init");
        }
        if tables.bin_attr_size("FACP") != Some(276) || tables.attr_mode("SSDT2") != Some(0o400) {
            return Err("table files must be root-only and sized to the table");
        }
        let mut buf = [0u8; 8];
        let n = tables.bin_attr_read("SSDT2", 32, &mut buf).unwrap_or(0);
        if n != 8 || buf[7] != 2 || tables.bin_attr_read("SSDT2", 50, &mut buf) != Some(0) {
            return Err("table read must return the table's own bytes");
        }
        let data = tables.get_child("data").ok_or("no tables/data")?;
        let mut all = [0u8; 64];
        if data.bin_attr_size("BERT") != Some(32)
            || data.bin_attr_read("BERT", 0, &mut all) != Some(32)
            || all[..32] != region[..]
        {
            return Err("tables/data/BERT must be the BERT error region");
        }
        if tables.get_child("dynamic").is_none()
            || acpi.attr_show("pm_profile").as_deref() != Some("2\n")
        {
            return Err("dynamic/ and pm_profile follow acpi_sysfs_init");
        }
        Ok(())
    })();
    *SOURCE.lock() = None;
    super::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/firmware-acpi", smoke_sysfs_acpi_tables);

/// Run-time tables: those installed before publication are `tables/`
/// entries numbered with the firmware's, later installs go to
/// `tables/dynamic/` numbered after every earlier table of the signature
/// (`acpi_table_attr_init`), and an install reported before publication
/// is kept for it.
fn smoke_sysfs_acpi_dynamic_tables() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let mem =
        |sig: &[u8; 4], tag: u8| -> TcbArc<[u8]> { fake_table(sig, 37, |t| t[36] = tag).into() };
    let read = fake_memory(alloc::vec![
        (0x1000, fake_table(b"SSDT", 40, |_| {})),
        (0x2000, fake_table(b"SSDT", 40, |t| t[39] = 1)),
    ]);
    super::__reset_for_test();
    // The boot has already published the machine's tables, and an install
    // after that goes straight to their `dynamic/`. Start where a boot does,
    // with nothing published, so OEMB is kept for the publication below.
    *SOURCE.lock() = None;
    PENDING.lock().clear();
    table_installed(mem(b"OEMB", 9));
    publish_with(&[0x1000, 0x2000], None, read, alloc::vec![mem(b"SSDT", 1)]);
    table_installed(mem(b"SSDT", 2));
    table_installed(mem(b"OEMA", 3));
    table_installed(mem(b"OEMA", 4));
    let result = (|| -> Result<(), &'static str> {
        let tables = get_root()
            .get_child("firmware")
            .and_then(|f| f.get_child("acpi"))
            .and_then(|a| a.get_child("tables"))
            .ok_or("no tables/")?;
        let mut names = tables.bin_attr_names();
        names.sort();
        if names != ["SSDT1", "SSDT2", "SSDT3"] {
            return Err("early run-time tables are numbered with the firmware's");
        }
        let dynamic = tables.get_child("dynamic").ok_or("no tables/dynamic")?;
        let mut names = dynamic.bin_attr_names();
        names.sort();
        if names != ["OEMA", "OEMA2", "OEMB", "SSDT4"] {
            use core::fmt::Write;
            let _ = writeln!(narf_console::Writer, "  acpi dynamic/ names: {names:?}");
            return Err("dynamic/ names differ from acpi_table_attr_init");
        }
        let mut buf = [0u8; 64];
        if dynamic.bin_attr_size("SSDT4") != Some(37)
            || dynamic.attr_mode("OEMA2") != Some(0o400)
            || dynamic.bin_attr_read("SSDT4", 0, &mut buf) != Some(37)
            || buf[36] != 2
            || tables.bin_attr_read("SSDT3", 36, &mut buf) != Some(1)
            || buf[0] != 1
        {
            return Err("run-time table files must hold the installed bytes");
        }
        // A rebuild names them the same way.
        republish();
        let dynamic = get_root()
            .get_child("firmware")
            .and_then(|f| f.get_child("acpi"))
            .and_then(|a| a.get_child("tables"))
            .and_then(|t| t.get_child("dynamic"))
            .ok_or("no tables/dynamic after a rebuild")?;
        let mut again = dynamic.bin_attr_names();
        again.sort();
        if again != names {
            return Err("a rebuild must keep the dynamic/ names");
        }
        Ok(())
    })();
    *SOURCE.lock() = None;
    PENDING.lock().clear();
    super::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/firmware-acpi",
    smoke_sysfs_acpi_dynamic_tables
);
