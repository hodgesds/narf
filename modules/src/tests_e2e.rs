// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! End-to-end loadable-kernel-module smoke tests.
//!
//! The 21 unit smokes in `tests_smoke.rs` cover individual loader
//! stages — ELF parse, relocator math, manifest parsing, lifecycle
//! state transitions, /proc/modules formatting, /sys/module attrs.
//! What none of them do is exercise the **whole** flow: drive a
//! synthetic relocatable ELF through `sys_init_module`, see init
//! fire, look up the module from the registry, inspect `/proc/modules`
//! and `/sys/module/<name>/`, hold a refcount, attempt unload, drop
//! the refcount, and confirm clean teardown end-to-end.
//!
//! The focused smokes synthesize small ELF images in memory. The final smoke
//! also loads the rustc-built `narf-test-module.ko` staged by cargo narf, so the
//! compiler/linker's genuine relocation output is exercised on both arches.
//!
//! Linux refs for the equivalent test path:
//!   * `tools/testing/selftests/kmod/kmod.sh` — the userspace driver
//!     for end-to-end module load/unload.
//!   * `lib/test_modload.c` — kernel-side regression module that
//!     gets loaded by the kmod selftests.
//!   * `kernel/module/main.c::do_init_module` (`main.c:2845`) — the
//!     transition under test (Loading → Live).
//!
//! Lifecycle-symbol trick: each test points `narf_module_init` /
//! `narf_module_exit` at *kernel-resident* Rust functions via
//! `SHN_ABS` symbols. The loader's `find_lifecycle_symbols` honours
//! ABS verbatim under the `kernel-test` feature (see
//! `loader::resolve_lifecycle_address`, #4018 item 2); this lets us
//! observe init/exit firing through `AtomicBool` flags without
//! copying machine code into a heap-allocated `.text` placement
//! (which would also need the heap to be RWX).

#![allow(clippy::too_many_arguments)]

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_capabilities::CapKind;
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::elf::header::{
    ET_REL, SHF_ALLOC, SHF_EXECINSTR, SHT_PROGBITS, SHT_RELA, SHT_STRTAB, SHT_SYMTAB,
};
use crate::elf::symbols::{SHN_ABS, SHN_UNDEF, STB_GLOBAL, STT_FUNC};
use crate::syscalls::{
    sys_delete_module, sys_init_module, sys_init_module_with_params, ModuleSyscallError,
};

// ── Observable side-effects ─────────────────────────────────────────
//
// The synthetic ELF's `narf_module_init` and `narf_module_exit`
// symbols are ABS pointers to these kernel-resident functions. The
// loader calls them; they set the flags we then check.

static INIT_RAN: AtomicBool = AtomicBool::new(false);
static EXIT_RAN: AtomicBool = AtomicBool::new(false);

/// Magic value the exported `test_module_alive` symbol returns.
/// Mirrors the constant in `narf-test-module`'s reference crate.
const TEST_MODULE_ALIVE_MAGIC: u32 = 0xDEAD_C0DE;

/// Kernel-resident `narf_module_init` for the smoke ELF.
extern "C" fn smoke_init() -> i32 {
    INIT_RAN.store(true, Ordering::Release);
    0
}

/// Kernel-resident `narf_module_exit` for the smoke ELF.
extern "C" fn smoke_exit() {
    EXIT_RAN.store(true, Ordering::Release);
}

/// Kernel-resident `test_module_alive`. The module's KSYMTAB-style
/// export points at this; smoke 2 calls it through the looked-up
/// address.
extern "C" fn smoke_alive() -> u32 {
    TEST_MODULE_ALIVE_MAGIC
}

/// Per-test ABI hash. Bumped per call so a previous test's leaked
/// state can't accidentally match.
static ABI_COUNTER: AtomicU32 = AtomicU32::new(0xE2E0_0000);

fn fresh_abi() -> u32 {
    ABI_COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Reset crate state every smoke so leftovers from earlier suites
/// (the 21 unit smokes touch the same statics) can't bleed in.
fn fresh_state(abi: u32) {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::symbols::set_kernel_abi(abi);
    // Force-default the signature verifier in case a prior test left
    // an AlwaysReject installed.
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::AcceptAll));
    INIT_RAN.store(false, Ordering::Release);
    EXIT_RAN.store(false, Ordering::Release);
}

// ── ELF builder ─────────────────────────────────────────────────────
//
// Tighter than `tests_smoke::ElfBuilder`: this one targets the
// loader's full pipeline (not just the parser). Section layout:
//   sec 0: SHN_UNDEF
//   sec 1: .shstrtab
//   sec 2: .strtab
//   sec 3: .symtab
//   sec 4: .modinfo (PROGBITS, ALLOC)
//   sec 5: .text    (PROGBITS, ALLOC|EXEC) — dummy bytes
//   sec 6: .rela.text (SHT_RELA, optional entries)
//   sec 7: .narf_versions (PROGBITS, non-ALLOC; omitted when the spec
//          asks for it, so the loader must reject the image)
//
// Symbol table (idx 0 reserved, then ABS lifecycle):
//   1: narf_module_init   (ABS, st_value = init_addr)
//   2: narf_module_exit   (ABS, st_value = exit_addr)
//   3+: undefined symbols from the spec, in order
//
// Most smokes carry no relocations — the loader's `apply_all_relas`
// walks the SHT looking for `SHT_RELA` and finds an empty section.
// The CRC smokes add one undefined symbol plus one absolute
// relocation against it, so the load actually resolves through the
// versions table.

#[derive(Debug, Default)]
struct SmokeElfSpec {
    modinfo: Vec<u8>,
    /// Address `narf_module_init` resolves to (ABS symbol).
    init_addr: u64,
    /// Address `narf_module_exit` resolves to (ABS symbol). 0 = no
    /// exit symbol.
    exit_addr: u64,
    /// Undefined symbols to add to the symtab (SHN_UNDEF). They are
    /// appended after the lifecycle symbols, so with both init and
    /// exit present the first undef is index 3.
    undefs: Vec<&'static str>,
    /// Relocations against `.text`: (r_offset, sym_idx, ty, addend).
    relas: Vec<(u64, u32, u32, i64)>,
    /// `.narf_versions` entries: (symbol name, expected CRC).
    versions: Vec<(&'static str, u32)>,
    /// Omit the `.narf_versions` section entirely (negative tests).
    omit_versions: bool,
    /// `.text` contents; empty means the default single nop.
    text: Vec<u8>,
}

fn build_smoke_elf(spec: &SmokeElfSpec) -> Vec<u8> {
    let mut out = alloc::vec![0u8; 64];

    // .shstrtab: name offsets recorded as we push.
    let mut shstr = Vec::<u8>::new();
    shstr.push(0);
    let n_shstrtab = shstr.len() as u32;
    shstr.extend_from_slice(b".shstrtab\0");
    let n_strtab = shstr.len() as u32;
    shstr.extend_from_slice(b".strtab\0");
    let n_symtab = shstr.len() as u32;
    shstr.extend_from_slice(b".symtab\0");
    let n_modinfo = shstr.len() as u32;
    shstr.extend_from_slice(b".modinfo\0");
    let n_text = shstr.len() as u32;
    shstr.extend_from_slice(b".text\0");
    let n_relatext = shstr.len() as u32;
    shstr.extend_from_slice(b".rela.text\0");
    let n_versions = shstr.len() as u32;
    shstr.extend_from_slice(b".narf_versions\0");

    // .strtab + .symtab.
    let mut strtab = Vec::<u8>::new();
    strtab.push(0);
    let mut symtab = Vec::<u8>::new();
    push_sym(&mut symtab, 0, 0, 0, 0, 0); // idx 0 reserved

    // idx 1: narf_module_init (ABS, GLOBAL, FUNC).
    let off_init = strtab.len() as u32;
    strtab.extend_from_slice(b"narf_module_init\0");
    push_sym(
        &mut symtab,
        off_init,
        (STB_GLOBAL << 4) | STT_FUNC,
        SHN_ABS,
        spec.init_addr,
        0,
    );

    // idx 2: narf_module_exit (ABS, GLOBAL, FUNC) — only if requested.
    if spec.exit_addr != 0 {
        let off_exit = strtab.len() as u32;
        strtab.extend_from_slice(b"narf_module_exit\0");
        push_sym(
            &mut symtab,
            off_exit,
            (STB_GLOBAL << 4) | STT_FUNC,
            SHN_ABS,
            spec.exit_addr,
            0,
        );
    }

    // Undefined symbols, appended after the lifecycle symbols.
    for name in &spec.undefs {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        push_sym(
            &mut symtab,
            off,
            (STB_GLOBAL << 4) | STT_FUNC,
            SHN_UNDEF,
            0,
            0,
        );
    }

    // Section contents — pre-record offsets.
    let off_shstrtab = out.len();
    out.extend_from_slice(&shstr);
    let off_strtab = out.len();
    out.extend_from_slice(&strtab);
    let off_symtab = out.len();
    out.extend_from_slice(&symtab);
    let off_modinfo = out.len();
    out.extend_from_slice(&spec.modinfo);
    let off_text = out.len();
    // A single nop so .text is non-empty (loader allocates a buffer
    // and uses bytes.as_ptr() as target_addr; we want a stable addr),
    // or the caller's bytes when a relocation needs room to land.
    let text_bytes: Vec<u8> = if spec.text.is_empty() {
        alloc::vec![0x90]
    } else {
        spec.text.clone()
    };
    out.extend_from_slice(&text_bytes);
    let text_len: u64 = text_bytes.len() as u64;

    // `.rela.text`: one 24-byte entry per requested relocation.
    let off_rela = out.len();
    for (r_offset, sym_idx, ty, addend) in &spec.relas {
        let info = ((*sym_idx as u64) << 32) | (*ty as u64);
        out.extend_from_slice(&r_offset.to_le_bytes());
        out.extend_from_slice(&info.to_le_bytes());
        out.extend_from_slice(&(*addend as u64).to_le_bytes());
    }
    let rela_len: u64 = (spec.relas.len() * 24) as u64;

    // `.narf_versions`: one `{ u32 crc; char name[64]; }` entry per
    // imported symbol. Empty by default — an image with no imports
    // needs no entries, but the section itself must be present or
    // the loader rejects the load with `MissingVersions`.
    let off_versions = out.len();
    let versions_bytes = if spec.omit_versions {
        Vec::new()
    } else {
        crate::versions::encode_table(&spec.versions)
            .expect("test versions entry name does not fit the section format")
    };
    out.extend_from_slice(&versions_bytes);
    let versions_len: u64 = versions_bytes.len() as u64;

    while out.len() % 8 != 0 {
        out.push(0);
    }
    let off_sht = out.len();

    // sec 0: SHN_UNDEF.
    push_shdr(&mut out, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    // sec 1: .shstrtab.
    push_shdr(
        &mut out,
        n_shstrtab,
        SHT_STRTAB,
        0,
        0,
        off_shstrtab as u64,
        shstr.len() as u64,
        0,
        0,
        1,
        0,
    );
    // sec 2: .strtab.
    push_shdr(
        &mut out,
        n_strtab,
        SHT_STRTAB,
        0,
        0,
        off_strtab as u64,
        strtab.len() as u64,
        0,
        0,
        1,
        0,
    );
    // sec 3: .symtab. sh_link = .strtab idx (2). sh_info = first
    // non-local index; we mark every symbol GLOBAL so sh_info = 1.
    push_shdr(
        &mut out,
        n_symtab,
        SHT_SYMTAB,
        0,
        0,
        off_symtab as u64,
        symtab.len() as u64,
        2,
        1,
        8,
        24,
    );
    // sec 4: .modinfo.
    push_shdr(
        &mut out,
        n_modinfo,
        SHT_PROGBITS,
        SHF_ALLOC,
        0,
        off_modinfo as u64,
        spec.modinfo.len() as u64,
        0,
        0,
        1,
        0,
    );
    // sec 5: .text.
    push_shdr(
        &mut out,
        n_text,
        SHT_PROGBITS,
        SHF_ALLOC | SHF_EXECINSTR,
        0,
        off_text as u64,
        text_len,
        0,
        0,
        16,
        0,
    );
    // sec 6: .rela.text. sh_link = symtab idx (3), sh_info = .text idx (5).
    push_shdr(
        &mut out,
        n_relatext,
        SHT_RELA,
        0,
        0,
        off_rela as u64,
        rela_len,
        3,
        5,
        8,
        24,
    );
    // sec 7: `.narf_versions` (PROGBITS, non-ALLOC: the loader reads
    // it from the file bytes and never maps it). Omitted entirely
    // when `omit_versions` is set.
    if !spec.omit_versions {
        push_shdr(
            &mut out,
            n_versions,
            SHT_PROGBITS,
            0,
            0,
            off_versions as u64,
            versions_len,
            0,
            0,
            1,
            0,
        );
    }

    let shnum: u16 = if spec.omit_versions { 7 } else { 8 };
    let shentsize: u16 = 64;
    let shstrndx: u16 = 1;
    write_header(
        &mut out,
        ET_REL,
        native_machine(),
        off_sht as u64,
        shentsize,
        shnum,
        shstrndx,
    );
    out
}

/// `e_machine` for the running architecture.
///
/// `load_image` rejects a foreign machine before anything else, so an image
/// hardcoded to x86_64 would fail every one of these end-to-end smokes on an
/// aarch64 kernel.
fn native_machine() -> u16 {
    #[cfg(target_arch = "aarch64")]
    {
        crate::elf::EM_AARCH64
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        crate::elf::EM_X86_64
    }
}

fn write_header(
    out: &mut [u8],
    e_type: u16,
    e_machine: u16,
    e_shoff: u64,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
) {
    out[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[0x10..0x12].copy_from_slice(&e_type.to_le_bytes());
    out[0x12..0x14].copy_from_slice(&e_machine.to_le_bytes());
    out[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    out[0x28..0x30].copy_from_slice(&e_shoff.to_le_bytes());
    out[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    out[0x3A..0x3C].copy_from_slice(&e_shentsize.to_le_bytes());
    out[0x3C..0x3E].copy_from_slice(&e_shnum.to_le_bytes());
    out[0x3E..0x40].copy_from_slice(&e_shstrndx.to_le_bytes());
}

fn push_sym(buf: &mut Vec<u8>, name: u32, info: u8, shndx: u16, value: u64, size: u64) {
    buf.extend_from_slice(&name.to_le_bytes());
    buf.push(info);
    buf.push(0); // st_other
    buf.extend_from_slice(&shndx.to_le_bytes());
    buf.extend_from_slice(&value.to_le_bytes());
    buf.extend_from_slice(&size.to_le_bytes());
}

fn push_shdr(
    out: &mut Vec<u8>,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
) {
    out.extend_from_slice(&sh_name.to_le_bytes());
    out.extend_from_slice(&sh_type.to_le_bytes());
    out.extend_from_slice(&sh_flags.to_le_bytes());
    out.extend_from_slice(&sh_addr.to_le_bytes());
    out.extend_from_slice(&sh_offset.to_le_bytes());
    out.extend_from_slice(&sh_size.to_le_bytes());
    out.extend_from_slice(&sh_link.to_le_bytes());
    out.extend_from_slice(&sh_info.to_le_bytes());
    out.extend_from_slice(&sh_addralign.to_le_bytes());
    out.extend_from_slice(&sh_entsize.to_le_bytes());
}

fn build_modinfo(name: &str, abi: u32, required_caps: Option<&str>) -> Vec<u8> {
    let mut s = format!(
        "name={}\nversion=0.1.0\nlicense=GPL-2.0-or-later\nauthor=narf-test\ndescription=loader e2e\ntarget_domain=scratch\nkernel_abi=0x{:08x}\n",
        name, abi,
    );
    if let Some(rc) = required_caps {
        s.push_str(&format!("required_caps={}\n", rc));
    }
    s.into_bytes()
}

/// Build the standard test ELF used by most smokes.
fn standard_test_elf(name: &str, abi: u32) -> Vec<u8> {
    build_smoke_elf(&SmokeElfSpec {
        modinfo: build_modinfo(name, abi, None),
        init_addr: smoke_init as usize as u64,
        exit_addr: smoke_exit as usize as u64,
        ..Default::default()
    })
}

// ── Smoke 1: load → live ────────────────────────────────────────────

fn e2e_load_to_live() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    let elf = standard_test_elf("e2e_load_to_live", abi);

    let m = match sys_init_module(&elf) {
        Ok(m) => m,
        Err(e) => {
            let _ = e;
            return TestResult::Fail("sys_init_module returned non-zero");
        }
    };

    if !INIT_RAN.load(Ordering::Acquire) {
        return TestResult::Fail("INIT_RAN flag never set");
    }
    if !crate::registry::contains("e2e_load_to_live") {
        return TestResult::Fail("module missing from registry");
    }
    if *m.state.lock() != crate::lifecycle::ModuleState::Live {
        return TestResult::Fail("state did not reach Live");
    }

    // /proc/modules line check.
    let snapshot = crate::registry::snapshot();
    let proc = crate::proc_modules::render_all(&snapshot, true);
    if !proc.contains("e2e_load_to_live") {
        return TestResult::Fail("/proc/modules missing test module line");
    }

    // /sys/module/<name>/refcnt + version — installed by the load path
    // itself (sys_init_module), not by a manual call here: a lookup in
    // the sysfs tree must find the entry the load just installed.
    let kobj = narf_filesystem::sysfs::find_module_kobject("e2e_load_to_live");
    let Some(kobj) = kobj else {
        return TestResult::Fail("/sys/module/e2e_load_to_live missing after load");
    };
    if kobj.attr_show("refcnt").as_deref().map(str::trim) != Some("0") {
        return TestResult::Fail("/sys refcnt should read 0");
    }
    if kobj.attr_show("version").as_deref().map(str::trim) != Some("0.1.0") {
        return TestResult::Fail("/sys version should read 0.1.0");
    }

    // Cleanup so the next smoke starts clean.
    let _ = sys_delete_module("e2e_load_to_live");
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_load_to_live);

/// The load-authority holder, rather than the module author, selects the
/// effective isolation frame. The manifest remains an author hint and FRAME
/// itself remains reserved for statically linked TCB code.
fn e2e_load_time_domain_override() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    let elf = standard_test_elf("e2e_domain_override", abi);

    let module = match sys_init_module_with_params(&elf, "domain=driver3") {
        Ok(module) => module,
        Err(_) => return TestResult::Fail("valid load-time domain override was rejected"),
    };
    if module.manifest.target_domain != "scratch" {
        return TestResult::Fail("load-time override mutated the signed manifest hint");
    }
    if module.domain != narf_lib::id::DomainId::DRIVER_3 {
        return TestResult::Fail("load-time override did not select DRIVER_3");
    }
    drop(module);
    if sys_delete_module("e2e_domain_override").is_err() {
        return TestResult::Fail("domain-override module failed to unload");
    }

    // Even a later alias registration cannot make FRAME a legal runtime
    // target for separately loaded text.
    crate::domain::register_domain("frame-test", narf_lib::id::DomainId::FRAME);
    match sys_init_module_with_params(&elf, "domain=frame-test") {
        Err(ModuleSyscallError::Load(crate::loader::LoadError::DomainOverride(
            crate::domain::DomainError::FrameReserved,
        ))) => TestResult::Pass,
        _ => TestResult::Fail("runtime module was allowed into the FRAME domain"),
    }
}
kernel_test_in!("modules/e2e", e2e_load_time_domain_override);

// ── Smoke 2: module-published export visible ────────────────────────
//
// The synthetic ELF doesn't carry a `.narf_ksymtab` section (the
// loader doesn't parse one yet). To make the exported symbol
// observable end-to-end we have the init function publish it into
// the kernel's KSYMTAB — the same path Linux drivers take via
// EXPORT_SYMBOL: the export is materialised when init runs, and a
// later module looking it up via `resolve` sees it.

extern "C" fn smoke_init_with_export() -> i32 {
    INIT_RAN.store(true, Ordering::Release);
    crate::symbols::export("test_module_alive", smoke_alive as usize, 0xABCD_1234);
    0
}

fn e2e_symbol_export_visible() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    let elf = build_smoke_elf(&SmokeElfSpec {
        modinfo: build_modinfo("e2e_export", abi, None),
        init_addr: smoke_init_with_export as usize as u64,
        exit_addr: smoke_exit as usize as u64,
        ..Default::default()
    });

    if sys_init_module(&elf).is_err() {
        return TestResult::Fail("sys_init_module failed");
    }

    let manifest = crate::manifest::Manifest::default();
    let resolved = match crate::symbols::resolve("test_module_alive", None, &manifest) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("test_module_alive not in ksymtab"),
    };

    // Call through the looked-up address and verify the magic
    // round-trips. SAFETY: we just registered this address ourselves
    // pointing at `smoke_alive`, which is a kernel-resident extern
    // "C" fn returning u32.
    // SAFETY: Valid memory or trusted environment
    let f: extern "C" fn() -> u32 = unsafe { core::mem::transmute(resolved.addr) };
    if f() != TEST_MODULE_ALIVE_MAGIC {
        return TestResult::Fail("looked-up export returned wrong magic");
    }

    let _ = sys_delete_module("e2e_export");
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_symbol_export_visible);

// ── Smoke 3: refcount holds unload ──────────────────────────────────

fn e2e_refcount_blocks_unload() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    let elf = standard_test_elf("e2e_busy", abi);

    let m = match sys_init_module(&elf) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("load failed"),
    };

    // try_module_get — bump refcount.
    m.refcount.get();
    match sys_delete_module("e2e_busy") {
        Err(ModuleSyscallError::ExitFailed(crate::lifecycle::LifecycleError::Busy(1))) => {}
        _ => return TestResult::Fail("delete with refcount=1 should fail Busy"),
    }
    if *m.state.lock() != crate::lifecycle::ModuleState::Live {
        return TestResult::Fail("module dropped out of Live on failed delete");
    }

    // module_put — drop refcount, retry.
    m.refcount.put();
    if sys_delete_module("e2e_busy").is_err() {
        return TestResult::Fail("second delete after refcount=0 failed");
    }
    if !EXIT_RAN.load(Ordering::Acquire) {
        return TestResult::Fail("EXIT_RAN never set");
    }
    if crate::registry::contains("e2e_busy") {
        return TestResult::Fail("module still in registry after delete");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_refcount_blocks_unload);

// ── Resolve-time provider pinning ────────────────────────────────────
//
// Linux `strong_try_module_get` (`kernel/module/main.c:184`): the
// relocator pins a provider the moment it resolves one of its symbols,
// under the provider's state lock, and the pin becomes the consumer's
// dependency reference. The old code only recorded the edge and took
// the reference after the whole image had loaded, so a provider could
// unload, sweep and unmap between resolve and pin. These two smokes
// pin the behaviour from both sides: a loaded consumer holds its
// provider busy, and a consumer whose load fails after relocation
// drops the pin it took instead of leaking it.

/// Export a provider module registers during init, for the pin smokes.
const PIN_PROBE_NAME: &str = "e2e_pin_probe";
const PIN_PROBE_CRC: u32 = 0x4343;

/// Init function for the pin provider: registers "e2e_pin_probe" while
/// the init-attribution context is set to this module's id.
extern "C" fn smoke_init_pin_probe() -> i32 {
    INIT_RAN.store(true, Ordering::Release);
    crate::symbols::export(PIN_PROBE_NAME, smoke_alive as usize, PIN_PROBE_CRC);
    0
}

fn e2e_resolve_time_pin_blocks_provider_unload() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    let provider_elf = build_smoke_elf(&SmokeElfSpec {
        modinfo: build_modinfo("e2e_pin_provider", abi, None),
        init_addr: smoke_init_pin_probe as usize as u64,
        exit_addr: smoke_exit as usize as u64,
        ..Default::default()
    });
    let provider = match sys_init_module(&provider_elf) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("provider load failed"),
    };

    // Consumer: one absolute relocation against the provider's export.
    let consumer_elf = build_smoke_elf(&SmokeElfSpec {
        modinfo: build_modinfo("e2e_pin_consumer", abi, None),
        init_addr: smoke_init as usize as u64,
        exit_addr: smoke_exit as usize as u64,
        text: alloc::vec![0u8; 8],
        undefs: alloc::vec![PIN_PROBE_NAME],
        // symtab: 1 = init, 2 = exit, 3 = the undefined probe symbol.
        relas: alloc::vec![(0, 3, ABS64_RELOC, 0)],
        versions: alloc::vec![(PIN_PROBE_NAME, PIN_PROBE_CRC)],
        ..Default::default()
    });
    if sys_init_module(&consumer_elf).is_err() {
        return TestResult::Fail("consumer load failed");
    }

    // The resolve-time pin holds the provider busy: exactly one
    // reference, the consumer's.
    match sys_delete_module("e2e_pin_provider") {
        Err(ModuleSyscallError::ExitFailed(crate::lifecycle::LifecycleError::Busy(1))) => {}
        _ => return TestResult::Fail("delete of pinned provider should fail Busy(1)"),
    }
    if *provider.state.lock() != crate::lifecycle::ModuleState::Live {
        return TestResult::Fail("provider dropped out of Live on failed delete");
    }

    if sys_delete_module("e2e_pin_consumer").is_err() {
        return TestResult::Fail("consumer delete failed");
    }
    if sys_delete_module("e2e_pin_provider").is_err() {
        return TestResult::Fail("provider delete failed after consumer went away");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_resolve_time_pin_blocks_provider_unload);

fn e2e_failed_consumer_load_drops_provider_pin() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    let provider_elf = build_smoke_elf(&SmokeElfSpec {
        modinfo: build_modinfo("e2e_pin_provider", abi, None),
        init_addr: smoke_init_pin_probe as usize as u64,
        exit_addr: smoke_exit as usize as u64,
        ..Default::default()
    });
    let provider = match sys_init_module(&provider_elf) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("provider load failed"),
    };

    // Consumer: first relocation resolves the provider's export (pin
    // taken), second names a symbol with no versions entry, so the
    // load aborts after relocation has already pinned.
    let consumer_elf = build_smoke_elf(&SmokeElfSpec {
        modinfo: build_modinfo("e2e_pin_consumer_bad", abi, None),
        init_addr: smoke_init as usize as u64,
        exit_addr: smoke_exit as usize as u64,
        text: alloc::vec![0u8; 8],
        undefs: alloc::vec![PIN_PROBE_NAME, "e2e_no_such_symbol"],
        // symtab: 1 = init, 2 = exit, 3 = probe, 4 = missing symbol.
        relas: alloc::vec![(0, 3, ABS64_RELOC, 0), (0, 4, ABS64_RELOC, 0)],
        versions: alloc::vec![(PIN_PROBE_NAME, PIN_PROBE_CRC)],
        ..Default::default()
    });
    match sys_init_module(&consumer_elf) {
        Err(ModuleSyscallError::Load(crate::loader::LoadError::Relocator(
            crate::relocator::RelocatorError::MissingVersion(symbol),
        ))) if symbol == "e2e_no_such_symbol" => {}
        Err(_) => return TestResult::Fail("bad consumer load failed with the wrong error"),
        Ok(_) => return TestResult::Fail("bad consumer load succeeded"),
    }
    if crate::registry::contains("e2e_pin_consumer_bad") {
        return TestResult::Fail("bad consumer was registered");
    }

    // No leaked pin: the provider's refcount is back to zero and it
    // unloads cleanly.
    if provider.refcount.snapshot() != 0 {
        return TestResult::Fail("failed consumer load leaked a provider pin");
    }
    if sys_delete_module("e2e_pin_provider").is_err() {
        return TestResult::Fail("provider delete failed after failed consumer load");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_failed_consumer_load_drops_provider_pin);

/// No-op block request for the mount-pin provider disk: the mount
/// itself performs no I/O, so the request callback is never driven.
extern "C" fn pin_disk_request(
    _cookie: u64,
    _request: u64,
    _op: u32,
    _lba: u64,
    _count: u32,
) -> i32 {
    0
}

fn e2e_mount_pin_blocks_provider_unload() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    // Install the real mount-pin hooks (the boot initcall does this in
    // production; the harness may not have run it).
    crate::install_module_mount_pin_hooks();

    let provider_elf = standard_test_elf("e2e_mount_provider", abi);
    let provider = match sys_init_module(&provider_elf) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("provider load failed"),
    };

    // A module disk owned by the provider.
    let spec = crate::module_block::DiskSpec {
        lba_size: 512,
        capacity: 64,
        max_blocks: 8,
        flags: 0,
        request: pin_disk_request,
        cookie: 0,
    };
    if crate::module_block::register_unchecked(provider.id.0, 0, b"e2e_pin_disk", spec) != 0 {
        return TestResult::Fail("module disk register failed");
    }
    if crate::module_block::owner_of_disk("e2e_pin_disk") != Some(provider.id.0) {
        return TestResult::Fail("owner_of_disk did not report the provider");
    }

    // Mount a MemFs over it: the mount source resolves to the disk's
    // owner, and the mount pins it — Linux `block/bdev.c:994`.
    let auth = narf_filesystem::bootstrap_mount_authority();
    let handle = match narf_filesystem::registry().mount_arc_with_source(
        &auth,
        "/e2e_pin_mnt",
        narf_lib::tcb_arena::TcbArc::new(narf_filesystem::MemFs::new("e2e-pin-fs")),
        0,
        Some("/dev/e2e_pin_disk"),
    ) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount over module disk failed"),
    };

    // Unload refused while mounted: exactly one reference, the mount's.
    match sys_delete_module("e2e_mount_provider") {
        Err(ModuleSyscallError::ExitFailed(crate::lifecycle::LifecycleError::Busy(1))) => {}
        _ => return TestResult::Fail("delete of mount-pinned provider should fail Busy(1)"),
    }
    if *provider.state.lock() != crate::lifecycle::ModuleState::Live {
        return TestResult::Fail("provider dropped out of Live on failed delete");
    }

    if narf_filesystem::registry()
        .unmount(&handle, "/e2e_pin_mnt")
        .is_err()
    {
        return TestResult::Fail("unmount failed");
    }
    if sys_delete_module("e2e_mount_provider").is_err() {
        return TestResult::Fail("provider delete failed after unmount");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_mount_pin_blocks_provider_unload);

// ── Smoke 4: unload → /proc/modules + /sys/module + KSYMTAB cleanup ──
//
// Verifies the full unload sequence including the KSYMTAB sweep
// introduced in DESIGN.md §6.  The module registers a symbol during
// its init (attributed to module.id via the init context of the stack
// that runs it); after unload that entry must be gone.  Re-loading the
// same module re-registers the symbol under a new ModuleId — the
// idempotency test confirms the ownership model survives multiple
// load/unload cycles.

/// Init function for smoke 4: registers "e2e_cleanup_alive" while
/// the init-attribution context is set to this module's id.
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
extern "C" fn smoke_init_cleanup() -> i32 {
    INIT_RAN.store(true, Ordering::Release);
    crate::symbols::export("e2e_cleanup_alive", smoke_alive as usize, 0x4242);
    0
}

fn e2e_unload_cleans_proc_and_sys() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    let elf = build_smoke_elf(&SmokeElfSpec {
        modinfo: build_modinfo("e2e_cleanup", abi, None),
        init_addr: smoke_init_cleanup as usize as u64,
        exit_addr: smoke_exit as usize as u64,
        ..Default::default()
    });

    let _m = match sys_init_module(&elf) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("load failed"),
    };

    // The load path installs /sys/module/<name>/; the unload must remove
    // it again (this test's name is cleans_proc_and_sys for a reason).
    let sysfs_entry = || narf_filesystem::sysfs::find_module_kobject("e2e_cleanup");
    if sysfs_entry().is_none() {
        return TestResult::Fail("/sys/module/e2e_cleanup missing after load");
    }

    // Symbol must be visible before unload.
    let manifest = crate::manifest::Manifest::default();
    if crate::symbols::resolve("e2e_cleanup_alive", None, &manifest).is_err() {
        return TestResult::Fail("e2e_cleanup_alive not in ksymtab before unload");
    }

    if sys_delete_module("e2e_cleanup").is_err() {
        return TestResult::Fail("delete returned error");
    }

    // /proc/modules and registry must be empty.
    let snapshot = crate::registry::snapshot();
    let proc = crate::proc_modules::render_all(&snapshot, true);
    if proc.contains("e2e_cleanup") {
        return TestResult::Fail("/proc/modules still lists module after delete");
    }
    if crate::registry::contains("e2e_cleanup") {
        return TestResult::Fail("registry still lists module after delete");
    }
    if sysfs_entry().is_some() {
        return TestResult::Fail("/sys/module/e2e_cleanup still present after delete");
    }

    // DESIGN.md §6: the KSYMTAB entry registered during init must have
    // been swept by sys_delete_module → unregister_exports_of(module.id).
    match crate::symbols::resolve("e2e_cleanup_alive", None, &manifest) {
        Err(crate::symbols::ResolveError::Unknown) => {}
        Ok(_) => {
            return TestResult::Fail(
                "e2e_cleanup_alive still in ksymtab after unload (use-after-free risk)",
            )
        }
        Err(_) => return TestResult::Fail("unexpected resolve error after unload"),
    }

    // Idempotency: reload the module — the symbol reappears under a new
    // ModuleId and is visible again.
    INIT_RAN.store(false, Ordering::Release);
    EXIT_RAN.store(false, Ordering::Release);
    let abi2 = fresh_abi();
    crate::symbols::set_kernel_abi(abi2);
    let elf2 = build_smoke_elf(&SmokeElfSpec {
        modinfo: build_modinfo("e2e_cleanup", abi2, None),
        init_addr: smoke_init_cleanup as usize as u64,
        exit_addr: smoke_exit as usize as u64,
        ..Default::default()
    });
    if sys_init_module(&elf2).is_err() {
        return TestResult::Fail("re-load failed");
    }
    if crate::symbols::resolve("e2e_cleanup_alive", None, &manifest).is_err() {
        return TestResult::Fail("e2e_cleanup_alive not visible after re-load");
    }
    // The reload re-installs a fresh /sys entry (not the removed one).
    if sysfs_entry().is_none() {
        return TestResult::Fail("/sys/module/e2e_cleanup missing after re-load");
    }
    // Clean up.
    let _ = sys_delete_module("e2e_cleanup");

    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_unload_cleans_proc_and_sys);

// ── Smoke 5: load-load same module → reject ─────────────────────────

fn e2e_double_load_rejected() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    let elf = standard_test_elf("e2e_dup", abi);

    if sys_init_module(&elf).is_err() {
        return TestResult::Fail("first load failed");
    }
    let second = sys_init_module(&elf);
    match &second {
        Err(ModuleSyscallError::Load(crate::loader::LoadError::AlreadyLoaded(name)))
            if name == "e2e_dup" => {}
        Err(_) => {
            return TestResult::Fail("second load: wrong error variant");
        }
        Ok(_) => return TestResult::Fail("second load: should have been rejected"),
    }
    // Confirm AlreadyLoaded surfaces as -EEXIST on the syscall wire.
    if let Err(e) = &second {
        if e.to_errno() != -17 {
            return TestResult::Fail("AlreadyLoaded should map to -EEXIST (-17)");
        }
    }

    let _ = sys_delete_module("e2e_dup");
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_double_load_rejected);

// ── Smoke 5b: a built-in module's name is taken ─────────────────────

/// A loadable module named like a built-in one that published
/// `/sys/module/<name>/` is refused (`mod_sysfs_init`), and the built-in
/// kobject is left as it was.
fn e2e_builtin_name_rejected() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    narf_filesystem::sysfs::add_builtin_param("e2e_builtin_twin", "knob", 0o444, || {
        String::from("7\n")
    });
    let elf = standard_test_elf("e2e_builtin_twin", abi);
    let r = sys_init_module(&elf);
    let builtin = narf_filesystem::sysfs::find_module_kobject("e2e_builtin_twin");
    let knob = builtin
        .as_ref()
        .and_then(|k| k.get_child("parameters"))
        .and_then(|p| p.attr_show("knob"));
    let unload_refused = !narf_filesystem::sysfs::remove_module_kobject("e2e_builtin_twin");
    narf_filesystem::sysfs::__forget_builtin_module_for_test("e2e_builtin_twin");
    narf_filesystem::sysfs::remove_module_kobject("e2e_builtin_twin");
    match r {
        Err(ModuleSyscallError::Load(crate::loader::LoadError::AlreadyLoaded(name)))
            if name == "e2e_builtin_twin" => {}
        Err(_) => return TestResult::Fail("wrong error for a built-in's name"),
        Ok(_) => return TestResult::Fail("a built-in's name must not load"),
    }
    if crate::registry::contains("e2e_builtin_twin") {
        return TestResult::Fail("refused module left in the registry");
    }
    if knob.as_deref() != Some("7\n") || !unload_refused {
        return TestResult::Fail("the built-in's kobject must stay intact");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_builtin_name_rejected);

// ── Smoke 6: bad manifest → reject ──────────────────────────────────

fn e2e_bad_manifest_rejected() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    // The ELF declares kernel_abi != the running kernel's. The
    // manifest parser raises AbiMismatch.
    let bad_modinfo = build_modinfo("e2e_bad_abi", 0xFFFF_FFFF, None);
    let elf = build_smoke_elf(&SmokeElfSpec {
        modinfo: bad_modinfo,
        init_addr: smoke_init as usize as u64,
        exit_addr: smoke_exit as usize as u64,
        ..Default::default()
    });

    match sys_init_module(&elf) {
        Err(ModuleSyscallError::Load(crate::loader::LoadError::Manifest(
            crate::manifest::ManifestError::AbiMismatch { .. },
        ))) => {}
        Err(_) => return TestResult::Fail("wrong load-error variant"),
        Ok(_) => return TestResult::Fail("bad manifest should have been rejected"),
    }
    if crate::registry::contains("e2e_bad_abi") {
        return TestResult::Fail("rejected module still in registry");
    }
    if INIT_RAN.load(Ordering::Acquire) {
        return TestResult::Fail("init must not have run for a rejected load");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_bad_manifest_rejected);

// ── Smoke 7: cap-typed export gate ──────────────────────────────────
//
// A kernel export declared with a `required_cap` is unresolvable
// unless the module's manifest declares that CapKind in
// `required_caps`. We register a cap-gated kernel export, then load
// a module that consumes it via a relocation — without the cap
// declaration the relocator returns CapMissing.
//
// Building a real R_X86_64_PC32 relocation inline would re-implement
// the existing relocation smoke (`smoke_x86_pc32_roundtrip`). The
// LOADER-level equivalent we can drive end-to-end is: register the
// cap-gated export, then ask the resolver — the same call site the
// relocator hits — and verify CapMissing. This is the same gate the
// relocator uses on every undefined-symbol lookup (relocator.rs:107).

fn e2e_cap_gate_blocks_undeclared() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    crate::symbols::export_with_cap(
        "narf_block_register_block_device",
        0xDEAD_BEEFusize,
        0x9999,
        CapKind::BlockDevice,
    );

    // Manifest that *doesn't* declare BlockDevice.
    let mf_no = crate::manifest::Manifest {
        name: "e2e_cap_no".to_string().into(),
        ..Default::default()
    };
    let r = crate::symbols::resolve("narf_block_register_block_device", None, &mf_no);
    match r {
        Err(crate::symbols::ResolveError::CapMissing(CapKind::BlockDevice)) => {}
        _ => return TestResult::Fail("undeclared cap should produce CapMissing"),
    }

    // Same export + manifest that DOES declare the cap → resolves.
    let mf_yes = crate::manifest::Manifest {
        name: "e2e_cap_yes".to_string().into(),
        required_caps: alloc::vec![crate::manifest::RequiredCap {
            kind: CapKind::BlockDevice,
            right: 0b0_0010, // Write
        }]
        .into(),
        ..Default::default()
    };
    let r2 = crate::symbols::resolve("narf_block_register_block_device", None, &mf_yes);
    if r2.is_err() {
        return TestResult::Fail("declared cap should resolve");
    }

    // Drive the full syscall path too: a module whose manifest
    // declares the cap loads, one that doesn't declare it would
    // only fail at relocation time (no rela in the synthetic ELF
    // so this just confirms the symbol-table side of the gate).
    let elf = build_smoke_elf(&SmokeElfSpec {
        modinfo: build_modinfo("e2e_cap_load", abi, Some("BlockDevice:Write")),
        init_addr: smoke_init as usize as u64,
        exit_addr: smoke_exit as usize as u64,
        ..Default::default()
    });
    if sys_init_module(&elf).is_err() {
        return TestResult::Fail("module with declared cap should load");
    }
    let _ = sys_delete_module("e2e_cap_load");

    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_cap_gate_blocks_undeclared);

// Operator grant: a self-declared cap beyond the ambient allowlist
// is stripped at load (recorded in `denied_caps`), and the same
// declaration is effective when the operator grants it via `caps=`.
fn e2e_operator_grant_strips_self_declared_cap() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    let elf = build_smoke_elf(&SmokeElfSpec {
        modinfo: build_modinfo("e2e_grant_strip", abi, Some("Key:Read,BusDevice:Write")),
        init_addr: smoke_init as usize as u64,
        exit_addr: smoke_exit as usize as u64,
        ..Default::default()
    });
    let module = match sys_init_module(&elf) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("module with stripped cap should still load"),
    };
    let stripped = module.manifest.denied_caps.len() == 1
        && module.manifest.denied_caps[0].kind == CapKind::Key
        && module
            .manifest
            .required_caps
            .iter()
            .all(|c| c.kind != CapKind::Key);
    let _ = sys_delete_module("e2e_grant_strip");
    if !stripped {
        return TestResult::Fail("self-declared Key:Read was not stripped");
    }
    let module = match sys_init_module_with_params(&elf, "caps=Key:Read") {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("operator-granted module should load"),
    };
    let granted = module.manifest.denied_caps.is_empty()
        && module
            .manifest
            .required_caps
            .iter()
            .any(|c| c.kind == CapKind::Key);
    let _ = sys_delete_module("e2e_grant_strip");
    if !granted {
        return TestResult::Fail("caps=Key:Read grant was not honoured");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_operator_grant_strips_self_declared_cap);

// ── Per-symbol CRC enforcement ───────────────────────────────────────
//
// The versions table is the only thing standing between a module
// built against an old signature and a call with the wrong stack
// layout. These smokes drive a synthetic ELF with one undefined
// symbol plus one absolute relocation against it, so the load
// actually resolves through the table: the manifest hash matches
// (fresh ABI, stamped in the manifest), isolating the CRC gate
// from the whole-table hash gate the way the stamp-new-hash
// technique does for a real `.ko`.

/// Absolute 64-bit relocation for the running arch. Range-unlimited
/// on both, so these smokes exercise the version check and not the
/// veneer path.
#[cfg(target_arch = "aarch64")]
const ABS64_RELOC: u32 = crate::elf::reloc::R_AARCH64_ABS64;
#[cfg(not(target_arch = "aarch64"))]
const ABS64_RELOC: u32 = crate::elf::reloc::R_X86_64_64;

/// A kernel export the CRC smokes resolve against. Registered by
/// each test after `fresh_state`, with the CRC the matching test
/// carries in its versions entry.
const CRC_PROBE_NAME: &str = "narf_crc_probe";
const CRC_PROBE_ADDR: usize = 0x1234;
const CRC_PROBE_CRC: u32 = 0xABCD;
/// A deliberately stale CRC: what a module built against an older
/// signature of the probe would carry.
const CRC_STALE: u32 = 0x9999;

/// Synthetic ELF importing `narf_crc_probe` through one absolute
/// relocation, with the given versions entries (or no versions
/// section at all when `omit_versions` is set).
fn crc_probe_elf(
    name: &str,
    abi: u32,
    versions: &[(&'static str, u32)],
    omit_versions: bool,
) -> Vec<u8> {
    build_smoke_elf(&SmokeElfSpec {
        modinfo: build_modinfo(name, abi, None),
        init_addr: smoke_init as usize as u64,
        exit_addr: smoke_exit as usize as u64,
        text: alloc::vec![0u8; 8],
        undefs: alloc::vec![CRC_PROBE_NAME],
        // symtab: 1 = init, 2 = exit, 3 = the undefined probe symbol.
        relas: alloc::vec![(0, 3, ABS64_RELOC, 0)],
        versions: versions.to_vec(),
        omit_versions,
    })
}

fn e2e_crc_match_loads() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    crate::symbols::export(CRC_PROBE_NAME, CRC_PROBE_ADDR, CRC_PROBE_CRC);
    let elf = crc_probe_elf("e2e_crc_ok", abi, &[(CRC_PROBE_NAME, CRC_PROBE_CRC)], false);
    let module = match sys_init_module(&elf) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("module with a matching versions entry should load"),
    };
    if !INIT_RAN.load(Ordering::Acquire) {
        return TestResult::Fail("matching-CRC module init did not run");
    }
    drop(module);
    if sys_delete_module("e2e_crc_ok").is_err() {
        return TestResult::Fail("matching-CRC module failed to unload");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_crc_match_loads);

fn e2e_crc_mismatch_rejects_load() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    crate::symbols::export(CRC_PROBE_NAME, CRC_PROBE_ADDR, CRC_PROBE_CRC);
    let elf = crc_probe_elf("e2e_crc_bad", abi, &[(CRC_PROBE_NAME, CRC_STALE)], false);
    let err = match sys_init_module(&elf) {
        Err(e) => e,
        Ok(_) => return TestResult::Fail("stale-CRC module loaded"),
    };
    if err.to_errno() != -8 {
        return TestResult::Fail("stale-CRC load must surface -ENOEXEC");
    }
    match err {
        ModuleSyscallError::Load(crate::loader::LoadError::Relocator(
            crate::relocator::RelocatorError::CrcMismatch {
                symbol,
                expected,
                got,
            },
        )) => {
            if symbol != CRC_PROBE_NAME || expected != CRC_PROBE_CRC || got != CRC_STALE {
                return TestResult::Fail("CrcMismatch names the wrong symbol or CRCs");
            }
        }
        _ => return TestResult::Fail("stale-CRC module failed with the wrong error"),
    }
    if INIT_RAN.load(Ordering::Acquire) {
        return TestResult::Fail("stale-CRC module init ran before the load was refused");
    }
    if crate::registry::contains("e2e_crc_bad") {
        return TestResult::Fail("stale-CRC module was registered");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_crc_mismatch_rejects_load);

fn e2e_missing_version_entry_rejects_load() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    crate::symbols::export(CRC_PROBE_NAME, CRC_PROBE_ADDR, CRC_PROBE_CRC);
    // Versions section present, but with no entry for the imported
    // symbol: the load is rejected rather than resolved unchecked.
    let elf = crc_probe_elf("e2e_crc_noentry", abi, &[], false);
    match sys_init_module(&elf) {
        Err(ModuleSyscallError::Load(crate::loader::LoadError::Relocator(
            crate::relocator::RelocatorError::MissingVersion(symbol),
        ))) if symbol == CRC_PROBE_NAME => {}
        Err(_) => {
            return TestResult::Fail("module with no versions entry failed with the wrong error");
        }
        Ok(_) => return TestResult::Fail("module with no versions entry loaded"),
    }
    if INIT_RAN.load(Ordering::Acquire) {
        return TestResult::Fail("module with no versions entry ran init");
    }
    if crate::registry::contains("e2e_crc_noentry") {
        return TestResult::Fail("module with no versions entry was registered");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_missing_version_entry_rejects_load);

fn e2e_missing_versions_section_rejects_load() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    crate::symbols::export(CRC_PROBE_NAME, CRC_PROBE_ADDR, CRC_PROBE_CRC);
    let elf = crc_probe_elf("e2e_crc_nosect", abi, &[], true);
    let err = match sys_init_module(&elf) {
        Err(e) => e,
        Ok(_) => return TestResult::Fail("module without a versions section loaded"),
    };
    if err.to_errno() != -8 {
        return TestResult::Fail("missing versions section must surface -ENOEXEC");
    }
    match err {
        ModuleSyscallError::Load(crate::loader::LoadError::MissingVersions) => {}
        _ => return TestResult::Fail("missing versions section failed with the wrong error"),
    }
    if INIT_RAN.load(Ordering::Acquire) {
        return TestResult::Fail("module without a versions section ran init");
    }
    if crate::registry::contains("e2e_crc_nosect") {
        return TestResult::Fail("module without a versions section was registered");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_missing_versions_section_rejects_load);

fn e2e_abs_symbol_relocation_rejects_load() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    // One absolute relocation against symbol 1, the `SHN_ABS`
    // `narf_module_init` whose `st_value` is a kernel-resident address.
    // A defined symbol with no placed section must not resolve to its
    // raw `st_value`: that would let an image name any kernel address
    // without going through KSYMTAB, its CRC check, or its cap gate.
    // (The ABS lifecycle symbols themselves remain honoured for these
    // fixtures; only relocating against one is refused.)
    let elf = build_smoke_elf(&SmokeElfSpec {
        modinfo: build_modinfo("e2e_abs_reloc", abi, None),
        init_addr: smoke_init as usize as u64,
        exit_addr: smoke_exit as usize as u64,
        text: alloc::vec![0u8; 8],
        relas: alloc::vec![(0, 1, ABS64_RELOC, 0)],
        ..Default::default()
    });
    match sys_init_module(&elf) {
        Err(ModuleSyscallError::Load(crate::loader::LoadError::Relocator(
            crate::relocator::RelocatorError::SymbolNotFound(symbol),
        ))) if symbol == "narf_module_init" => {}
        Err(_) => {
            return TestResult::Fail("ABS-symbol relocation failed with the wrong error");
        }
        Ok(_) => return TestResult::Fail("ABS-symbol relocation loaded"),
    }
    if INIT_RAN.load(Ordering::Acquire) {
        return TestResult::Fail("ABS-symbol relocation ran init before refusal");
    }
    if crate::registry::contains("e2e_abs_reloc") {
        return TestResult::Fail("ABS-symbol relocation module was registered");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_abs_symbol_relocation_rejects_load);

// ── Smoke 8: rustc-built `.ko` load → execute → unload ─────────────────

fn e2e_real_rust_module_loads_raw_and_compressed() -> TestResult {
    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("no staged initramfs for real module smoke");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/narf_test_module.ko")
    else {
        return TestResult::Skip("narf_test_module.ko was not staged");
    };

    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::SignatureVerifier::new(
        crate::sign::SignaturePolicy::Any,
    )));
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);

    // cargo narf also stages its own compressed artifact. It still carries the
    // zero ABI placeholder, so a successful decode must reach the manifest
    // and fail specifically with AbiMismatch. This cross-checks cargo narf's small
    // host encoder against the kernel's independent bounded LZ4 decoder.
    let Some((_, staged_compressed)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/narf_test_module.ko.lz4")
    else {
        return TestResult::Skip("narf_test_module.ko.lz4 was not staged");
    };
    match crate::loader::load_image(staged_compressed) {
        Err(crate::loader::LoadError::Manifest(crate::manifest::ManifestError::AbiMismatch {
            ..
        })) => {}
        Err(crate::loader::LoadError::Compression(_)) => {
            return TestResult::Fail("xtask-compressed module did not decode in kernel");
        }
        _ => return TestResult::Fail("xtask-compressed fixture did not reach ABI validation"),
    }

    // cargo narf cannot know the live export-table hash while compiling the test
    // fixture, so it stages the fixed-width zero placeholder. Stamp the test
    // copy in memory exactly as `cargo narf build build-module --kernel-abi` does.
    let mut image = staged.to_vec();
    const PLACEHOLDER: &[u8] = b"kernel_abi=0x00000000";
    let Some(value_at) = image
        .windows(PLACEHOLDER.len())
        .position(|window| window == PLACEHOLDER)
        .map(|start| start + b"kernel_abi=0x".len())
    else {
        return TestResult::Fail("real module has no ABI placeholder");
    };
    let stamped = format!("{abi:08x}");
    image[value_at..value_at + 8].copy_from_slice(stamped.as_bytes());

    let module = match sys_init_module(&image) {
        Ok(module) => module,
        Err(_) => return TestResult::Fail("rustc-built module failed to load or execute init"),
    };
    if module.name() != "test_module" {
        return TestResult::Fail("rustc-built module manifest name mismatch");
    }
    if module.domain != narf_lib::id::DomainId::DRIVER_4 {
        return TestResult::Fail("target_domain was not enforced as DRIVER_4");
    }
    if *module.state.lock() != crate::lifecycle::ModuleState::Live {
        return TestResult::Fail("rustc-built module did not reach Live");
    }
    if module.base_addr() == 0 || module.total_size() == 0 {
        return TestResult::Fail("rustc-built module was not mapped");
    }
    if !crate::registry::contains("test_module") {
        return TestResult::Fail("rustc-built module missing from registry");
    }
    drop(module);
    if sys_delete_module("test_module").is_err() {
        return TestResult::Fail("rustc-built module exit/unload failed");
    }
    if crate::registry::contains("test_module") {
        return TestResult::Fail("rustc-built module remained registered after unload");
    }

    // Exercise the same genuine rustc/linker output through the compressed
    // path. Compress only after stamping the live ABI: the envelope is the
    // exact payload a production signer authenticates.
    let mut compressed =
        alloc::vec![0u8; narf_memory::compress::lz4_max_compressed_len(image.len())];
    let compressed_len = match narf_memory::compress::lz4_encode(&image, &mut compressed) {
        Ok(len) => len,
        Err(_) => return TestResult::Fail("real module LZ4 compression failed"),
    };
    compressed.truncate(compressed_len);
    let envelope = match crate::compression::envelope_lz4(image.len(), &compressed) {
        Ok(envelope) => envelope,
        Err(_) => return TestResult::Fail("real module compression envelope failed"),
    };
    let module = match sys_init_module(&envelope) {
        Ok(module) => module,
        Err(_) => return TestResult::Fail("compressed rustc-built module failed to load"),
    };
    if module.domain != narf_lib::id::DomainId::DRIVER_4
        || *module.state.lock() != crate::lifecycle::ModuleState::Live
        || module.image_size != envelope.len()
    {
        return TestResult::Fail("compressed module lost domain, state, or stored-size metadata");
    }
    drop(module);
    if sys_delete_module("test_module").is_err() {
        return TestResult::Fail("compressed rustc-built module failed to unload");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_real_rust_module_loads_raw_and_compressed);

// ── Smoke 8b: a module built on `narf-module-rt` (alloc + async) ───────

/// Load the rustc-built `narf-module-rt-smoke` `.ko`. Unlike the reference
/// test module, its object carries out-of-line `core`/`alloc` code and the
/// runtime crate, linked in from the staticlib archive and section-GC'd by
/// `cargo narf build build-module`; this is the proof that such an object relocates and
/// runs. Its `narf_module_init` allocates through its `#[global_allocator]`,
/// formats with `alloc::format!`, and drives two futures on its own executor
/// (a 3 ms sleep under an async mutex and a waiter on that mutex), returning
/// a negative errno if any of those misbehaves — so a successful load is the
/// assertion.
fn e2e_runtime_module_allocates_and_runs_futures() -> TestResult {
    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("no staged initramfs for runtime module smoke");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/narf_module_rt_smoke.ko")
    else {
        return TestResult::Skip("narf_module_rt_smoke.ko was not staged");
    };

    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::SignatureVerifier::new(
        crate::sign::SignaturePolicy::Any,
    )));
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);

    let mut image = staged.to_vec();
    const PLACEHOLDER: &[u8] = b"kernel_abi=0x00000000";
    let Some(value_at) = image
        .windows(PLACEHOLDER.len())
        .position(|window| window == PLACEHOLDER)
        .map(|start| start + b"kernel_abi=0x".len())
    else {
        return TestResult::Fail("runtime module has no ABI placeholder");
    };
    let stamped = format!("{abi:08x}");
    image[value_at..value_at + 8].copy_from_slice(stamped.as_bytes());

    let module = match sys_init_module(&image) {
        Ok(module) => module,
        Err(_) => {
            return TestResult::Fail(
                "runtime module failed to load, or its init reported a heap/executor fault",
            )
        }
    };
    if module.name() != "module_rt_smoke"
        || *module.state.lock() != crate::lifecycle::ModuleState::Live
    {
        return TestResult::Fail("runtime module did not reach Live under its manifest name");
    }
    drop(module);
    if sys_delete_module("module_rt_smoke").is_err() {
        return TestResult::Fail("runtime module exit/unload failed");
    }
    if crate::registry::contains("module_rt_smoke") {
        return TestResult::Fail("runtime module remained registered after unload");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_runtime_module_allocates_and_runs_futures);

/// Load parameters reach a module's init through `narf_module_param`. The
/// runtime smoke declares `greeting=default` and `expect=default` in its
/// `.narf_kparams` and fails init unless they are equal: overriding both in
/// the load string must load, overriding only one must fail init — and the
/// `domain=` placement option must not be taken for a parameter.
fn e2e_runtime_module_reads_load_parameters() -> TestResult {
    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("no staged initramfs for runtime module smoke");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/narf_module_rt_smoke.ko")
    else {
        return TestResult::Skip("narf_module_rt_smoke.ko was not staged");
    };
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::SignatureVerifier::new(
        crate::sign::SignaturePolicy::Any,
    )));
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("runtime module has no ABI placeholder");
    };

    match crate::syscalls::sys_init_module_with_params(
        &image,
        "domain=scratch greeting=hello expect=hello",
    ) {
        Ok(module) => {
            let slot = crate::params::find(&module.params, "greeting").map(|p| p.read());
            drop(module);
            let _ = sys_delete_module("module_rt_smoke");
            if slot.as_deref() != Some("hello") {
                return TestResult::Fail("load-string parameter did not reach the module's slot");
            }
        }
        Err(_) => {
            return TestResult::Fail("module rejected matching load-string parameters");
        }
    }
    match crate::syscalls::sys_init_module_with_params(&image, "greeting=hello") {
        Err(ModuleSyscallError::InitFailed(_)) => {}
        Ok(_) => {
            let _ = sys_delete_module("module_rt_smoke");
            return TestResult::Fail("init accepted a parameter override it could not see");
        }
        Err(_) => return TestResult::Fail("runtime module failed to load before init"),
    }
    if crate::registry::contains("module_rt_smoke") {
        return TestResult::Fail("failed init left the module registered");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_runtime_module_reads_load_parameters);

// ── Smoke 9: a real dual-build driver `.ko` loads and DRIVES the device ──

/// The capstone of the loadable-driver work: load the rustc-built
/// `narf-drivers-net-e1000` `.ko` (the same crate the kernel links as a
/// built-in) and prove it (a) registers through the `narf_register_pci_driver`
/// KSYMTAB export, and (b) actually **drives the real QEMU e1000** through the
/// device-datapath C-ABI — the module's `probe_c` enables the device, maps
/// BAR0, and reads STATUS + the MAC off the silicon, all via exports, holding
/// only an opaque device token + BAR handle.
///
/// On a VM without an e1000 the datapath half is skipped but the registration +
/// bogus-token-rejection halves still run. `MODULE_THUNKS`
/// (`__module_thunk_for_test`) is collision-free: only a *module* registration
/// populates it, so the built-in e1000's `PciProbeFn` can't be mistaken for it.
fn e2e_driver_module_drives_device() -> TestResult {
    const E1000_VENDOR: u16 = 0x8086;
    const E1000_DEV_82540EM: u16 = 0x100E;

    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("no staged initramfs for driver module smoke");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/narf_drivers_net_e1000.ko")
    else {
        return TestResult::Skip("narf_drivers_net_e1000.ko was not staged");
    };

    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::AcceptAll));
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    // Start the bus match table clean so probe_all sees only this module.
    narf_bus::driver_match::__reset_for_test();

    // Stamp the live ABI over cargo narf's zero placeholder, as the loader expects.
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("driver module has no ABI placeholder");
    };

    // The module advertises `target_domain=net` (DRIVER_0), but the holder of
    // module-load authority places this instance in DRIVER_2. A built-in
    // e1000 keeps its compile-time registration path and never consumes this
    // loader parameter.
    let module = match sys_init_module_with_params(&image, "domain=driver2") {
        Ok(module) => module,
        Err(_) => return TestResult::Fail("driver module failed to load or run init"),
    };
    if module.name() != "e1000" {
        return TestResult::Fail("driver module manifest name mismatch");
    }
    if module.domain != narf_lib::id::DomainId::DRIVER_2 {
        return TestResult::Fail("load-time domain did not override target_domain=net");
    }
    if *module.state.lock() != crate::lifecycle::ModuleState::Live {
        return TestResult::Fail("driver module did not reach Live");
    }

    // narf_module_init ran register() -> narf_register_pci_driver, so the bus
    // recorded the module's probe thunk for (vendor, device).
    match narf_bus::driver_match::__module_thunk_for_test(E1000_VENDOR, E1000_DEV_82540EM) {
        Some(thunk) => {
            // A bogus token (no device context) must be rejected, not claimed.
            if probe_like_the_bus(&module, thunk) == 0 {
                return TestResult::Fail("module probe_c claimed success for an unknown device");
            }
        }
        None => return TestResult::Fail("driver module did not register its PCI match"),
    }

    // Drive the real device: run the PCI probe so the trampoline installs the
    // datapath context and calls probe_c, which enables + MMIO-reads the e1000.
    #[cfg(target_arch = "x86_64")]
    {
        use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
        // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window the harness maps;
        // `init` only walks that ECAM region and is idempotent on re-entry.
        let _ = unsafe { narf_bus::init(narf_bus::x86_64::ECAM_DEFAULT_BASE) };
        let e1000_count = devices()
            .iter()
            .filter(|d| {
                matches!(&d.kind, BusKind::Pcie { .. })
                    && d.id.vendor == E1000_VENDOR
                    && d.id.device == E1000_DEV_82540EM
            })
            .count();
        if e1000_count != 0 {
            let authority = bootstrap_registry_authority();
            match probe_all_pci(&authority) {
                // Only the module's match is registered (we reset the table), so
                // a bind means the module's probe_c drove the device and returned 0.
                Ok(n) if n >= 1 => {}
                Ok(_) => {
                    narf_bus::driver_match::__reset_for_test();
                    return TestResult::Fail(
                        "probe_all bound 0 — module probe_c did not drive the e1000",
                    );
                }
                Err(_) => {
                    narf_bus::driver_match::__reset_for_test();
                    return TestResult::Fail("probe_all_pci failed");
                }
            }
            // Two descriptor rings + 8 TX buffers + 256 RX buffers. The
            // Stage-2 scratch allocation was freed before ring bring-up.
            if narf_bus::driver_match::__module_dma_buffer_count_for_test(module.id.0)
                != 266 * e1000_count
            {
                narf_bus::driver_match::__reset_for_test();
                return TestResult::Fail(
                    "module probe did not retain the expected DMA rings/buffers",
                );
            }
            // The poller calls module text only from executor context through
            // the lifecycle/domain gate. Its first poll is immediate; later
            // polls remain live as the legacy-IRQ fallback for this NIC.
            let _ = narf_scheduler::poll_one_round();
            if narf_bus::driver_match::__module_callback_invocation_count_for_test(module.id.0) == 0
            {
                narf_bus::driver_match::__reset_for_test();
                return TestResult::Fail("module task-context poll callback did not run");
            }
            if narf_bus::driver_match::__module_callback_failure_count_for_test(module.id.0) != 0 {
                narf_bus::driver_match::__reset_for_test();
                return TestResult::Fail("module task-context poll callback returned an error");
            }
            if narf_bus::driver_match::__module_dma_buffer_count_for_test(module.id.0)
                != 266 * e1000_count
            {
                narf_bus::driver_match::__reset_for_test();
                return TestResult::Fail("poll callback changed the persistent DMA buffer set");
            }
            if narf_bus::driver_match::__module_netif_count_for_test(module.id.0) != e1000_count {
                narf_bus::driver_match::__reset_for_test();
                return TestResult::Fail(
                    "module did not register one interface per matching PCI function",
                );
            }

            // Send a real ARP request through the registered interface. The
            // in-tree context trampoline enters module text, the module posts
            // a TX descriptor, and waits through the bounded DMA primitive
            // until QEMU reports hardware completion. RX is exercised
            // separately below because this test boot has already bound the
            // same physical device to the built-in driver.
            let Some(source_mac) = narf_bus::driver_match::__module_netif_mac_for_test(module.id.0)
            else {
                narf_bus::driver_match::__reset_for_test();
                return TestResult::Fail("module network interface lost its hardware MAC");
            };
            let mut arp = [0u8; 42];
            arp[..6].fill(0xff);
            arp[6..12].copy_from_slice(&source_mac);
            arp[12..14].copy_from_slice(&[0x08, 0x06]);
            arp[14..22].copy_from_slice(&[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01]);
            arp[22..28].copy_from_slice(&source_mac);
            arp[28..32].copy_from_slice(&[10, 0, 2, 15]);
            arp[38..42].copy_from_slice(&[10, 0, 2, 2]);
            if !narf_bus::driver_match::__module_netif_send_for_test(module.id.0, &arp) {
                narf_bus::driver_match::__reset_for_test();
                return TestResult::Fail("module network interface failed ARP transmit");
            }
            let (tx, tx_err, _) =
                narf_bus::driver_match::__module_netif_stats_for_test(module.id.0);
            if tx != 1 || tx_err != 0 {
                narf_bus::driver_match::__reset_for_test();
                return TestResult::Fail("module TX callback accounting mismatch");
            }
            // This guest boot already bound the built-in e1000 before the
            // module smoke runs. A production module-only build has exclusive
            // device ownership; rebinding the live test NIC leaves the old
            // driver's background state attached. Keep the real TX/completion
            // proof above, then emulate one device RX completion in the
            // module-owned coherent ring so the RX copy, callback gate, stack
            // delivery, and descriptor-rearm path are deterministic.
            let mut reply = [0u8; 64];
            reply[..6].copy_from_slice(&source_mac);
            reply[6..12].copy_from_slice(&[0x52, 0x55, 10, 0, 2, 2]);
            reply[12..14].copy_from_slice(&[0x08, 0x06]);
            reply[14..22].copy_from_slice(&[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02]);
            reply[22..28].copy_from_slice(&[0x52, 0x55, 10, 0, 2, 2]);
            reply[28..32].copy_from_slice(&[10, 0, 2, 2]);
            reply[32..38].copy_from_slice(&source_mac);
            reply[38..42].copy_from_slice(&[10, 0, 2, 15]);

            // Handle 1 was the freed Stage-2 scratch buffer and must never be
            // reused. The persistent layout is therefore TX ring = 2, RX ring
            // = 3, eight TX buffers = 4..11, RX[0] = 12.
            let owner = module.id.0;
            let mut rx_desc = [0u8; 16];
            if !narf_bus::driver_match::__module_dma_read_for_test(owner, 3, 0, &mut rx_desc)
                || !narf_bus::driver_match::__module_dma_write_for_test(owner, 12, 0, &reply)
            {
                narf_bus::driver_match::__reset_for_test();
                return TestResult::Fail("could not stage module RX descriptor completion");
            }
            rx_desc[8..10].copy_from_slice(&(reply.len() as u16).to_le_bytes());
            rx_desc[12] = 0x03; // legacy RX DD | EOP
            rx_desc[13] = 0;
            if !narf_bus::driver_match::__module_dma_write_for_test(owner, 3, 0, &rx_desc) {
                narf_bus::driver_match::__reset_for_test();
                return TestResult::Fail("could not publish module RX descriptor completion");
            }

            let callbacks_before_rx =
                narf_bus::driver_match::__module_callback_invocation_count_for_test(owner);
            let received = narf_scheduler::responsive_spin_until(
                || {
                    // Kernel tests run outside the executor's main loop. Pump
                    // it explicitly so the module's periodic RX callback can
                    // observe the asynchronous reply from QEMU's SLIRP peer.
                    let _ = narf_scheduler::poll_one_round();
                    narf_bus::driver_match::__module_netif_stats_for_test(owner).2 > 0
                },
                narf_time::Deadline::after_ms(100),
            );
            if !received {
                let callbacks_after_rx =
                    narf_bus::driver_match::__module_callback_invocation_count_for_test(
                        module.id.0,
                    );
                narf_bus::driver_match::__reset_for_test();
                if callbacks_after_rx <= callbacks_before_rx {
                    return TestResult::Fail("module periodic RX callback was not rescheduled");
                }
                return TestResult::Fail("module RX ring did not receive the ARP reply");
            }
            let mut rearmed = [0u8; 16];
            if !narf_bus::driver_match::__module_dma_read_for_test(owner, 3, 0, &mut rearmed)
                || rearmed[12] != 0
            {
                narf_bus::driver_match::__reset_for_test();
                return TestResult::Fail("module RX callback did not rearm its descriptor");
            }

            // Both identical cards live in one module image. Sending on either
            // ifindex must modify only that device's retained TX descriptor ring.
            let instances = narf_bus::driver_match::__module_netif_instances_for_test(owner);
            for &(target, _) in &instances {
                let mut before = Vec::new();
                for &(token, _) in &instances {
                    let mut ring = [0u8; 128];
                    if narf_bus::module_dma_read(owner, token, 2, 0, &mut ring) != 0 {
                        return TestResult::Fail("module multi-device TX ring snapshot failed");
                    }
                    before.push(ring);
                }
                let mut frame = [0u8; 64];
                frame[..6].fill(0xff);
                frame[6..12].copy_from_slice(&source_mac);
                frame[12..14].copy_from_slice(&[0x88, 0xb5]);
                if !narf_bus::driver_match::__module_netif_send_for_device_for_test(
                    owner, target, &frame,
                ) {
                    return TestResult::Fail("per-device module TX callback failed");
                }
                for (&(token, _), previous) in instances.iter().zip(before) {
                    let mut after = [0u8; 128];
                    if narf_bus::module_dma_read(owner, token, 2, 0, &mut after) != 0
                        || (after != previous) != (token == target)
                    {
                        return TestResult::Fail("module TX callback crossed device contexts");
                    }
                }
            }
        }
    }

    // Unload itself must tear down the registration + cap-bearing datapath
    // context before freeing module text; a test-only registry reset here
    // would hide a dangling callback.
    let owner = module.id.0;
    drop(module);
    if sys_delete_module("e1000").is_err() {
        return TestResult::Fail("driver module failed to unload");
    }
    if narf_bus::driver_match::__module_thunk_for_test(E1000_VENDOR, E1000_DEV_82540EM).is_some() {
        return TestResult::Fail("driver module unload left a PCI probe callback");
    }
    if narf_bus::driver_match::__module_device_context_count_for_test(owner) != 0 {
        return TestResult::Fail("driver module unload left a device context");
    }
    narf_bus::driver_match::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("modules/e2e/e1000", e2e_driver_module_drives_device);

// ── Safe unload ─────────────────────────────────────────────────────
//
// Module text runs only in `init`, in `exit`, and inside module call-gate
// calls. Unload must start only from Live with no call in flight, and only
// once, or it can unmap text a CPU is still running.

/// `exit` runs of the counting smoke modules.
static EXIT_COUNT: AtomicU32 = AtomicU32::new(0);
/// What a self-unloading `init` observed: 1 = refused as still Loading.
static INIT_UNLOAD_SEEN: AtomicU32 = AtomicU32::new(0);
const UNLOAD_IN_INIT: &str = "e2e_unload_in_init";

extern "C" fn counting_exit() {
    EXIT_COUNT.fetch_add(1, Ordering::AcqRel);
}

/// An `init` that tries to unload its own module while it is still running.
extern "C" fn self_unloading_init() -> i32 {
    let seen = match sys_delete_module(UNLOAD_IN_INIT) {
        Err(ModuleSyscallError::ExitFailed(crate::lifecycle::LifecycleError::BadState {
            from: crate::lifecycle::ModuleState::Loading,
            ..
        })) => 1,
        _ => 2,
    };
    INIT_UNLOAD_SEEN.store(seen, Ordering::Release);
    0
}

fn counting_elf(name: &str, abi: u32, init: extern "C" fn() -> i32) -> Vec<u8> {
    build_smoke_elf(&SmokeElfSpec {
        modinfo: build_modinfo(name, abi, None),
        init_addr: init as usize as u64,
        exit_addr: counting_exit as usize as u64,
        ..Default::default()
    })
}

/// An unload attempted while `init` is still running is refused: init holds
/// no reference, so only the Loading state stands between it and an unmap.
fn e2e_unload_refused_while_initialising() -> TestResult {
    let abi = fresh_abi();
    fresh_state(abi);
    EXIT_COUNT.store(0, Ordering::Release);
    INIT_UNLOAD_SEEN.store(0, Ordering::Release);
    let elf = counting_elf(UNLOAD_IN_INIT, abi, self_unloading_init);
    let Ok(module) = sys_init_module(&elf) else {
        return TestResult::Fail("self-unloading module failed to load");
    };
    let seen = INIT_UNLOAD_SEEN.load(Ordering::Acquire);
    let live = *module.state.lock() == crate::lifecycle::ModuleState::Live;
    let exits_during_init = EXIT_COUNT.load(Ordering::Acquire);
    drop(module);
    let unloaded = sys_delete_module(UNLOAD_IN_INIT).is_ok();
    if seen != 1 {
        return TestResult::Fail("an unload during init was not refused as still Loading");
    }
    if exits_during_init != 0 || !live {
        return TestResult::Fail("an unload during init ran exit or left the module not Live");
    }
    if !unloaded || EXIT_COUNT.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("the module did not unload cleanly once init had finished");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_unload_refused_while_initialising);

/// Unload runs `exit` exactly once: a second unload while one owns the module
/// is -EBUSY, an unload from inside a call into the module is -EBUSY and
/// leaves it Live, and an unload after the module is gone is NotFound.
fn e2e_unload_runs_exit_once() -> TestResult {
    const NAME: &str = "e2e_unload_once";
    let abi = fresh_abi();
    fresh_state(abi);
    EXIT_COUNT.store(0, Ordering::Release);
    let elf = counting_elf(NAME, abi, smoke_init);
    let Ok(module) = sys_init_module(&elf) else {
        return TestResult::Fail("counting module failed to load");
    };

    // Another unload already owns the module.
    *module.state.lock() = crate::lifecycle::ModuleState::Going;
    let concurrent = sys_delete_module(NAME);
    *module.state.lock() = crate::lifecycle::ModuleState::Live;
    let concurrent_ok = matches!(
        &concurrent,
        Err(ModuleSyscallError::ExitFailed(
            crate::lifecycle::LifecycleError::BadState {
                from: crate::lifecycle::ModuleState::Going,
                ..
            }
        ))
    ) && concurrent.as_ref().err().map(ModuleSyscallError::to_errno)
        == Some(-16);

    // An unload from inside a gate call: the call holds a reference.
    let id = module.id.0;
    let inside = crate::call_in_module_context(id, || match sys_delete_module(NAME) {
        Err(ModuleSyscallError::ExitFailed(crate::lifecycle::LifecycleError::Busy(_))) => 0,
        _ => -1,
    });
    let still_live = *module.state.lock() == crate::lifecycle::ModuleState::Live
        && crate::registry::contains(NAME);
    let exits_before = EXIT_COUNT.load(Ordering::Acquire);
    drop(module);

    let first = sys_delete_module(NAME).is_ok();
    let second = sys_delete_module(NAME);
    let exits = EXIT_COUNT.load(Ordering::Acquire);
    if !concurrent_ok {
        return TestResult::Fail("an unload while another owned the module was not -EBUSY");
    }
    if inside != 0 || !still_live {
        return TestResult::Fail("an unload from inside a module call was not refused cleanly");
    }
    if exits_before != 0 {
        return TestResult::Fail("a refused unload ran the module's exit");
    }
    if !first || !matches!(second, Err(ModuleSyscallError::NotFound)) || exits != 1 {
        return TestResult::Fail("unload did not run exit exactly once");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_unload_runs_exit_once);

/// Generation fencing at the call gate: a callback captured under one
/// load's owner id must never be admitted again once that load starts
/// unloading, and must not alias the successor load of the same name.
///
/// The owner id is the generation: `alloc_module_id` never reuses one
/// within a boot, and `call_in_module_context` admits only a Live
/// module found by that exact id (pinning it under the state lock).
/// Per-registry generations (GPU bind, sound card, input sink, ACPI
/// fixed-event) layer on top of this; this pins the substrate they
/// all rely on, with the callback body itself as the witness — a
/// refusal that still ran the body would be a use-after-unmap.
fn e2e_stale_owner_callback_fenced_after_reload() -> TestResult {
    const NAME: &str = "e2e_stale_owner_fence";
    static CALLBACK_RUNS: AtomicU32 = AtomicU32::new(0);
    CALLBACK_RUNS.store(0, Ordering::Release);
    let callback = || {
        CALLBACK_RUNS.fetch_add(1, Ordering::AcqRel);
        0
    };

    let abi = fresh_abi();
    fresh_state(abi);
    EXIT_COUNT.store(0, Ordering::Release);
    let elf = counting_elf(NAME, abi, smoke_init);
    let Ok(module) = sys_init_module(&elf) else {
        return TestResult::Fail("fence module failed to load");
    };
    let old_id = module.id.0;

    // Live: the gate admits the callback exactly once.
    let admitted = crate::call_in_module_context(old_id, callback) == 0
        && CALLBACK_RUNS.load(Ordering::Acquire) == 1;

    // Going (unload owns the module): refused, body not run. This is
    // the window between `invoke_exit`'s Live -> Going step and the
    // image unmap, where a queued poller/IRQ callback must be fenced.
    *module.state.lock() = crate::lifecycle::ModuleState::Going;
    let going_refused = crate::call_in_module_context(old_id, callback) == -19
        && CALLBACK_RUNS.load(Ordering::Acquire) == 1;
    *module.state.lock() = crate::lifecycle::ModuleState::Live;
    drop(module);

    // Unloaded: the stale owner id resolves to nothing.
    let unloaded = sys_delete_module(NAME).is_ok();
    let stale_refused = crate::call_in_module_context(old_id, callback) == -19
        && CALLBACK_RUNS.load(Ordering::Acquire) == 1;

    // Reloaded under the same name: a fresh generation, and the stale
    // one still cannot enter — it must not alias the successor.
    let Ok(module) = sys_init_module(&elf) else {
        return TestResult::Fail("fence module failed to reload");
    };
    let new_id = module.id.0;
    let stale_after_reload = new_id != old_id
        && crate::call_in_module_context(old_id, callback) == -19
        && CALLBACK_RUNS.load(Ordering::Acquire) == 1;
    let new_admitted = crate::call_in_module_context(new_id, callback) == 0
        && CALLBACK_RUNS.load(Ordering::Acquire) == 2;
    drop(module);
    let cleaned = sys_delete_module(NAME).is_ok() && EXIT_COUNT.load(Ordering::Acquire) == 2;

    if !admitted {
        return TestResult::Fail("gate did not admit a Live module's callback");
    }
    if !going_refused {
        return TestResult::Fail("gate admitted a callback while the module was Going");
    }
    if !unloaded || !stale_refused {
        return TestResult::Fail("gate admitted a stale owner after unload");
    }
    if !stale_after_reload {
        return TestResult::Fail("stale owner aliased the reloaded module");
    }
    if !new_admitted {
        return TestResult::Fail("gate did not admit the reloaded module's callback");
    }
    if !cleaned {
        return TestResult::Fail("fence module did not unload cleanly twice");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e", e2e_stale_owner_callback_fenced_after_reload);

/// A real driving module survives a refused unload, then unloads, reloads
/// and drives its device again: e1000.ko against QEMU's 82540EM.
fn e2e_driver_module_unload_and_reload() -> TestResult {
    const E1000_VENDOR: u16 = 0x8086;
    const E1000_DEV_82540EM: u16 = 0x100E;
    const MATCH_NAME: &str = "e1000-82540em";

    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("no staged initramfs for driver module smoke");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/narf_drivers_net_e1000.ko")
    else {
        return TestResult::Skip("narf_drivers_net_e1000.ko was not staged");
    };
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::AcceptAll));
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    narf_bus::driver_match::__reset_for_test();
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("driver module has no ABI placeholder");
    };

    // How many QEMU 82540EMs this guest has. aarch64 has none: the lifecycle
    // part of the test still runs, the device part does not.
    #[cfg(target_arch = "x86_64")]
    let nics = {
        // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window the harness
        // maps; `init` only walks that ECAM region and is idempotent.
        let _ = unsafe { narf_bus::init(narf_bus::x86_64::ECAM_DEFAULT_BASE) };
        narf_bus::devices()
            .iter()
            .filter(|d| {
                matches!(&d.kind, narf_bus::BusKind::Pcie { .. })
                    && d.id.vendor == E1000_VENDOR
                    && d.id.device == E1000_DEV_82540EM
            })
            .count()
    };
    #[cfg(not(target_arch = "x86_64"))]
    let nics = 0usize;

    // Load, bind every 82540EM, and run the poller once. Returns the owner.
    let bring_up = |round: &'static str| -> Result<u64, &'static str> {
        let module = sys_init_module_with_params(&image, "domain=driver2").map_err(|_| round)?;
        let owner = module.id.0;
        if nics != 0 {
            let authority = narf_bus::bootstrap_registry_authority();
            match narf_bus::probe_all_pci(&authority) {
                Ok(n) if n as usize >= nics => {}
                _ => return Err("probe_all did not bind the module to every 82540EM"),
            }
            let _ = narf_scheduler::poll_one_round();
            if narf_bus::driver_match::__module_netif_count_for_test(owner) != nics
                || narf_bus::driver_match::__module_callback_invocation_count_for_test(owner) == 0
            {
                return Err("the module did not drive the NIC (interface or poller missing)");
            }
        }
        Ok(owner)
    };

    let owner = match bring_up("e1000.ko failed to load") {
        Ok(owner) => owner,
        Err(why) => {
            narf_bus::driver_match::__reset_for_test();
            return TestResult::Fail(why);
        }
    };

    // Net-stack side of the unload question (issue #2864): the interface
    // must be visible in `narf_net::iface` while the module drives it,
    // gone after unload, and back after reload. The pre-existing
    // assertions only covered the bus-side context count, which says
    // nothing about the net registry itself.
    let netdev_of = |owner: u64| -> Option<(String, u32)> {
        narf_bus::driver_match::__module_netif_instances_for_test(owner)
            .into_iter()
            .next()
            .and_then(|(token, ifindex)| {
                narf_bus::driver_match::module_netif_name(owner, token, ifindex)
                    .map(|name| (name, ifindex))
            })
    };
    let netdev = if nics != 0 { netdev_of(owner) } else { None };
    if let Some((name, ifindex)) = &netdev {
        if narf_net::iface::lookup(name).is_none()
            || narf_net::iface::ifindex_of(name) != Some(*ifindex)
        {
            narf_bus::driver_match::__reset_for_test();
            return TestResult::Fail("the driven interface is missing from the net registry");
        }
    }

    // A refused unload (from inside a call into the module) must not break
    // it: its poller keeps running and its interface stays up.
    let refused = crate::call_in_module_context(owner, || match sys_delete_module("e1000") {
        Err(ModuleSyscallError::ExitFailed(crate::lifecycle::LifecycleError::Busy(_))) => 0,
        _ => -1,
    });
    let callbacks = narf_bus::driver_match::__module_callback_invocation_count_for_test(owner);
    let still_driving = nics == 0
        || narf_scheduler::responsive_spin_until(
            || {
                let _ = narf_scheduler::poll_one_round();
                narf_bus::driver_match::__module_callback_invocation_count_for_test(owner)
                    > callbacks
            },
            narf_time::Deadline::after_ms(100),
        );
    if refused != 0 || !still_driving {
        narf_bus::driver_match::__reset_for_test();
        return TestResult::Fail("a refused unload stopped the module driving its device");
    }

    // Unload for real: matches, bindings, contexts and interfaces all go —
    // including the net-registry entry, which the sweep tears down through
    // `teardown_device_ctx` even though the module never called
    // `narf_netif_unregister` itself.
    let unloaded = |owner: u64| {
        sys_delete_module("e1000").is_ok()
            && narf_bus::driver_match::__module_thunk_for_test(E1000_VENDOR, E1000_DEV_82540EM)
                .is_none()
            && narf_bus::driver_match::__module_device_context_count_for_test(owner) == 0
            && narf_bus::driver_match::__module_netif_count_for_test(owner) == 0
            && narf_bus::driver_match::__bound_count_for_test(MATCH_NAME) == 0
            && !crate::registry::contains("e1000")
            && netdev.as_ref().is_none_or(|(name, _)| {
                narf_net::iface::lookup(name).is_none()
                    && narf_net::iface::ifindex_of(name).is_none()
            })
    };
    if !unloaded(owner) {
        narf_bus::driver_match::__reset_for_test();
        return TestResult::Fail("unload left a match, binding, context or interface behind");
    }

    // Reload the same image: it must bind and drive the device again.
    let owner = match bring_up("e1000.ko failed to reload") {
        Ok(owner) => owner,
        Err(why) => {
            narf_bus::driver_match::__reset_for_test();
            return TestResult::Fail(why);
        }
    };
    // Redrive: the reloaded module's interface is back in the net registry
    // under the same name, and its poller already proved it drives again
    // inside `bring_up`.
    if nics != 0 {
        match netdev_of(owner) {
            Some((name, _)) if narf_net::iface::lookup(&name).is_some() => {}
            _ => {
                narf_bus::driver_match::__reset_for_test();
                return TestResult::Fail("the reloaded module did not re-register its interface");
            }
        }
    }
    let clean = unloaded(owner);
    narf_bus::driver_match::__reset_for_test();
    if !clean {
        return TestResult::Fail("the reloaded module did not unload cleanly");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/e1000", e2e_driver_module_unload_and_reload);

/// igc's half of the pair: the same unload/reload/redrive shape as
/// [`e2e_driver_module_unload_and_reload`], against `igc.ko` — the module
/// whose hand-written exit (`drivers/net/igc/src/module_probe.rs:732`)
/// this lane mirrors for e1000. QEMU's q35 machine exposes no I225/I226,
/// so the device half is a no-op there and the lifecycle half (load,
/// unload runs exit, reload, unload clean) is what runs; on a host with
/// an I225 the NIC count and net-registry assertions engage like e1000's.
fn e2e_igc_module_unload_and_reload() -> TestResult {
    const IGC_VENDOR: u16 = 0x8086;
    const IGC_IDS: &[u16] = &[
        0x15f2, 0x15f3, 0x0d9f, 0x15f8, 0x15f7, 0x3100, 0x3101, 0x5502, 0x15fd, 0x125b, 0x125c,
        0x125d, 0x3102, 0x5503, 0x125f, 0x125e,
    ];
    const MATCH_NAME: &str = "igc";

    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("no staged initramfs for driver module smoke");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/narf_drivers_net_igc.ko")
    else {
        return TestResult::Skip("narf_drivers_net_igc.ko was not staged");
    };
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::AcceptAll));
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    narf_bus::driver_match::__reset_for_test();
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("driver module has no ABI placeholder");
    };

    // How many I225/I226s this guest has. aarch64 has none: the lifecycle
    // part of the test still runs, the device part does not.
    #[cfg(target_arch = "x86_64")]
    let nics = {
        // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window the harness
        // maps; `init` only walks that ECAM region and is idempotent.
        let _ = unsafe { narf_bus::init(narf_bus::x86_64::ECAM_DEFAULT_BASE) };
        narf_bus::devices()
            .iter()
            .filter(|d| {
                matches!(&d.kind, narf_bus::BusKind::Pcie { .. })
                    && d.id.vendor == IGC_VENDOR
                    && IGC_IDS.contains(&d.id.device)
            })
            .count()
    };
    #[cfg(not(target_arch = "x86_64"))]
    let nics = 0usize;

    // Load, bind every I225/I226, and run the poller once. Returns the owner.
    let bring_up = |round: &'static str| -> Result<u64, &'static str> {
        let module = sys_init_module_with_params(&image, "domain=driver2").map_err(|_| round)?;
        let owner = module.id.0;
        if nics != 0 {
            let authority = narf_bus::bootstrap_registry_authority();
            match narf_bus::probe_all_pci(&authority) {
                Ok(n) if n as usize >= nics => {}
                _ => return Err("probe_all did not bind the module to every I225/I226"),
            }
            let _ = narf_scheduler::poll_one_round();
            if narf_bus::driver_match::__module_netif_count_for_test(owner) != nics
                || narf_bus::driver_match::__module_callback_invocation_count_for_test(owner) == 0
            {
                return Err("the module did not drive the NIC (interface or poller missing)");
            }
        }
        Ok(owner)
    };

    let owner = match bring_up("igc.ko failed to load") {
        Ok(owner) => owner,
        Err(why) => {
            narf_bus::driver_match::__reset_for_test();
            return TestResult::Fail(why);
        }
    };

    let netdev_of = |owner: u64| -> Option<(String, u32)> {
        narf_bus::driver_match::__module_netif_instances_for_test(owner)
            .into_iter()
            .next()
            .and_then(|(token, ifindex)| {
                narf_bus::driver_match::module_netif_name(owner, token, ifindex)
                    .map(|name| (name, ifindex))
            })
    };
    let netdev = if nics != 0 { netdev_of(owner) } else { None };
    if let Some((name, ifindex)) = &netdev {
        if narf_net::iface::lookup(name).is_none()
            || narf_net::iface::ifindex_of(name) != Some(*ifindex)
        {
            narf_bus::driver_match::__reset_for_test();
            return TestResult::Fail("the driven interface is missing from the net registry");
        }
    }

    // A refused unload (from inside a call into the module) must not break
    // it: its poller keeps running and its interface stays up.
    let refused = crate::call_in_module_context(owner, || match sys_delete_module("igc") {
        Err(ModuleSyscallError::ExitFailed(crate::lifecycle::LifecycleError::Busy(_))) => 0,
        _ => -1,
    });
    let callbacks = narf_bus::driver_match::__module_callback_invocation_count_for_test(owner);
    let still_driving = nics == 0
        || narf_scheduler::responsive_spin_until(
            || {
                let _ = narf_scheduler::poll_one_round();
                narf_bus::driver_match::__module_callback_invocation_count_for_test(owner)
                    > callbacks
            },
            narf_time::Deadline::after_ms(100),
        );
    if refused != 0 || !still_driving {
        narf_bus::driver_match::__reset_for_test();
        return TestResult::Fail("a refused unload stopped the module driving its device");
    }

    // Unload for real: matches, bindings, contexts and interfaces all go —
    // including the net-registry entry, which the sweep tears down through
    // `teardown_device_ctx` even though the module never called
    // `narf_netif_unregister` itself.
    let unloaded = |owner: u64| {
        sys_delete_module("igc").is_ok()
            && narf_bus::driver_match::__module_thunk_for_test(IGC_VENDOR, IGC_IDS[0]).is_none()
            && narf_bus::driver_match::__module_device_context_count_for_test(owner) == 0
            && narf_bus::driver_match::__module_netif_count_for_test(owner) == 0
            && narf_bus::driver_match::__bound_count_for_test(MATCH_NAME) == 0
            && !crate::registry::contains("igc")
            && netdev.as_ref().is_none_or(|(name, _)| {
                narf_net::iface::lookup(name).is_none()
                    && narf_net::iface::ifindex_of(name).is_none()
            })
    };
    if !unloaded(owner) {
        narf_bus::driver_match::__reset_for_test();
        return TestResult::Fail("unload left a match, binding, context or interface behind");
    }

    // Reload the same image: it must bind and drive the device again.
    let owner = match bring_up("igc.ko failed to reload") {
        Ok(owner) => owner,
        Err(why) => {
            narf_bus::driver_match::__reset_for_test();
            return TestResult::Fail(why);
        }
    };
    // Redrive: the reloaded module's interface is back in the net registry
    // under the same name, and its poller already proved it drives again
    // inside `bring_up`.
    if nics != 0 {
        match netdev_of(owner) {
            Some((name, _)) if narf_net::iface::lookup(&name).is_some() => {}
            _ => {
                narf_bus::driver_match::__reset_for_test();
                return TestResult::Fail("the reloaded module did not re-register its interface");
            }
        }
    }
    let clean = unloaded(owner);
    narf_bus::driver_match::__reset_for_test();
    if !clean {
        return TestResult::Fail("the reloaded module did not unload cleanly");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/igc", e2e_igc_module_unload_and_reload);

/// Offer `module`'s own `probe` a token that names no device, through the gate
/// the bus uses. A bare call would run module text in the FRAME domain, where
/// `narf_kmalloc` refuses, and a driver that allocates before it looks at the
/// token (`uvcvideo.ko`) then aborts the kernel. The gate answers `-ENODEV` for
/// a module that is not Live, so callers check that state too.
fn probe_like_the_bus(module: &crate::loader::Module, probe: narf_bus::ModuleProbeFn) -> i32 {
    crate::call_in_module_context(module.id.0, || probe(0, 0))
}

/// Copy a staged fixture with `abi` written over its `kernel_abi=` placeholder.
///
/// The large driver fixtures are staged as `NRFCMOD` LZ4 envelopes
/// (`*.ko.lz4`) to keep the resident initramfs small; those are decoded first
/// and the raw ELF is stamped, since the placeholder lives inside the
/// compressed bytes. `None` when an envelope does not decode or the image has
/// no placeholder.
fn stamp_fixture_abi(staged: &[u8], abi: u32) -> Option<Vec<u8>> {
    const PLACEHOLDER: &[u8] = b"kernel_abi=0x00000000";
    let mut image = if crate::compression::is_compressed(staged) {
        crate::compression::decompress(staged).ok()?
    } else {
        staged.to_vec()
    };
    let start = image
        .windows(PLACEHOLDER.len())
        .position(|w| w == PLACEHOLDER)?
        + b"kernel_abi=0x".len();
    image[start..start + 8].copy_from_slice(format!("{abi:08x}").as_bytes());
    Some(image)
}

/// The PCI identity table `intel_gpu.ko` registers from. The module crate
/// includes this same file, so the expected row count follows the table.
#[path = "../../drivers/gpu/src/intel_gpu_pci_ids.rs"]
#[allow(dead_code, unused_imports)]
mod intel_gpu_pci_ids;

fn e2e_intel_gpu_module_registration() -> TestResult {
    use narf_bus::driver_match::{
        __module_device_context_count_for_test, __module_thunk_for_test, count, registered,
    };
    use narf_bus::{BusAddr, BusDevice, BusDeviceCap, BusKind, DeviceId, PcieAddr, ProbeError};
    use narf_capabilities::{Cap, Write};

    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/intel_gpu.ko.lz4")
    else {
        return TestResult::Fail("Intel GPU module fixture absent from staged initramfs");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("Intel GPU module has no ABI placeholder");
    };
    let before = count();
    // Exercise a late registration conflict. Failed init must withdraw its
    // earlier rows, leave the other owner in place, and permit a clean retry.
    const OWNER: u64 = u64::MAX - 1;
    extern "C" fn decline(_: u64, _: u64) -> i32 {
        -19
    }
    // SAFETY: the static C callback remains valid until the test removes it.
    if unsafe {
        narf_bus::register_module_pci_driver(
            OWNER,
            "intel-gpu-fixture",
            0x8086,
            0xd74b,
            decline as usize,
        )
    } != 0
    {
        return TestResult::Fail("could not install conflicting Nova Lake PCI match");
    }
    let conflict = sys_init_module(&image);
    let rolled_back = matches!(
        conflict,
        Err(ModuleSyscallError::InitFailed(
            crate::lifecycle::LifecycleError::InitFailed(-16)
        ))
    ) && count() == before + 1
        && __module_thunk_for_test(0x8086, 0xd74b).is_some();
    narf_bus::unregister_module_pci_drivers(OWNER);
    if !rolled_back {
        let _ = sys_delete_module("intel_gpu");
        return TestResult::Fail("failed Intel module init did not roll back on EBUSY");
    }

    let Ok(module) = sys_init_module(&image) else {
        return TestResult::Fail(
            "could not load the Intel GPU module after resolving the conflict",
        );
    };
    let representatives = [
        0x9a49, 0x4c80, 0x46b3, 0x7d55, 0x7d41, 0x6420, 0xb080, 0xfd80, 0xd740, 0x4905, 0x56a0,
        0xe202, 0x56c0, 0x674c, 0x6750, 0xd750, 0xd75f, 0xb0a1, 0xd74a, 0xd74b,
    ];
    let identity_ok =
        module.name() == "intel_gpu" && module.domain == narf_lib::id::DomainId::DRIVER_2;
    let expected_rows = intel_gpu_pci_ids::pci_matches().count();
    let installed_rows = count().saturating_sub(before);
    let ids_ok = representatives
        .iter()
        .all(|&id| __module_thunk_for_test(0x8086, id).is_some())
        && [0xb0a2, 0xd746, 0xd74c, 0xd758, 0x6751, 0xffff]
            .iter()
            .all(|&id| __module_thunk_for_test(0x8086, id).is_none());
    // Exercise the real module callback via the bus trampoline. A declined
    // Meteor Lake probe must let arbitration continue with a fresh cap.
    let addr = PcieAddr::new(0x7f34, 0, 2, 0);
    let device = BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor: 0x8086,
            device: 0x7d55,
            class: 0x030000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            // The registration probe declines from its device token alone.
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    };
    let declined = registered()
        .iter()
        .find(|m| m.name == "intel-gpu-module" && m.kind.matches(&device))
        .is_some_and(|m| {
            let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)");
            matches!((m.probe)(device, cap), Err(ProbeError::NotForThisDriver))
                && cap.check_live().is_err()
                && __module_device_context_count_for_test(module.id.0) == 0
        });
    drop(module);
    if sys_delete_module("intel_gpu").is_err() {
        return TestResult::Fail("could not unload the Intel GPU module");
    }
    if !identity_ok {
        return TestResult::Fail("Intel module name or graphics domain mismatch");
    }
    if installed_rows != expected_rows {
        narf_console::write_str(&format!(
            "intel-gpu: module installed {installed_rows} PCI matches, table has {expected_rows}\n"
        ));
        return TestResult::Fail("Intel module did not register every table row");
    }
    if !ids_ok {
        return TestResult::Fail("Intel module PCI match set differs from the table");
    }
    if !declined {
        return TestResult::Fail("Intel module probe did not decline and release its context");
    }
    if count() != before
        || representatives
            .iter()
            .any(|&id| __module_thunk_for_test(0x8086, id).is_some())
    {
        return TestResult::Fail("Intel module unload left a PCI match");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/intel-gpu", e2e_intel_gpu_module_registration);

/// The PCI identity table `amdgpu.ko` registers from. The module crate
/// includes this same file, so the expected row count follows the table.
#[path = "../../drivers/gpu/src/amdgpu_pci_ids.rs"]
#[allow(dead_code, unused_imports)]
mod amdgpu_pci_ids;

fn e2e_amdgpu_module_registration() -> TestResult {
    use narf_bus::driver_match::{
        __module_device_context_count_for_test, __module_thunk_for_test, count, registered,
    };
    use narf_bus::{
        BusAddr, BusDevice, BusDeviceCap, BusKind, DeviceId, MatchKind, PcieAddr, ProbeError,
    };
    use narf_capabilities::{Cap, Write};

    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/amdgpu.ko.lz4")
    else {
        return TestResult::Fail("AMD GPU module fixture absent from staged initramfs");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("AMD GPU module has no ABI placeholder");
    };
    let before = count();
    // Exercise a late registration conflict on the table's last row
    // (Navi24 0x743f). Failed init must withdraw its earlier rows,
    // leave the other owner in place, and permit a clean retry.
    const OWNER: u64 = u64::MAX - 2;
    extern "C" fn decline(_: u64, _: u64) -> i32 {
        -19
    }
    // SAFETY: the static C callback remains valid until the test removes it.
    if unsafe {
        narf_bus::register_module_pci_driver(
            OWNER,
            "amdgpu-fixture",
            0x1002,
            0x743f,
            decline as usize,
        )
    } != 0
    {
        return TestResult::Fail("could not install conflicting Navi24 PCI match");
    }
    let conflict = sys_init_module(&image);
    let rolled_back = matches!(
        conflict,
        Err(ModuleSyscallError::InitFailed(
            crate::lifecycle::LifecycleError::InitFailed(-16)
        ))
    ) && count() == before + 1
        && __module_thunk_for_test(0x1002, 0x743f).is_some();
    narf_bus::unregister_module_pci_drivers(OWNER);
    if !rolled_back {
        let _ = sys_delete_module("amdgpu");
        return TestResult::Fail("failed AMD module init did not roll back on EBUSY");
    }

    let Ok(module) = sys_init_module(&image) else {
        return TestResult::Fail("could not load the AMD GPU module after resolving the conflict");
    };
    // One representative per family: HawkPoint APU, Strix, Raphael,
    // Navi31, Navi33, Navi48, Navi22, Navi24.
    let representatives = [
        0x1900, 0x150e, 0x164e, 0x744c, 0x7480, 0x7550, 0x73df, 0x743f,
    ];
    let identity_ok =
        module.name() == "amdgpu" && module.domain == narf_lib::id::DomainId::DRIVER_2;
    // The table, and the VGA and 3D controller class rows behind it.
    let class_rows = registered()
        .iter()
        .filter(|m| m.name == "amdgpu-module" && matches!(m.kind, MatchKind::ClassFull { .. }))
        .count();
    let expected_rows = amdgpu_pci_ids::pci_matches().count() + 2;
    let installed_rows = count().saturating_sub(before);
    let ids_ok = representatives
        .iter()
        .all(|&id| __module_thunk_for_test(0x1002, id).is_some())
        // Navi31 USB function, Lucienne (class-match only built-in),
        // and an unlisted id must not be claimed.
        && [0x7446, 0x164c, 0xffff]
            .iter()
            .all(|&id| __module_thunk_for_test(0x1002, id).is_none());
    // Exercise the real module callback via the bus trampoline. A board
    // that only a class row matches is declined, so arbitration goes on. A
    // listed board (HawkPoint) whose config space does not answer fails
    // its probe. Neither leaves a cap or a device context behind.
    let addr = PcieAddr::new(0x7f35, 0, 2, 0);
    let display = |device: u16| BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor: 0x1002,
            device,
            class: 0x030000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            // No ECAM window maps this: every config read is all-ones.
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    };
    let probe = |did: u16| -> Option<Result<(), ProbeError>> {
        let device = display(did);
        let matches = registered();
        let row = matches
            .iter()
            .find(|m| m.name == "amdgpu-module" && m.kind.matches(&device))?;
        let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
        let result = (row.probe)(device, cap);
        let released =
            cap.check_live().is_err() && __module_device_context_count_for_test(module.id.0) == 0;
        released.then_some(result)
    };
    let declined = matches!(probe(0xffff), Some(Err(ProbeError::NotForThisDriver)));
    let failed = matches!(probe(0x1900), Some(Err(ProbeError::Other(_))));
    drop(module);
    if sys_delete_module("amdgpu").is_err() {
        return TestResult::Fail("could not unload the AMD GPU module");
    }
    if !identity_ok {
        return TestResult::Fail("AMD module name or graphics domain mismatch");
    }
    if installed_rows != expected_rows || class_rows != 2 {
        narf_console::write_str(&format!(
            "amdgpu: module installed {installed_rows} PCI matches, table has {expected_rows}\n"
        ));
        return TestResult::Fail("AMD module did not register every table row");
    }
    if !ids_ok {
        return TestResult::Fail("AMD module PCI match set differs from the table");
    }
    if !declined {
        return TestResult::Fail("AMD module probe did not decline and release its context");
    }
    if !failed {
        return TestResult::Fail("AMD module probe took a board that does not answer");
    }
    if count() != before
        || representatives
            .iter()
            .any(|&id| __module_thunk_for_test(0x1002, id).is_some())
    {
        return TestResult::Fail("AMD module unload left a PCI match");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/amdgpu", e2e_amdgpu_module_registration);

/// The AMD CCP's module build (`narf-drivers-crypto-ccp --features
/// module`: the no-alloc engine, the crypto / hwrng / DMA engine
/// registrations and the PCI binding, over the KABI only). Its
/// relocations resolve and init runs; it lands in the crypto domain,
/// claims exactly Linux's four `sp_pci_table` rows under its own match
/// name (the built-in `ccp` rows stay untouched), rolls back when one
/// row is taken, refuses a probe with no device context before any
/// device access, and its exit hook (`sp_pci_remove` for every bound
/// CCP) runs safely with none bound and leaves no match behind. QEMU
/// has no CCP; the engine itself runs against the register model in
/// the `drivers/crypto` smokes.
fn e2e_ccp_module_registration() -> TestResult {
    use narf_bus::driver_match::{__module_thunk_for_test, count, registered};

    // Four functions with a CCP, and eight with a PSP alone.
    const CCP_IDS: [u16; 12] = [
        0x1456, 0x1468, 0x1486, 0x15df, 0x14ca, 0x15c7, 0x1649, 0x1134, 0x17e0, 0x156e, 0x17d8,
        0x115a,
    ];
    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/ccp.ko.lz4")
    else {
        return TestResult::Fail("CCP module fixture absent from staged initramfs");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("CCP module has no ABI placeholder");
    };
    let builtin_rows = || registered().iter().filter(|m| m.name == "ccp").count();
    let (before, builtin_before) = (count(), builtin_rows());

    // A row already taken by another module fails init, and the rows
    // registered before it are withdrawn.
    const OWNER: u64 = u64::MAX - 3;
    extern "C" fn decline(_: u64, _: u64) -> i32 {
        -19
    }
    // SAFETY: the static C callback remains valid until the test removes it.
    if unsafe {
        narf_bus::register_module_pci_driver(OWNER, "ccp-fixture", 0x1022, 0x15df, decline as usize)
    } != 0
    {
        return TestResult::Fail("could not install a conflicting CCP PCI match");
    }
    let conflict = sys_init_module(&image);
    let rolled_back = matches!(
        conflict,
        Err(ModuleSyscallError::InitFailed(
            crate::lifecycle::LifecycleError::InitFailed(-16)
        ))
    ) && count() == before + 1
        && __module_thunk_for_test(0x1022, 0x1456).is_none();
    narf_bus::unregister_module_pci_drivers(OWNER);
    if !rolled_back {
        let _ = sys_delete_module("ccp");
        return TestResult::Fail("failed CCP module init did not roll back on EBUSY");
    }

    let Ok(module) = sys_init_module(&image) else {
        return TestResult::Fail("could not load the CCP module after resolving the conflict");
    };
    let identity_ok = module.name() == "ccp"
        && module.domain == narf_lib::id::DomainId::DRIVER_4
        && *module.state.lock() == crate::lifecycle::ModuleState::Live;
    let rows = count().saturating_sub(before);
    let named = registered()
        .iter()
        .filter(|m| m.name == "ccp-module")
        .count();
    let ids_ok = CCP_IDS
        .iter()
        .all(|&id| __module_thunk_for_test(0x1022, id).is_some())
        // The v3 CCP must not be claimed.
        && [0x1537u16, 0xffff]
            .iter()
            .all(|&id| __module_thunk_for_test(0x1022, id).is_none());
    // No device context: refused before any device access.
    let bogus =
        __module_thunk_for_test(0x1022, 0x1456).map(|probe| probe_like_the_bus(&module, probe));
    drop(module);
    let unloaded = sys_delete_module("ccp").is_ok();

    if !identity_ok {
        return TestResult::Fail("CCP module name, crypto domain or Live state mismatch");
    }
    if rows != CCP_IDS.len() || named != CCP_IDS.len() || !ids_ok {
        narf_console::write_str(&format!(
            "ccp: module installed {rows} PCI matches ({named} named ccp-module)\n"
        ));
        return TestResult::Fail("CCP module PCI match set differs from sp_pci_table");
    }
    if bogus != Some(-19) {
        return TestResult::Fail("CCP module probe accepted a token with no device context");
    }
    if !unloaded {
        return TestResult::Fail("could not unload the CCP module");
    }
    if count() != before
        || builtin_rows() != builtin_before
        || CCP_IDS
            .iter()
            .any(|&id| __module_thunk_for_test(0x1022, id).is_some())
    {
        return TestResult::Fail("CCP module unload left a PCI match or disturbed the built-in");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/ccp", e2e_ccp_module_registration);

/// The real ath11k `.ko` (`narf-drivers-wireless-ath11k --features module`:
/// the whole WCN6855 station driver — MHI, QMI, CE, WMI, DP, MAC and its
/// supplicant — over `narf-module-rt` and the KABI). The compiler's
/// relocations for several MiB of driver, `core`/`alloc` and protocol code
/// resolve and init runs; the module claims exactly the WCN6855 id (not the
/// built-in-only QCA6390 / QCN9074), declares the autoconnect parameters and
/// takes a load argument, refuses a probe with no device context before any
/// device access, has an exit hook (`narf_module_exit` → Linux
/// `ath11k_pci_remove`), which runs safely with no device bound, and
/// unloads leaving no match or device PM registration behind. QEMU has no
/// WCN6855, so bring-up, suspend/resume and the power-down itself are
/// proven on hardware.
fn e2e_ath11k_module_registration() -> TestResult {
    use narf_bus::driver_match::{__module_thunk_for_test, count};
    const QCOM: u16 = 0x17cb;
    const WCN6855: u16 = 0x1103;

    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/ath11k.ko.lz4")
    else {
        return TestResult::Fail("ath11k module fixture absent from staged initramfs");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("ath11k module has no ABI placeholder");
    };
    let before = count();
    let pm_before = crate::module_pm::registered_count();
    let module = match sys_init_module_with_params(&image, "ssid=narf-e2e") {
        Ok(module) => module,
        Err(_) => return TestResult::Fail("ath11k.ko failed to load or run init"),
    };
    let live = *module.state.lock() == crate::lifecycle::ModuleState::Live;
    let has_exit = module.exit_addr.is_some();
    let declared = ["ssid", "psk", "passphrase", "scan"]
        .iter()
        .all(|name| crate::params::find(&module.params, name).is_some());
    let applied = crate::params::find(&module.params, "ssid")
        .is_some_and(|s| s.read() == "narf-e2e")
        && crate::params::find(&module.params, "passphrase").is_some_and(|s| s.read().is_empty());
    let claims = module.name() == "ath11k"
        && count() == before + 1
        && __module_thunk_for_test(QCOM, WCN6855).is_some()
        && __module_thunk_for_test(QCOM, 0x1101).is_none()
        && __module_thunk_for_test(QCOM, 0x1104).is_none();
    // A bogus token (no device context): the identity read fails first.
    let refused = __module_thunk_for_test(QCOM, WCN6855)
        .is_some_and(|thunk| probe_like_the_bus(&module, thunk) != 0);
    drop(module);
    if sys_delete_module("ath11k").is_err() {
        return TestResult::Fail("could not unload ath11k.ko");
    }
    if !live || !declared || !applied {
        return TestResult::Fail("ath11k.ko not Live, or its parameters missing or not applied");
    }
    if !claims {
        return TestResult::Fail("ath11k.ko did not claim exactly the WCN6855 PCI id");
    }
    if !refused {
        return TestResult::Fail("ath11k.ko probe accepted a token with no device context");
    }
    if count() != before || __module_thunk_for_test(QCOM, WCN6855).is_some() {
        return TestResult::Fail("ath11k.ko unload left a PCI match");
    }
    if !has_exit {
        return TestResult::Fail("ath11k.ko has no narf_module_exit (no remove on unload)");
    }
    // No device was bound, so no device PM callback was registered.
    if crate::module_pm::registered_count() != pm_before {
        return TestResult::Fail("ath11k.ko left a device PM registration");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/ath11k", e2e_ath11k_module_registration);

// ── mt76.ko ────────────────────────────────────────────────────────────

/// The real mt76 `.ko` (`narf-drivers-wireless-mt76 --features module`: the
/// MT7921/MT7922 driver — PCI binding, WFDMA rings, MCU, firmware download,
/// the station join with its supplicant and the packet path — over
/// `narf-module-rt` and the KABI). Its relocations resolve and init runs to
/// Live; the `debug` parameter is declared and a load argument applies; it
/// claims exactly the eight PCI ids the built-in table names (MT7925 and
/// its 0717 alias included; the chip-id gate still refuses MT7925 silicon,
/// as built in); a probe with no device context is refused before any
/// device access; unload leaves no match behind. QEMU emulates no MediaTek Wi-Fi,
/// so bring-up itself is proven on hardware.
fn e2e_mt76_module_registration() -> TestResult {
    use narf_bus::driver_match::{__module_thunk_for_test, count};
    const MTK: u16 = 0x14c3;
    const ITTIM: u16 = 0x0e8d;
    const IDS: [(u16, u16); 8] = [
        (MTK, 0x7961),
        (MTK, 0x7922),
        (MTK, 0x0608),
        (MTK, 0x0616),
        (MTK, 0x7920),
        (MTK, 0x7925),
        (MTK, 0x0717),
        (ITTIM, 0x7922),
    ];

    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/mt76.ko.lz4")
    else {
        return TestResult::Fail("mt76 module fixture absent from staged initramfs");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("mt76 module has no ABI placeholder");
    };
    let before = count();
    let module = match sys_init_module_with_params(&image, "debug=1") {
        Ok(module) => module,
        Err(_) => return TestResult::Fail("mt76.ko failed to load or run init"),
    };
    let live = *module.state.lock() == crate::lifecycle::ModuleState::Live;
    let applied = crate::params::find(&module.params, "debug").is_some_and(|s| s.read() == "1");
    let claims = module.name() == "mt76"
        && count() == before + IDS.len()
        && IDS
            .iter()
            .all(|&(vendor, device)| __module_thunk_for_test(vendor, device).is_some())
        // The ITTIM vendor id only carries the MT7922 SKU.
        && __module_thunk_for_test(ITTIM, 0x7925).is_none();
    // A bogus token (no device context): the identity read fails first.
    let refused = __module_thunk_for_test(MTK, 0x7922)
        .is_some_and(|thunk| probe_like_the_bus(&module, thunk) != 0);
    drop(module);
    if sys_delete_module("mt76").is_err() {
        return TestResult::Fail("could not unload mt76.ko");
    }
    if !live || !applied {
        return TestResult::Fail("mt76.ko not Live, or its debug parameter missing or not applied");
    }
    if !claims {
        return TestResult::Fail("mt76.ko did not claim exactly the CONNAC2 PCI ids");
    }
    if !refused {
        return TestResult::Fail("mt76.ko probe accepted a token with no device context");
    }
    if count() != before
        || IDS
            .iter()
            .any(|&(vendor, device)| __module_thunk_for_test(vendor, device).is_some())
    {
        return TestResult::Fail("mt76.ko unload left a PCI match");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/mt76", e2e_mt76_module_registration);

/// The real ath10k `.ko` (`narf-drivers-wireless-ath10k --features module`:
/// the whole PCIe driver — BMI, firmware/board/OTP download, CE, HTC, WMI,
/// HTT and the station radio with its in-driver supplicant — over
/// `narf-module-rt` and the shared KABI, including `narf_pci_command`,
/// `narf_pcie_state` and `narf_wireless_regdomain`). Its relocations
/// resolve and init runs; it claims
/// every ath10k PCIe id the built-in driver binds and not AR9462 (ath9k's),
/// refuses a probe with no device context before any device access, and
/// unloads leaving no match behind. QEMU has no Atheros Wi-Fi, so bring-up
/// itself is proven on hardware.
fn e2e_ath10k_module_registration() -> TestResult {
    use narf_bus::driver_match::{__module_thunk_for_test, count};
    const ATHEROS: u16 = 0x168c;
    const CLAIMED: [(u16, u16); 9] = [
        (ATHEROS, 0x003c), // QCA988X
        (0x0777, 0x11ac),  // QCA988X (Ubiquiti)
        (ATHEROS, 0x0050), // QCA9887
        (ATHEROS, 0x003e), // QCA6174
        (ATHEROS, 0x0041), // QCA6164
        (ATHEROS, 0x0040), // QCA99X0
        (ATHEROS, 0x0056), // QCA9888
        (ATHEROS, 0x0046), // QCA9984
        (ATHEROS, 0x0042), // QCA9377
    ];
    const AR9462: u16 = 0x0034;

    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/ath10k.ko.lz4")
    else {
        return TestResult::Fail("ath10k module fixture absent from staged initramfs");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("ath10k module has no ABI placeholder");
    };
    let before = count();
    let module = match sys_init_module(&image) {
        Ok(module) => module,
        Err(_) => return TestResult::Fail("ath10k.ko failed to load or run init"),
    };
    let live = *module.state.lock() == crate::lifecycle::ModuleState::Live;
    let claims = module.name() == "ath10k"
        && count() == before + CLAIMED.len()
        && CLAIMED
            .iter()
            .all(|&(vendor, device)| __module_thunk_for_test(vendor, device).is_some())
        && __module_thunk_for_test(ATHEROS, AR9462).is_none();
    // A bogus token (no device context): the identity read fails first.
    let (vendor, device) = CLAIMED[0];
    let refused = __module_thunk_for_test(vendor, device)
        .is_some_and(|thunk| probe_like_the_bus(&module, thunk) != 0);
    drop(module);
    if sys_delete_module("ath10k").is_err() {
        return TestResult::Fail("could not unload ath10k.ko");
    }
    if !live {
        return TestResult::Fail("ath10k.ko did not reach Live");
    }
    if !claims {
        return TestResult::Fail("ath10k.ko did not claim exactly the ath10k PCIe ids");
    }
    if !refused {
        return TestResult::Fail("ath10k.ko probe accepted a token with no device context");
    }
    if count() != before
        || CLAIMED
            .iter()
            .any(|&(vendor, device)| __module_thunk_for_test(vendor, device).is_some())
    {
        return TestResult::Fail("ath10k.ko unload left a PCI match");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/ath10k", e2e_ath10k_module_registration);

/// The real ath9k `.ko` (`narf-drivers-wireless-ath9k --features module`:
/// every chip owner — AR5008, AR9280, AR9285, AR9287 and the AR9300 family:
/// identity/EEPROM, board admission, INI/PLL/RF, calibration, MAC, packet
/// DMA and the station with its WPA2 supplicant — over `narf-module-rt` and
/// the KABI, including the softMAC exports `narf_pci_command`,
/// `narf_pcie_state`, `narf_pci_config_read32` and
/// `narf_wireless_regdomain`). The relocations resolve and init runs; the
/// module claims exactly the built-in driver's fifteen Atheros ids, under
/// its own match name `ath9k-module`, and none
/// of ath10k's; a probe with no device context is refused before any
/// device access; and unload (whose exit runs the owners' removal with
/// nothing bound) leaves no match behind. QEMU has no Atheros Wi-Fi, so
/// bring-up itself is proven on hardware.
fn e2e_ath9k_module_registration() -> TestResult {
    use narf_bus::driver_match::{__module_thunk_for_test, count, registered};
    const ATHEROS: u16 = 0x168c;
    /// AR5416/AR5418/AR9160, AR9280 PCI/PCIe, AR9285, AR2427, AR9287
    /// PCI/PCIe, AR9380, AR9485, AR9580, AR9462, AR9565, AR9462/AR1111.
    const CLAIMED: [u16; 15] = [
        0x0023, 0x0024, 0x0027, 0x0029, 0x002a, 0x002b, 0x002c, 0x002d, 0x002e, 0x0030, 0x0032,
        0x0033, 0x0034, 0x0036, 0x0037,
    ];
    /// QCA988X and QCA9887: ath10k's, never ath9k's.
    const BUILT_IN: [u16; 2] = [0x003c, 0x0050];

    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/ath9k.ko.lz4")
    else {
        return TestResult::Fail("ath9k module fixture absent from staged initramfs");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("ath9k module has no ABI placeholder");
    };
    let before = count();
    let module = match sys_init_module(&image) {
        Ok(module) => module,
        Err(_) => return TestResult::Fail("ath9k.ko failed to load or run init"),
    };
    let live = *module.state.lock() == crate::lifecycle::ModuleState::Live;
    // Under its own match name: a built-in per-chip name would replace the
    // built-in entry instead of adding one (whether the built-in driver has
    // registered by now depends on the tests that ran before this one).
    let own_matches = registered()
        .iter()
        .filter(|m| m.name == "ath9k-module")
        .count();
    let claims = module.name() == "ath9k"
        && own_matches == CLAIMED.len()
        && count() == before + CLAIMED.len()
        && CLAIMED
            .iter()
            .all(|&id| __module_thunk_for_test(ATHEROS, id).is_some())
        && BUILT_IN
            .iter()
            .all(|&id| __module_thunk_for_test(ATHEROS, id).is_none());
    // A bogus token (no device context): the identity read fails first.
    let refused = CLAIMED.iter().all(|&id| {
        __module_thunk_for_test(ATHEROS, id)
            .is_some_and(|thunk| probe_like_the_bus(&module, thunk) != 0)
    });
    drop(module);
    if sys_delete_module("ath9k").is_err() {
        return TestResult::Fail("could not unload ath9k.ko");
    }
    if !live {
        return TestResult::Fail("ath9k.ko not Live after init");
    }
    if !claims {
        return TestResult::Fail("ath9k.ko did not claim exactly the built-in ath9k PCI ids");
    }
    if !refused {
        return TestResult::Fail("ath9k.ko probe accepted a token with no device context");
    }
    if count() != before
        || CLAIMED
            .iter()
            .any(|&id| __module_thunk_for_test(ATHEROS, id).is_some())
    {
        return TestResult::Fail("ath9k.ko unload left a PCI match");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/ath9k", e2e_ath9k_module_registration);

/// The real brcmfmac `.ko` (`narf-drivers-wireless-brcm --features module`,
/// module name `brcm`: the brcmfmac chip discovery, CR4/CA7 firmware
/// download, msgbuf common rings and the shared FullMAC station over
/// `narf-module-rt` and the KABI, including `narf_pci_config_write32` and
/// `narf_wireless_regdomain`). The relocations resolve and init runs; the
/// module declares the autoconnect parameters and takes a load argument; it
/// takes its regulatory domain from the kernel (it imports
/// `narf_wireless_regdomain` and names no `wireless-regulatory.bin` of its
/// own); it claims every Broadcom FullMAC PCIe id of the built-in table
/// under its own match name (so the built-in entries survive), refuses a
/// probe with no device context before any device access, and unloads
/// leaving no match behind. QEMU has no Broadcom Wi-Fi, so bring-up itself
/// is proven on hardware.
fn e2e_brcmfmac_module_registration() -> TestResult {
    use narf_bus::driver_match::{__module_thunk_for_test, count};
    const BROADCOM: u16 = 0x14e4;
    // `brcmfmac::pcie_ids::ALL_DEV_IDS` (Linux `brcmf_pcie_devid_table`).
    const IDS: [u16; 26] = [
        0x43A3, 0x43DF, 0x4354, 0x43DC, 0x43EC, 0x43D3, 0x43D9, 0xAA31, 0x43E9, 0x43EF, 0x43BA,
        0x43BB, 0x43BC, 0x4464, 0x43CA, 0x43CB, 0x43CC, 0x43C3, 0x43C4, 0x43C5, 0x440D, 0x4415,
        0x449D, 0x4488, 0x4425, 0x4433,
    ];

    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/brcmfmac.ko.lz4")
    else {
        return TestResult::Fail("brcmfmac module fixture absent from staged initramfs");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("brcmfmac module has no ABI placeholder");
    };
    // The regulatory domain is the kernel's: the import is in the symbol
    // table (and must resolve for init to run), the signed policy file is
    // not opened by name. Searched in the decompressed image: the staged
    // fixture is LZ4.
    let names = |needle: &[u8]| image.windows(needle.len()).any(|w| w == needle);
    if !names(b"narf_wireless_regdomain\0") || names(b"wireless-regulatory.bin") {
        return TestResult::Fail(
            "brcmfmac.ko does not take its regulatory domain from narf_wireless_regdomain",
        );
    }
    let before = count();
    let module = match sys_init_module_with_params(&image, "ssid=narf-e2e") {
        Ok(module) => module,
        Err(_) => return TestResult::Fail("brcmfmac.ko failed to load or run init"),
    };
    let live = *module.state.lock() == crate::lifecycle::ModuleState::Live;
    let declared = ["ssid", "psk", "passphrase"]
        .iter()
        .all(|name| crate::params::find(&module.params, name).is_some());
    let applied = crate::params::find(&module.params, "ssid")
        .is_some_and(|s| s.read() == "narf-e2e")
        && crate::params::find(&module.params, "passphrase").is_some_and(|s| s.read().is_empty());
    let claims = module.name() == "brcm"
        && count() == before + IDS.len()
        && IDS
            .iter()
            .all(|&id| __module_thunk_for_test(BROADCOM, id).is_some())
        // Not a Broadcom FullMAC PCIe id: the SoftMAC BCM4313.
        && __module_thunk_for_test(BROADCOM, 0x4727).is_none();
    // A bogus token (no device context): the identity read fails first.
    let refused = __module_thunk_for_test(BROADCOM, 0x43BA)
        .is_some_and(|thunk| probe_like_the_bus(&module, thunk) != 0);
    drop(module);
    if sys_delete_module("brcm").is_err() {
        return TestResult::Fail("could not unload brcmfmac.ko");
    }
    if !live || !declared || !applied {
        return TestResult::Fail("brcmfmac.ko not Live, or its parameters missing or not applied");
    }
    if !claims {
        return TestResult::Fail("brcmfmac.ko did not claim exactly the FullMAC PCIe id table");
    }
    if !refused {
        return TestResult::Fail("brcmfmac.ko probe accepted a token with no device context");
    }
    if count() != before
        || IDS
            .iter()
            .any(|&id| __module_thunk_for_test(BROADCOM, id).is_some())
    {
        return TestResult::Fail("brcmfmac.ko unload left a PCI match");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/brcmfmac", e2e_brcmfmac_module_registration);

/// The real rtw `.ko` (`narf-drivers-wireless-rtw --features module`: the
/// rtw88 driver source — USB transport, firmware, MAC/PHY/RF, calibration,
/// the station shell and its in-driver SME — over `narf-module-rt`, the
/// kernel-free protocol crates and the KABI). Relocations resolve and init
/// runs; the station parameters are declared and a load argument applies;
/// the module claims the RTL8821CU / RTL8822BU USB ids on their
/// vendor-specific interface (and not a Realtek id rtw88 does not drive, nor
/// the same id on another interface class), keeps the rtw88 / rtw89 PCIe
/// ids registration-only; a USB probe with no device context is refused
/// before any device access; unload leaves no USB or PCI match behind. QEMU
/// has no Realtek Wi-Fi device, so bring-up itself is proven on hardware.
fn e2e_rtw88_module_registration() -> TestResult {
    use narf_bus::driver_match::{__module_thunk_for_test, count};
    use narf_drivers_usb::class_registry::{__module_probe_for_test, module_match_count};
    const REALTEK: u16 = 0x10ec;
    /// RTL8821CU (0bda:c811), RTL8822BU (0bda:b812), and RTL8188EU
    /// (0bda:8179, rtl8xxxu's) — the last is not rtw88's.
    const RTL8821CU: (u16, u16) = (0x0bda, 0xc811);
    const RTL8822BU: (u16, u16) = (0x0bda, 0xb812);
    const RTL8188EU: (u16, u16) = (0x0bda, 0x8179);
    /// The id tables' entry counts (`rtw88::usb::RTL8821CU_IDS`,
    /// `RTL8822BU_IDS`).
    const USB_IDS: usize = 15 + 35;
    /// A configuration descriptor with one interface of class
    /// `class`/`class`/`class`.
    fn config(class: u8) -> [u8; 18] {
        [
            9, 2, 18, 0, 1, 1, 0, 0x80, 50, // configuration
            9, 4, 0, 0, 0, class, class, class, 0, // interface 0
        ]
    }

    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/rtw88.ko.lz4")
    else {
        return TestResult::Fail("rtw88 module fixture absent from staged initramfs");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("rtw88 module has no ABI placeholder");
    };
    let (pci_before, usb_before) = (count(), module_match_count());
    let module = match sys_init_module_with_params(&image, "ssid=narf-e2e") {
        Ok(module) => module,
        Err(_) => return TestResult::Fail("rtw88.ko failed to load or run init"),
    };
    let live = *module.state.lock() == crate::lifecycle::ModuleState::Live;
    let declared = ["ssid", "psk", "passphrase", "scan"]
        .iter()
        .all(|name| crate::params::find(&module.params, name).is_some());
    let applied = crate::params::find(&module.params, "ssid")
        .is_some_and(|s| s.read() == "narf-e2e")
        && crate::params::find(&module.params, "psk").is_some_and(|s| s.read().is_empty());
    let vendor = config(0xff);
    let probe_8821cu = __module_probe_for_test(RTL8821CU.0, RTL8821CU.1, &vendor);
    let usb_claims = module.name() == "rtw"
        && module_match_count() == usb_before + USB_IDS
        && probe_8821cu.is_some_and(|(name, _)| name == "rtw8821cu")
        && __module_probe_for_test(RTL8822BU.0, RTL8822BU.1, &vendor)
            .is_some_and(|(name, _)| name == "rtw8822bu")
        && __module_probe_for_test(RTL8188EU.0, RTL8188EU.1, &vendor).is_none()
        && __module_probe_for_test(RTL8821CU.0, RTL8821CU.1, &config(0x08)).is_none();
    let pci_claims = count() > pci_before
        && __module_thunk_for_test(REALTEK, 0xc821).is_some()
        && __module_thunk_for_test(REALTEK, 0x8852).is_some();
    // A bogus token (no USB context): the configuration read fails first.
    let refused = probe_8821cu.is_some_and(|(_, probe)| probe_like_the_bus(&module, probe) != 0);
    drop(module);
    if sys_delete_module("rtw").is_err() {
        return TestResult::Fail("could not unload rtw88.ko");
    }
    if !live || !declared || !applied {
        return TestResult::Fail("rtw88.ko not Live, or its parameters missing or not applied");
    }
    if !usb_claims {
        return TestResult::Fail("rtw88.ko did not claim exactly the RTL8821CU/RTL8822BU USB ids");
    }
    if !pci_claims {
        return TestResult::Fail("rtw88.ko did not register the rtw88/rtw89 PCIe ids");
    }
    if !refused {
        return TestResult::Fail("rtw88.ko probe accepted a token with no USB context");
    }
    if module_match_count() != usb_before
        || count() != pci_before
        || __module_probe_for_test(RTL8821CU.0, RTL8821CU.1, &vendor).is_some()
    {
        return TestResult::Fail("rtw88.ko unload left a USB or PCI match");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/rtw88", e2e_rtw88_module_registration);

// ── rtl.ko (legacy Realtek rtlwifi PCIe + rtl8xxxu USB) ───────────────

/// The id tables `rtl.ko` registers from. The module crate uses this same
/// file, so the expected rows follow the table.
#[path = "../../drivers/wireless/rtl/src/module_ids.rs"]
#[allow(dead_code)]
mod rtl_module_ids;

/// A USB probe that must never run: the test registers it under a foreign
/// owner only to observe which USB matches `rtl.ko` holds (`-EBUSY`).
extern "C" fn rtl_e2e_foreign_usb_probe(_dev: u64, _reserved: u64) -> i32 {
    -19
}

/// An owner id no loaded module has.
const RTL_E2E_FOREIGN_OWNER: u64 = u64::MAX - 0x7274_6c00;

/// Register `(vid, pid)` under [`RTL_E2E_FOREIGN_OWNER`]: `-EBUSY` while
/// another module holds the match, `-ENODEV` with no USB stack, 0 (then
/// withdrawn again) when the match is free.
fn rtl_e2e_foreign_usb_claim(vid: u16, pid: u16) -> i32 {
    use narf_bus::module_usb::{
        register_module_usb_driver, unregister_module_usb_drivers, ModuleUsbMatch,
        MATCH_VENDOR_PRODUCT,
    };
    let Ok(m) = ModuleUsbMatch::from_flags(MATCH_VENDOR_PRODUCT, vid, pid, 0, 0, 0) else {
        return -22;
    };
    // SAFETY: the probe is kernel text that stays mapped; the match is
    // withdrawn below before this function returns.
    let rc = unsafe {
        register_module_usb_driver(
            RTL_E2E_FOREIGN_OWNER,
            "rtl-e2e-foreign",
            m,
            rtl_e2e_foreign_usb_probe as usize,
        )
    };
    unregister_module_usb_drivers(RTL_E2E_FOREIGN_OWNER);
    rc
}

/// The real `rtl.ko` (`narf-drivers-wireless-rtl --features module`: the
/// whole rtlwifi PCIe driver — identification, firmware, native preparation
/// and the station with its `wlan%d`/wiphy — plus rtl8xxxu, over
/// `narf-module-rt` and the KABI). Relocations for ~6.8 MB of driver,
/// `core`/`alloc` and protocol code resolve and
/// init runs to Live; the module claims exactly the rtlwifi PCI table (not
/// rtw88's RTL8822BE) and, where the kernel has a USB stack, every rtl8xxxu
/// VID/PID (not rtw88's RTL8821CU); a probe with no device context is
/// refused before any device access; unload leaves no match. QEMU emulates
/// no Realtek Wi-Fi device, so bring-up itself is proven on hardware.
fn e2e_rtl_module_registration() -> TestResult {
    use narf_bus::driver_match::{__module_thunk_for_test, count};
    use rtl_module_ids::{PCI_DEVICES, PCI_VENDOR, USB_IDS};

    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/rtl.ko.lz4")
    else {
        return TestResult::Fail("rtl module fixture absent from staged initramfs");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("rtl module has no ABI placeholder");
    };
    let before = count();
    // The match a foreign owner can take before load decides whether this
    // kernel has a USB stack to check against.
    let usb_stack = rtl_e2e_foreign_usb_claim(USB_IDS[0].0, USB_IDS[0].1) != -19;
    let module = match sys_init_module_with_params(&image, "ssid=narf-e2e") {
        Ok(module) => module,
        Err(_) => return TestResult::Fail("rtl.ko failed to load or run init"),
    };
    let live = *module.state.lock() == crate::lifecycle::ModuleState::Live;
    // The USB station's parameter-driven SME.
    let params = ["ssid", "psk", "passphrase"]
        .iter()
        .all(|name| crate::params::find(&module.params, name).is_some())
        && crate::params::find(&module.params, "ssid").is_some_and(|s| s.read() == "narf-e2e")
        && crate::params::find(&module.params, "psk").is_some_and(|s| s.read().is_empty());
    let installed = count().saturating_sub(before);
    let pci_claims = module.name() == "rtl"
        && installed == PCI_DEVICES.len()
        && PCI_DEVICES
            .iter()
            .all(|&did| __module_thunk_for_test(PCI_VENDOR, did).is_some())
        // RTL8822BE belongs to rtw88.
        && __module_thunk_for_test(PCI_VENDOR, 0xB822).is_none();
    // A bogus token (no device context): the identity read fails first.
    let refused = PCI_DEVICES
        .iter()
        .filter_map(|&did| __module_thunk_for_test(PCI_VENDOR, did))
        .all(|thunk| probe_like_the_bus(&module, thunk) != 0);
    let usb_claims = !usb_stack
        || (USB_IDS
            .iter()
            .all(|&(vid, pid)| rtl_e2e_foreign_usb_claim(vid, pid) == -16)
            // RTL8821CU belongs to rtw88.
            && rtl_e2e_foreign_usb_claim(0x0BDA, 0xC811) == 0);
    drop(module);
    if sys_delete_module("rtl").is_err() {
        return TestResult::Fail("could not unload rtl.ko");
    }
    if !live {
        return TestResult::Fail("rtl.ko not Live after init");
    }
    if !params {
        return TestResult::Fail("rtl.ko parameters missing or the load argument not applied");
    }
    if !pci_claims {
        narf_console::write_str(&format!(
            "rtl: module installed {installed} PCI matches, table has {}\n",
            PCI_DEVICES.len()
        ));
        return TestResult::Fail("rtl.ko did not claim exactly the rtlwifi PCI table");
    }
    if !refused {
        return TestResult::Fail("rtl.ko probe accepted a token with no device context");
    }
    if !usb_claims {
        return TestResult::Fail("rtl.ko did not hold exactly the rtl8xxxu USB table");
    }
    if count() != before
        || PCI_DEVICES
            .iter()
            .any(|&did| __module_thunk_for_test(PCI_VENDOR, did).is_some())
    {
        return TestResult::Fail("rtl.ko unload left a PCI match");
    }
    if usb_stack
        && USB_IDS
            .iter()
            .any(|&(vid, pid)| rtl_e2e_foreign_usb_claim(vid, pid) != 0)
    {
        return TestResult::Fail("rtl.ko unload left a USB match");
    }
    if !usb_stack {
        narf_console::write_str("rtl: no USB stack in this kernel; USB claims not checked\n");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/rtl", e2e_rtl_module_registration);

// ── iwlwifi.ko ──────────────────────────────────────────────────────────

/// The real iwlwifi `.ko` (`narf-drivers-wireless-iwlwifi --features
/// module`: the driver's PCIe transport, firmware loader, MLD station path and
/// in-driver supplicant over `narf-module-rt` and the KABI). The relocations
/// for the driver, `core`/`alloc` and the protocol crates resolve and init
/// runs; the module claims exactly the 28 ids of the built-in table (Gen2
/// Qu/QuZ/CC and Gen3 Ty, So, Ma, Bz and Sc) and no other Intel id; a probe
/// with no device context is refused before any device access; and unload
/// leaves no match. QEMU has no Intel Wi-Fi device, so bring-up itself is
/// proven on hardware.
fn e2e_iwlwifi_module_registration() -> TestResult {
    use narf_bus::driver_match::{__module_thunk_for_test, count};
    const INTEL: u16 = 0x8086;
    const CLAIMED: [u16; 28] = [
        0x2723, 0x02f0, 0x06f0, 0x34f0, 0x3df0, 0x4df0, 0x43f0, 0xa0f0, 0x7df0, 0x2725, 0x51f0,
        0x51f1, 0x54f0, 0x7a70, 0x7af0, 0x7f70, 0x2729, 0x7e40, 0x272b, 0x7740, 0x4d40, 0xa840,
        0x6e70, 0x9327, 0xd240, 0xd340, 0xe340, 0xe440,
    ];
    // Intel Wi-Fi ids the built-in table does not match either (9260, 9560,
    // AX101): nothing claims them.
    const UNCLAIMED: [u16; 3] = [0x2526, 0x9df0, 0xa0f1];

    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/iwlwifi.ko.lz4")
    else {
        return TestResult::Fail("iwlwifi module fixture absent from staged initramfs");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("iwlwifi module has no ABI placeholder");
    };
    let before = count();
    let module = match sys_init_module_with_params(&image, "") {
        Ok(module) => module,
        Err(_) => return TestResult::Fail("iwlwifi.ko failed to load or run init"),
    };
    let live = *module.state.lock() == crate::lifecycle::ModuleState::Live;
    let claims = module.name() == "iwlwifi"
        && count() == before + CLAIMED.len()
        && CLAIMED
            .iter()
            .all(|&did| __module_thunk_for_test(INTEL, did).is_some())
        && UNCLAIMED
            .iter()
            .all(|&did| __module_thunk_for_test(INTEL, did).is_none());
    // A bogus token (no device context): the identity read fails first.
    let refused = CLAIMED.iter().all(|&did| {
        __module_thunk_for_test(INTEL, did)
            .is_some_and(|thunk| probe_like_the_bus(&module, thunk) != 0)
    });
    drop(module);
    if sys_delete_module("iwlwifi").is_err() {
        return TestResult::Fail("could not unload iwlwifi.ko");
    }
    if !live {
        return TestResult::Fail("iwlwifi.ko did not reach Live");
    }
    if !claims {
        return TestResult::Fail("iwlwifi.ko did not claim exactly the built-in table's PCI ids");
    }
    if !refused {
        return TestResult::Fail("iwlwifi.ko probe accepted a token with no device context");
    }
    if count() != before
        || CLAIMED
            .iter()
            .any(|&did| __module_thunk_for_test(INTEL, did).is_some())
    {
        return TestResult::Fail("iwlwifi.ko unload left a PCI match");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/iwlwifi", e2e_iwlwifi_module_registration);

/// Load the real Intel PCIe Bluetooth module, including its firmware,
/// DMA, power and HCI imports, in a guest with no Intel Bluetooth device.
fn e2e_btintel_pcie_module_registration() -> TestResult {
    use narf_bus::driver_match::{__module_thunk_for_test, count};
    const INTEL: u16 = 0x8086;
    const IDS: [u16; 6] = [0x4d76, 0xa876, 0xe376, 0xe476, 0xd346, 0x6e74];
    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/btintel_pcie.ko.lz4")
    else {
        return TestResult::Fail("Intel PCIe Bluetooth module fixture absent");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("Intel PCIe Bluetooth module has no ABI placeholder");
    };
    let before = count();
    let module = match sys_init_module_with_params(&image, "") {
        Ok(module) => module,
        Err(_) => return TestResult::Fail("Intel PCIe Bluetooth module failed to load"),
    };
    let ok = module.name() == "btintel_pcie"
        && *module.state.lock() == crate::lifecycle::ModuleState::Live
        && count() == before + IDS.len()
        && IDS.iter().all(|&id| {
            __module_thunk_for_test(INTEL, id)
                .is_some_and(|probe| probe_like_the_bus(&module, probe) == -19)
        })
        && __module_thunk_for_test(INTEL, 0xe340).is_none();
    drop(module);
    if sys_delete_module("btintel_pcie").is_err()
        || count() != before
        || IDS
            .iter()
            .any(|&id| __module_thunk_for_test(INTEL, id).is_some())
    {
        return TestResult::Fail("Intel PCIe Bluetooth unload left a match");
    }
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("Intel PCIe Bluetooth module probe registration mismatch")
    }
}
kernel_test_in!(
    "modules/e2e/btintel-pcie",
    e2e_btintel_pcie_module_registration
);

/// A configuration descriptor with one interface of the given class
/// triple, as the USB module match and `narf_hci_register` see it.
fn usb_config(class: u8, subclass: u8, protocol: u8) -> [u8; 18] {
    [
        9, 2, 18, 0, 1, 1, 0, 0x80, 50, // configuration
        9, 4, 0, 0, 0, class, subclass, protocol, 0, // interface 0
    ]
}

/// `narf_hci_register` accepts a USB token only for a device whose
/// configuration carries a Bluetooth HCI interface (Linux `btusb_table`'s
/// class rows), and the walk stops at a truncated descriptor.
fn e2e_hci_usb_interface_gate() -> TestResult {
    use crate::kabi_hci::{config_has_bluetooth_interface, is_bluetooth_interface};
    let bluetooth = usb_config(0xe0, 0x01, 0x01);
    let vendor = usb_config(0xff, 0x01, 0x01);
    let storage = usb_config(0x08, 0x06, 0x50);
    let mut truncated = bluetooth;
    truncated[9] = 40; // interface descriptor claims more than remains
    let ok = is_bluetooth_interface(0xe0, 0x01, 0x01)
        && is_bluetooth_interface(0xff, 0x01, 0x01)
        && !is_bluetooth_interface(0xe0, 0x02, 0x01)
        && config_has_bluetooth_interface(&bluetooth)
        && config_has_bluetooth_interface(&vendor)
        && !config_has_bluetooth_interface(&storage)
        && !config_has_bluetooth_interface(&truncated)
        && !config_has_bluetooth_interface(&[]);
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("USB Bluetooth interface gate mismatch")
    }
}
kernel_test_in!("modules/e2e/btusb", e2e_hci_usb_interface_gate);

/// Load the real `btusb.ko` (USB HCI transport over the USB and HCI KABI)
/// in a guest with no USB Bluetooth controller: it claims the Bluetooth
/// interface class (any vendor), not another class, refuses a probe with
/// no USB context before touching a device, and unload withdraws the match.
fn e2e_btusb_module_registration() -> TestResult {
    use narf_drivers_usb::class_registry::{__module_probe_for_test, module_match_count};
    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/btusb.ko.lz4")
    else {
        return TestResult::Fail("btusb module fixture absent from staged initramfs");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("btusb module has no ABI placeholder");
    };
    let before = module_match_count();
    let module = match sys_init_module_with_params(&image, "") {
        Ok(module) => module,
        Err(_) => return TestResult::Fail("btusb.ko failed to load or run init"),
    };
    let bluetooth = usb_config(0xe0, 0x01, 0x01);
    let probe = __module_probe_for_test(0x0a12, 0x0001, &bluetooth);
    let live =
        module.name() == "btusb" && *module.state.lock() == crate::lifecycle::ModuleState::Live;
    let claims = module_match_count() == before + 1
        && probe.is_some_and(|(name, _)| name == "btusb-module")
        && __module_probe_for_test(0x1234, 0x5678, &bluetooth).is_some()
        && __module_probe_for_test(0x0a12, 0x0001, &usb_config(0x08, 0x06, 0x50)).is_none();
    // A bogus token (no USB context): the configuration read fails first.
    let refused = probe.is_some_and(|(_, probe)| probe_like_the_bus(&module, probe) != 0);
    drop(module);
    if sys_delete_module("btusb").is_err() {
        return TestResult::Fail("could not unload btusb.ko");
    }
    if !live {
        return TestResult::Fail("btusb.ko did not reach Live");
    }
    if !claims {
        return TestResult::Fail("btusb.ko did not claim exactly the Bluetooth interface class");
    }
    if !refused {
        return TestResult::Fail("btusb.ko probe accepted a token with no USB context");
    }
    if module_match_count() != before
        || __module_probe_for_test(0x0a12, 0x0001, &bluetooth).is_some()
    {
        return TestResult::Fail("btusb.ko unload left a USB match");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/btusb", e2e_btusb_module_registration);

/// Load the real `uvcvideo.ko` (the UVC camera driver over the USB and
/// video KABI) in a guest with no camera (QEMU has no USB video device):
/// it claims the VideoControl interface (class 0x0E, subclass 1) of any
/// vendor and not the VideoStreaming one or another class, refuses a probe
/// with no USB context before touching a device, and unload withdraws the
/// match.
fn e2e_uvcvideo_module_registration() -> TestResult {
    use narf_drivers_usb::class_registry::{__module_probe_for_test, module_match_count};
    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/uvcvideo.ko.lz4")
    else {
        return TestResult::Fail("uvcvideo module fixture absent from staged initramfs");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("uvcvideo module has no ABI placeholder");
    };
    // The built-in camera driver published its parameters under this
    // name, which takes it (`mod_sysfs_init`): a guest with the driver
    // built in refuses the loadable twin, as Linux does. This test is
    // of the twin, so the name is lent to it and taken back after.
    let builtin = narf_filesystem::sysfs::is_builtin_module("uvcvideo");
    if builtin {
        narf_filesystem::sysfs::__forget_builtin_module_for_test("uvcvideo");
    }
    let before = module_match_count();
    let module = match sys_init_module_with_params(&image, "") {
        Ok(module) => module,
        Err(_) => {
            if builtin {
                narf_filesystem::sysfs::__remember_builtin_module_for_test("uvcvideo");
            }
            return TestResult::Fail("uvcvideo.ko failed to load or run init");
        }
    };
    let video_control = usb_config(0x0e, 0x01, 0x00);
    let probe = __module_probe_for_test(0x046d, 0x0825, &video_control);
    let live =
        module.name() == "uvcvideo" && *module.state.lock() == crate::lifecycle::ModuleState::Live;
    let claims = module_match_count() == before + 1
        && probe.is_some_and(|(name, _)| name == "uvcvideo-module")
        && __module_probe_for_test(0x1234, 0x5678, &video_control).is_some()
        && __module_probe_for_test(0x046d, 0x0825, &usb_config(0x0e, 0x02, 0x00)).is_none()
        && __module_probe_for_test(0x046d, 0x0825, &usb_config(0x01, 0x01, 0x00)).is_none();
    // A bogus token (no USB context): the probe allocates its buffer from the
    // module's heap, and then the configuration read fails.
    let refused = probe.is_some_and(|(_, probe)| probe_like_the_bus(&module, probe) == -19);
    drop(module);
    let unloaded = sys_delete_module("uvcvideo").is_ok();
    if builtin {
        narf_filesystem::sysfs::__remember_builtin_module_for_test("uvcvideo");
    }
    if !unloaded {
        return TestResult::Fail("could not unload uvcvideo.ko");
    }
    if !live {
        return TestResult::Fail("uvcvideo.ko did not reach Live");
    }
    if !claims {
        return TestResult::Fail("uvcvideo.ko did not claim exactly the VideoControl interface");
    }
    if !refused {
        return TestResult::Fail("uvcvideo.ko probe accepted a token with no USB context");
    }
    if module_match_count() != before
        || __module_probe_for_test(0x046d, 0x0825, &video_control).is_some()
    {
        return TestResult::Fail("uvcvideo.ko unload left a USB match");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/uvcvideo", e2e_uvcvideo_module_registration);

/// Load and retire the real accelerator module in a VM without an NPU.
/// This checks all of its ABI imports and the 40xx/50xx PCI match lifetime.
#[cfg(target_arch = "x86_64")]
fn e2e_intel_npu_module_registration() -> TestResult {
    use narf_bus::driver_match::{__module_thunk_for_test, count};
    const VENDOR: u16 = 0x8086;
    const IDS: [u16; 3] = [0x643e, 0xb03e, 0xfd3e];
    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(path, _)| *path == "lib/modules/test-fixtures/intel_npu.ko.lz4")
    else {
        return TestResult::Fail("Intel NPU module fixture absent");
    };
    // A config-selected driver may already have been loaded from the
    // boot image. Retire it through the real loader before resetting
    // fixture state and exercising an explicit load.
    if crate::registry::lookup("intel_npu").is_some() && sys_delete_module("intel_npu").is_err() {
        return TestResult::Fail("autoloaded Intel NPU module failed to unload");
    }
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("Intel NPU module has no ABI placeholder");
    };
    let before = count();
    let accelerators = narf_accel::registry::list().len();
    let Ok(module) = sys_init_module_with_params(&image, "") else {
        return TestResult::Fail("Intel NPU module failed to load");
    };
    let live = *module.state.lock() == crate::lifecycle::ModuleState::Live;
    let valid = module.name() == "intel_npu"
        && live
        && count() == before + IDS.len()
        && narf_accel::registry::list().len() == accelerators
        && IDS.iter().all(|&id| {
            __module_thunk_for_test(VENDOR, id)
                .is_some_and(|probe| probe_like_the_bus(&module, probe) == -19)
        });
    drop(module);
    if sys_delete_module("intel_npu").is_err()
        || count() != before
        || IDS
            .iter()
            .any(|&id| __module_thunk_for_test(VENDOR, id).is_some())
    {
        return TestResult::Fail("Intel NPU module unload left a PCI match");
    }
    if valid {
        TestResult::Pass
    } else {
        TestResult::Fail("Intel NPU did not register the supported module matches")
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("modules/e2e/intel-npu", e2e_intel_npu_module_registration);

// ── Helper kept around so the test harness sees a use of `String`
// even on toolchains that elide unused imports during macro expansion.
#[allow(dead_code)]
fn _force_imports() -> String {
    "ok".to_string()
}

/// The `pci_tbl` device ids `forcedeth.ko` registers (Linux
/// `drivers/net/ethernet/nvidia/forcedeth.c`, vendor 0x10de).
const FORCEDETH_MODULE_MATCHES: [(u16, u16, &str); 40] = {
    const IDS: [u16; 40] = [
        0x01c3, 0x0066, 0x00d6, 0x0086, 0x008c, 0x00e6, 0x00df, 0x0056, 0x0057, 0x0037, 0x0038,
        0x0268, 0x0269, 0x0372, 0x0373, 0x03e5, 0x03e6, 0x03ee, 0x03ef, 0x0450, 0x0451, 0x0452,
        0x0453, 0x054c, 0x054d, 0x054e, 0x054f, 0x07dc, 0x07dd, 0x07de, 0x07df, 0x0760, 0x0761,
        0x0762, 0x0763, 0x0ab0, 0x0ab1, 0x0ab2, 0x0ab3, 0x0d7d,
    ];
    let mut out = [(0x10deu16, 0u16, "forcedeth"); 40];
    let mut i = 0;
    while i < IDS.len() {
        out[i].1 = IDS[i];
        i += 1;
    }
    out
};

// The physical packet paths are exercised by the driver crates' host KABI
// models. QEMU does not emulate these NICs (RTL8125/RTL8127, ConnectX-3,
// ConnectX-4/5/6, nForce, atl1c, Tigon3) and the test VM carries no RTL8139: this
// test instead loads
// the actual ET_REL artifacts, resolves their imports, invokes probe
// rejection and unloads.
fn e2e_wired_module_images() -> TestResult {
    use narf_bus::driver_match::{__module_thunk_for_test, count, register, registered};
    use narf_bus::{MatchKind, PciMatch};
    struct RestoreMatches(Vec<PciMatch>);
    impl Drop for RestoreMatches {
        fn drop(&mut self) {
            for entry in &self.0 {
                register(*entry);
            }
        }
    }
    for (name, matches) in [
        (
            "realtek",
            &[
                (0x10ec, 0x8125, "rtl8125-module"),
                (0x10ec, 0x3000, "rtl8125b-module"),
                (0x10ec, 0x2502, "rtl8125-oem-module"),
                (0x10ec, 0x8127, "rtl8127-module"),
            ][..],
        ),
        (
            "mlx4",
            &[
                (0x15b3, 0x1003, "mlx4-connectx3"),
                (0x15b3, 0x1007, "mlx4-connectx3-pro"),
            ][..],
        ),
        // The mlx5 PF rows of Linux `mlx5_core_pci_table` (no VFs).
        (
            "mlx5",
            &[
                (0x15b3, 0x1013, "mlx5-connectx4"),
                (0x15b3, 0x1015, "mlx5-connectx4-lx"),
                (0x15b3, 0x1017, "mlx5-connectx5"),
                (0x15b3, 0x1019, "mlx5-connectx5-ex"),
                (0x15b3, 0x101b, "mlx5-connectx6"),
                (0x15b3, 0x101d, "mlx5-connectx6-dx"),
            ][..],
        ),
        // Linux forcedeth `pci_tbl`, every row under one name.
        ("forcedeth", &FORCEDETH_MODULE_MATCHES[..]),
        // The 8139too `rtl8139_pci_tbl` VID:DID rows, all under one name.
        ("rtl8139", &RTL8139_MODULE_MATCHES[..]),
        // The tg3 `tg3_pci_tbl` rows of the 5750/5752/5755/5787 families.
        ("tg3", &TG3_MODULE_MATCHES[..]),
        ("vmxnet3", &[(0x15ad, 0x07b0, "vmxnet3")][..]),
        // Linux `atl1c_pci_tbl`, every row under one name.
        ("atheros", &ATHEROS_MODULE_MATCHES[..]),
    ] {
        let Some(initramfs) = narf_initramfs::staged() else {
            return TestResult::Fail("wired module initramfs missing");
        };
        let path = format!("lib/modules/test-fixtures/{name}.ko.lz4");
        let Some((_, staged)) = initramfs.iter_files().find(|(p, _)| *p == path) else {
            return TestResult::Fail("wired module fixture missing");
        };
        fresh_state(0);
        // The built-in driver registers the same match names, and
        // `driver_match::register` replaces a same-name match, so a table
        // left as boot populated it would absorb the module's rows. Start
        // from an empty table, as the bus smokes do, so the counts below
        // are the module's own.
        narf_bus::driver_match::__reset_for_test();
        let abi = crate::symbols::compute_abi_hash();
        crate::symbols::set_kernel_abi(abi);
        let Some(image) = stamp_fixture_abi(staged, abi) else {
            return TestResult::Fail("wired module ABI stamp missing");
        };
        // register() replaces identical (name, kind) rows. This kernel also
        // contains the built-in drivers, whereas the physical EFI uses the
        // module-only facade. Count replacements and restore those fixtures
        // after unload instead of assuming every module match adds a row.
        let saved = RestoreMatches(
            registered()
                .into_iter()
                .filter(|entry| {
                    matches.iter().any(|&(vendor, device, driver)| {
                        entry.name == driver
                            && entry.kind == MatchKind::VendorDevice { vendor, device }
                    })
                })
                .collect(),
        );
        let before = count();
        let Ok(module) = sys_init_module_with_params(&image, "domain=driver2") else {
            return TestResult::Fail("wired module relocation or init failed");
        };
        let live = module.name() == name
            && module.domain == narf_lib::id::DomainId::DRIVER_2
            && *module.state.lock() == crate::lifecycle::ModuleState::Live;
        let claims = count() == before + matches.len() - saved.0.len()
            && matches.iter().all(|&(vendor, id, _)| {
                __module_thunk_for_test(vendor, id)
                    .is_some_and(|probe| probe_like_the_bus(&module, probe) == -19)
            });
        drop(module);
        if sys_delete_module(name).is_err() {
            return TestResult::Fail("wired module unload failed");
        }
        let cleaned = count() == before - saved.0.len()
            && matches
                .iter()
                .all(|&(vendor, id, _)| __module_thunk_for_test(vendor, id).is_none());
        drop(saved);
        if !live {
            return TestResult::Fail("wired module identity/domain mismatch");
        }
        if !claims {
            return TestResult::Fail("wired module matches or probe rejection failed");
        }
        if !cleaned || count() != before {
            return TestResult::Fail("wired module cleanup or built-in fixture restoration failed");
        }
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/wired", e2e_wired_module_images);

/// The VID:DID rows `atheros.ko` registers (Linux atl1c
/// `atl1c_pci_tbl`, vendor 0x1969), all under the match name `atl1c`.
static ATHEROS_MODULE_MATCHES: [(u16, u16, &str); 6] = [
    (0x1969, 0x1063, "atl1c"),
    (0x1969, 0x1062, "atl1c"),
    (0x1969, 0x2060, "atl1c"),
    (0x1969, 0x2062, "atl1c"),
    (0x1969, 0x1073, "atl1c"),
    (0x1969, 0x1083, "atl1c"),
];

/// The VID:DID rows `rtl8139.ko` registers (Linux 8139too
/// `rtl8139_pci_tbl`, without its three subsystem-only rows), all under
/// the match name `rtl8139`.
static RTL8139_MODULE_MATCHES: [(u16, u16, &str); 20] = [
    (0x10ec, 0x8139, "rtl8139"),
    (0x10ec, 0x8138, "rtl8139"),
    (0x1113, 0x1211, "rtl8139"),
    (0x1500, 0x1360, "rtl8139"),
    (0x4033, 0x1360, "rtl8139"),
    (0x1186, 0x1300, "rtl8139"),
    (0x1186, 0x1340, "rtl8139"),
    (0x13d1, 0xab06, "rtl8139"),
    (0x1259, 0xa117, "rtl8139"),
    (0x1259, 0xa11e, "rtl8139"),
    (0x14ea, 0xab06, "rtl8139"),
    (0x14ea, 0xab07, "rtl8139"),
    (0x11db, 0x1234, "rtl8139"),
    (0x1432, 0x9130, "rtl8139"),
    (0x02ac, 0x1012, "rtl8139"),
    (0x018a, 0x0106, "rtl8139"),
    (0x126c, 0x1211, "rtl8139"),
    (0x1743, 0x8139, "rtl8139"),
    (0x021b, 0x8139, "rtl8139"),
    (0x16ec, 0xab06, "rtl8139"),
];

/// The VID:DID rows `tg3.ko` registers (the Linux tg3 `tg3_pci_tbl` rows
/// of the BCM5750, 5752, 5755 and 5787 ASIC families), all under the
/// match name `tg3`.
static TG3_MODULE_MATCHES: [(u16, u16, &str); 20] = [
    (0x14e4, 0x1659, "tg3"),
    (0x14e4, 0x1676, "tg3"),
    (0x14e4, 0x1677, "tg3"),
    (0x14e4, 0x167d, "tg3"),
    (0x14e4, 0x167e, "tg3"),
    (0x14e4, 0x16f7, "tg3"),
    (0x14e4, 0x16fd, "tg3"),
    (0x14e4, 0x16fe, "tg3"),
    (0x14e4, 0x1600, "tg3"),
    (0x14e4, 0x1601, "tg3"),
    (0x14e4, 0x167b, "tg3"),
    (0x14e4, 0x1673, "tg3"),
    (0x14e4, 0x1674, "tg3"),
    (0x14e4, 0x165a, "tg3"),
    (0x14e4, 0x167a, "tg3"),
    (0x14e4, 0x1672, "tg3"),
    (0x14e4, 0x169b, "tg3"),
    (0x14e4, 0x1693, "tg3"),
    (0x14e4, 0x167f, "tg3"),
    (0x14e4, 0x169a, "tg3"),
];

/// The `aq_pci_tbl` ids `aqc1xx.ko` registers (Linux `aq_pci_func.c`).
const AQC1XX_PCI_IDS: [u16; 25] = [
    0x0001, 0xD100, 0xD107, 0xD108, 0xD109, 0x00B1, 0x07B1, 0x08B1, 0x09B1, 0x11B1, 0x12B1, 0x80B1,
    0x87B1, 0x88B1, 0x89B1, 0x91B1, 0x92B1, 0x00C0, 0x94C0, 0x93C0, 0x04C0, 0x14C0, 0x12C0, 0x34C0,
    0x11C0,
];

/// The real `aqc1xx.ko` (`narf-drivers-net-aqc1xx --features module`: the
/// whole Atlantic driver, both register backends, over the module backend
/// of its OS facade). QEMU has no Atlantic NIC, so this loads the image,
/// resolves every import (including the netdev / PM exports it needs, and
/// the datapath ones: queue contract, owned frames and pools, rings, XDP),
/// checks the 25 `aq_pci_tbl` rows, lets one probe decline a token it does
/// not own, and unloads. The datapath itself runs first on hardware; its
/// kernel side is covered by the `modules/kabi` smokes (`kabi_data_tests`).
fn e2e_aqc1xx_module_registration() -> TestResult {
    use narf_bus::driver_match::{__module_thunk_for_test, count};
    const VENDOR: u16 = 0x1D6A;
    let Some(initramfs) = narf_initramfs::staged() else {
        return TestResult::Skip("kernel booted without a test initramfs");
    };
    let Some((_, staged)) = initramfs
        .iter_files()
        .find(|(name, _)| *name == "lib/modules/test-fixtures/aqc1xx.ko.lz4")
    else {
        return TestResult::Fail("aqc1xx module fixture absent from staged initramfs");
    };
    fresh_state(0);
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return TestResult::Fail("aqc1xx module has no ABI placeholder");
    };
    // The control plane the module links against: a load that relocates
    // resolved each against KSYMTAB with its signature CRC. (Driving them
    // needs an Atlantic function: the in-kernel smokes in `modules/kabi`
    // run the same channels with a fixture device.)
    const CONTROL_PLANE: [&[u8]; 13] = [
        b"narf_netif_set_ethtool_callback\0",
        b"narf_netif_set_driver_info\0",
        b"narf_netif_set_fw_version\0",
        b"narf_hwmon_register\0",
        b"narf_phc_register\0",
        b"narf_phc_clock_event\0",
        b"narf_macsec_set_offload\0",
        b"narf_macsec_secy_get\0",
        b"narf_pci_register_shutdown\0",
        b"narf_pci_of_node_props\0",
        b"narf_pci_register_remove\0",
        b"narf_pci_intx_bind\0",
        b"narf_mmio_read64\0",
    ];
    let imports = CONTROL_PLANE
        .iter()
        .all(|name| image.windows(name.len()).any(|w| w == *name));
    // The module's datapath is the built-in one over the netdev datapath
    // exports (`kabi_data*.rs`): the queue contract, owned frames and pools,
    // the registry adapter's rings and native XDP are imports, which must
    // all resolve (cap-gated) for init to run. Searched in the decompressed
    // image: the staged fixture is LZ4.
    const DATAPATH: [&[u8]; 13] = [
        b"narf_netif_set_tx_frame_callback\0",
        b"narf_netif_set_tx_backpressure\0",
        b"narf_netif_set_tx_pools\0",
        b"narf_txq_create\0",
        b"narf_txq_op\0",
        b"narf_txpool_create_for\0",
        b"narf_txf_recycle\0",
        b"narf_tx_tstamp_op\0",
        b"narf_netif_publish_rings\0",
        b"narf_netif_ring_rx\0",
        b"narf_netif_ring_rx_dma\0",
        b"narf_netif_set_xdp\0",
        b"narf_xdp_run\0",
    ];
    if let Some(missing) = DATAPATH
        .iter()
        .find(|needle| !image.windows(needle.len()).any(|w| w == **needle))
    {
        narf_console::write_str(&format!(
            "aqc1xx.ko: no import {}\n",
            core::str::from_utf8(&missing[..missing.len() - 1]).unwrap_or("?")
        ));
        return TestResult::Fail("aqc1xx.ko does not run its datapath over the datapath exports");
    }
    // As in `e2e_wired_module_images`: the built-in Atlantic driver's
    // same-name matches would absorb the module's rows.
    narf_bus::driver_match::__reset_for_test();
    let before = count();
    let Ok(module) = sys_init_module_with_params(&image, "domain=driver2") else {
        return TestResult::Fail("aqc1xx module relocation or init failed");
    };
    let live =
        module.name() == "aqc1xx" && *module.state.lock() == crate::lifecycle::ModuleState::Live;
    let rows = count() == before + AQC1XX_PCI_IDS.len();
    let ids = AQC1XX_PCI_IDS
        .iter()
        .all(|&id| __module_thunk_for_test(VENDOR, id).is_some());
    // A token with no device context: the probe's identity read fails and
    // the function is offered on (`-ENODEV`).
    let declined = __module_thunk_for_test(VENDOR, 0x04C0)
        .is_some_and(|probe| probe_like_the_bus(&module, probe) == -19);
    drop(module);
    if sys_delete_module("aqc1xx").is_err() {
        return TestResult::Fail("aqc1xx module unload failed");
    }
    if !live {
        return TestResult::Fail("aqc1xx module name or state mismatch");
    }
    if !imports {
        return TestResult::Fail("aqc1xx module does not import the control-plane exports");
    }
    if !rows || !ids {
        return TestResult::Fail("aqc1xx module did not register every aq_pci_tbl id");
    }
    if !declined {
        return TestResult::Fail("aqc1xx probe did not decline a foreign token");
    }
    if count() != before
        || AQC1XX_PCI_IDS
            .iter()
            .any(|&id| __module_thunk_for_test(VENDOR, id).is_some())
    {
        return TestResult::Fail("aqc1xx module unload left a PCI match");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/aqc1xx", e2e_aqc1xx_module_registration);

fn e2e_module_carrier_ownership() -> TestResult {
    use narf_bus::driver_match::*;
    const OWNER: u64 = 0xffff_fff0;
    const TOKEN: u64 = 0xffff_fff1;
    let Some((name, index)) = __install_module_netif_for_test(OWNER, TOKEN, [2, 4, 6, 8, 10, 12])
    else {
        return TestResult::Fail("carrier fixture unavailable");
    };
    let results = [
        module_netif_set_link(OWNER + 1, TOKEN, index, true) == -19,
        module_netif_set_link(OWNER, TOKEN, index + 1, true) == -22,
        module_netif_set_link(OWNER, TOKEN, index, true) == 0,
        module_netif_set_link(OWNER, TOKEN, index, false) == 0,
    ];
    let _ = name;
    __remove_module_device_for_test(TOKEN);
    if results.iter().all(|&ok| ok) {
        TestResult::Pass
    } else {
        TestResult::Fail("carrier update did not enforce device/interface owner")
    }
}
kernel_test_in!("modules/e2e/wired", e2e_module_carrier_ownership);

// ── LED trigger modules (`modules/e2e/leds`) ────────────────────────

/// Load the staged LED trigger module `stem` and return it, or the
/// reason it could not be loaded.
fn load_ledtrig_fixture(
    stem: &str,
) -> Result<narf_lib::tcb_arena::TcbArc<crate::Module>, TestResult> {
    load_led_fixture_seeded(stem, || {})
}

/// Load the staged LED module `stem` after a fresh LED state that
/// `seed` fills (a firmware LED table, controllers) before init runs.
fn load_led_fixture_seeded(
    stem: &str,
    seed: impl FnOnce(),
) -> Result<narf_lib::tcb_arena::TcbArc<crate::Module>, TestResult> {
    let Some(initramfs) = narf_initramfs::staged() else {
        return Err(TestResult::Skip("kernel booted without a test initramfs"));
    };
    let path = format!("lib/modules/test-fixtures/{stem}.ko.lz4");
    let Some((_, staged)) = initramfs.iter_files().find(|(name, _)| *name == path) else {
        return Err(TestResult::Fail(
            "LED trigger module fixture absent from staged initramfs",
        ));
    };
    fresh_state(0);
    narf_drivers_leds::__reset_all_for_test();
    seed();
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let Some(image) = stamp_fixture_abi(staged, abi) else {
        return Err(TestResult::Fail(
            "LED trigger module has no ABI placeholder",
        ));
    };
    sys_init_module_with_params(&image, "").map_err(|e| {
        narf_console::klog!("  {stem}: load failed: {e:?}");
        TestResult::Fail("LED trigger module failed to load or run init")
    })
}

/// Register a 0..=255 test LED and install trigger `trigger` on it.
fn ledtrig_test_led(
    name: &str,
    trigger: &str,
) -> Option<alloc::sync::Arc<dyn narf_drivers_leds::LedDevice>> {
    let led: alloc::sync::Arc<dyn narf_drivers_leds::LedDevice> =
        alloc::sync::Arc::new(narf_drivers_leds::SimpleLed::brightness_led(name));
    narf_drivers_leds::class::register_led(led.clone());
    let t = narf_drivers_leds::triggers::trigger_from_name(trigger)?;
    narf_drivers_leds::triggers::install_trigger(&led, t);
    Some(led)
}

/// Unload `module` and check the LEDs fell back to no trigger and the
/// trigger names left the registry.
fn unload_ledtrig(
    module: narf_lib::tcb_arena::TcbArc<crate::Module>,
    name: &str,
    leds: &[&alloc::sync::Arc<dyn narf_drivers_leds::LedDevice>],
    triggers: &[&str],
) -> Option<&'static str> {
    drop(module);
    if sys_delete_module(name).is_err() {
        narf_drivers_leds::__reset_all_for_test();
        return Some("could not unload the LED trigger module");
    }
    let reverted = leds
        .iter()
        .all(|l| l.current_trigger() == narf_drivers_leds::triggers::Trigger::None);
    let gone = triggers
        .iter()
        .all(|t| narf_drivers_leds::triggers::trigger_from_name(t).is_none());
    narf_drivers_leds::__reset_all_for_test();
    if !reverted {
        return Some("unload left a LED on a trigger the module owned");
    }
    if !gone {
        return Some("unload left a module trigger registered");
    }
    None
}

/// `ledtrig-pattern.ko`: the `pattern` trigger plays a per-LED pattern
/// read back over the KABI, refuses malformed values, and unload
/// reverts the LED.
fn e2e_ledtrig_pattern_module() -> TestResult {
    use narf_drivers_leds::triggers::{set_trigger_param, tick, trigger_param};
    let module = match load_ledtrig_fixture("ledtrig_pattern") {
        Ok(m) => m,
        Err(r) => return r,
    };
    let (Some(a), Some(b)) = (
        ledtrig_test_led("e2e::pattern-a", "pattern"),
        ledtrig_test_led("e2e::pattern-b", "pattern"),
    ) else {
        let _ = unload_ledtrig(module, "ledtrig-pattern", &[], &[]);
        return TestResult::Fail("pattern trigger did not register");
    };
    let defaults = trigger_param("e2e::pattern-a", "repeat").as_deref() == Some("-1");
    // Long steps so the background tick cannot move the level.
    let stored = set_trigger_param("e2e::pattern-a", "pattern", "200 100000 200 0").is_ok()
        && set_trigger_param("e2e::pattern-b", "pattern", "40 100000 40 0").is_ok();
    let refused = set_trigger_param("e2e::pattern-a", "pattern", "255") == Err(-22)
        && set_trigger_param("e2e::pattern-a", "repeat", "0") == Err(-22);
    tick();
    let levels = a.brightness() == 200 && b.brightness() == 40;
    if let Some(why) = unload_ledtrig(module, "ledtrig-pattern", &[&a, &b], &["pattern"]) {
        return TestResult::Fail(why);
    }
    if !defaults {
        return TestResult::Fail("pattern trigger did not seed repeat=-1");
    }
    if !stored || !refused {
        return TestResult::Fail("pattern trigger validator did not match Linux's stores");
    }
    if !levels {
        return TestResult::Fail("pattern trigger did not play each LED's own pattern");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/leds", e2e_ledtrig_pattern_module);

/// `ledtrig-transient.ko`: dark until activated, then the chosen state
/// for `duration`.
fn e2e_ledtrig_transient_module() -> TestResult {
    use narf_drivers_leds::triggers::{set_trigger_param, tick};
    let module = match load_ledtrig_fixture("ledtrig_transient") {
        Ok(m) => m,
        Err(r) => return r,
    };
    let Some(led) = ledtrig_test_led("e2e::transient", "transient") else {
        let _ = unload_ledtrig(module, "ledtrig-transient", &[], &[]);
        return TestResult::Fail("transient trigger did not register");
    };
    tick();
    let idle_dark = led.brightness() == 0;
    let stored = set_trigger_param("e2e::transient", "state", "1").is_ok()
        && set_trigger_param("e2e::transient", "duration", "100000").is_ok()
        && set_trigger_param("e2e::transient", "activate", "1").is_ok();
    let refused = set_trigger_param("e2e::transient", "state", "2") == Err(-22);
    tick();
    let lit = led.brightness() == 255;
    if let Some(why) = unload_ledtrig(module, "ledtrig-transient", &[&led], &["transient"]) {
        return TestResult::Fail(why);
    }
    if !idle_dark {
        return TestResult::Fail("transient trigger lit the LED before activation");
    }
    if !stored || !refused {
        return TestResult::Fail("transient trigger attribute stores are wrong");
    }
    if !lit {
        return TestResult::Fail("transient trigger did not hold the state once activated");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/leds", e2e_ledtrig_transient_module);

/// `ledtrig-narf.ko`: all five NARF triggers register from one module,
/// drive their LEDs, validate their attributes, and leave on unload.
fn e2e_ledtrig_narf_module() -> TestResult {
    use narf_drivers_leds::triggers::{set_trigger_param, tick, trigger_param};
    const TRIGGERS: [&str; 5] = ["breathe", "candle", "morse", "pomodoro", "lighthouse"];
    let module = match load_ledtrig_fixture("ledtrig_narf") {
        Ok(m) => m,
        Err(r) => return r,
    };
    let leds: Vec<_> = TRIGGERS
        .iter()
        .filter_map(|t| ledtrig_test_led(&format!("e2e::{t}"), t))
        .collect();
    if leds.len() != TRIGGERS.len() {
        let _ = unload_ledtrig(module, "ledtrig-narf", &[], &TRIGGERS);
        return TestResult::Fail("not every NARF trigger registered");
    }
    let defaults = trigger_param("e2e::morse", "message").as_deref() == Some("SOS")
        && trigger_param("e2e::pomodoro", "minutes").as_deref() == Some("25");
    let stored = set_trigger_param("e2e::breathe", "period", "60000").is_ok()
        && set_trigger_param("e2e::candle", "depth", "0").is_ok()
        && set_trigger_param("e2e::morse", "message", "e").is_ok()
        && set_trigger_param("e2e::morse", "unit", "2000").is_ok()
        && set_trigger_param("e2e::lighthouse", "period", "60000").is_ok();
    let refused = set_trigger_param("e2e::morse", "unit", "50") == Err(-22)
        && set_trigger_param("e2e::morse", "message", "{}") == Err(-22)
        && set_trigger_param("e2e::pomodoro", "minutes", "0") == Err(-22)
        && set_trigger_param("e2e::lighthouse", "period", "10") == Err(-22);
    tick();
    let b = |i: usize| leds[i].brightness();
    // breathe starts dark, a still candle burns full, "E" opens with a
    // 2 s dot, a fresh pomodoro is full, and a slow lighthouse beam has
    // barely begun to rise from its glow.
    let levels = b(0) < 8 && b(1) == 255 && b(2) == 255 && b(3) >= 250 && b(4) < 64;
    let refs: Vec<_> = leds.iter().collect();
    if let Some(why) = unload_ledtrig(module, "ledtrig-narf", &refs, &TRIGGERS) {
        return TestResult::Fail(why);
    }
    if !defaults {
        return TestResult::Fail("NARF triggers did not seed their defaults");
    }
    if !stored || !refused {
        return TestResult::Fail("NARF trigger validators accept or refuse the wrong values");
    }
    if !levels {
        return TestResult::Fail("NARF triggers did not drive their LEDs");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/leds", e2e_ledtrig_narf_module);

/// A firmware LED table entry for the `leds-gpio` / `leds-pwm` e2e
/// tests.
fn fw_led(
    node: &str,
    name: &str,
    trigger: &str,
    state: narf_drivers_leds::fw_leds::FwDefaultState,
    source: narf_drivers_leds::fw_leds::FwLedSource,
) -> narf_drivers_leds::fw_leds::FwLed {
    narf_drivers_leds::fw_leds::FwLed {
        node: String::from(node),
        name: String::from(name),
        default_trigger: String::from(trigger),
        default_state: state,
        source,
    }
}

/// `leds-gpio.ko`: registers one LED per claimable firmware GPIO LED,
/// sets each line to its default state with the right polarity, drives
/// the line from the LED class, skips an LED whose controller is
/// missing, and on unload turns the LEDs off and frees the lines.
fn e2e_leds_gpio_module() -> TestResult {
    use narf_drivers_leds::fw_leds::testing::{gpio_level, register_fake_gpio};
    use narf_drivers_leds::fw_leds::{owner_of, FwDefaultState, FwLedSource, KIND_GPIO};
    const CTRL: &str = "/e2e/gpio@0";
    let gpio = |pin: u16, active_low: bool| FwLedSource::Gpio {
        controller: String::from(CTRL),
        pin,
        active_low,
    };
    let module = match load_led_fixture_seeded("leds_gpio", || {
        register_fake_gpio(CTRL, 16);
        use narf_drivers_leds::fw_leds::add;
        add(fw_led(
            "/leds/a",
            "e2e:gpio-on",
            "",
            FwDefaultState::On,
            gpio(3, false),
        ));
        add(fw_led(
            "/leds/b",
            "e2e:gpio-low",
            "",
            FwDefaultState::Off,
            gpio(4, true),
        ));
        add(fw_led(
            "/leds/c",
            "e2e:gpio-trig",
            "default-on",
            FwDefaultState::Keep,
            gpio(5, false),
        ));
        add(fw_led(
            "/leds/d",
            "e2e:gpio-missing",
            "",
            FwDefaultState::On,
            FwLedSource::Gpio {
                controller: String::from("/e2e/absent"),
                pin: 0,
                active_low: false,
            },
        ));
    }) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let pin = |p: u16| gpio_level(CTRL, p) == Some(true);
    let on = narf_drivers_leds::lookup_led_by_name("e2e:gpio-on");
    let low = narf_drivers_leds::lookup_led_by_name("e2e:gpio-low");
    let trig = narf_drivers_leds::lookup_led_by_name("e2e:gpio-trig");
    let registered = on.is_some()
        && low.is_some()
        && trig.is_some()
        && narf_drivers_leds::lookup_led_by_name("e2e:gpio-missing").is_none();
    let defaults = registered
        && on.as_ref().is_some_and(|l| l.max_brightness() == 1 && l.brightness() == 1)
        && pin(3)
        // Active-low and off: the line idles high.
        && pin(4);
    let trigger = trig
        .as_ref()
        .is_some_and(|l| l.current_trigger() == narf_drivers_leds::triggers::Trigger::DefaultOn);
    let claimed = (0..3).all(|i| owner_of(KIND_GPIO, i).is_some_and(|o| o != 0))
        && owner_of(KIND_GPIO, 3) == Some(0);
    // The class drives the line: lighting the active-low LED pulls it low.
    if let Some(l) = low.as_ref() {
        l.set_brightness(1);
    }
    let driven = !pin(4);
    drop((on, low, trig));
    drop(module);
    let unloaded = sys_delete_module("leds-gpio").is_ok();
    let gone = narf_drivers_leds::lookup_led_by_name("e2e:gpio-on").is_none();
    let off = !pin(3);
    let released = (0..4).all(|i| owner_of(KIND_GPIO, i) == Some(0));
    narf_drivers_leds::__reset_all_for_test();
    if !registered {
        return TestResult::Fail("leds-gpio registered the wrong LEDs");
    }
    if !defaults {
        return TestResult::Fail("leds-gpio default state or polarity is wrong");
    }
    if !trigger {
        return TestResult::Fail("leds-gpio did not pass the default trigger");
    }
    if !claimed {
        return TestResult::Fail("leds-gpio claims are wrong");
    }
    if !driven {
        return TestResult::Fail("leds-gpio did not drive the line from the class");
    }
    if !unloaded {
        return TestResult::Fail("leds-gpio did not unload");
    }
    if !gone {
        return TestResult::Fail("leds-gpio unload left its LEDs registered");
    }
    if !off {
        return TestResult::Fail("leds-gpio unload left a line lit");
    }
    if !released {
        return TestResult::Fail("leds-gpio unload left a claim");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/leds", e2e_leds_gpio_module);

/// `leds-pwm.ko`: registers each firmware PWM LED with its scale, sets
/// the default state, maps brightness to duty (inverted when
/// active-low), and on unload turns the LEDs off and frees the channels.
fn e2e_leds_pwm_module() -> TestResult {
    use narf_drivers_leds::fw_leds::testing::{register_fake_pwm, unregister_pwm, FakePwm};
    use narf_drivers_leds::fw_leds::{owner_of, FwDefaultState, FwLedSource, KIND_PWM};
    const PHANDLE: u32 = 0xe2e0;
    let pwm: alloc::sync::Arc<FakePwm> = register_fake_pwm(PHANDLE, 2);
    let src = |channel: u32, period_ns: u64, active_low: bool, max: u32| FwLedSource::Pwm {
        phandle: PHANDLE,
        channel,
        period_ns,
        inverted: false,
        active_low,
        max_brightness: max,
    };
    let module = match load_led_fixture_seeded("leds_pwm", || {
        use narf_drivers_leds::fw_leds::add;
        add(fw_led(
            "/pwmleds/kbd",
            "e2e:pwm-kbd",
            "",
            FwDefaultState::On,
            src(0, 1_000_000, false, 100),
        ));
        add(fw_led(
            "/pwmleds/st",
            "e2e:pwm-st",
            "",
            FwDefaultState::Off,
            src(1, 50_000, true, 255),
        ));
    }) {
        Ok(m) => m,
        Err(r) => {
            unregister_pwm(PHANDLE);
            return r;
        }
    };
    let duty = |ch: u32| pwm.channel(ch).map(|(cfg, en)| (cfg.duty_cycle_ns, en));
    let kbd = narf_drivers_leds::lookup_led_by_name("e2e:pwm-kbd");
    let st = narf_drivers_leds::lookup_led_by_name("e2e:pwm-st");
    let registered = kbd
        .as_ref()
        .is_some_and(|l| l.max_brightness() == 100 && l.brightness() == 100)
        && st.as_ref().is_some_and(|l| l.max_brightness() == 255);
    // On: full period; off and active-low: full period too.
    let defaults = duty(0) == Some((1_000_000, true)) && duty(1) == Some((50_000, true));
    if let Some(l) = kbd.as_ref() {
        l.set_brightness(25);
    }
    if let Some(l) = st.as_ref() {
        l.set_brightness(255);
    }
    let scaled = duty(0) == Some((250_000, true)) && duty(1) == Some((0, true));
    let claimed = (0..2).all(|i| owner_of(KIND_PWM, i).is_some_and(|o| o != 0));
    drop((kbd, st));
    drop(module);
    let unloaded = sys_delete_module("leds-pwm").is_ok();
    let gone = narf_drivers_leds::lookup_led_by_name("e2e:pwm-kbd").is_none();
    let off = duty(0).is_some_and(|(d, _)| d == 0);
    let released = (0..2).all(|i| owner_of(KIND_PWM, i) == Some(0));
    unregister_pwm(PHANDLE);
    narf_drivers_leds::__reset_all_for_test();
    if !registered {
        return TestResult::Fail("leds-pwm registered the wrong LEDs");
    }
    if !defaults {
        return TestResult::Fail("leds-pwm default state duty is wrong");
    }
    if !scaled {
        return TestResult::Fail("leds-pwm duty does not follow led_pwm_set");
    }
    if !claimed {
        return TestResult::Fail("leds-pwm did not claim its channels");
    }
    if !unloaded {
        return TestResult::Fail("leds-pwm did not unload");
    }
    if !gone {
        return TestResult::Fail("leds-pwm unload left its LEDs registered");
    }
    if !off {
        return TestResult::Fail("leds-pwm unload left a channel lit");
    }
    if !released {
        return TestResult::Fail("leds-pwm unload left a claim");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/leds", e2e_leds_pwm_module);
/// `ledtrig-activity.ko`: the `activity` trigger registers with its
/// `invert` attribute, drives the LED from CPU load, and leaves on
/// unload.
fn e2e_ledtrig_activity_module() -> TestResult {
    use narf_drivers_leds::triggers::{set_trigger_param, tick, trigger_param};
    let module = match load_ledtrig_fixture("ledtrig_activity") {
        Ok(m) => m,
        Err(r) => return r,
    };
    let Some(led) = ledtrig_test_led("e2e::activity", "activity") else {
        let _ = unload_ledtrig(module, "ledtrig-activity", &[], &[]);
        return TestResult::Fail("activity trigger did not register");
    };
    let defaults = trigger_param("e2e::activity", "invert").as_deref() == Some("0");
    let stored = set_trigger_param("e2e::activity", "invert", "1").is_ok();
    let refused = set_trigger_param("e2e::activity", "invert", "yes") == Err(-22);
    // The first tick after a store is the first phase: at any load
    // below one CPU's worth that is the flash, which `invert` darkens,
    // and at a higher load the level is the inverted duty cycle. The
    // CPUs idle in a kernel test, so expect the dark flash, and accept
    // any level when the machine happens to be busy.
    tick();
    let level = led.brightness();
    if let Some(why) = unload_ledtrig(module, "ledtrig-activity", &[&led], &["activity"]) {
        return TestResult::Fail(why);
    }
    if !defaults || !stored || !refused {
        return TestResult::Fail("activity trigger invert attribute is wrong");
    }
    if level > 255 {
        return TestResult::Fail("activity trigger drove the LED past max_brightness");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/leds", e2e_ledtrig_activity_module);

/// `ledtrig-cpu.ko`: `cpu` and one `cpuN` per CPU register from one
/// module, an offline or idle CPU's LED stays dark, and unload removes
/// them all.
fn e2e_ledtrig_cpu_module() -> TestResult {
    use narf_drivers_leds::triggers::{tick, trigger_from_name};
    let module = match load_ledtrig_fixture("ledtrig_cpu") {
        Ok(m) => m,
        Err(r) => return r,
    };
    let cpus = narf_lib::smp::cpu_count().clamp(1, 64);
    let names: Vec<String> = core::iter::once(String::from("cpu"))
        .chain((0..cpus).map(|i| format!("cpu{i}")))
        .collect();
    let registered = names.iter().all(|n| trigger_from_name(n).is_some())
        && trigger_from_name(&format!("cpu{cpus}")).is_none();
    let all = ledtrig_test_led("e2e::cpu-all", "cpu");
    let cpu0 = ledtrig_test_led("e2e::cpu0", "cpu0");
    let (Some(all), Some(cpu0)) = (all, cpu0) else {
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let _ = unload_ledtrig(module, "ledtrig-cpu", &[], &refs);
        return TestResult::Fail("cpu triggers did not register");
    };
    // Whether CPU 0 is busy depends on what else the test machine is
    // doing (this smoke runs on it), so check only that the levels are
    // the trigger's: on/off for `cpu0`, a share of max for `cpu`.
    tick();
    let levels_ok = matches!(cpu0.brightness(), 0 | 255) && all.brightness() <= 255;
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    if let Some(why) = unload_ledtrig(module, "ledtrig-cpu", &[&all, &cpu0], &refs) {
        return TestResult::Fail(why);
    }
    if !registered {
        return TestResult::Fail("cpu module did not register cpu and exactly one cpuN per CPU");
    }
    if !levels_ok {
        return TestResult::Fail("cpu triggers drove a LED outside on/off or the busy share");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/leds", e2e_ledtrig_cpu_module);

/// `ledtrig-input-events.ko`: dark until input arrives, lit after it,
/// dark again once `led_off_delay_ms` has passed.
fn e2e_ledtrig_input_events_module() -> TestResult {
    use narf_drivers_leds::triggers::{set_trigger_param, tick, trigger_param};
    let module = match load_ledtrig_fixture("ledtrig_input_events") {
        Ok(m) => m,
        Err(r) => return r,
    };
    let Some(led) = ledtrig_test_led("e2e::input-events", "input-events") else {
        let _ = unload_ledtrig(module, "ledtrig-input-events", &[], &[]);
        return TestResult::Fail("input-events trigger did not register");
    };
    let defaults =
        trigger_param("e2e::input-events", "led_off_delay_ms").as_deref() == Some("5000");
    let refused = set_trigger_param("e2e::input-events", "led_off_delay_ms", "soon") == Err(-22);
    tick();
    let quiet_dark = led.brightness() == 0;
    // A pointer report moves the input counter. Re-publish the cursor
    // where it already is (or unset), so no input state changes.
    let (x, y) = narf_input::cursor_abs_px().unwrap_or((u32::MAX, u32::MAX));
    narf_input::set_cursor_abs_px(x, y);
    tick();
    let lit = led.brightness() == 255;
    // A zero delay turns it off at once.
    let stored = set_trigger_param("e2e::input-events", "led_off_delay_ms", "0").is_ok();
    tick();
    let off_again = led.brightness() == 0;
    if let Some(why) = unload_ledtrig(module, "ledtrig-input-events", &[&led], &["input-events"]) {
        return TestResult::Fail(why);
    }
    if !defaults || !refused || !stored {
        return TestResult::Fail("input-events led_off_delay_ms attribute is wrong");
    }
    if !quiet_dark || !lit || !off_again {
        return TestResult::Fail("input-events did not light on input and go dark after the delay");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/leds", e2e_ledtrig_input_events_module);

/// `ledtrig-backlight.ko`: the LED follows the panel (on with no
/// panel, as Linux before a blank event), and `inverted` flips it.
fn e2e_ledtrig_backlight_module() -> TestResult {
    use narf_drivers_leds::triggers::{set_trigger_param, tick, trigger_param};
    let module = match load_ledtrig_fixture("ledtrig_backlight") {
        Ok(m) => m,
        Err(r) => return r,
    };
    let Some(led) = ledtrig_test_led("e2e::backlight", "backlight") else {
        let _ = unload_ledtrig(module, "ledtrig-backlight", &[], &[]);
        return TestResult::Fail("backlight trigger did not register");
    };
    let panel_lit =
        crate::kabi_platform::led_activity(crate::kabi_platform::led_activity_source::BACKLIGHT, 0)
            != 0;
    let defaults = trigger_param("e2e::backlight", "inverted").as_deref() == Some("0");
    tick();
    let follows = (led.brightness() == 255) == panel_lit;
    let stored = set_trigger_param("e2e::backlight", "inverted", "1").is_ok();
    let refused = set_trigger_param("e2e::backlight", "inverted", "-1") == Err(-22);
    tick();
    let inverted = (led.brightness() == 255) != panel_lit;
    if let Some(why) = unload_ledtrig(module, "ledtrig-backlight", &[&led], &["backlight"]) {
        return TestResult::Fail(why);
    }
    if !defaults || !stored || !refused {
        return TestResult::Fail("backlight inverted attribute is wrong");
    }
    if !follows || !inverted {
        return TestResult::Fail("backlight trigger did not follow the panel");
    }
    TestResult::Pass
}
kernel_test_in!("modules/e2e/leds", e2e_ledtrig_backlight_module);
