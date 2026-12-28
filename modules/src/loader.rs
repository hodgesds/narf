// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Top-level module loader: identify → verify → allocate → relocate →
//! resolve init/exit → register in registry.
//!
//! Linux ref: `linux/kernel/module/main.c::load_module` (`main.c:3358`)
//! — overall lifecycle.

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::module_text::{self, ModuleTextError, Prot};

use crate::domain;
use crate::elf::{
    enumerate_sections, parse_header, parse_section, section_name, sections::SECT_MODINFO,
    sections::SECT_NARF_KPARAMS, Elf64Header, HeaderError, SymbolTable, EM_AARCH64, EM_X86_64,
    SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS, SHT_RELA, SHT_STRTAB,
    SHT_SYMTAB,
};
use crate::got::{Got, SLOT_BYTES as GOT_SLOT_BYTES};
use crate::lifecycle::{ModuleExitFn, ModuleInitFn, ModuleState};
use crate::manifest::{Manifest, ManifestError};
use crate::params::{self, ParamSlot};
use crate::plt::{Plt, VENEER_BYTES};
use crate::refcount::RefCount;
use crate::relocator::{apply_all_relas, RelocContext, RelocatorError, SectionPlacement};
use crate::sign;
use crate::symbols::{kernel_abi, ModuleId};
use crate::versions::{parse_versions, VersionsError};

// ── Lifecycle claim ───────────────────────────────────────────────────
//
// Linux serialises `init_module`/`delete_module` under
// `module_mutex`: one load or unload at a time, whole. NARF had no
// equivalent — the registry name claim and the cross-module
// confinement check were each atomic, but everything between and
// around them raced: two loads could interleave relocation against
// a provider the other was unloading, an unload could sweep exports
// while a load was resolving against them, and init attribution
// (per-CPU now, see `symbols`) could still be clobbered by a nested
// load's restore. The claim below is the `module_mutex` analogue
// for the synchronous syscall paths (`sys_init_module_with_params`,
// `sys_delete_module`): held across load+init and exit+release,
// reentrant for the owning task so a module whose init loads
// another module synchronously nests instead of deadlocking.
//
// It is not a spinlock: the state lock below is a leaf held only to
// claim/release, and a waiter spins outside it, servicing masked
// work and ticking the sleep pumps so a holder that sleeps inside
// init (polled device bring-up) still makes progress on this CPU.
// A holder that waits, directly or through userspace, for a load
// queued behind itself deadlocks — the same shape Linux accepts
// with `module_mutex`.

/// Claim state: owning task key (0 = unclaimed) and nesting depth.
#[derive(Debug)]
struct LifecycleClaimState {
    owner: u64,
    depth: u32,
}

static LIFECYCLE_CLAIM: IrqSafeSpinLock<LifecycleClaimState> =
    IrqSafeSpinLock::new(LifecycleClaimState { owner: 0, depth: 0 });

/// Identity a claim is held under: the current task when there is
/// one (so nesting and migration both recognise the owner), else
/// this CPU (boot/autoload contexts, where the CPU is the only
/// identity there is). The low bit separates the namespaces.
fn lifecycle_owner_key() -> u64 {
    // The timer could move the caller during the lookup, and it would claim as
    // the task that runs on the CPU it left.
    let _stay = narf_scheduler::preempt_disable();
    let task = narf_scheduler::current_task_id().0;
    if task != 0 && task < (1u64 << 62) {
        (task << 1) | 1
    } else {
        ((narf_lib::percpu::current_cpu() as u64) + 1) << 1
    }
}

/// RAII hold on the module lifecycle claim; releases one nesting
/// level on drop, on whichever CPU the holder resumes.
#[derive(Debug)]
pub struct LifecycleClaim {
    owner: u64,
    /// A load reads files and runs the module's init, which sleep.
    _mark: narf_scheduler::device_lock::HolderMark,
}

/// Claim the module lifecycle, waiting for any in-flight load or
/// unload to finish whole. See the claim notes above.
pub fn claim_lifecycle() -> LifecycleClaim {
    let owner = lifecycle_owner_key();
    loop {
        {
            let mut state = LIFECYCLE_CLAIM.lock();
            if state.owner == 0 || state.owner == owner {
                state.owner = owner;
                state.depth += 1;
                return LifecycleClaim {
                    owner,
                    _mark: narf_scheduler::device_lock::HolderMark::new(),
                };
            }
        }
        // A holder that sleeps inside init may be a task of this CPU.
        narf_scheduler::device_lock::wait_for_holder();
    }
}

impl Drop for LifecycleClaim {
    fn drop(&mut self) {
        let mut state = LIFECYCLE_CLAIM.lock();
        debug_assert_eq!(
            state.owner, self.owner,
            "lifecycle claim released by non-owner"
        );
        state.depth = state.depth.saturating_sub(1);
        if state.depth == 0 {
            state.owner = 0;
        }
    }
}

/// Errors raised at any step of the load pipeline. Each variant
/// carries enough context to surface a meaningful diagnostic to
/// userspace.
#[derive(Debug, PartialEq, Eq)]
pub enum LoadError {
    /// Signature verification rejected the image.
    SignatureRejected(&'static str),
    /// A claimed compressed-module envelope was malformed, unsupported, or
    /// exceeded the fixed decompression bound.
    Compression(crate::compression::CompressionError),
    /// ELF header decode failed.
    Header(HeaderError),
    /// `.modinfo` parse failed.
    Manifest(ManifestError),
    /// `target_domain=` references an unknown domain.
    Domain(crate::domain::DomainError),
    /// An operator-supplied `domain=` load parameter was rejected.
    DomainOverride(crate::domain::DomainError),
    /// Symbol table missing or empty.
    NoSymbols,
    /// Required modular ELF invariants violated (e.g. SHF_EXECINSTR +
    /// SHF_WRITE in the same section).
    BadSection(&'static str),
    /// A relocation couldn't be applied.
    Relocator(RelocatorError),
    /// The `.ko` carries no `.narf_versions` section. Fail closed:
    /// without expected CRCs no imported symbol can be version-checked,
    /// so the load is rejected before any relocation is applied. Every
    /// `.ko` must be rebuilt through the new `build-module` to gain
    /// the section; no module source changes are needed.
    MissingVersions,
    /// The `.narf_versions` section is present but malformed; the
    /// message names the defect.
    BadVersions(&'static str),
    /// A module with that name is already registered.
    AlreadyLoaded(String),
    /// A declared dependency is not loaded and could not be autoloaded.
    /// Names the requester (`module`) and the missing dep (`dep`).
    /// Unreachable until the resolver lane (Lane 2) lands.
    MissingDependency { module: String, dep: String },
    /// A declared dependency graph contains a cycle, e.g. `a -> b -> a`.
    /// Unreachable until the resolver lane (Lane 2) lands.
    CircularDependency { cycle: String },
    /// The mandatory `narf_module_init` symbol is missing.
    MissingInit,
    /// The module image could not be mapped, or its regions could not be
    /// given their final permissions.
    Image(ModuleTextError),
    /// The ELF was built for a different architecture than the running
    /// kernel.
    WrongArch { runtime: &'static str, elf: u16 },
    /// A resident module already occupies a different domain and the
    /// live backend cannot separate the two images/heaps (PCID, MTE
    /// image, or no backend — see `crate::operator_grant`). Refused
    /// rather than silently co-resident; the operator may accept
    /// unconfined coexistence explicitly.
    CrossModuleUnconfined,
    /// An operator grant (`caps=` / `modules_caps=`) was malformed.
    BadOperatorGrant(&'static str),
}

/// Operator-supplied load policy: everything about a load the signed
/// image does not get to choose for itself.
#[derive(Debug, Default)]
pub struct LoadOptions<'a> {
    /// `domain=` override for the manifest's `target_domain=` hint.
    pub domain: Option<&'a str>,
    /// Explicit operator cap grant beyond the ambient allowlist.
    pub granted_caps: Vec<crate::manifest::RequiredCap>,
    /// Raw `modules_caps=` command-line value, resolved against the
    /// manifest name after identification (the name is not known to
    /// the caller before the image is parsed).
    pub cmdline_caps: Option<&'a str>,
    /// Operator accepts cross-domain coexistence on a backend that
    /// cannot separate module images/heaps.
    pub allow_unconfined: bool,
}

impl From<HeaderError> for LoadError {
    fn from(e: HeaderError) -> Self {
        LoadError::Header(e)
    }
}

impl From<crate::compression::CompressionError> for LoadError {
    fn from(e: crate::compression::CompressionError) -> Self {
        LoadError::Compression(e)
    }
}

impl From<ManifestError> for LoadError {
    fn from(e: ManifestError) -> Self {
        LoadError::Manifest(e)
    }
}

impl From<RelocatorError> for LoadError {
    fn from(e: RelocatorError) -> Self {
        LoadError::Relocator(e)
    }
}

impl From<crate::domain::DomainError> for LoadError {
    fn from(e: crate::domain::DomainError) -> Self {
        LoadError::Domain(e)
    }
}

impl From<VersionsError> for LoadError {
    fn from(e: VersionsError) -> Self {
        match e {
            VersionsError::Missing => LoadError::MissingVersions,
            VersionsError::Malformed(msg) => LoadError::BadVersions(msg),
        }
    }
}

/// One retained module symbol for `/proc/kallsyms`.
#[derive(Clone, Debug)]
pub struct ModuleSymbol {
    pub name: narf_lib::tcb_arena::TcbString,
    pub addr: u64,
    pub kind: u8,
}

/// A fully-loaded module.
///
/// Storage in `text` / `rodata` / `data` / `bss` is owned by this
/// struct; dropping the Module frees the memory. Live modules sit in
/// the registry inside an `Arc<ModuleHandle>` so multiple consumers
/// can observe state + refcount.
#[derive(Debug)]
pub struct Module {
    /// Unique per-session identifier used for KSYMTAB ownership tracking
    /// (DESIGN.md §6).  Assigned by `symbols::alloc_module_id()` during
    /// `load_image` and is stable for the module's lifetime.  Never
    /// reused within a boot session.
    pub id: ModuleId,
    pub manifest: Manifest,
    pub domain: DomainId,
    /// The full image we were loaded from. Kept so /sys can serve
    /// `.modinfo` and signature data on demand. Could be dropped
    /// once init returns; we keep it for diagnostics.
    pub image_size: usize,
    /// The mapped image — text RX, rodata RO, data + bss RW — as handed
    /// out by `narf_memory::module_text`. Taken and unmapped by
    /// [`release_image`] at unload, which is the only thing that makes it
    /// `None`.
    pub image: IrqSafeSpinLock<Option<module_text::ModuleImage>>,
    /// Where each loadable section landed inside [`Module::image`]. Address
    /// and size only; the bytes live in the image.
    pub placements: narf_lib::tcb_arena::TcbVec<SectionPlacement>,
    /// Defined symbols retained for `/proc/kallsyms` (#4161):
    /// name, runtime address and nm type letter, sorted by
    /// address. Linux keeps the module symtab for the same reason
    /// (`layout_symtab`); without it module samples do not
    /// symbolise in perf.
    pub kallsyms: narf_lib::tcb_arena::TcbVec<ModuleSymbol>,
    /// Resolved init address — set during loading.
    pub init_addr: usize,
    /// Resolved exit address — `None` if module has no exit.
    pub exit_addr: Option<usize>,
    /// Module parameters from `.narf_kparams`.
    pub params: narf_lib::tcb_arena::TcbVec<ParamSlot>,
    /// Modules this one resolved symbols from, deduplicated.
    ///
    /// The relocator takes a reference on each at resolve time
    /// (`pin_module`, Linux `strong_try_module_get`), and
    /// `sys_delete_module` drops them, so a provider reports EBUSY while
    /// any consumer is loaded. This is `try_module_get` done at link time
    /// rather than per call: NARF already resolves cap requirements when the
    /// pointer is wired in (DESIGN.md §1), and lifetime is the same kind of
    /// obligation.
    ///
    /// It also makes `depends=` enforcement fall out — a module that links
    /// against another cannot outlive it regardless of what its manifest
    /// claims.
    pub deps: narf_lib::tcb_arena::TcbVec<crate::symbols::ModuleId>,
    /// Reference count.
    pub refcount: RefCount,
    /// Current lifecycle state.
    pub state: narf_lib::sync::IrqSafeSpinLock<ModuleState>,
}

impl Module {
    pub fn name(&self) -> &str {
        &self.manifest.name
    }

    /// Aggregate byte size (text + rodata + data + bss).
    pub fn total_size(&self) -> usize {
        self.placements.iter().map(|p| p.size).sum()
    }

    /// Base address of the module image. Used by `/proc/modules`. Zero once
    /// the image has been released.
    pub fn base_addr(&self) -> u64 {
        self.image.lock().as_ref().map(|m| m.base).unwrap_or(0)
    }
}

/// Top-level load entry point. Walks the image through every stage
/// and returns the populated Module on success.
pub fn load_image(image: &[u8]) -> Result<narf_lib::tcb_arena::TcbArc<Module>, LoadError> {
    load_image_with_domain(image, None)
}

/// Load a module with an optional operator-selected isolation domain.
///
/// `target_domain=` in `.modinfo` is an author hint.  A caller holding module
/// load authority may override it at load time; the effective value still
/// passes through [`domain::resolve_module`], which never permits module text
/// in `DomainId::FRAME`.  Built-in drivers do not use this path: their frame
/// placement remains a compile-time property of the kernel image.
pub fn load_image_with_domain(
    image: &[u8],
    target_domain: Option<&str>,
) -> Result<narf_lib::tcb_arena::TcbArc<Module>, LoadError> {
    load_image_with_options(
        image,
        &LoadOptions {
            domain: target_domain,
            ..Default::default()
        },
    )
}

/// Load with the full operator policy (domain override, cap grant,
/// unconfined-coexistence acceptance). See `crate::operator_grant`.
pub fn load_image_with_options(
    image: &[u8],
    options: &LoadOptions<'_>,
) -> Result<narf_lib::tcb_arena::TcbArc<Module>, LoadError> {
    let stored_size = image.len();

    if crate::compression::is_compressed(image) {
        // The envelope magic is itself an explicit NARF-format claim. Verify
        // the exact on-disk header + compressed bytes before trusting either
        // declared length or invoking the decoder. The NRFM trailer, when
        // present, sits outside the authenticated payload it describes.
        verify_recognized_image(image)?;
        let compressed = sign::payload_after_verify(image).map_err(LoadError::SignatureRejected)?;
        let elf = crate::compression::decompress(compressed)?;
        let (hdr, manifest) = identify_elf(&elf)?;
        return load_identified_elf(&elf, stored_size, hdr, manifest, options);
    }

    // Raw ELF retains the Linux-compatibility distinction: minimally identify
    // it first, so a foreign Linux `.ko` can remain a no-op while a recognised
    // NARF module with a bad signature surfaces EKEYREJECTED.
    let (hdr, manifest) = identify_elf(image)?;
    verify_recognized_image(image)?;
    let elf = sign::payload_after_verify(image).map_err(LoadError::SignatureRejected)?;
    load_identified_elf(elf, stored_size, hdr, manifest, options)
}

fn verify_recognized_image(image: &[u8]) -> Result<(), LoadError> {
    if let crate::sign::VerifyDecision::Reject(reason) = sign::verify(image) {
        return Err(LoadError::SignatureRejected(reason));
    }
    Ok(())
}

fn identify_elf(image: &[u8]) -> Result<(Elf64Header, Manifest), LoadError> {
    // ELF header validation, then architecture. The relocator applies
    //    x86_64 or aarch64 relocations purely on `e_machine`, so without this
    //    check a foreign-arch `.ko` relocates "successfully" and faults on its
    //    first instruction instead of being rejected at load.
    let hdr = parse_header(image)?;
    if hdr.e_machine != native_machine() {
        return Err(LoadError::WrongArch {
            runtime: native_arch_name(),
            elf: hdr.e_machine,
        });
    }

    let modinfo_bytes = collect_modinfo(image, &hdr);
    if modinfo_bytes.is_empty() {
        return Err(LoadError::Manifest(ManifestError::Missing));
    }
    let abi = kernel_abi();
    let manifest = Manifest::parse(&modinfo_bytes, abi)?;
    Ok((hdr, manifest))
}

fn load_identified_elf(
    image: &[u8],
    stored_size: usize,
    hdr: Elf64Header,
    mut manifest: Manifest,
    options: &LoadOptions<'_>,
) -> Result<narf_lib::tcb_arena::TcbArc<Module>, LoadError> {
    // Authentication has completed before this point. Only now may
    // authority-bearing manifest fields affect allocation or execution.
    let domain_id = match options.domain {
        Some(name) => domain::resolve_module(name).map_err(LoadError::DomainOverride)?,
        None => domain::resolve_module(&manifest.target_domain).map_err(LoadError::Domain)?,
    };

    // Operator grant policy (`crate::operator_grant`): the manifest's
    // cap declaration is a request, not a grant. Strip everything
    // beyond the ambient allowlist + explicit operator grant before
    // relocation, so a cap-gated import the operator did not grant
    // fails as `CapMissing` instead of resolving on the author's word.
    let mut granted = options.granted_caps.clone();
    if let Some(value) = options.cmdline_caps {
        granted.extend(
            crate::operator_grant::cmdline_grant(value, &manifest.name)
                .map_err(LoadError::BadOperatorGrant)?,
        );
    }
    let (effective, denied) =
        crate::operator_grant::effective_caps(&manifest.required_caps, &granted);
    manifest.required_caps = effective.into_iter().collect();
    manifest.denied_caps = denied.into_iter().collect();

    // Cross-module confinement: on a backend that cannot separate
    // module images/heaps (PCID shared slots, MTE untagged image, no
    // backend), a resident module in a different domain would be
    // reachable from this one. Refuse unless the operator accepted
    // unconfined coexistence. This is the early check;
    // `registry::insert_unique_confined` repeats it atomically at
    // insertion so concurrent loads cannot both pass.
    let resident: Vec<DomainId> = crate::registry::snapshot()
        .iter()
        .filter(|m| {
            matches!(
                *m.state.lock(),
                ModuleState::Loading | ModuleState::Live | ModuleState::Going
            )
        })
        .map(|m| m.domain)
        .collect();
    if crate::operator_grant::cross_module_refused(
        crate::operator_grant::backend_separates_cross_module(),
        options.allow_unconfined,
        &resident,
        domain_id,
    ) {
        return Err(LoadError::CrossModuleUnconfined);
    }

    // W^X invariant check on every loadable section.
    for (i, shdr, name) in enumerate_sections(image, &hdr) {
        let _ = i;
        if (shdr.sh_flags & SHF_ALLOC) == 0 {
            continue;
        }
        if (shdr.sh_flags & SHF_EXECINSTR) != 0 && (shdr.sh_flags & SHF_WRITE) != 0 {
            let _ = name;
            return Err(LoadError::BadSection("W^X violation in section"));
        }
    }

    // Symbol table.
    let symtab_pair = find_symtab(image, &hdr).ok_or(LoadError::NoSymbols)?;

    // Plan the image layout, then map it. Sections are grouped by the
    //    permission they will end up with so each region is page-aligned and
    //    can be sealed with a single `protect` call.
    let layout = plan_layout(image, &hdr)?;
    // The image is tagged with the domain its manifest asked for, so PKS can
    // tell this module's pages from every other domain's. `domain::resolve`
    // has always produced this id; nothing consumed it until now.
    // Neutral FRAME denies domain keys: alloc/build/seal the
    // domain-keyed image inside FRAME+TCB+domain rights.
    // SAFETY: rights-only scope, restored below on every path.
    let rights = unsafe {
        <narf_arch::Domain as narf_arch::DomainPrimitive>::enter_irq_scope(domain_id.raw())
    };
    let mut mem = match module_text::alloc(layout.total_pages, domain_id) {
        Ok(m) => m,
        Err(e) => {
            if let Some(saved) = rights {
                // SAFETY: matching entry above.
                unsafe { <narf_arch::Domain as narf_arch::DomainPrimitive>::exit_domain(saved) };
            }
            return Err(LoadError::Image(e));
        }
    };

    // Everything past this point can fail with the image already mapped,
    //    so it runs in a helper whose `Err` unmaps before propagating —
    //    otherwise a failed load leaks both frames and module VA.
    let built = build_image(image, &hdr, &manifest, &layout, &mut mem, symtab_pair);
    if let Some(saved) = rights {
        // SAFETY: matching entry above; image sealed by build_image.
        unsafe { <narf_arch::Domain as narf_arch::DomainPrimitive>::exit_domain(saved) };
    }
    let BuiltImage {
        placements,
        kallsyms,
        init_addr,
        exit_addr,
        params,
        deps,
    } = match built {
        Ok(v) => v,
        Err(e) => {
            // SAFETY: the load failed before `invoke_init`, so nothing has
            // ever executed from this image and nothing holds a pointer into
            // it.
            unsafe { module_text::free(mem) };
            return Err(e);
        }
    };

    Ok(narf_lib::tcb_arena::TcbArc::new(Module {
        id: crate::symbols::alloc_module_id(),
        manifest,
        domain: domain_id,
        image_size: stored_size,
        image: IrqSafeSpinLock::new(Some(mem)),
        placements,
        kallsyms,
        init_addr,
        exit_addr,
        params,
        deps,
        refcount: RefCount::new(),
        state: IrqSafeSpinLock::new(ModuleState::Loading),
    }))
}

// ── Image layout ────────────────────────────────────────────────────

/// Which of the image's three permission regions a section belongs to.
///
/// Linux splits the same space seven ways (`enum mod_mem_type` in
/// `include/linux/module.h`), separating `ro_after_init` from plain rodata and
/// giving `.init.*` its own text/data/rodata trio so the whole init region can
/// be **freed** once `narf_module_init` returns. Both are worth having and
/// neither is here yet; the layout is a loop over [`REGION_ORDER`] precisely so
/// adding them is more entries rather than a rewrite.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Region {
    /// `SHF_EXECINSTR` — sealed RX.
    Text,
    /// Neither executable nor writable — sealed RO.
    Rodata,
    /// `SHF_WRITE`, plus `.bss` (`SHT_NOBITS`) — stays RW.
    Data,
}

/// Layout order. Also the order the regions are sealed in.
const REGION_ORDER: [Region; 3] = [Region::Text, Region::Rodata, Region::Data];

const PAGE: u64 = 4096;

#[inline]
fn page_up(v: u64) -> u64 {
    (v + PAGE - 1) & !(PAGE - 1)
}

fn region_of(sh_flags: u64) -> Region {
    if (sh_flags & SHF_EXECINSTR) != 0 {
        Region::Text
    } else if (sh_flags & SHF_WRITE) != 0 {
        Region::Data
    } else {
        Region::Rodata
    }
}

/// What [`build_image`] produces once the image is populated and sealed.
#[derive(Debug)]
struct BuiltImage {
    placements: narf_lib::tcb_arena::TcbVec<SectionPlacement>,
    kallsyms: narf_lib::tcb_arena::TcbVec<ModuleSymbol>,
    init_addr: usize,
    exit_addr: Option<usize>,
    params: narf_lib::tcb_arena::TcbVec<ParamSlot>,
    deps: narf_lib::tcb_arena::TcbVec<crate::symbols::ModuleId>,
}

/// `e_machine` value a module must carry to run on this kernel.
#[inline]
fn native_machine() -> u16 {
    #[cfg(target_arch = "x86_64")]
    {
        crate::elf::EM_X86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        EM_AARCH64
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

#[inline]
fn native_arch_name() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64"
    }
    #[cfg(target_arch = "aarch64")]
    {
        "aarch64"
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        "unknown"
    }
}

/// Upper bound on the veneers an aarch64 module needs: one per `CALL26` /
/// `JUMP26` relocation.
///
/// An over-count, deliberately. Several relocations usually share a target
/// and `Plt::veneer_for` folds them onto one slot, so the arena ends up
/// partly unused — a few dozen bytes against the alternative of a second
/// pass to compute the exact figure. Linux over-counts and then sorts to
/// fold duplicates (`arch/arm64/kernel/module-plts.c::count_plts`).
fn count_branch_relocs(bytes: &[u8], hdr: &Elf64Header) -> usize {
    use crate::elf::reloc::{R_AARCH64_CALL26, R_AARCH64_JUMP26};

    let mut n = 0usize;
    for i in 0..hdr.e_shnum as usize {
        let Ok(shdr) = parse_section(bytes, hdr, i) else {
            continue;
        };
        if shdr.sh_type != SHT_RELA || shdr.sh_entsize == 0 {
            continue;
        }
        let count = (shdr.sh_size / shdr.sh_entsize) as usize;
        for e in 0..count {
            let off = shdr.sh_offset as usize + e * shdr.sh_entsize as usize;
            let Some(r) = crate::elf::parse_rela(bytes, off) else {
                continue;
            };
            if matches!(r.ty(), R_AARCH64_CALL26 | R_AARCH64_JUMP26) {
                n += 1;
            }
        }
    }
    n
}

/// Upper bound on the GOT slots an x86_64 module needs: one per
/// `GOTPCREL`-family relocation (see `crate::got` for why a `-Z plt=no`
/// object has them). Over-counts for the same reason
/// [`count_branch_relocs`] does — `Got::slot_for` folds repeats.
fn count_got_relocs(bytes: &[u8], hdr: &Elf64Header) -> usize {
    use crate::elf::reloc::{R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX};

    let mut n = 0usize;
    for i in 0..hdr.e_shnum as usize {
        let Ok(shdr) = parse_section(bytes, hdr, i) else {
            continue;
        };
        if shdr.sh_type != SHT_RELA || shdr.sh_entsize == 0 {
            continue;
        }
        let count = (shdr.sh_size / shdr.sh_entsize) as usize;
        for e in 0..count {
            let off = shdr.sh_offset as usize + e * shdr.sh_entsize as usize;
            let Some(r) = crate::elf::parse_rela(bytes, off) else {
                continue;
            };
            if matches!(
                r.ty(),
                R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX
            ) {
                n += 1;
            }
        }
    }
    n
}

/// A page-aligned plan for the module image.
#[derive(Debug)]
struct ImageLayout {
    /// `(section_idx, offset_from_image_base, size)` in layout order.
    sections: Vec<(usize, u64, usize)>,
    /// Offset of the aarch64 veneer arena within the image. Always inside
    /// the text region; meaningless when `plt_slots` is zero.
    plt_offset: u64,
    /// Veneer slots reserved — an upper bound (see [`count_branch_relocs`]),
    /// and zero on x86_64.
    plt_slots: usize,
    /// Offset of the x86_64 GOT arena within the image. Always inside the
    /// read-only data region; meaningless when `got_slots` is zero.
    got_offset: u64,
    /// GOT slots reserved — an upper bound (see [`count_got_relocs`]), and
    /// zero on aarch64.
    got_slots: usize,
    text_pages: usize,
    rodata_pages: usize,
    total_pages: usize,
}

/// Group every loadable section by permission and give each an offset in the
/// image.
///
/// Linux ref: `kernel/module/main.c::layout_sections`, which groups by
/// `mod_mem_type` for the same reason — so a whole permission class can be
/// flipped in one operation instead of per section.
fn plan_layout(bytes: &[u8], hdr: &Elf64Header) -> Result<ImageLayout, LoadError> {
    let mut sections = Vec::new();
    let mut cursor = 0u64;
    let mut region_start = [0u64; REGION_ORDER.len()];
    let mut region_end = [0u64; REGION_ORDER.len()];
    let mut plt_offset = 0u64;
    let mut plt_slots = 0usize;
    let mut got_offset = 0u64;
    let mut got_slots = 0usize;

    for (ri, region) in REGION_ORDER.iter().enumerate() {
        cursor = page_up(cursor);
        region_start[ri] = cursor;
        for i in 0..hdr.e_shnum as usize {
            let Ok(shdr) = parse_section(bytes, hdr, i) else {
                continue;
            };
            if (shdr.sh_flags & SHF_ALLOC) == 0 {
                continue;
            }
            if shdr.sh_type != SHT_PROGBITS && shdr.sh_type != SHT_NOBITS {
                continue;
            }
            if region_of(shdr.sh_flags) != *region {
                continue;
            }
            // The image base is page-aligned, so cursor arithmetic satisfies
            // any alignment up to a page. A stricter request would need the
            // allocator to over-allocate and shift; nothing rustc emits for a
            // kernel module asks for it, so reject it loudly rather than
            // silently mis-aligning the section.
            let align = shdr.sh_addralign.max(1);
            if align > PAGE {
                return Err(LoadError::BadSection("section alignment exceeds a page"));
            }
            cursor = (cursor + align - 1) & !(align - 1);
            sections.push((i, cursor, shdr.sh_size as usize));
            cursor = cursor.wrapping_add(shdr.sh_size);
        }
        // The veneer arena is executable and must be within branch range of
        // every call site in the module, so it goes at the end of the text
        // region rather than in a section of its own. Linux reserves it the
        // same way, as a synthetic `.plt` section
        // (`arch/arm64/kernel/module-plts.c::module_frob_arch_sections`).
        if *region == Region::Text {
            // A64 instructions must be 4-byte aligned, and the last text
            // section's size is arbitrary.
            cursor = (cursor + 3) & !3;
            plt_offset = cursor;
            plt_slots = if hdr.e_machine == EM_AARCH64 {
                count_branch_relocs(bytes, hdr)
            } else {
                0
            };
            cursor = cursor.wrapping_add((plt_slots * VENEER_BYTES) as u64);
        }
        // The GOT is data the module only reads, so it goes at the end of
        // the read-only region and is sealed with it (RELRO's property).
        if *region == Region::Rodata {
            cursor = (cursor + GOT_SLOT_BYTES as u64 - 1) & !(GOT_SLOT_BYTES as u64 - 1);
            got_offset = cursor;
            got_slots = if hdr.e_machine == EM_X86_64 {
                count_got_relocs(bytes, hdr)
            } else {
                0
            };
            cursor = cursor.wrapping_add((got_slots * GOT_SLOT_BYTES) as u64);
        }
        region_end[ri] = cursor;
    }

    let total = page_up(cursor);
    if total == 0 {
        return Err(LoadError::BadSection("no loadable sections"));
    }
    Ok(ImageLayout {
        sections,
        plt_offset,
        plt_slots,
        got_offset,
        got_slots,
        text_pages: ((page_up(region_end[0]) - region_start[0]) / PAGE) as usize,
        rodata_pages: ((page_up(region_end[1]) - region_start[1]) / PAGE) as usize,
        total_pages: (total / PAGE) as usize,
    })
}

/// Copy sections to their final addresses, relocate them there, seal the
/// read-only regions, and resolve the lifecycle symbols.
///
/// Split out of [`load_image`] so every failure that happens with the image
/// already mapped funnels through one `module_text::free`.
///
/// Relocation happens **in place**, against the addresses the code will
/// actually execute at — same as Linux's `move_module` + `apply_relocations`
/// pair (`kernel/module/main.c:2731`, `:1591`).
fn build_image(
    bytes: &[u8],
    hdr: &Elf64Header,
    manifest: &Manifest,
    layout: &ImageLayout,
    mem: &mut module_text::ModuleImage,
    symtab_pair: (
        crate::elf::Elf64SectionHeader,
        crate::elf::Elf64SectionHeader,
    ),
) -> Result<BuiltImage, LoadError> {
    let mut placements: narf_lib::tcb_arena::TcbVec<SectionPlacement> =
        narf_lib::tcb_arena::TcbVec::new();
    placements.reserve(layout.sections.len());
    for &(idx, off, size) in &layout.sections {
        let shdr = parse_section(bytes, hdr, idx)
            .map_err(|_| LoadError::BadSection("unreadable section"))?;
        // `entry_base` is intentionally untagged on aarch64. A branch or
        // PC-relative ADRP does not carry an MTE allocation tag, so tagging
        // executable image pages would make ordinary module rodata accesses
        // fault. Domain-owned heap allocations are tagged separately.
        let va = mem.entry_base() + off;
        // SAFETY: `plan_layout` sized the image to cover `[off, off + size)`,
        // and every page is still `Rw` — nothing has been sealed yet.
        let dst = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, size) };
        if shdr.sh_type == SHT_PROGBITS && size > 0 {
            let src = shdr.sh_offset as usize;
            let end = src
                .checked_add(size)
                .ok_or(LoadError::BadSection("section offset overflows"))?;
            if end > bytes.len() {
                return Err(LoadError::BadSection("section extends past end of image"));
            }
            dst.copy_from_slice(&bytes[src..end]);
        } else {
            // `module_text::alloc` trap-fills, so `.bss` has to be zeroed
            // explicitly rather than left as it came.
            dst.fill(0);
        }
        placements.push(SectionPlacement {
            section_idx: idx,
            name: narf_lib::tcb_arena::TcbString::copy_from_str(section_name(bytes, hdr, &shdr)),
            target_addr: va,
            size,
        });
    }

    let symbols = SymbolTable::new(bytes, symtab_pair.0, symtab_pair.1);
    let mut plt = (layout.plt_slots > 0)
        .then(|| Plt::new(mem.entry_base() + layout.plt_offset, layout.plt_slots));
    let mut got = (layout.got_slots > 0)
        .then(|| Got::new(mem.entry_base() + layout.got_offset, layout.got_slots));
    // Parse the versions table before any relocation is applied: a
    // `.ko` without `.narf_versions` is rejected here, fail closed,
    // and every relocation below is then checked against it.
    let versions = parse_versions(bytes, hdr)?;
    let mut ctx = RelocContext {
        manifest,
        plt: plt.as_mut(),
        got: got.as_mut(),
        deps: narf_lib::tcb_arena::TcbVec::new(),
        versions: &versions,
    };
    if let Err(e) = apply_all_relas(bytes, hdr, &symbols, &mut placements, &mut ctx) {
        // Relocation pinned providers as it resolved them; a failed
        // load must drop those pins or the provider could never unload.
        crate::drop_provider_pins(&mut ctx.deps);
        return Err(LoadError::Relocator(e));
    }

    // Resolved before sealing so that every step which can fail is on the
    // writable side of the seal.
    let (init_addr, exit_addr) =
        find_lifecycle_symbols(&symbols, &placements).inspect_err(|_| {
            crate::drop_provider_pins(&mut ctx.deps);
        })?;

    let params = match find_section_by_name(bytes, hdr, SECT_NARF_KPARAMS) {
        Some(s) => params::parse_section(section_data(bytes, &s)),
        None => narf_lib::tcb_arena::TcbVec::new(),
    };

    // Seal. `protect` closes each region's writable linear-map alias before
    // publishing the new permissions, so a failure here leaves nothing
    // executable. Data + bss keep the `Rw` they were allocated with.
    module_text::protect(mem, 0, layout.text_pages, Prot::Rx).map_err(|e| {
        crate::drop_provider_pins(&mut ctx.deps);
        LoadError::Image(e)
    })?;
    module_text::protect(mem, layout.text_pages, layout.rodata_pages, Prot::Ro).map_err(|e| {
        crate::drop_provider_pins(&mut ctx.deps);
        LoadError::Image(e)
    })?;

    // Collect before `placements` moves into the image below.
    let kallsyms = collect_kallsyms(&symbols, &placements);
    Ok(BuiltImage {
        placements,
        kallsyms,
        init_addr,
        exit_addr,
        params,
        deps: ctx.deps,
    })
}

/// Concatenate every `.modinfo` section in the image.
///
/// There is usually more than one. Each `#[link_section = ".modinfo"]`
/// static becomes its own section in rustc's output — the reference module
/// emits seven — and they are only merged into a single `.modinfo` when the
/// object is passed through `ld -r`, which is how a `.ko` is built.
///
/// Reading only the first section, as this used to, meant a real module's
/// manifest was whatever its first `MODULE_INFO` line happened to be. For the
/// reference module that is `name=`, so `kernel_abi=`, `license=` and
/// `target_domain=` all went missing and the load failed with a manifest
/// error that pointed nowhere near the cause.
///
/// Depending on `ld -r` to have merged them would work, but only for images
/// built exactly that way; concatenating here costs one pass over the section
/// table and makes the loader indifferent to it.
fn collect_modinfo(bytes: &[u8], hdr: &Elf64Header) -> Vec<u8> {
    let mut out = Vec::new();
    for (_i, shdr, name) in enumerate_sections(bytes, hdr) {
        if name != SECT_MODINFO {
            continue;
        }
        let data = section_data(bytes, &shdr);
        if data.is_empty() {
            continue;
        }
        // The entries are NUL-separated `key=value` strings and each static
        // normally carries its own terminator. Supply one if a section does
        // not end with it, so two sections cannot fuse into one bogus key.
        if !out.is_empty() && out.last() != Some(&0) {
            out.push(0);
        }
        out.extend_from_slice(data);
    }
    out
}

/// Helper: find a section by exact name.
fn find_section_by_name(
    bytes: &[u8],
    hdr: &Elf64Header,
    target: &str,
) -> Option<crate::elf::Elf64SectionHeader> {
    for (_i, shdr, name) in enumerate_sections(bytes, hdr) {
        if name == target {
            return Some(shdr);
        }
    }
    None
}

/// Helper: return the file-bytes for a section.
fn section_data<'a>(bytes: &'a [u8], shdr: &crate::elf::Elf64SectionHeader) -> &'a [u8] {
    let off = shdr.sh_offset as usize;
    let end = off.saturating_add(shdr.sh_size as usize).min(bytes.len());
    &bytes[off..end]
}

/// Find the SYMTAB + paired STRTAB.
fn find_symtab(
    bytes: &[u8],
    hdr: &Elf64Header,
) -> Option<(
    crate::elf::Elf64SectionHeader,
    crate::elf::Elf64SectionHeader,
)> {
    let mut symtab = None;
    for i in 0..hdr.e_shnum as usize {
        let s = parse_section(bytes, hdr, i).ok()?;
        if s.sh_type == SHT_SYMTAB {
            symtab = Some(s);
            break;
        }
    }
    let symtab = symtab?;
    // sh_link of a SYMTAB points at the matching STRTAB.
    let strtab_idx = symtab.sh_link as usize;
    let strtab = parse_section(bytes, hdr, strtab_idx).ok()?;
    if strtab.sh_type != SHT_STRTAB {
        return None;
    }
    Some((symtab, strtab))
}

/// Retain the module's defined symbols for `/proc/kallsyms`
/// (#4161). Undefined references, section/file symbols and
/// `SHN_ABS` symbols are skipped — an ABS value is an address the
/// image merely claims, and publishing it would let a module
/// forge a kernel-looking symbol. Kind letters follow `nm`:
/// text/data/rodata/bss from the containing section, uppercase
/// for global/weak binding. Names and count are capped so a
/// hostile symtab cannot balloon kernel memory.
fn collect_kallsyms(
    symbols: &SymbolTable,
    placements: &[SectionPlacement],
) -> narf_lib::tcb_arena::TcbVec<ModuleSymbol> {
    use crate::elf::symbols::{STB_LOCAL, STT_FUNC, STT_NOTYPE, STT_OBJECT};
    const MAX_SYMBOLS: usize = 65_536;
    const MAX_NAME: usize = 512;
    let mut out = narf_lib::tcb_arena::TcbVec::new();
    for i in 0..symbols.len() {
        if out.len() >= MAX_SYMBOLS {
            break;
        }
        let Some(sym) = symbols.get(i) else { continue };
        if sym.is_undefined() || sym.st_shndx >= crate::elf::symbols::SHN_LORESERVE {
            continue;
        }
        if !matches!(sym.ty(), STT_FUNC | STT_OBJECT | STT_NOTYPE) {
            continue;
        }
        let name = symbols.name(&sym);
        if name.is_empty() || name.len() > MAX_NAME {
            continue;
        }
        let Some(addr) = resolve_local_address(&sym, placements) else {
            continue;
        };
        let section = placements
            .iter()
            .find(|p| p.section_idx == sym.st_shndx as usize)
            .map(|p| p.name.as_str())
            .unwrap_or("");
        let lower = if sym.ty() == STT_FUNC || section.starts_with(".text") {
            b't'
        } else if section.starts_with(".bss") {
            b'b'
        } else if section.starts_with(".rodata") {
            b'r'
        } else {
            b'd'
        };
        let kind = if sym.bind() == STB_LOCAL {
            lower
        } else {
            lower.to_ascii_uppercase()
        };
        out.push(ModuleSymbol {
            name: narf_lib::tcb_arena::TcbString::copy_from_str(name),
            addr: addr as u64,
            kind,
        });
    }
    out.sort_by_key(|s| s.addr);
    out
}

/// Locate `narf_module_init` (required) and `narf_module_exit`
/// (optional) within the module's local symbols.
///
/// Production loads require section-relative symbols inside
/// the module image. An `SHN_ABS` lifecycle symbol is an
/// absolute address baked into `st_value` — honouring it
/// verbatim would call an arbitrary kernel address chosen by
/// the image author, bypassing the KABI link gate entirely
/// (#4018 item 2; the relocator already rejects ABS for
/// relocations, #4019). Linux honours ABS here
/// (`kernel/module/main.c` `find_module_sections`), but real
/// `.ko`s are section-relative; the only ABS users are the
/// e2e fixtures pointing init/exit at kernel-resident
/// functions, so ABS honouring is gated behind the
/// `kernel-test` feature and refused otherwise. Any ABS
/// lifecycle symbol refuses the load, even if a later
/// section-relative symbol would override it — fail closed.
fn find_lifecycle_symbols(
    symbols: &SymbolTable,
    placements: &[SectionPlacement],
) -> Result<(usize, Option<usize>), LoadError> {
    let mut init = None;
    let mut exit = None;
    for i in 0..symbols.len() {
        let s = match symbols.get(i) {
            Some(s) => s,
            None => continue,
        };
        if s.is_undefined() {
            continue;
        }
        let name = symbols.name(&s);
        if name == "narf_module_init" {
            init = Some(resolve_lifecycle_address(&s, placements)?);
        } else if name == "narf_module_exit" {
            exit = Some(resolve_lifecycle_address(&s, placements)?);
        }
    }
    let init = init.ok_or(LoadError::MissingInit)?;
    Ok((init, exit))
}

/// Resolve one lifecycle symbol to a runtime address inside
/// the module image. ABS is refused outside `kernel-test`
/// builds; a section-relative `st_value` must land inside
/// its placement (an unchecked offset is the same arbitrary
/// address by another route).
fn resolve_lifecycle_address(
    sym: &crate::elf::Elf64Symbol,
    placements: &[SectionPlacement],
) -> Result<usize, LoadError> {
    if sym.st_shndx == crate::elf::symbols::SHN_ABS {
        #[cfg(feature = "kernel-test")]
        {
            // E2E fixtures only: ABS points at a kernel-resident
            // function so init/exit firing is observable.
            return Ok(sym.st_value as usize);
        }
        #[cfg(not(feature = "kernel-test"))]
        {
            return Err(LoadError::BadSection(
                "SHN_ABS lifecycle symbol refused; section-relative required",
            ));
        }
    }
    resolve_local_address(sym, placements).ok_or(LoadError::BadSection(
        "lifecycle symbol outside its placed section",
    ))
}

/// Resolve a section-relative defined symbol to a runtime
/// address, bounds-checked against its placement. `None`
/// for ABS/reserved indices and out-of-section offsets —
/// callers that publish or call the address must not see an
/// author-chosen value.
fn resolve_local_address(
    sym: &crate::elf::Elf64Symbol,
    placements: &[SectionPlacement],
) -> Option<usize> {
    let p = placements
        .iter()
        .find(|p| p.section_idx == sym.st_shndx as usize)?;
    section_relative_addr(p.target_addr, p.size, sym.st_value)
}

/// `target + offset` iff `offset` lands inside a section of
/// `size` bytes at `target`. Pure, host-tested.
fn section_relative_addr(target: u64, size: usize, offset: u64) -> Option<usize> {
    if offset >= size as u64 {
        return None;
    }
    target.checked_add(offset).map(|a| a as usize)
}

/// Call the module's init function, transitioning to Live on success.
///
/// Sets this CPU's init-attribution context to `module.id` for the
/// duration of the call so that any `register_export` / `export` /
/// `export_with_cap` calls from inside the module's init are
/// automatically attributed to the right owner (DESIGN.md §6).
/// The previous context is always restored on return, even on
/// error, so a nested init hands attribution back to its enclosing
/// init rather than to the kernel sentinel.
///
/// # Safety
/// The caller must have just relocated the module via `load_image`
/// AND must be calling this on a freshly-loaded module in state
/// `Loading`.
pub unsafe fn invoke_init(module: &Module) -> Result<(), crate::lifecycle::LifecycleError> {
    // Arm the init-attribution context so exports registered during
    // init are tagged with this module's id.
    let previous_init = crate::symbols::swap_init_context(module.id);

    // Run the module's code inside its own isolation domain. `enter_domain`
    // denies every PKS domain except two: the kernel's, so the module can
    // still call exported functions and touch kernel globals, and its own,
    // so its image is reachable. The other fourteen fault.
    //
    // That is the property DESIGN.md §2 claimed and did not have — a module
    // cannot reach another driver domain's memory, deliberately or by
    // accident. It does NOT wall the module off from kernel core: domain 0
    // stays open, because a module that cannot call the kernel cannot do
    // anything, and gating every export instead would put an MSR write on
    // each crossing.
    let domain_scope = crate::domain::enter(module.domain);
    // SAFETY: `module.init_addr` is the runtime address of the module's
    // `init_module` symbol, resolved from the relocated image by
    // `find_lifecycle_symbols` during `load_image`. The caller's contract
    // guarantees the module was just relocated, so that code is mapped and
    // executable at this address. `ModuleInitFn` is `unsafe extern "C"
    // fn() -> i32`, matching the C ABI the module was compiled with, so the
    // pointer-to-fn-pointer transmute is layout-compatible (both are a
    // single non-null code pointer).
    // SAFETY: Valid memory or trusted environment
    let init: ModuleInitFn = unsafe { core::mem::transmute(module.init_addr) };
    // Fault-contained entry (#4011 S2): an enforcement fault inside
    // the image abandons init's frames and reports `Faulted`; the
    // load unwind in `sys_init_module_with_params` then retires the
    // registrations init made before faulting, exactly as for an
    // init that returned an error. No callback was ever admitted
    // (the gate requires Live), so that unwind stays sound.
    // SAFETY: `init` points at the module's relocated init routine (see
    // above). It is the module's documented entry point and is sound to call
    // here because we are running in the kernel context with the
    // init-attribution context armed and the module in state `Loading`.
    let outcome = crate::fault_guard::run_module_code(module, || unsafe { init() });
    // Restore unconditionally — even on failure the next init call
    // must start clean. Same for the domain scope: leaving PKRS narrowed
    // would deny the rest of the kernel access to every other domain.
    crate::domain::exit(domain_scope);
    crate::symbols::swap_init_context(previous_init);
    let rc = match outcome {
        Ok(rc) => rc,
        Err(fault) => {
            crate::fault_guard::quarantine(module);
            return Err(crate::lifecycle::LifecycleError::Faulted { addr: fault.addr });
        }
    };
    if rc != 0 {
        return Err(crate::lifecycle::LifecycleError::InitFailed(rc));
    }
    *module.state.lock() = ModuleState::Live;
    Ok(())
}

/// Call the module's exit function (if present) and transition to
/// Dead. Returns Busy if the refcount is still non-zero.
///
/// # Safety
/// The module must be in state Live (or Going if a previous attempt
/// re-entered this function partway).
pub unsafe fn invoke_exit(module: &Module) -> Result<(), crate::lifecycle::LifecycleError> {
    let mut state = module.state.lock();
    // Only a Live module may start unloading, and the Live -> Going step is
    // taken under the state lock the module call gate checks. That makes it
    // the single point after which no new call enters module text:
    //   * Loading: `init` is still running module text without a reference;
    //     unloading now would unmap it under the running init.
    //   * Going / Dead: another unload owns the module. Letting a second one
    //     through would run `exit` twice, the second time possibly after the
    //     first has already unmapped the image.
    if *state != ModuleState::Live {
        return Err(crate::lifecycle::LifecycleError::BadState {
            from: *state,
            to: ModuleState::Going,
        });
    }
    // Every gate call into module text holds a reference for its whole
    // duration, taken under this same lock after checking Live, so a zero
    // count here means no CPU is inside module text and none can enter.
    if !module.refcount.is_zero() {
        return Err(crate::lifecycle::LifecycleError::Busy(
            module.refcount.snapshot(),
        ));
    }
    *state = ModuleState::Going;
    drop(state);
    if let Some(exit_addr) = module.exit_addr {
        // SAFETY: `exit_addr` is the runtime address of the module's
        // `cleanup_module` symbol, resolved from the relocated image during
        // `load_image` and stored in `module.exit_addr`. The module is in
        // state `Going` (set just above) with a zero refcount, so its code
        // is still mapped. `ModuleExitFn` is `unsafe extern "C" fn()`,
        // matching the module's C ABI, so the transmute between two
        // single code pointers is layout-compatible.
        // SAFETY: Valid memory or trusted environment
        let exit: ModuleExitFn = unsafe { core::mem::transmute(exit_addr) };
        // Exit may invoke owner-scoped device/service cleanup exports just
        // like a probe or poller callback. Bind those calls to this already
        // identified module, and restore any enclosing callback owner.
        let previous_owner = crate::symbols::swap_execution_context(module.id);
        // Same domain scope as init: the exit handler is module code and
        // runs under the module's own rights.
        let domain_scope = crate::domain::enter(module.domain);
        // Fault-contained entry (#4011 S2), as in `invoke_init`. On a
        // contained fault the module is quarantined from `Going`:
        // `sys_delete_module` aborts on the error, so the image,
        // exports and registrations are leaked rather than swept
        // against abandoned exit frames.
        // SAFETY: `exit` points at the module's relocated cleanup routine
        // (see above). The module is Live/Going with refcount zero, so no
        // other code holds references into it; calling its documented exit
        // entry point here is sound.
        let outcome = crate::fault_guard::run_module_code(module, || unsafe { exit() });
        crate::domain::exit(domain_scope);
        crate::symbols::swap_execution_context(previous_owner);
        if let Err(fault) = outcome {
            *module.state.lock() = ModuleState::Quarantined;
            return Err(crate::lifecycle::LifecycleError::Faulted { addr: fault.addr });
        }
    }
    *module.state.lock() = ModuleState::Dead;
    Ok(())
}

/// Unmap the module's image and return its frames.
///
/// # Safety
/// The module must be `Dead`: `invoke_exit` has returned, its KSYMTAB exports
/// have been swept by `symbols::unregister_exports_of`, and no CPU may still
/// be executing its code or holding a pointer into it. `sys_delete_module` is
/// the only intended caller.
pub unsafe fn release_image(module: &Module) {
    // `take()` in its own statement so the image lock is released before
    // `module_text::free` runs — freeing walks page tables and takes the
    // window's VA lock, and holding an unrelated lock across that is how
    // lock-order inversions start.
    let taken = module.image.lock().take();
    if let Some(mem) = taken {
        // SAFETY: forwarded from this function's contract.
        unsafe { module_text::free(mem) };
    }
}

/// Format placement diagnostics for /sys/module/<name>/sections/.
pub fn placement_addr_string(p: &SectionPlacement) -> String {
    let mut s = String::new();
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("0x{:016x}\n", p.target_addr));
    s
}

#[cfg(test)]
mod lifecycle_tests {
    use super::section_relative_addr;

    #[test]
    fn section_relative_addr_bounds() {
        assert_eq!(section_relative_addr(0x1000, 0x100, 0), Some(0x1000));
        assert_eq!(section_relative_addr(0x1000, 0x100, 0xff), Some(0x10ff));
        // One past the end and far offsets refuse: an unchecked
        // st_value is an arbitrary kernel address.
        assert_eq!(section_relative_addr(0x1000, 0x100, 0x100), None);
        assert_eq!(section_relative_addr(0x1000, 0x100, u64::MAX), None);
        assert_eq!(section_relative_addr(0x1000, 0, 0), None);
    }
}
