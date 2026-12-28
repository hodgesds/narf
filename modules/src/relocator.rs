// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-section relocator: walks `.rela.<section>` entries, resolves
//! each referenced symbol, and patches the target bytes.
//!
//! Linux refs:
//!   * `linux/kernel/module/main.c::simplify_symbols` (`main.c:2261`)
//!     — fills in `st_value` for undefined symbols (resolves them
//!     via `find_symbol`).
//!   * `linux/arch/x86/kernel/module.c::apply_relocate_add`
//!     (`module.c:219`).
//!   * `linux/arch/arm64/kernel/module.c::apply_relocate_add`
//!     (`module.c:231`).
//!
//! NARF adds cap-gating at the symbol-resolution step: if a
//! kernel export declares a `required_cap`, the module must
//! list that CapKind in its manifest.

use crate::elf::reloc::{
    R_AARCH64_CALL26, R_AARCH64_JUMP26, R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_PC32,
    R_X86_64_PLT32, R_X86_64_REX_GOTPCRELX,
};
use crate::elf::{
    apply_aarch64, apply_x86_64, parse_rela, parse_section, section_name, Elf64Header, RelocError,
    SymbolTable, EM_AARCH64, EM_X86_64,
};
use core::fmt::Write as _;

use crate::got::Got;
use crate::manifest::Manifest;
use crate::plt::Plt;
use crate::symbols::{resolve, ResolveError};
use crate::versions::VersionTable;

/// Everything the relocator needs beyond the ELF itself.
///
/// Bundled rather than passed as separate arguments because the PLT has to
/// reach two levels down, and a growing argument list is how the veneer
/// arena would end up being silently skipped on one path.
#[derive(Debug)]
pub struct RelocContext<'a> {
    /// The loading module's manifest, consulted for cap-gated exports.
    pub manifest: &'a Manifest,
    /// aarch64 veneer arena. `None` for an x86_64 image, whose module window
    /// is inside PC32 range of every kernel symbol by construction — see
    /// `crate::plt`.
    pub plt: Option<&'a mut Plt>,
    /// x86_64 GOT arena for `GOTPCREL`-family relocations. `None` for an
    /// aarch64 image, or an x86_64 one that has none — see `crate::got`.
    pub got: Option<&'a mut Got>,
    /// Modules this image resolved a symbol from, deduplicated. The kernel's
    /// own exports are excluded — it never unloads. The loader takes a
    /// reference on each of these so a provider cannot be unloaded out from
    /// under a consumer holding a relocated pointer into its text.
    pub deps: narf_lib::tcb_arena::TcbVec<crate::symbols::ModuleId>,
    /// The module's `.narf_versions` table, parsed once by the loader
    /// before any relocation is applied. Every undefined symbol must
    /// have an entry here; its CRC is handed to `resolve` as the
    /// expected version.
    pub versions: &'a VersionTable,
}

/// Errors raised by the relocator.
#[derive(Debug, PartialEq, Eq)]
pub enum RelocatorError {
    /// Underlying ELF reloc apply failed.
    ApplyFailed(RelocError),
    /// Symbol referenced by a relocation wasn't found in the kernel
    /// ksymtab or in the module's local symbols.
    SymbolNotFound(alloc::string::String),
    /// Version skew: the module was built against a different
    /// signature for this symbol than the kernel exports.
    /// `expected` is the kernel's registered CRC, `got` is the CRC
    /// the module's `.narf_versions` entry carries. The load aborts
    /// before any module code executes; this used to be downgraded
    /// to `SymbolNotFound`, misreporting a version disagreement as a
    /// missing symbol and discarding both CRCs.
    CrcMismatch {
        symbol: alloc::string::String,
        expected: u32,
        got: u32,
    },
    /// An imported symbol has no entry in the module's
    /// `.narf_versions` table. The module was built by a toolchain
    /// that did not know the symbol; resolving it unchecked is
    /// exactly the crash versioning exists to prevent, so the load
    /// is rejected rather than resolved without a version check.
    MissingVersion(alloc::string::String),
    /// Cap requirement: the export wants a cap the module didn't declare.
    CapMissing(alloc::string::String),
    /// The provider that owns an imported symbol has started unloading
    /// (or is not Live): `pin_module` refused the reference, so the
    /// load fails rather than linking against text that is about to be
    /// unmapped. Linux `strong_try_module_get` fails the same way for a
    /// module that is not live (`kernel/module/main.c:184`).
    ProviderGoing(alloc::string::String),
    /// Section index referenced by a rela wasn't classified as a
    /// loadable section (no in-memory copy to patch).
    NoTargetSection,
    /// Architecture in the ELF header doesn't match the runtime.
    ArchMismatch { runtime: &'static str, elf: u16 },
    /// An aarch64 branch overflowed ±128 MiB and no veneer could be emitted:
    /// either the arena the layout pass sized is full, or the target is
    /// beyond ADRP's reach. Both mean the module cannot be relocated.
    PltExhausted(alloc::string::String),
    /// The relocation addend would move the resolved address off the
    /// symbol it was gated on (#4018 item 3): `S + A` with an
    /// author-chosen `A` reached `export + offset` — adjacent kernel
    /// code/data — skipping the cap/CRC gate that authorised `S` itself.
    /// Imported symbols accept only the canonical addend for the reloc
    /// type (`-4` for the x86_64 PC32/GOTPCREL family, `0` otherwise);
    /// local symbols must land inside their own section.
    BadAddend(alloc::string::String),
    /// An x86_64 `GOTPCREL`-family relocation had no GOT slot: the arena the
    /// layout pass sized is missing or full. Patching the displacement at the
    /// symbol instead would make the instruction load a pointer from the
    /// symbol's own bytes, so the load fails.
    GotExhausted(alloc::string::String),
}

/// Per-section layout — where the loader put one section in the module
/// image.
///
/// Holds no bytes of its own. `target_addr` is the address the section will
/// actually execute at, inside the mapping `narf_memory::module_text` handed
/// the loader, and the relocator patches it there. It used to own a
/// `Vec<u8>` staging copy that the loader relocated and then kept for the
/// module's entire lifetime — a permanent second copy of every loaded module,
/// for no one's benefit.
#[derive(Debug)]
pub struct SectionPlacement {
    pub section_idx: usize,
    /// The ELF section name (`.text`, `.rodata`, ...), retained so
    /// `/sys/module/<name>/sections/` publishes Linux's real names
    /// instead of synthetic `.sec<N>` ones (#4162). Empty when the
    /// image has no usable `.shstrtab`.
    pub name: narf_lib::tcb_arena::TcbString,
    pub target_addr: u64,
    /// Section size in bytes.
    pub size: usize,
}

impl SectionPlacement {
    /// The section's bytes as mapped, for the relocator to patch.
    ///
    /// # Safety
    /// The module image must still be mapped and **writable** at
    /// `target_addr` — that is, this must be called before
    /// `module_text::protect` seals the section's region. After the seal the
    /// returned slice is a write to read-only memory.
    pub unsafe fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: `target_addr` names `size` bytes inside the module image,
        // which the caller guarantees is mapped writable.
        unsafe { core::slice::from_raw_parts_mut(self.target_addr as *mut u8, self.size) }
    }
}

/// Module-local symbol resolution: for a non-undefined symbol, find
/// the address it occupies in memory by looking up the section it
/// lives in.
///
/// Linux ref: `simplify_symbols` (`main.c:2261`).
fn resolve_local_symbol(
    sym: &crate::elf::Elf64Symbol,
    placements: &[SectionPlacement],
) -> Option<u64> {
    let p = placements
        .iter()
        .find(|p| p.section_idx == sym.st_shndx as usize)?;
    Some(p.target_addr.wrapping_add(sym.st_value))
}

/// Apply every relocation in section `rela_idx` against the placement
/// table. The relocation target section is `sh_info` of the rela
/// section header.
pub fn apply_one_rela_section(
    bytes: &[u8],
    hdr: &Elf64Header,
    rela_idx: usize,
    symbols: &SymbolTable,
    placements: &mut [SectionPlacement],
    ctx: &mut RelocContext<'_>,
) -> Result<usize, RelocatorError> {
    let rela_shdr = parse_section(bytes, hdr, rela_idx)
        .map_err(|_| RelocatorError::ApplyFailed(RelocError::OutOfBounds))?;
    let target_section = rela_shdr.sh_info as usize;
    let entsize = rela_shdr.sh_entsize as usize;
    let count = if entsize == 0 {
        0
    } else {
        (rela_shdr.sh_size as usize) / entsize
    };

    let target_addr = placements
        .iter()
        .find(|p| p.section_idx == target_section)
        .map(|p| p.target_addr)
        .ok_or(RelocatorError::NoTargetSection)?;

    let mut applied = 0usize;
    for i in 0..count {
        let off = rela_shdr.sh_offset as usize + i * entsize;
        let r = match parse_rela(bytes, off) {
            Some(r) => r,
            None => continue,
        };
        let sym = match symbols.get(r.sym() as usize) {
            Some(s) => s,
            None => return Err(RelocatorError::SymbolNotFound(alloc::string::String::new())),
        };

        // Addend gate (#4018 item 3), before resolution: the addend is
        // part of the address the module ends up holding, so it is part
        // of what the cap/CRC gate authorises.
        if sym.is_undefined() {
            if !imported_addend_ok(hdr.e_machine, r.ty(), r.r_addend) {
                return Err(RelocatorError::BadAddend(symbols.name(&sym).into()));
            }
        } else if let Some(p) = placements
            .iter()
            .find(|p| p.section_idx == sym.st_shndx as usize)
        {
            // Local: `st_value + A` must stay inside the symbol's section
            // (the one-past-the-end address is allowed, as for a C array
            // end pointer). A defined symbol in no placed section is the
            // SHN_ABS case, rejected separately (#4019).
            // The x86_64 PC-relative forms are relative to the end of
            // the instruction, not of the 4-byte displacement, so the
            // assembler folds in minus the bytes from the field to the
            // end of the instruction: -4 with nothing after it, and down
            // to -8 when an immediate of up to 32 bits follows (`movq
            // $-1, sym(%rip)`, `cmpq $0, sym(%rip)`). x86_64 has no
            // RIP-relative form with a wider immediate, so a reference
            // to a symbol at section offset 0 legitimately sums to as
            // low as -8.
            let floor = if hdr.e_machine == EM_X86_64
                && matches!(
                    r.ty(),
                    R_X86_64_PC32
                        | R_X86_64_PLT32
                        | R_X86_64_GOTPCREL
                        | R_X86_64_GOTPCRELX
                        | R_X86_64_REX_GOTPCRELX
                ) {
                -8
            } else {
                0
            };
            let target = (sym.st_value as i64).checked_add(r.r_addend);
            if sym.st_value > p.size as u64
                || !matches!(target, Some(t) if t >= floor && t <= p.size as i64)
            {
                return Err(RelocatorError::BadAddend(symbols.name(&sym).into()));
            }
        }

        let sym_value = if sym.is_undefined() {
            let name = symbols.name(&sym);
            // Every imported symbol must carry an expected CRC in the
            // module's `.narf_versions` table; a missing entry rejects
            // the load rather than resolving unchecked.
            let expected_crc = ctx
                .versions
                .lookup(name)
                .ok_or_else(|| RelocatorError::MissingVersion(name.into()))?;
            match resolve(name, Some(expected_crc), ctx.manifest) {
                Ok(res) => {
                    if res.owner != crate::symbols::KERNEL_MODULE_ID
                        && !ctx.deps.contains(&res.owner)
                    {
                        // Pin the provider at resolve time, the moment
                        // the address is first used — Linux
                        // `strong_try_module_get`
                        // (`kernel/module/main.c:184`). The old code
                        // only recorded the edge here and took the
                        // reference after the whole image had loaded,
                        // so a provider could unload, sweep and unmap
                        // between resolve and pin. A provider that has
                        // started unloading refuses the pin, and the
                        // load fails instead of linking against text
                        // that is about to go away.
                        if !crate::pin_module(res.owner) {
                            return Err(RelocatorError::ProviderGoing(name.into()));
                        }
                        ctx.deps.push(res.owner);
                    }
                    res.addr as u64
                }
                Err(ResolveError::Unknown) => {
                    return Err(RelocatorError::SymbolNotFound(name.into()));
                }
                Err(ResolveError::CapMissing(_)) => {
                    return Err(RelocatorError::CapMissing(name.into()));
                }
                Err(ResolveError::CrcMismatch { expected, got }) => {
                    // Linux wording (`kernel/module/main.c::
                    // check_version`): the symbol exists, the versions
                    // disagree — and the two CRCs are the diagnosis.
                    let _ = writeln!(
                        narf_console::Writer,
                        "  {}: disagrees about version of symbol {} (kernel crc {:#010x}, module crc {:#010x})",
                        ctx.manifest.name, name, expected, got
                    );
                    return Err(RelocatorError::CrcMismatch {
                        symbol: name.into(),
                        expected,
                        got,
                    });
                }
            }
        } else {
            // A defined symbol must live in a section the loader placed.
            // `SHN_ABS` / `SHN_COMMON` / reserved-index symbols and symbols
            // in non-loadable sections have no placement, and falling back
            // to the raw `st_value` would let the image name an arbitrary
            // kernel address — bypassing KSYMTAB, its CRC check, and its
            // cap gate entirely (an `SHN_ABS` symbol's `st_value` is
            // whatever address the image author wrote). Reject instead:
            // the only addresses a relocation may reach are the module's
            // own placed sections and resolved kernel exports.
            match resolve_local_symbol(&sym, placements) {
                Some(addr) => addr,
                None => {
                    return Err(RelocatorError::SymbolNotFound(symbols.name(&sym).into()));
                }
            }
        };

        let loc = r.r_offset as usize;

        // aarch64 long branches: when the direct displacement will not fit
        // the 26-bit field, route the call through a veneer in the module's
        // own text. Resolved BEFORE `dest` is borrowed below, because
        // emitting a veneer writes elsewhere in the same image.
        //
        // The veneer is keyed on the fully-resolved target (symbol value plus
        // addend), so the addend is folded in here and passed on as zero —
        // applying it a second time would branch past the callee.
        let (sym_value, addend) = if hdr.e_machine == EM_AARCH64
            && matches!(r.ty(), R_AARCH64_CALL26 | R_AARCH64_JUMP26)
        {
            let target = (sym_value as i64).wrapping_add(r.r_addend) as u64;
            let place = target_addr.wrapping_add(loc as u64);
            // Same untagging `apply_aarch64` does, and for the same reason:
            // with a tagged module image, a raw subtraction here makes every
            // call look like a +/-128 MiB overflow, so every call takes a
            // veneer and the PLT exhausts. This check and the one it mirrors
            // must agree, or a load fails for a reason the relocation itself
            // would not have hit.
            let words = (crate::elf::reloc::untag_kernel_pub(target) as i64)
                .wrapping_sub(crate::elf::reloc::untag_kernel_pub(place) as i64)
                >> 2;
            // Same ±128 MiB bound `apply_aarch64` enforces, checked here so
            // an overflow can be fixed instead of failing the load.
            if !(-(1 << 25)..(1 << 25)).contains(&words) {
                let name = symbols.name(&sym);
                let plt = ctx
                    .plt
                    .as_deref_mut()
                    .ok_or_else(|| RelocatorError::PltExhausted(name.into()))?;
                // SAFETY: relocation runs before `module_text::protect` seals
                // the text region, so the arena is still mapped writable.
                let veneer = unsafe { plt.veneer_for(target) }
                    .ok_or_else(|| RelocatorError::PltExhausted(name.into()))?;
                (veneer, 0)
            } else {
                (sym_value, r.r_addend)
            }
        } else if hdr.e_machine == EM_X86_64
            && matches!(
                r.ty(),
                R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX
            )
        {
            // The instruction loads `S` from a GOT slot, so the displacement
            // targets the slot: `G + GOT + A - P`. The slot holds the symbol
            // value without the addend — the addend belongs to the
            // instruction's own displacement (normally -4).
            let name = symbols.name(&sym);
            let got = ctx
                .got
                .as_deref_mut()
                .ok_or_else(|| RelocatorError::GotExhausted(name.into()))?;
            // SAFETY: relocation runs before `module_text::protect` seals the
            // read-only region, so the arena is still mapped writable.
            let slot = unsafe { got.slot_for(sym_value) }
                .ok_or_else(|| RelocatorError::GotExhausted(name.into()))?;
            (slot, r.r_addend)
        } else {
            (sym_value, r.r_addend)
        };

        // Find the placement holding the patched section.
        let dest = placements
            .iter_mut()
            .find(|p| p.section_idx == target_section)
            .ok_or(RelocatorError::NoTargetSection)?;
        // SAFETY: relocation runs between `module_text::alloc` and the
        // `protect` calls that seal the image, so every section is still
        // mapped RW.
        let dest_bytes = unsafe { dest.bytes_mut() };
        let result = match hdr.e_machine {
            EM_X86_64 => apply_x86_64(dest_bytes, loc, target_addr, sym_value, addend, r.ty()),
            EM_AARCH64 => apply_aarch64(dest_bytes, loc, target_addr, sym_value, addend, r.ty()),
            other => {
                return Err(RelocatorError::ArchMismatch {
                    runtime: current_runtime_arch_name(),
                    elf: other,
                });
            }
        };
        if let Err(e) = result {
            // Name the relocation. `ApplyFailed(Overflow)` on its own says a
            // relocation did not fit and nothing about which one, which is
            // most of the work when a real `.ko` stops loading. The type and
            // the two operands are exactly what identifies it.
            let _ = writeln!(
                narf_console::Writer,
                "  reloc: type {} failed ({:?}) sym={:#x} place={:#x}",
                r.ty(),
                e,
                sym_value,
                target_addr.wrapping_add(loc as u64)
            );
            return Err(RelocatorError::ApplyFailed(e));
        }
        applied += 1;
    }
    Ok(applied)
}

/// Walk every `.rela.*` section in `bytes` and apply each. Returns
/// the total number of relocations applied.
pub fn apply_all_relas(
    bytes: &[u8],
    hdr: &Elf64Header,
    symbols: &SymbolTable,
    placements: &mut [SectionPlacement],
    ctx: &mut RelocContext<'_>,
) -> Result<usize, RelocatorError> {
    let mut total = 0usize;
    for i in 0..hdr.e_shnum as usize {
        let shdr = match parse_section(bytes, hdr, i) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if shdr.sh_type != crate::elf::SHT_RELA {
            continue;
        }
        let name = section_name(bytes, hdr, &shdr);
        // Skip relas for sections we didn't load (e.g. debug).
        if !placements
            .iter()
            .any(|p| p.section_idx == shdr.sh_info as usize)
        {
            // Linux silently skips relas for unloaded sections too.
            let _ = name;
            continue;
        }
        total += apply_one_rela_section(bytes, hdr, i, symbols, placements, ctx)?;
    }
    Ok(total)
}

#[inline]
fn current_runtime_arch_name() -> &'static str {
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

/// Canonical addend for a relocation against an *imported* symbol.
/// Every KABI export is a function entry point; there is no legitimate
/// `export + offset` reference for a separately compiled module to make,
/// so the only addends a real toolchain emits are the displacement
/// adjustments baked into the x86_64 PC-relative forms (`-4`, the size
/// of the field being patched) and `0` everywhere else (aarch64 branch,
/// ADRP/ADD pair, MOVW group, absolute forms).
fn imported_addend_ok(e_machine: u16, ty: u32, addend: i64) -> bool {
    match e_machine {
        EM_X86_64 => match ty {
            R_X86_64_PC32
            | R_X86_64_PLT32
            | R_X86_64_GOTPCREL
            | R_X86_64_GOTPCRELX
            | R_X86_64_REX_GOTPCRELX => addend == -4,
            _ => addend == 0,
        },
        EM_AARCH64 => addend == 0,
        _ => false,
    }
}
