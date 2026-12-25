// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel stack-frame budget: Linux's `-Wframe-larger-than` +
//! `CONFIG_STACK_VALIDATION`, from the compiler's own accounting.
//!
//! Kernel task stacks are a fixed size (64 KiB by default) with an
//! unmapped guard below (`memory/src/kstack.rs`), IRQ/IST stacks are
//! 16 KiB, and a function whose frame alone is many KiB — typically an
//! async state machine or a large struct kept by value — makes any call
//! chain through it a stack overflow waiting for the deepest caller.
//!
//! The measurement is LLVM's: every kernel build passes
//! `-Z emit-stack-sizes` (`kernel_rustflags` in `dev.rs`, mirrored in
//! `.cargo/config.toml`), so each object carries a `.stack_sizes`
//! section of `(function address, frame bytes)` pairs recorded by the
//! code generator that laid the frame out. This module reads that
//! section out of the linked image. It replaces a byte-pattern scan of
//! prologues for `sub $imm,%rsp`, which could only see x86_64, could
//! misdecode instruction bytes as a frame, and needed a checked-in
//! registry of measured sizes that churned on every inlining change.
//!
//! Every non-test function must fit [`BUDGET`]. Exceptions are listed
//! in `build/frame-budget.txt` as `<function> # <reason>` — a reason,
//! never a size: sizes are the compiler's to report, and a stale size
//! in the list is exactly the churn this design removes. An entry may
//! be scoped to one arch (`aarch64 <function> # <reason>`): a frame
//! that only exceeds the budget on one arch must not be listed for
//! the other, where it fits and the entry would be stale. It may
//! likewise be scoped to one feature variant (`aarch64 native-ring
//! <function> # <reason>`, `default` for the canonical kernel-test
//! feature set): the native-ring / user-mode-e2e shard builds inline
//! differently, so a frame can fit in one variant and exceed the
//! budget in another (ci 50850961030), and no single unscoped entry
//! can satisfy both builds' stale-entry checks. The list
//! may only shrink: an unlisted function over the budget, or a listed
//! one that now fits, fails the build (see [`check`]). A listed
//! function absent from this build (arch/feature variance) is a
//! note. `NARF_FRAME_BUDGET_REPORT=1` prints the over-budget set to
//! help author an allowlist entry; it does not write the list.
//!
//! Function identity matters. Legacy mangling encodes a generic
//! function's parameters by name only (`HeapFuture<F>`, `Pin<P>`,
//! `Arc<T, A>`), so the demangled form collapses every
//! monomorphization into one name. That is the right key for the
//! frame allowlist (the largest instantiation is the one that must
//! be justified), and the wrong key for the call graph: the union
//! graph over all instantiations invents self-recursion that no
//! single instantiation performs and a worst path through unrelated
//! instantiations (measured at the #4035 census: a 251 KiB phantom
//! path and an 11k-function SCC on aarch64, versus 83,648 bytes and
//! a 62-function largest SCC with exact symbols). The call graph
//! therefore keys on the mangled symbol — one monomorphization —
//! and demangles only for display and for grouping the recursion
//! census, where a group is listed only if at least one of its
//! instantiations truly calls itself.
//!
//! Two further layers ride on the same image data:
//!
//! * **Recursion / worst-path ratchet.** `--emit-relocs` is already
//!   on every kernel link, so direct-call relocations give a static
//!   call graph for free. [`check`] finds direct self-recursion and
//!   the longest acyclic call path by summed frame bytes, with the
//!   verdict against the 16 KiB IRQ and 64 KiB task stacks. Indirect
//!   calls and async poll chains are invisible to it, so the path is
//!   a floor, not a bound — but a floor that already exceeds a stack
//!   size is a bug found before hardware finds it. Both layers
//!   ratchet (#4035 census, taken from kernel-test images on both
//!   arches): `build/frame-recursion.txt` lists every demangled
//!   function group with a truly self-recursive instantiation and
//!   its bounded-depth reason (arch-scoped where only one arch's
//!   instantiations recurse), and `build/frame-worst-path.txt`
//!   records the per-arch worst-path ceiling. An unlisted recursive
//!   group, a listed group that is on no call cycle any more
//!   ([`on_a_cycle`]: which function of a cycle calls itself is up to
//!   the inliner, and changes with unrelated code), or a worst path
//!   over its ceiling fails the build, as does one more than
//!   [`CEILING_SLACK`] under it: growth is a regression to justify,
//!   shrinkage lowers the ceiling in the same change, so neither
//!   list can quietly grow. Ordinary changes to a function on the
//!   path move it by 16 or 32 bytes, and two of them that each pass
//!   alone can miss an exact number once both are merged. A path
//!   that little under gets a note, and growth back up to the
//!   ceiling is not flagged. The ceiling is
//!   an interim budget until the path fits the 64 KiB task stack;
//!   the verdict line keeps saying so until it does.
//! * **alloca ban.** A dynamic stack allocation has no static frame
//!   size, so it would silently escape this gate. Any `alloca` symbol
//!   in the image fails the check outright; there is no allowlist.
//!
//! A finding fails the build. CI sets [`VERDICT_ENV`] to have it written to a
//! file instead, which a job or a step of its own turns into the failure: the
//! image is good to test meanwhile, and a frame that is too large does not
//! hide what the kernel tests have to say.
//!
//! `clippy::large_stack_frames` is deliberately not enabled: it is a
//! MIR-level estimate that misses inlining and async layout, i.e. it
//! would duplicate this gate with worse data and a second allowlist.
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

/// Largest frame a kernel function may have without an allowlist entry.
pub const BUDGET: u64 = 8 * 1024;

/// How far under its ceiling the worst path may be before the ceiling has to
/// be lowered.
const CEILING_SLACK: u64 = 256;

/// Environment variable with the file that takes the findings of an enforced
/// check instead of failing the build. The file is made without any, and builds
/// after the first add theirs.
const VERDICT_ENV: &str = "NARF_FRAME_BUDGET_VERDICT";

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// Test code runs on the same stacks but is not shipped behaviour; it is
/// left out of the budget.
fn is_test(name: &str) -> bool {
    name.contains("::tests::")
        || name.contains("_tests::")
        || name.contains("::test::")
        || name.contains("smoke_")
        || name.contains("kernel_test")
}

/// Readable, hash-free form of a legacy Rust symbol (`_ZN..17h<hash>E`), so
/// monomorphizations and rebuilds share one key.
fn demangle(sym: &str) -> String {
    let Some(mut rest) = sym.strip_prefix("_ZN") else {
        return sym.to_string();
    };
    let mut parts = Vec::new();
    while let Some(c) = rest.chars().next() {
        if !c.is_ascii_digit() {
            break;
        }
        let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
        let Ok(len) = rest[..digits].parse::<usize>() else {
            break;
        };
        rest = &rest[digits..];
        if rest.len() < len {
            break;
        }
        let part = &rest[..len];
        rest = &rest[len..];
        if part.len() == 17
            && part.starts_with('h')
            && part[1..].chars().all(|c| c.is_ascii_hexdigit())
        {
            continue;
        }
        let part = if part.starts_with("_$") {
            &part[1..]
        } else {
            part
        };
        parts.push(
            part.replace("$LT$", "<")
                .replace("$GT$", ">")
                .replace("$u20$", " ")
                .replace("$u7b$", "{")
                .replace("$u7d$", "}")
                .replace("$RF$", "&")
                .replace("$C$", ",")
                .replace("$BP$", "*")
                .replace("..", "::"),
        );
    }
    parts.join("::")
}

struct Section {
    name: String,
    sh_type: u32,
    addr: u64,
    offset: usize,
    size: usize,
    link: usize,
    entsize: usize,
}

const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const STT_FUNC: u8 = 2;

/// Direct-call relocation types per machine. `R_X86_64_PC32` also
/// covers data references, so on x86_64 only PLT32 (what LLVM emits
/// for calls under `code-model=kernel`) counts as a call edge.
fn is_call_reloc(machine: u16, r_type: u32) -> bool {
    match machine {
        62 => r_type == 4,    // R_X86_64_PLT32
        183 => r_type == 283, // R_AARCH64_CALL26
        _ => false,
    }
}

struct Image {
    /// ELF `e_machine` (62 = x86_64, 183 = aarch64).
    machine: u16,
    /// Largest frame per demangled name (the allowlist key).
    frames: BTreeMap<String, u64>,
    /// Frame per mangled symbol (the call-graph key).
    raw_frames: BTreeMap<String, u64>,
    /// Demangled symbol names (alloca ban).
    symbols: BTreeSet<String>,
    /// Direct-call edges between mangled symbols.
    calls: BTreeMap<String, BTreeSet<String>>,
}

fn arch_name(machine: u16) -> &'static str {
    match machine {
        62 => "x86_64",
        183 => "aarch64",
        _ => "unknown",
    }
}

/// Parse one `.stack_sizes` section body: `(u64 address, ULEB128
/// frame bytes)` pairs (LLVM `StackSizesSection`). A trailing partial
/// entry is an error — a truncated section would judge a subset.
fn parse_stack_sizes(body: &[u8]) -> Result<Vec<(u64, u64)>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < body.len() {
        if at + 8 > body.len() {
            bail!(".stack_sizes: truncated address at offset {at}");
        }
        let addr = u64_at(body, at);
        at += 8;
        let mut size: u64 = 0;
        let mut shift = 0;
        loop {
            if at >= body.len() {
                bail!(".stack_sizes: truncated size at offset {at}");
            }
            let byte = body[at];
            at += 1;
            if shift >= 64 {
                bail!(".stack_sizes: size overflows u64 at offset {at}");
            }
            size |= u64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        out.push((addr, size));
    }
    Ok(out)
}

fn read_image(elf: &Path) -> Result<Image> {
    let b = std::fs::read(elf).with_context(|| format!("reading {}", elf.display()))?;
    if b.len() < 64 || &b[..4] != b"\x7fELF" || b[4] != 2 {
        bail!("{} is not an ELF64 image", elf.display());
    }
    let machine = u16_at(&b, 18);
    if machine != 62 && machine != 183 {
        bail!(
            "{}: e_machine {machine} is not x86_64/aarch64",
            elf.display()
        );
    }
    let shoff = u64_at(&b, 0x28) as usize;
    let shentsize = u16_at(&b, 0x3A) as usize;
    let shnum = u16_at(&b, 0x3C) as usize;
    let shstrndx = u16_at(&b, 0x3E) as usize;
    if shoff == 0 || shnum == 0 {
        bail!("{} has no section headers", elf.display());
    }
    let raw = |i: usize| {
        let sh = shoff + i * shentsize;
        (
            u32_at(&b, sh),
            u32_at(&b, sh + 4),
            u64_at(&b, sh + 0x10),
            u64_at(&b, sh + 0x18) as usize,
            u64_at(&b, sh + 0x20) as usize,
            u32_at(&b, sh + 0x28) as usize,
            u64_at(&b, sh + 0x38) as usize,
        )
    };
    let (_, _, _, shstr_off, shstr_size, _, _) = raw(shstrndx);
    let shstr = &b[shstr_off..(shstr_off + shstr_size).min(b.len())];
    let cstr = |tab: &[u8], at: usize| -> String {
        if at >= tab.len() {
            return String::new();
        }
        let end = tab[at..].iter().position(|c| *c == 0).unwrap_or(0);
        String::from_utf8_lossy(&tab[at..at + end]).into_owned()
    };
    let sections: Vec<Section> = (0..shnum)
        .map(|i| {
            let (name_at, sh_type, addr, offset, size, link, entsize) = raw(i);
            Section {
                name: cstr(shstr, name_at as usize),
                sh_type,
                addr,
                offset,
                size,
                link,
                entsize,
            }
        })
        .collect();

    let mut by_addr: HashMap<u64, String> = HashMap::new();
    let mut symbols = BTreeSet::new();
    let mut test_symbols: BTreeSet<String> = BTreeSet::new();
    let mut ranges: Vec<(u64, u64, String)> = Vec::new();
    let mut sym_names: Vec<String> = Vec::new();
    // Symbol index -> section address for STT_SECTION symbols: calls
    // to local functions relocate against `.text + addend`, not the
    // function symbol, so the callee is recovered from the target
    // address.
    let mut sym_section_addr: Vec<Option<u64>> = Vec::new();
    for sec in sections.iter().filter(|s| s.sh_type == SHT_SYMTAB) {
        let strtab = &sections[sec.link];
        let strs = &b[strtab.offset..(strtab.offset + strtab.size).min(b.len())];
        let entsize = if sec.entsize == 0 { 24 } else { sec.entsize };
        for sym in (sec.offset..sec.offset + sec.size).step_by(entsize) {
            let idx = (sym - sec.offset) / entsize;
            let name = cstr(strs, u32_at(&b, sym) as usize);
            if sym_names.len() <= idx {
                sym_names.resize(idx + 1, String::new());
                sym_section_addr.resize(idx + 1, None);
            }
            sym_names[idx] = name.clone();
            if b[sym + 4] & 0xF == 3 {
                // STT_SECTION
                let shndx = u16_at(&b, sym + 6) as usize;
                sym_section_addr[idx] = sections.get(shndx).map(|s| s.addr);
            }
            if name.is_empty() {
                continue;
            }
            let readable = demangle(&name);
            if is_test(&readable) {
                test_symbols.insert(name.clone());
            }
            symbols.insert(readable);
            if b[sym + 4] & 0xF == STT_FUNC {
                let value = u64_at(&b, sym + 8);
                let fsize = u64_at(&b, sym + 16);
                if value != 0 {
                    by_addr.entry(value).or_insert_with(|| name.clone());
                    if fsize != 0 {
                        ranges.push((value, value + fsize, name));
                    }
                }
            }
        }
    }
    ranges.sort();
    ranges.dedup();
    let containing = |addr: u64| -> Option<&str> {
        let idx = ranges.partition_point(|(start, _, _)| *start <= addr);
        // Walk back over aliases/overlaps, bounded: function ranges
        // in a linked image overlap only at aliases.
        for (start, end, name) in ranges[..idx].iter().rev().take(64) {
            if addr >= *start && addr < *end {
                return Some(name);
            }
        }
        None
    };

    let mut frames: BTreeMap<String, u64> = BTreeMap::new();
    let mut raw_frames: BTreeMap<String, u64> = BTreeMap::new();
    let mut stack_size_sections = 0;
    for sec in sections
        .iter()
        .filter(|s| s.name == ".stack_sizes" || s.name.starts_with(".stack_sizes."))
    {
        stack_size_sections += 1;
        let body = &b[sec.offset..(sec.offset + sec.size).min(b.len())];
        for (addr, size) in parse_stack_sizes(body)? {
            let Some(name) = by_addr.get(&addr) else {
                continue;
            };
            if test_symbols.contains(name) {
                continue;
            }
            let raw_entry = raw_frames.entry(name.clone()).or_insert(0);
            *raw_entry = (*raw_entry).max(size);
            let entry = frames.entry(demangle(name)).or_insert(0);
            *entry = (*entry).max(size);
        }
    }
    if stack_size_sections == 0 {
        bail!(
            "{} has no .stack_sizes section: -Z emit-stack-sizes was not \
             passed (kernel_rustflags / .cargo/config.toml), so the frame \
             budget cannot be judged",
            elf.display()
        );
    }
    if frames.is_empty() {
        bail!(
            "{}: .stack_sizes present but no frame attributed to a symbol",
            elf.display()
        );
    }

    let mut calls: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for sec in sections.iter().filter(|s| s.sh_type == SHT_RELA) {
        let entsize = if sec.entsize == 0 { 24 } else { sec.entsize };
        for rela in (sec.offset..sec.offset + sec.size).step_by(entsize) {
            let r_offset = u64_at(&b, rela);
            let r_info = u64_at(&b, rela + 8);
            if !is_call_reloc(machine, (r_info & 0xffff_ffff) as u32) {
                continue;
            }
            let sym_idx = (r_info >> 32) as usize;
            let callee: String = match sym_section_addr.get(sym_idx).copied().flatten() {
                Some(section_addr) => {
                    let addend = u64_at(&b, rela + 16);
                    // PLT32 addends carry the -4 displacement bias;
                    // CALL26 addends are the plain offset.
                    let bias = if machine == 62 { 4 } else { 0 };
                    let target = section_addr.wrapping_add(addend).wrapping_add(bias);
                    match by_addr
                        .get(&target)
                        .cloned()
                        .or_else(|| containing(target).map(str::to_string))
                    {
                        Some(name) => name,
                        None => continue,
                    }
                }
                None => match sym_names.get(sym_idx).filter(|n| !n.is_empty()) {
                    Some(name) => name.clone(),
                    None => continue,
                },
            };
            let Some(caller) = containing(r_offset) else {
                continue;
            };
            if test_symbols.contains(caller) || test_symbols.contains(&callee) {
                continue;
            }
            calls.entry(caller.to_string()).or_default().insert(callee);
        }
    }

    Ok(Image {
        machine,
        frames,
        raw_frames,
        symbols,
        calls,
    })
}

/// Generic shims from `core`/`alloc` carry whatever the compiler
/// inlined into them from their caller. Reported, not listed.
fn is_generic_shim(name: &str) -> bool {
    name.starts_with("core::")
        || name.starts_with("alloc::")
        || name.starts_with("<core::")
        || name.starts_with("<alloc::")
        || name.starts_with("<&")
}

/// Arch an allowlist entry applies to. An unscoped entry applies to
/// both arches and must be over budget (or recursive) on both; a
/// scoped entry (`aarch64 <function> # <reason>`) is judged only on
/// that arch, because the same function fitting on the other arch
/// would otherwise make the shared entry stale there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArchScope {
    Both,
    X86_64,
    Aarch64,
}

impl ArchScope {
    fn applies_to(self, machine: u16) -> bool {
        match self {
            ArchScope::Both => true,
            ArchScope::X86_64 => machine == 62,
            ArchScope::Aarch64 => machine == 183,
        }
    }
    fn overlaps(self, other: ArchScope) -> bool {
        self == ArchScope::Both || other == ArchScope::Both || self == other
    }
}

/// Feature variant an allowlist entry applies to. The kernel-test
/// image is built in three feature variants in CI (canonical,
/// `native-ring`, `user-mode-e2e`); inlining differs enough between
/// them that frames and recursion groups cross the budget in one
/// variant only. An unscoped entry applies to every variant and
/// must be over budget (or recursive) in each; a scoped entry
/// (`native-ring <function>`, `default <function>` for the
/// canonical feature set) is judged only in that variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VariantScope {
    All,
    Default,
    NativeRing,
    UserModeE2e,
}

impl VariantScope {
    fn applies_to(self, variant: Option<&str>) -> bool {
        match self {
            VariantScope::All => true,
            VariantScope::Default => variant.is_none(),
            VariantScope::NativeRing => variant == Some("native-ring"),
            VariantScope::UserModeE2e => variant == Some("user-mode-e2e"),
        }
    }
    fn overlaps(self, other: VariantScope) -> bool {
        self == VariantScope::All || other == VariantScope::All || self == other
    }
}

struct AllowEntry {
    name: String,
    reason: String,
    scope: ArchScope,
    variant: VariantScope,
}

/// Parse an allowlist: `[<arch> ][<variant> ]<function> # <reason>`
/// per line, where `<variant>` is `default`, `native-ring`, or
/// `user-mode-e2e`. A
/// reason is mandatory and a leading size is rejected — the list
/// records *why* a frame may exceed the budget (or why recursion
/// depth is bounded), never how big it currently is. `file` names
/// the list in error messages.
fn parse_allowlist(text: &str, file: &str) -> Result<Vec<AllowEntry>> {
    let mut allowed: Vec<AllowEntry> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, reason) = line
            .split_once('#')
            .with_context(|| format!("{file}: no `# <reason>` in {line:?}"))?;
        let (name, reason) = (name.trim(), reason.trim());
        let (scope, name) = if let Some(rest) = name.strip_prefix("x86_64 ") {
            (ArchScope::X86_64, rest.trim())
        } else if let Some(rest) = name.strip_prefix("aarch64 ") {
            (ArchScope::Aarch64, rest.trim())
        } else {
            (ArchScope::Both, name)
        };
        let (variant, name) = if let Some(rest) = name.strip_prefix("default ") {
            (VariantScope::Default, rest.trim())
        } else if let Some(rest) = name.strip_prefix("native-ring ") {
            (VariantScope::NativeRing, rest.trim())
        } else if let Some(rest) = name.strip_prefix("user-mode-e2e ") {
            (VariantScope::UserModeE2e, rest.trim())
        } else {
            (VariantScope::All, name)
        };
        if name.is_empty() || reason.is_empty() {
            bail!("{file}: malformed line {line:?}");
        }
        if name.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            bail!(
                "{file}: {line:?} starts with a size; entries are \
                 `[<arch> ][<variant> ]<function> # <reason>` — sizes come from the compiler"
            );
        }
        if allowed
            .iter()
            .any(|e| e.name == name && e.scope.overlaps(scope) && e.variant.overlaps(variant))
        {
            bail!("{file}: duplicate or overlapping entry for {name}");
        }
        allowed.push(AllowEntry {
            name: name.to_string(),
            reason: reason.to_string(),
            scope,
            variant,
        });
    }
    Ok(allowed)
}

/// Entries from `allowed` that apply to this arch and feature
/// variant (`None` = the canonical kernel-test feature set), by name.
fn applicable<'a>(
    allowed: &'a [AllowEntry],
    machine: u16,
    variant: Option<&str>,
) -> BTreeMap<&'a str, &'a AllowEntry> {
    allowed
        .iter()
        .filter(|e| e.scope.applies_to(machine) && e.variant.applies_to(variant))
        .map(|e| (e.name.as_str(), e))
        .collect()
}

/// Hold the worst path against its ceiling: `Err` fails the build, a note does
/// not.
fn judge_worst_path(path: u64, ceiling: u64, arch: &str) -> Result<Option<String>, String> {
    if path > ceiling {
        return Err(format!(
            "worst direct-call path {path} bytes exceeds the {arch} ceiling \
             {ceiling} (frame-worst-path.txt): shrink the path, do not raise \
             the ceiling without review"
        ));
    }
    match ceiling - path {
        0 => Ok(None),
        under @ 1..=CEILING_SLACK => Ok(Some(format!(
            "worst direct-call path {path} bytes is {under} under the {arch} \
             ceiling {ceiling}; no change needed up to {CEILING_SLACK}"
        ))),
        _ => Err(format!(
            "worst direct-call path {path} bytes is under the {arch} ceiling \
             {ceiling}: lower frame-worst-path.txt to {path} (the ceiling only \
             shrinks)"
        )),
    }
}

/// Parse the worst-path ceiling file:
/// `<arch> [<variant>] <bytes> # <reason>` per line, one entry per
/// arch and feature variant (`default` when no variant is named).
/// The variant builds' worst paths differ from the canonical one by
/// inlining alone (ci 50850961030: aarch64 native-ring 79040 vs
/// canonical 79008), so each variant ratchets against its own
/// ceiling; a variant with no entry of its own falls back to the
/// arch's default ceiling. Unlike the allowlists this list
/// does record a size — the ceiling is the ratchet itself — and it
/// may only shrink: a path more than [`CEILING_SLACK`] under the ceiling
/// fails until the ceiling is lowered to match, a path over it fails as a
/// regression.
fn parse_worst_path_ceilings(text: &str) -> Result<BTreeMap<(String, Option<String>), u64>> {
    let mut ceilings = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (head, reason) = line
            .split_once('#')
            .with_context(|| format!("frame-worst-path.txt: no `# <reason>` in {line:?}"))?;
        let mut fields = head.split_whitespace();
        let (arch, variant, bytes) =
            match (fields.next(), fields.next(), fields.next(), fields.next()) {
                (Some(arch), Some(bytes), None, None) => (arch, None, bytes),
                (Some(arch), Some(variant), Some(bytes), None)
                    if matches!(variant, "native-ring" | "user-mode-e2e") =>
                {
                    (arch, Some(variant.to_string()), bytes)
                }
                _ => bail!("frame-worst-path.txt: malformed line {line:?}"),
            };
        if arch != "x86_64" && arch != "aarch64" {
            bail!("frame-worst-path.txt: unknown arch {arch:?} in {line:?}");
        }
        if reason.trim().is_empty() {
            bail!("frame-worst-path.txt: no reason in {line:?}");
        }
        let bytes: u64 = bytes
            .parse()
            .with_context(|| format!("frame-worst-path.txt: bad byte count in {line:?}"))?;
        if bytes == 0 {
            bail!("frame-worst-path.txt: zero ceiling in {line:?}");
        }
        if ceilings
            .insert((arch.to_string(), variant.clone()), bytes)
            .is_some()
        {
            bail!(
                "frame-worst-path.txt: duplicate entry for {arch} {}",
                variant.as_deref().unwrap_or("default")
            );
        }
    }
    Ok(ceilings)
}

/// Longest acyclic direct-call path by summed frame bytes. Iterative
/// DFS with memoisation; back edges (recursion cycles) contribute
/// nothing, so the estimate is a floor. Returns `(bytes, path)`.
fn worst_path(
    frames: &BTreeMap<String, u64>,
    calls: &BTreeMap<String, BTreeSet<String>>,
) -> (u64, Vec<String>) {
    let mut best: HashMap<&str, (u64, Option<&str>)> = HashMap::new();
    let mut visiting: BTreeSet<&str> = BTreeSet::new();
    for root in calls.keys() {
        if best.contains_key(root.as_str()) {
            continue;
        }
        let mut stack: Vec<(&str, bool)> = vec![(root.as_str(), false)];
        while let Some((node, exit)) = stack.pop() {
            if exit {
                visiting.remove(node);
                let own = frames.get(node).copied().unwrap_or(0);
                let mut total = own;
                let mut next = None;
                if let Some(callees) = calls.get(node) {
                    for callee in callees {
                        if let Some((sub, _)) = best.get(callee.as_str()) {
                            if own + sub > total {
                                total = own + sub;
                                next = Some(callee.as_str());
                            }
                        }
                    }
                }
                best.insert(node, (total, next));
                continue;
            }
            if best.contains_key(node) || visiting.contains(node) {
                continue;
            }
            visiting.insert(node);
            stack.push((node, true));
            if let Some(callees) = calls.get(node) {
                for callee in callees {
                    if !best.contains_key(callee.as_str()) && !visiting.contains(callee.as_str()) {
                        stack.push((callee.as_str(), false));
                    }
                }
            }
        }
    }
    let Some((start, (bytes, _))) = best.iter().max_by_key(|(_, (bytes, _))| *bytes) else {
        return (0, Vec::new());
    };
    let mut path = vec![(*start).to_string()];
    let mut cur = *start;
    while let Some((_, Some(next))) = best.get(cur) {
        path.push((*next).to_string());
        cur = next;
        if path.len() > 64 {
            break;
        }
    }
    (*bytes, path)
}

/// The functions that can be reached from themselves by direct calls (Tarjan's
/// strongly connected components, without recursion). Two functions that call
/// each other are on a cycle in every build; that one of them calls *itself*
/// depends on whether the other was inlined into it.
fn on_a_cycle(calls: &BTreeMap<String, BTreeSet<String>>) -> BTreeSet<&str> {
    struct Node {
        index: usize,
        low: usize,
        open: bool,
    }
    static NONE: BTreeSet<String> = BTreeSet::new();
    let callees = |name: &str| calls.get(name).unwrap_or(&NONE).iter();
    let mut nodes: HashMap<&str, Node> = HashMap::new();
    let mut open: Vec<&str> = Vec::new();
    let mut cyclic = BTreeSet::new();
    for root in calls.keys() {
        if nodes.contains_key(root.as_str()) {
            continue;
        }
        let mut stack = vec![(root.as_str(), callees(root))];
        while let Some((name, rest)) = stack.last_mut() {
            let name = *name;
            if !nodes.contains_key(name) {
                let index = nodes.len();
                nodes.insert(
                    name,
                    Node {
                        index,
                        low: index,
                        open: true,
                    },
                );
                open.push(name);
            }
            if let Some(callee) = rest.next() {
                match nodes.get(callee.as_str()) {
                    None => stack.push((callee, callees(callee))),
                    Some(node) if node.open => {
                        let index = node.index;
                        let node = nodes.get_mut(name).expect("visited above");
                        node.low = node.low.min(index);
                    }
                    Some(_) => {}
                }
                continue;
            }
            stack.pop();
            let Node { index, low, .. } = nodes[name];
            if let Some((caller, _)) = stack.last() {
                let node = nodes.get_mut(caller).expect("visited above");
                node.low = node.low.min(low);
            }
            if low == index {
                let start = open.iter().rposition(|n| *n == name).expect("open");
                let component = open.split_off(start);
                for member in &component {
                    nodes.get_mut(member).expect("visited above").open = false;
                }
                if component.len() > 1 || callees(name).any(|callee| callee == name) {
                    cyclic.extend(component);
                }
            }
        }
    }
    cyclic
}

/// Recursion-ratchet problems (#4035): unlisted self-recursive
/// function groups, plus listed groups present in this build but
/// with no instantiation on a call cycle (remove the entry; the list
/// only shrinks). `recursive` maps a demangled group to how many of
/// its instantiations call themselves exactly; `cyclic` has the groups
/// [`on_a_cycle`]; `present` is every demangled name with a frame in this
/// build. A listed group absent from this build is arch / feature
/// variance, not a problem — the same rule as the frame allowlist, with
/// arch-scoped entries for groups that only recurse on one arch. A generic
/// shim is not judged: one name stands for all instantiations, and the
/// recursive ones may all have been inlined.
fn recursion_problems(
    recursive: &BTreeMap<String, usize>,
    cyclic: &BTreeSet<String>,
    allowed: &BTreeMap<&str, &AllowEntry>,
    present: &BTreeSet<String>,
) -> Vec<String> {
    let mut problems = Vec::new();
    for (name, count) in recursive {
        if !allowed.contains_key(name.as_str()) {
            problems.push(format!(
                "  {name}  ({count} self-recursive instantiation(s), unlisted; \
                 add a bounded-depth reason to frame-recursion.txt)"
            ));
        }
    }
    for name in allowed.keys() {
        if present.contains(*name) && !cyclic.contains(*name) && !is_generic_shim(name) {
            problems.push(format!(
                "  {name}  (listed but no longer recursive: \
                 remove the entry)"
            ));
        }
    }
    problems
}

/// Add an enforced check's findings, if any, to the verdict file.
fn record_verdict(file: &Path, failure: Option<&str>) -> Result<()> {
    use std::io::Write as _;
    let mut out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)
        .with_context(|| format!("opening the frame-budget verdict {}", file.display()))?;
    if let Some(failure) = failure {
        writeln!(out, "{failure}")
            .with_context(|| format!("writing the frame-budget verdict {}", file.display()))?;
    }
    Ok(())
}

/// Check `elf` against the budget and the allowlist at `list`, plus
/// the recursion census and worst-path ceiling beside it.
///
/// With `enforce`, fails on an unlisted function over the budget, a
/// listed function that now fits, an unlisted self-recursive group,
/// a listed group on no call cycle, and a worst path off its
/// ceiling (over it, or more than [`CEILING_SLACK`] under it). Remove
/// entries or lower the ceiling; the lists only shrink. Without it the
/// same findings print as a report. Either way an `alloca` symbol fails. Both arches enforce
/// since the #4035 census; `enforce` remains for report-only runs. With
/// [`VERDICT_ENV`] set, the findings go to that file and do not fail the build.
pub fn check(elf: &Path, list: &Path, enforce: bool, variant: Option<&str>) -> Result<()> {
    let image = read_image(elf)?;
    let arch = arch_name(image.machine);

    let allocas: Vec<&String> = image
        .symbols
        .iter()
        .filter(|name| {
            let base = name.rsplit("::").next().unwrap_or(name);
            base == "alloca" || base == "__rust_alloca" || base.starts_with("alloca@")
        })
        .collect();
    if !allocas.is_empty() {
        bail!(
            "alloca is banned in the kernel image (dynamic stack allocation \
             escapes the frame budget): {}",
            allocas
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    let present: BTreeSet<String> = image.frames.keys().cloned().collect();
    let (shims, frames): (BTreeMap<String, u64>, BTreeMap<String, u64>) = image
        .frames
        .into_iter()
        .partition(|(name, _)| is_generic_shim(name));
    let over: BTreeMap<&String, u64> = frames
        .iter()
        .filter(|(_, size)| **size > BUDGET)
        .map(|(name, size)| (name, *size))
        .collect();
    let report = std::env::var_os("NARF_FRAME_BUDGET_REPORT").is_some();
    if report {
        let mut sorted: Vec<_> = over.iter().collect();
        sorted.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        println!(
            "cargo narf: frame budget report ({arch}): {} function(s) over {BUDGET} bytes:",
            sorted.len()
        );
        for (name, size) in sorted {
            println!("  {size:>7}  {name}");
        }
    }

    let text = std::fs::read_to_string(list).unwrap_or_default();
    let allowed_entries = parse_allowlist(&text, "frame-budget.txt")?;
    let allowed = applicable(&allowed_entries, image.machine, variant);
    let mut problems = Vec::new();
    let mut notes = Vec::new();
    for (name, size) in &over {
        if !allowed.contains_key(name.as_str()) {
            problems.push(format!("  {size:>7}  {name}  (new; budget {BUDGET})"));
        }
    }
    for (name, entry) in &allowed {
        match frames.get(*name) {
            None => notes.push(format!(
                "  {name}  (not in this build; listed: {})",
                entry.reason
            )),
            Some(size) if *size <= BUDGET => problems.push(format!(
                "  {size:>7}  {name}  (now fits the budget: remove the entry)"
            )),
            _ => {}
        }
    }
    let big_shims: Vec<String> = shims
        .iter()
        .filter(|(_, size)| **size > BUDGET)
        .map(|(name, size)| format!("  {size:>7}  {name}"))
        .collect();
    if !big_shims.is_empty() {
        println!(
            "cargo narf: frame budget: {} core/alloc generic shim(s) over {BUDGET} bytes \
             (their callers' inlined state, not listed):\n{}",
            big_shims.len(),
            big_shims.join("\n")
        );
    }
    if !notes.is_empty() {
        println!(
            "cargo narf: frame budget: listed entries absent from this build:\n{}",
            notes.join("\n")
        );
    }

    // Direct self-recursion, exact-symbol first: a demangled group
    // counts only when one of its instantiations calls itself, not
    // when two instantiations of the same generic call each other.
    let mut recursive_groups: BTreeMap<String, usize> = BTreeMap::new();
    for (caller, callees) in &image.calls {
        if callees.contains(caller) {
            *recursive_groups.entry(demangle(caller)).or_insert(0) += 1;
        }
    }
    let cyclic_groups: BTreeSet<String> =
        on_a_cycle(&image.calls).into_iter().map(demangle).collect();
    let recursive_instantiations: usize = recursive_groups.values().sum();
    let (path_bytes, path) = worst_path(&image.raw_frames, &image.calls);
    println!(
        "cargo narf: frame budget ({arch}): {} function(s) over {BUDGET} bytes, {} listed; \
         {} self-recursive group(s) ({} instantiation(s)); \
         worst direct-call path >= {path_bytes} bytes{}",
        over.len(),
        allowed.len(),
        recursive_groups.len(),
        recursive_instantiations,
        if path.is_empty() {
            String::new()
        } else {
            format!(
                " ({} frames deep, head: {})",
                path.len(),
                demangle(&path[0])
            )
        }
    );
    // Worst-path verdict against the stacks it would run on: a
    // floor over the 16 KiB IRQ stack must never be reachable from
    // IRQ context, and a floor over the 64 KiB task stack is a bug
    // on any stack. The ceiling file ratchets the floor down to
    // the task-stack budget; until it fits, this line says so.
    if path_bytes > 64 * 1024 {
        println!(
            "cargo narf: frame budget: worst direct-call path floor \
             {path_bytes} bytes exceeds the 64 KiB task stack"
        );
    } else if path_bytes > 16 * 1024 {
        println!(
            "cargo narf: frame budget: worst direct-call path floor \
             {path_bytes} bytes exceeds the 16 KiB IRQ stack \
             (task-stack only)"
        );
    }
    // Recursion ratchet: the census file beside the frame allowlist
    // (see module docs). Absent file = layer not yet censused.
    let recursion_list = list.with_file_name("frame-recursion.txt");
    if let Ok(text) = std::fs::read_to_string(&recursion_list) {
        let entries = parse_allowlist(&text, "frame-recursion.txt")?;
        let allowed_recursion = applicable(&entries, image.machine, variant);
        problems.extend(recursion_problems(
            &recursive_groups,
            &cyclic_groups,
            &allowed_recursion,
            &present,
        ));
    }
    // Worst-path ceiling ratchet, same directory.
    let mut ceiling_mismatch = false;
    let ceiling_list = list.with_file_name("frame-worst-path.txt");
    if let Ok(text) = std::fs::read_to_string(&ceiling_list) {
        let ceilings = parse_worst_path_ceilings(&text)?;
        let ceiling = ceilings
            .get(&(arch.to_string(), variant.map(str::to_string)))
            .or_else(|| ceilings.get(&(arch.to_string(), None)));
        match ceiling {
            None => problems.push(format!(
                "  worst direct-call path {path_bytes} bytes has no {arch} \
                 ceiling in frame-worst-path.txt"
            )),
            Some(ceiling) => match judge_worst_path(path_bytes, *ceiling, arch) {
                Ok(None) => {}
                Ok(Some(note)) => println!("cargo narf: frame budget: {note}"),
                Err(problem) => {
                    ceiling_mismatch = true;
                    problems.push(format!("  {problem}"));
                }
            },
        }
    }
    if report {
        for (name, count) in &recursive_groups {
            println!("  self-recursive: {name} ({count} instantiation(s))");
        }
    }
    // On a ceiling mismatch the path itself is the diagnosis (which
    // frame grew, or the exact new ceiling after a shrink), so print
    // it without needing a report-mode rebuild.
    if report || ceiling_mismatch {
        for name in &path {
            println!(
                "  path {:>7}  {}",
                image.raw_frames.get(name).copied().unwrap_or(0),
                demangle(name)
            );
        }
    }

    if enforce {
        let failure = (!problems.is_empty()).then(|| {
            format!(
                "kernel stack-frame budget ({BUDGET} bytes, {arch}) — {} problem(s):\n{}\n\
                 Move large locals and futures to the heap (Box), or add an \
                 entry with a reason to {} / frame-recursion.txt — they may \
                 only shrink.",
                problems.len(),
                problems.join("\n"),
                list.display()
            )
        });
        let verdict = std::env::var_os(VERDICT_ENV).filter(|file| !file.is_empty());
        match (verdict, failure) {
            (Some(file), failure) => {
                record_verdict(Path::new(&file), failure.as_deref())?;
                if let Some(failure) = failure {
                    println!(
                        "cargo narf: {failure}\ncargo narf: recorded for the stack-frame gate"
                    );
                }
            }
            (None, Some(failure)) => bail!("{failure}"),
            (None, None) => {}
        }
    } else if !problems.is_empty() {
        println!(
            "cargo narf: frame budget: {} problem(s) (report-only):\n{}",
            problems.len(),
            problems.join("\n")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        applicable, judge_worst_path, on_a_cycle, parse_allowlist, parse_stack_sizes,
        parse_worst_path_ceilings, record_verdict, recursion_problems, worst_path, ArchScope,
        VariantScope, CEILING_SLACK,
    };
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn parses_stack_sizes_entries() {
        let mut body = Vec::new();
        body.extend_from_slice(&0x1000u64.to_le_bytes());
        body.push(0x48);
        body.extend_from_slice(&0x2000u64.to_le_bytes());
        body.extend_from_slice(&[0x80, 0x80, 0x01]); // ULEB 16384
        assert_eq!(
            parse_stack_sizes(&body).unwrap(),
            vec![(0x1000, 0x48), (0x2000, 16384)]
        );
        assert!(parse_stack_sizes(&[]).unwrap().is_empty());
    }

    #[test]
    fn rejects_truncated_stack_sizes() {
        assert!(parse_stack_sizes(&[0x00, 0x10]).is_err());
        let mut body = Vec::new();
        body.extend_from_slice(&0x1000u64.to_le_bytes());
        body.push(0x80);
        assert!(parse_stack_sizes(&body).is_err());
    }

    #[test]
    fn allowlist_requires_reason_not_size() {
        let ok = parse_allowlist("# header\na::b # cold bring-up path\n", "f.txt").unwrap();
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].name, "a::b");
        assert_eq!(ok[0].reason, "cold bring-up path");
        assert_eq!(ok[0].scope, ArchScope::Both);
        assert_eq!(ok[0].variant, VariantScope::All);
        assert!(parse_allowlist("a::b\n", "f.txt").is_err());
        assert!(parse_allowlist("a::b #\n", "f.txt").is_err());
        assert!(parse_allowlist("29816 a::b # old registry form\n", "f.txt").is_err());
        assert!(parse_allowlist("a::b # one\na::b # two\n", "f.txt").is_err());
    }

    #[test]
    fn allowlist_arch_scope() {
        let entries = parse_allowlist(
            "a::both # over on both\naarch64 a::arm # over only on aarch64\n\
             x86_64 a::arm # recurses only on x86_64\n",
            "f.txt",
        )
        .unwrap();
        // Same name scoped to disjoint arches is two entries; an
        // unscoped entry overlapping a scoped one is ambiguous.
        assert_eq!(entries.len(), 3);
        assert!(parse_allowlist("a::b # both\naarch64 a::b # arm\n", "f.txt").is_err());
        let arm = applicable(&entries, 183, None);
        assert!(arm.contains_key("a::both") && arm.contains_key("a::arm"));
        assert_eq!(arm["a::arm"].reason, "over only on aarch64");
        let x86 = applicable(&entries, 62, None);
        assert_eq!(x86["a::arm"].reason, "recurses only on x86_64");
    }

    #[test]
    fn allowlist_variant_scope() {
        // The native-ring shard inlines differently: a frame can fit
        // in the canonical build and exceed the budget there (and
        // vice versa), so entries scope to one variant and the same
        // name in disjoint variants is two entries.
        let entries = parse_allowlist(
            "aarch64 native-ring a::ring # over only in native-ring\n\
             aarch64 default a::ring # over only in the canonical build\n\
             aarch64 user-mode-e2e a::ring # over only in user-mode-e2e\n",
            "f.txt",
        )
        .unwrap();
        assert_eq!(entries.len(), 3);
        assert!(
            parse_allowlist("a::b # all variants\nnative-ring a::b # ring\n", "f.txt").is_err()
        );
        let ring = applicable(&entries, 183, Some("native-ring"));
        assert_eq!(ring["a::ring"].reason, "over only in native-ring");
        let canonical = applicable(&entries, 183, None);
        assert_eq!(
            canonical["a::ring"].reason,
            "over only in the canonical build"
        );
        assert!(applicable(&entries, 62, Some("native-ring")).is_empty());
    }

    #[test]
    fn recursion_ratchet_only_shrinks() {
        let present: BTreeSet<String> = ["a::rec".to_string(), "b::flat".to_string()]
            .into_iter()
            .collect();
        let recursive: BTreeMap<String, usize> = [("a::rec".to_string(), 3)].into_iter().collect();
        let cyclic: BTreeSet<String> = ["a::rec".to_string()].into_iter().collect();
        // Unlisted recursion is a problem.
        let none = BTreeMap::new();
        assert_eq!(
            recursion_problems(&recursive, &cyclic, &none, &present).len(),
            1
        );
        // Listed with a bounded-depth reason: clean.
        let listed = parse_allowlist("a::rec # depth bounded by tree height\n", "f.txt").unwrap();
        let listed = applicable(&listed, 62, None);
        assert!(recursion_problems(&recursive, &cyclic, &listed, &present).is_empty());
        // Also where another function of the cycle is the one that calls
        // itself.
        assert!(recursion_problems(&BTreeMap::new(), &cyclic, &listed, &present).is_empty());
        // Listed but no longer recursive (and present): remove it.
        let stale = parse_allowlist("b::flat # was recursive\n", "f.txt").unwrap();
        let stale = applicable(&stale, 62, None);
        let problems = recursion_problems(&recursive, &cyclic, &stale, &present);
        assert_eq!(problems.len(), 2);
        // Listed but absent from this build: arch variance, clean
        // apart from the unlisted recursion itself.
        let absent = parse_allowlist("c::other_arch # bounded\n", "f.txt").unwrap();
        let absent = applicable(&absent, 62, None);
        assert_eq!(
            recursion_problems(&recursive, &cyclic, &absent, &present).len(),
            1
        );
        // A name that all instantiations of a generic shim share says nothing
        // about the recursive ones.
        let shim = parse_allowlist("alloc::shim<T> # bounded\n", "f.txt").unwrap();
        let shim = applicable(&shim, 62, None);
        let present: BTreeSet<String> = ["alloc::shim<T>".to_string()].into_iter().collect();
        let nothing = BTreeSet::new();
        assert!(recursion_problems(&BTreeMap::new(), &nothing, &shim, &present).is_empty());
    }

    #[test]
    fn cycles_do_not_depend_on_which_function_was_inlined() {
        let graph = |edges: &[(&str, &str)]| {
            let mut calls: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for (caller, callee) in edges {
                calls
                    .entry(caller.to_string())
                    .or_default()
                    .insert(callee.to_string());
            }
            calls
        };
        let found = |edges: &[(&str, &str)]| -> Vec<String> {
            on_a_cycle(&graph(edges))
                .into_iter()
                .map(str::to_string)
                .collect()
        };
        assert_eq!(found(&[("a", "a"), ("a", "leaf")]), ["a"]);
        assert_eq!(found(&[("a", "b"), ("b", "a"), ("top", "a")]), ["a", "b"]);
        // Two cycles that a call joins, and a diamond that is none.
        assert_eq!(
            found(&[
                ("a", "b"),
                ("b", "a"),
                ("b", "c"),
                ("c", "d"),
                ("d", "e"),
                ("e", "c"),
                ("e", "leaf"),
            ]),
            ["a", "b", "c", "d", "e"]
        );
        assert!(found(&[("a", "b"), ("a", "c"), ("b", "d"), ("c", "d")]).is_empty());
        // A cycle that is entered in its middle and closed by a later branch.
        assert_eq!(
            found(&[("a", "b"), ("b", "c"), ("b", "x"), ("c", "b"), ("x", "a")]),
            ["a", "b", "c", "x"]
        );
    }

    #[test]
    fn a_verdict_file_holds_the_findings_of_every_build() {
        let file = std::env::temp_dir().join(format!("narf-frame-verdict-{}", std::process::id()));
        let _ = std::fs::remove_file(&file);
        record_verdict(&file, None).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "");
        record_verdict(&file, Some("first")).unwrap();
        record_verdict(&file, None).unwrap();
        record_verdict(&file, Some("second")).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "first\nsecond\n");
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn only_a_worst_path_well_under_its_ceiling_has_to_lower_it() {
        let judge = |path| judge_worst_path(path, 79008, "aarch64");
        assert_eq!(judge(79008), Ok(None));
        assert!(judge(79009).unwrap_err().contains("exceeds"));
        let note = judge(78992).unwrap().expect("a note");
        assert!(note.contains("16 under"), "{note}");
        assert!(judge(79008 - CEILING_SLACK).unwrap().is_some());
        let problem = judge(79008 - CEILING_SLACK - 1).unwrap_err();
        assert!(problem.contains("lower frame-worst-path.txt"), "{problem}");
    }

    #[test]
    fn worst_path_ceiling_parsing() {
        let ceilings = parse_worst_path_ceilings(
            "# census\nx86_64 91800 # ath11k bring-up path\n\
                                       aarch64 83648 # same path, arm frames\n",
        )
        .unwrap();
        assert_eq!(ceilings[&("x86_64".to_string(), None)], 91800);
        assert_eq!(ceilings[&("aarch64".to_string(), None)], 83648);
        // A variant ceiling is its own ratchet beside the default.
        let ceilings = parse_worst_path_ceilings(
            "aarch64 79008 # canonical\naarch64 native-ring 79040 # ring inlining\n",
        )
        .unwrap();
        assert_eq!(
            ceilings[&("aarch64".to_string(), Some("native-ring".to_string()))],
            79040
        );
        assert!(parse_worst_path_ceilings("aarch64 bogus 1 # nope\n").is_err());
        assert!(parse_worst_path_ceilings("x86_64 1\n").is_err());
        assert!(parse_worst_path_ceilings("riscv64 1 # nope\n").is_err());
        assert!(parse_worst_path_ceilings("x86_64 0 # zero\n").is_err());
        assert!(parse_worst_path_ceilings("x86_64 1 # a\nx86_64 2 # b\n").is_err());
    }

    #[test]
    fn worst_path_sums_frames_and_ignores_cycles() {
        let frames: BTreeMap<String, u64> = [
            ("a".to_string(), 100),
            ("b".to_string(), 200),
            ("c".to_string(), 400),
            ("d".to_string(), 50),
        ]
        .into_iter()
        .collect();
        let calls: BTreeMap<String, BTreeSet<String>> = [
            (
                "a".to_string(),
                ["b".to_string(), "d".to_string()].into_iter().collect(),
            ),
            ("b".to_string(), ["c".to_string()].into_iter().collect()),
            ("c".to_string(), ["b".to_string()].into_iter().collect()),
        ]
        .into_iter()
        .collect();
        let (bytes, path) = worst_path(&frames, &calls);
        assert_eq!(bytes, 700);
        assert_eq!(path, vec!["a", "b", "c"]);
    }
}
