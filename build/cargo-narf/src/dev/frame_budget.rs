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
//! in the list is exactly the churn this design removes. The list may
//! only shrink: an unlisted function over the budget, or a listed one
//! that now fits, fails the build (see [`check`]). A listed function
//! absent from this build (arch/feature variance) is a note.
//! `NARF_FRAME_BUDGET_REPORT=1` prints the over-budget set to help
//! author an allowlist entry; it does not write the list.
//!
//! Two further layers ride on the same image data:
//!
//! * **Recursion / worst-path estimate.** `--emit-relocs` is already
//!   on every kernel link, so direct-call relocations give a static
//!   call graph for free. [`check`] reports direct self-recursion and
//!   the longest acyclic call path by summed frame bytes, with the
//!   verdict against the 16 KiB IRQ and 64 KiB task stacks. Indirect
//!   calls and async poll chains are invisible to it, so the number
//!   is a floor, not a bound — but a floor that already exceeds a
//!   stack size is a bug found before hardware finds it. The
//!   recursion ratchet (#4035) enforces once its census file
//!   (`build/frame-recursion.txt`, same `<function> # <reason>`
//!   form, reason = the bounded-depth argument) exists beside the
//!   frame allowlist: an unlisted self-recursive function fails, and
//!   a listed function present in the build but no longer recursive
//!   fails until its entry is removed, so that list only shrinks
//!   too. Until the census is taken from a kernel-test build
//!   (`NARF_FRAME_BUDGET_REPORT=1` lists the recursive set) the
//!   layer stays report-only rather than ratcheting blind.
//! * **alloca ban.** A dynamic stack allocation has no static frame
//!   size, so it would silently escape this gate. Any `alloca` symbol
//!   in the image fails the check outright; there is no allowlist.
//!
//! `clippy::large_stack_frames` is deliberately not enabled: it is a
//! MIR-level estimate that misses inlining and async layout, i.e. it
//! would duplicate this gate with worse data and a second allowlist.
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

/// Largest frame a kernel function may have without an allowlist entry.
pub const BUDGET: u64 = 8 * 1024;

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
    frames: BTreeMap<String, u64>,
    symbols: BTreeSet<String>,
    calls: BTreeMap<String, BTreeSet<String>>,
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
            let name = demangle(&cstr(strs, u32_at(&b, sym) as usize));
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
            symbols.insert(name.clone());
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
            if is_test(name) {
                continue;
            }
            let entry = frames.entry(name.clone()).or_insert(0);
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
            if is_test(caller) || is_test(&callee) {
                continue;
            }
            calls.entry(caller.to_string()).or_default().insert(callee);
        }
    }

    Ok(Image {
        frames,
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

/// Parse the allowlist: `<function> # <reason>` per line. A reason is
/// mandatory and a leading size is rejected — the list records *why*
/// a frame may exceed the budget, never how big it currently is.
fn parse_allowlist(text: &str) -> Result<BTreeMap<String, String>> {
    let mut allowed = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, reason) = line
            .split_once('#')
            .with_context(|| format!("frame-budget.txt: no `# <reason>` in {line:?}"))?;
        let (name, reason) = (name.trim(), reason.trim());
        if name.is_empty() || reason.is_empty() {
            bail!("frame-budget.txt: malformed line {line:?}");
        }
        if name.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            bail!(
                "frame-budget.txt: {line:?} starts with a size; entries are \
                 `<function> # <reason>` — sizes come from the compiler"
            );
        }
        if allowed
            .insert(name.to_string(), reason.to_string())
            .is_some()
        {
            bail!("frame-budget.txt: duplicate entry for {name}");
        }
    }
    Ok(allowed)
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

/// Recursion-ratchet problems (#4035): unlisted self-recursive
/// functions, plus listed functions that are present in this build
/// but no longer self-recursive (remove the entry; the list only
/// shrinks). A listed function absent from this build is arch /
/// feature variance, not a problem — the same rule as the frame
/// allowlist.
fn recursion_problems(
    recursive: &BTreeSet<&str>,
    allowed: &BTreeMap<String, String>,
    frames: &BTreeMap<String, u64>,
) -> Vec<String> {
    let mut problems = Vec::new();
    for name in recursive {
        if !allowed.contains_key(*name) {
            problems.push(format!(
                "  {name}  (directly self-recursive, unlisted; \
                 add a bounded-depth reason to frame-recursion.txt)"
            ));
        }
    }
    for name in allowed.keys() {
        if frames.contains_key(name) && !recursive.contains(name.as_str()) {
            problems.push(format!(
                "  {name}  (listed but no longer self-recursive: \
                 remove the entry)"
            ));
        }
    }
    problems
}

/// Check `elf` against the budget and the allowlist at `list`.
///
/// With `enforce`, fails on an unlisted function over the budget and
/// on a listed function that now fits (remove the entry; the list
/// only shrinks). Without it (aarch64, census not yet taken) the same
/// findings print as a report. Either way an `alloca` symbol fails.
pub fn check(elf: &Path, list: &Path, enforce: bool) -> Result<()> {
    let image = read_image(elf)?;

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
            "cargo narf: frame budget report: {} function(s) over {BUDGET} bytes:",
            sorted.len()
        );
        for (name, size) in sorted {
            println!("  {size:>7}  {name}");
        }
    }

    let text = std::fs::read_to_string(list).unwrap_or_default();
    let allowed = parse_allowlist(&text)?;
    let mut problems = Vec::new();
    let mut notes = Vec::new();
    for (name, size) in &over {
        if !allowed.contains_key(*name) {
            problems.push(format!("  {size:>7}  {name}  (new; budget {BUDGET})"));
        }
    }
    for name in allowed.keys() {
        match frames.get(name) {
            None => notes.push(format!("  {name}  (not in this build)")),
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

    let self_recursive: Vec<&String> = image
        .calls
        .iter()
        .filter(|(caller, callees)| callees.contains(*caller))
        .map(|(caller, _)| caller)
        .collect();
    let (path_bytes, path) = worst_path(&frames, &image.calls);
    println!(
        "cargo narf: frame budget: {} function(s) over {BUDGET} bytes, {} listed; \
         {} directly self-recursive; worst direct-call path >= {path_bytes} bytes{}",
        over.len(),
        allowed.len(),
        self_recursive.len(),
        if path.is_empty() {
            String::new()
        } else {
            format!(" ({} frames deep, head: {})", path.len(), path[0])
        }
    );
    // Worst-path verdict against the stacks it would run on: a
    // floor over the 16 KiB IRQ stack must never be reachable from
    // IRQ context, and a floor over the 64 KiB task stack is a bug
    // on any stack. Report-only until the census sets a budget.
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
    // Recursion ratchet: enforced only once the census file exists
    // beside the frame allowlist (see module docs).
    let recursion_list = list.with_file_name("frame-recursion.txt");
    if let Ok(text) = std::fs::read_to_string(&recursion_list) {
        let allowed_recursion = parse_allowlist(&text)?;
        let recursive: BTreeSet<&str> = self_recursive.iter().map(|name| name.as_str()).collect();
        problems.extend(recursion_problems(&recursive, &allowed_recursion, &frames));
    }
    if report {
        for name in &self_recursive {
            println!("  self-recursive: {name}");
        }
        for name in &path {
            println!(
                "  path {:>7}  {name}",
                frames.get(name).copied().unwrap_or(0)
            );
        }
    }

    if !problems.is_empty() {
        if enforce {
            bail!(
                "kernel stack-frame budget ({BUDGET} bytes) — {} problem(s):\n{}\n\
                 Move large locals and futures to the heap (Box), or add an \
                 entry with a reason to {} — it may only shrink.",
                problems.len(),
                problems.join("\n"),
                list.display()
            );
        }
        println!(
            "cargo narf: frame budget: {} problem(s) (report-only on this arch):\n{}",
            problems.len(),
            problems.join("\n")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{parse_allowlist, parse_stack_sizes, recursion_problems, worst_path};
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
        let ok = parse_allowlist("# header\na::b # cold bring-up path\n").unwrap();
        assert_eq!(ok["a::b"], "cold bring-up path");
        assert!(parse_allowlist("a::b\n").is_err());
        assert!(parse_allowlist("a::b #\n").is_err());
        assert!(parse_allowlist("29816 a::b # old registry form\n").is_err());
        assert!(parse_allowlist("a::b # one\na::b # two\n").is_err());
    }

    #[test]
    fn recursion_ratchet_only_shrinks() {
        let frames: BTreeMap<String, u64> = [
            ("a::rec".to_string(), 64),
            ("b::flat".to_string(), 64),
        ]
        .into_iter()
        .collect();
        let recursive: BTreeSet<&str> = ["a::rec"].into_iter().collect();
        // Unlisted recursion is a problem.
        let none = BTreeMap::new();
        assert_eq!(recursion_problems(&recursive, &none, &frames).len(), 1);
        // Listed with a bounded-depth reason: clean.
        let listed = parse_allowlist("a::rec # depth bounded by tree height\n").unwrap();
        assert!(recursion_problems(&recursive, &listed, &frames).is_empty());
        // Listed but no longer recursive (and present): remove it.
        let stale = parse_allowlist("b::flat # was recursive\n").unwrap();
        let problems = recursion_problems(&recursive, &stale, &frames);
        assert_eq!(problems.len(), 2);
        // Listed but absent from this build: arch variance, clean
        // apart from the unlisted recursion itself.
        let absent = parse_allowlist("c::other_arch # bounded\n").unwrap();
        assert_eq!(recursion_problems(&recursive, &absent, &frames).len(), 1);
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
