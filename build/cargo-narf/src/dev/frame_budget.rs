// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel stack-frame budget: Linux's `-Wframe-larger-than`, for a linked
//! Rust kernel.
//!
//! Kernel task stacks are a fixed size with a guard page below. A function
//! whose frame alone is many KiB — typically an async state machine or a
//! large struct kept by value — makes any call chain through it a stack
//! overflow waiting for the deepest caller. Rust has no per-function frame
//! warning, so this measures the linked x86_64 image instead: each function's
//! frame is the sum of its prologue's `sub $imm,%rsp` (the stack-probe
//! sequence for frames past a page is a run of them).
//!
//! Every non-test function must fit [`BUDGET`]. Exceptions are listed in
//! `build/frame-budget.txt` with their measured size, and the list may only
//! shrink: an unlisted function over the budget, a listed one that grew past
//! its entry by more than inlining noise, or a listed one that now fits fails
//! the build (see [`check`]). `NARF_FRAME_BUDGET_WRITE=1` rewrites the list
//! from the image (the diff is what review looks at).
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::path::Path;

/// Largest frame a kernel function may have without an allowlist entry.
pub const BUDGET: u64 = 8 * 1024;

/// A single prologue adjustment larger than this is a misdecode (bytes of
/// another instruction that happen to look like `sub $imm32,%rsp`).
const MAX_PLAUSIBLE: u64 = 4 << 20;

/// Whether `imm` can be a real `sub $imm,%rsp` prologue adjustment. The
/// compiler keeps `%rsp` 8-byte aligned at every adjustment (16 in practice),
/// so an unaligned immediate is bytes of another instruction that happen to
/// contain the `sub` encoding — e.g. inside a `movabs` immediate or a
/// displacement. Counting one reported a trivial lock-and-store function
/// (`ath11k::runtime::Shared::set_rts_threshold`) as a 4,016,159-byte frame:
/// the odd immediate alone proved the match was not a prologue.
fn plausible_adjustment(imm: u64) -> bool {
    imm <= MAX_PLAUSIBLE && imm % 8 == 0
}

/// Frame bytes in a function's first bytes: the sum of its prologue's
/// `sub $imm,%rsp` adjustments (the stack-probe sequence for frames past a
/// page is a run of them). The scan is a byte-pattern match, not a decode,
/// so matches that cannot be a real adjustment are dropped
/// ([`plausible_adjustment`]; for the imm8 form, a value with the sign bit
/// set sign-extends negative — that is an `add`, never a frame allocation).
fn frame_of(code: &[u8]) -> u64 {
    let mut frame = 0u64;
    let mut at = 0;
    while at + 4 <= code.len() {
        if code[at..at + 3] == [0x48, 0x81, 0xEC] && at + 7 <= code.len() {
            let imm = u64::from(u32_at(code, at + 3));
            if plausible_adjustment(imm) {
                frame += imm;
            }
            at += 7;
        } else if code[at..at + 3] == [0x48, 0x83, 0xEC] {
            let imm = u64::from(code[at + 3]);
            if imm < 0x80 && plausible_adjustment(imm) {
                frame += imm;
            }
            at += 4;
        } else {
            at += 1;
        }
    }
    frame
}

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
        // A component starting with an escape carries a leading `_`.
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

/// `(name, frame bytes)` for every function in the image, largest frame per
/// name.
pub fn frames(elf: &Path) -> Result<BTreeMap<String, u64>> {
    let b = std::fs::read(elf).with_context(|| format!("reading {}", elf.display()))?;
    if b.len() < 64 || &b[..4] != b"\x7fELF" || b[4] != 2 || u16_at(&b, 18) != 62 {
        bail!("{} is not an x86_64 ELF64 image", elf.display());
    }
    let phoff = u64_at(&b, 0x20) as usize;
    let phentsize = u16_at(&b, 0x36) as usize;
    let phnum = u16_at(&b, 0x38) as usize;
    let mut loads = Vec::new();
    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        if u32_at(&b, ph) == 1 {
            loads.push((
                u64_at(&b, ph + 0x10),
                u64_at(&b, ph + 0x08),
                u64_at(&b, ph + 0x20),
            ));
        }
    }
    let file_offset = |va: u64| {
        loads
            .iter()
            .find(|(vaddr, _, filesz)| va >= *vaddr && va < vaddr + filesz)
            .map(|(vaddr, off, _)| (off + (va - vaddr)) as usize)
    };
    let shoff = u64_at(&b, 0x28) as usize;
    let shentsize = u16_at(&b, 0x3A) as usize;
    let shnum = u16_at(&b, 0x3C) as usize;
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    for i in 0..shnum {
        let sh = shoff + i * shentsize;
        if u32_at(&b, sh + 4) != 2 {
            continue; // SHT_SYMTAB
        }
        let off = u64_at(&b, sh + 0x18) as usize;
        let size = u64_at(&b, sh + 0x20) as usize;
        let strtab = u64_at(
            &b,
            shoff + u32_at(&b, sh + 0x28) as usize * shentsize + 0x18,
        ) as usize;
        for sym in (off..off + size).step_by(24) {
            if b[sym + 4] & 0xF != 2 {
                continue; // STT_FUNC
            }
            let value = u64_at(&b, sym + 8);
            let fsize = u64_at(&b, sym + 16) as usize;
            let Some(code) = file_offset(value) else {
                continue;
            };
            let name_at = strtab + u32_at(&b, sym) as usize;
            let name_end = name_at + b[name_at..].iter().position(|c| *c == 0).unwrap_or(0);
            let name = demangle(&String::from_utf8_lossy(&b[name_at..name_end]));
            if is_test(&name) {
                continue;
            }
            let code = &b[code..(code + fsize.min(256)).min(b.len())];
            let frame = frame_of(code);
            let entry = out.entry(name).or_insert(0);
            *entry = (*entry).max(frame);
        }
    }
    Ok(out)
}

/// Inlining moves a few hundred bytes between functions whenever any crate in
/// the image changes, so exact sizes are not stable across builds: a listed
/// function may grow by this much before it counts as growth.
fn slack(size: u64) -> u64 {
    (size / 50).max(256)
}

/// Generic shims from `core`/`alloc` (`<Pin<P> as Future>::poll`, iterator
/// adapters, ...) carry whatever the compiler inlined into them from their
/// caller, so their size follows unrelated code. They are reported, not
/// listed; the frame belongs to the caller that inlined into them.
fn is_generic_shim(name: &str) -> bool {
    name.starts_with("core::")
        || name.starts_with("alloc::")
        || name.starts_with("<core::")
        || name.starts_with("<alloc::")
        || name.starts_with("<&")
}

/// Check `elf` against the budget and the allowlist at `list`.
///
/// Fails on a function over the budget that is not listed, on a listed
/// function that grew past its entry by more than [`slack`], and on a listed
/// function that now fits the budget (with the same slack): the entry must be
/// removed, so the list only shrinks. A listed function that shrank, or that
/// this build inlined away, is a note. `NARF_FRAME_BUDGET_WRITE=1` rewrites the
/// list from the image.
pub fn check(elf: &Path, list: &Path) -> Result<()> {
    let frames = frames(elf)?;
    let (shims, frames): (BTreeMap<String, u64>, BTreeMap<String, u64>) = frames
        .into_iter()
        .partition(|(name, _)| is_generic_shim(name));
    let over: BTreeMap<&String, u64> = frames
        .iter()
        .filter(|(_, size)| **size > BUDGET)
        .map(|(name, size)| (name, *size))
        .collect();
    if std::env::var_os("NARF_FRAME_BUDGET_WRITE").is_some() {
        let mut sorted: Vec<_> = over.iter().collect();
        sorted.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let mut text = String::from(
            "# Kernel functions whose stack frame exceeds the 8 KiB budget\n\
             # (build/cargo-narf/src/frame_budget.rs). <bytes> <function>. This list\n\
             # may only shrink: remove an entry when its function fits. Regenerate\n\
             # (or lower entries): NARF_FRAME_BUDGET_WRITE=1.\n",
        );
        for (name, size) in sorted {
            text.push_str(&format!("{size} {name}\n"));
        }
        std::fs::write(list, text)?;
        println!(
            "cargo narf: frame budget: wrote {} entries to {}",
            over.len(),
            list.display()
        );
        return Ok(());
    }
    let text = std::fs::read_to_string(list).unwrap_or_default();
    let mut allowed: BTreeMap<String, u64> = BTreeMap::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (size, name) = line
            .split_once(' ')
            .with_context(|| format!("frame-budget.txt: malformed line {line:?}"))?;
        allowed.insert(
            name.to_string(),
            size.parse().context("frame-budget.txt size")?,
        );
    }
    let mut problems = Vec::new();
    let mut notes = Vec::new();
    for (name, size) in &over {
        match allowed.get(*name) {
            None => problems.push(format!("  {size:>7}  {name}  (new; budget {BUDGET})")),
            Some(limit) if *size > limit + slack(*limit) => {
                problems.push(format!("  {size:>7}  {name}  (grew from {limit})"))
            }
            _ => {}
        }
    }
    for (name, limit) in &allowed {
        match frames.get(name) {
            None => notes.push(format!("  {limit:>7}  {name}  (not in this build)")),
            Some(size) if size + slack(BUDGET) <= BUDGET => problems.push(format!(
                "  {size:>7}  {name}  (now fits the budget: remove the entry)"
            )),
            Some(size) if size + slack(*limit) < *limit => {
                notes.push(format!("  {size:>7}  {name}  (shrank from {limit})"))
            }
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
            "cargo narf: frame budget: listed entries that shrank or are absent \
             (NARF_FRAME_BUDGET_WRITE=1 lowers them):\n{}",
            notes.join("\n")
        );
    }
    if !problems.is_empty() {
        bail!(
            "kernel stack-frame budget ({BUDGET} bytes) — {} problem(s):\n{}\n\
             Move large locals and futures to the heap (Box), or update {} \
             (NARF_FRAME_BUDGET_WRITE=1) — it may only shrink.",
            problems.len(),
            problems.join("\n"),
            list.display()
        );
    }
    println!(
        "cargo narf: frame budget: {} function(s) over {BUDGET} bytes, all listed",
        over.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::frame_of;

    #[test]
    fn counts_prologue_adjustments() {
        // push %rbp; mov %rsp,%rbp; sub $0x28,%rsp; sub $0x1000,%rsp (probe)
        let code = [
            0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x81, 0xEC, 0x00, 0x10, 0x00,
            0x00,
        ];
        assert_eq!(frame_of(&code), 0x28 + 0x1000);
    }

    #[test]
    fn ignores_unaligned_immediate_misdecode() {
        // Bytes of another instruction containing the `sub $imm32,%rsp`
        // encoding with an odd immediate (the ath11k set_rts_threshold
        // false positive: 4,016,159 = 0x3d_481f). No real prologue
        // adjustment is unaligned, so this counts for nothing; the real
        // imm8 adjustment after it still counts.
        let mut code = vec![0x48, 0x81, 0xEC];
        code.extend_from_slice(&4_016_159u32.to_le_bytes());
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x18]);
        assert_eq!(frame_of(&code), 0x18);
    }

    #[test]
    fn ignores_negative_imm8() {
        // sub $0x80,%rsp sign-extends to -128: an add, not an allocation.
        assert_eq!(frame_of(&[0x48, 0x83, 0xEC, 0x80]), 0);
        assert_eq!(frame_of(&[0x48, 0x83, 0xEC, 0xF8]), 0);
    }

    #[test]
    fn ignores_oversized_immediate() {
        let mut code = vec![0x48, 0x81, 0xEC];
        code.extend_from_slice(&(8u32 << 20).to_le_bytes());
        assert_eq!(frame_of(&code), 0);
    }
}
