// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! FRAME_TCB keying of the trap-entry structures (#4011 S5).
//!
//! The CPU reads the IDT gate, the GDT descriptor and the TSS
//! stack pointers, and pushes the trap frame, with the
//! *interrupted* PKRS rights — before the entry stub's first
//! instruction can widen them. A FRAME-closed domain scope can
//! therefore only take a trap if those tables sit on a key the
//! scope leaves readable. That key is `FRAME_TCB` (15), reclaimed
//! from `SCRATCH` by the `frame_confinement` placement discipline
//! (on by default; `frame_confinement=off` opts out, and then
//! nothing here keys anything, because a module could still be
//! placed in key 15).
//!
//! What this module does, when confinement is on:
//!
//! * the guarded IST / rsp0-baseline / hardirq stacks are
//!   allocated as TCB stacks (`KernelStack::alloc_tcb`, leaf key
//!   15) instead of FRAME stacks — see [`alloc_trap_stack`];
//! * the IDT page and the BSP GDT/TSS pages are tagged key 15 on
//!   every kernel alias ([`tag_bsp_trap_tables`], after the MMU
//!   handoff), and each AP's GDT/TSS block is tagged at AP
//!   bring-up ([`tag_ap_block`]).
//!
//! What it does not do: close FRAME. Every admitted scope still
//! allows the TCB key read-write (domain scopes, trap scope, IRQ
//! scope) or runs all-allow (FRAME context), so tagging changes
//! no access today — it is the prerequisite that lets a future
//! closed scope leave key 15 read-only for the tables while its
//! trap stacks are domain-keyed. The per-CPU GS block is not
//! tagged yet: it is a 64-byte allocation sharing a slab page
//! with neighbours, and tagging that page would key them too;
//! it needs a dedicated TCB page first. Co-located neighbours on
//! the BSP table pages are tagged with the tables for the same
//! reason in reverse — the pages are the unit PKS can name, and
//! every scope that touches them allows the key today.

use core::fmt::Write;

/// True when frame confinement reclaims key 15 as `FRAME_TCB`:
/// on unless the cmdline opts out with
/// `frame_confinement=off|0|no|false`. Same polarity as the
/// modules initcall that sets the placement gate; read here
/// directly because the guarded trap stacks are allocated during
/// MMU bring-up, before that initcall runs.
pub fn frame_confinement_on() -> bool {
    let mut on = true;
    for token in narf_boot::cmdline().split_whitespace() {
        if token == "frame_confinement" {
            on = true;
        } else if let Some(v) = token
            .strip_prefix("frame_confinement")
            .and_then(|r| r.strip_prefix('='))
        {
            on = !matches!(v, "off" | "0" | "no" | "false");
        }
    }
    on
}

/// Allocate a guarded trap stack: TCB-keyed when frame
/// confinement is on, an ordinary FRAME stack otherwise (and as
/// the fallback if the TCB allocation fails, so a guard step
/// never loses its stack to the keying).
pub fn alloc_trap_stack(
    len: usize,
) -> Result<narf_memory::kstack::KernelStack, narf_memory::kstack::KstackError> {
    if frame_confinement_on() {
        if let Ok(stack) = narf_memory::kstack::KernelStack::alloc_tcb(len) {
            return Ok(stack);
        }
    }
    narf_memory::kstack::KernelStack::alloc(len)
}

/// Tag one VA range's pages `FRAME_TCB` on every kernel alias,
/// logging the outcome. Failure leaves the range FRAME-keyed and
/// is reported, never silently claimed as tagged.
fn tag_range(what: &str, va: u64, len: u64) {
    // SAFETY: the range names leaked trap-table pages that are
    // never freed or reused; every scope touching them allows
    // key 15 or runs all-allow (module header).
    match unsafe {
        narf_memory::pageattr::set_va_range_protection_key(
            va,
            len,
            narf_lib::id::DomainId::FRAME_TCB.raw(),
        )
    } {
        Ok(pages) => {
            let _ = writeln!(
                narf_console::Writer,
                "  tcb: {what} tagged FRAME_TCB ({pages} page(s) newly keyed)"
            );
        }
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  tcb: {what} stays FRAME-keyed: {e:?}"
            );
        }
    }
}

/// Tag the BSP's IDT and GDT/TSS pages `FRAME_TCB`. Called once
/// after the MMU handoff and the guarded-stack moves, when the
/// kernel root and direct map are live for the alias walk.
pub fn tag_bsp_trap_tables() {
    if !frame_confinement_on() {
        return;
    }
    let (va, len) = super::idt::idt_range();
    tag_range("IDT", va, len);
    for (what, va, len) in super::gdt::bsp_table_ranges() {
        tag_range(what, va, len);
    }
}

/// Tag one AP's GDT/TSS block `FRAME_TCB` at AP bring-up. The
/// block also holds the AP's boot stacks; they are superseded by
/// the guarded TCB stacks before the AP runs user work, and
/// tagging their pages with the tables is the co-location the
/// module header records.
pub fn tag_ap_block(va: u64, len: u64) {
    if !frame_confinement_on() {
        return;
    }
    tag_range("AP GDT/TSS block", va, len);
}
