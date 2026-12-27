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
    // Scope entry (arch pks::enter_domain / enter_irq_scope) unions
    // the caller's stack key into the scope rights; arch cannot
    // consult the kstack registry itself, so publish the lookup.
    // Registered here, after the MMU handoff and before userspace,
    // and NOT gated on frame confinement: domain-keyed task stacks
    // exist either way. Every scope entered before this runs on a
    // FRAME boot/executor stack, which needs no union.
    narf_arch::x86_64::pks::set_stack_domain_hook(stack_domain_of);
    if !frame_confinement_on() {
        return;
    }
    let (va, len) = super::idt::idt_range();
    tag_range("IDT", va, len);
    for (what, va, len) in super::gdt::bsp_table_ranges() {
        tag_range(what, va, len);
    }
    for (what, va, len) in super::percpu::tcb_ranges() {
        tag_range(what, va, len);
    }
    for (what, va, len) in narf_memory::tcb_static_ranges() {
        tag_range(what, va, len);
    }
    narf_scheduler::domain_scope::set_trap_stack_hooks(
        swap_domain_trap_stacks,
        restore_domain_trap_stacks,
    );
}

/// Protection key of the kernel stack containing `sp`, or -1 for an
/// ordinary FRAME stack. Lock-free registry lookup, safe from any
/// scope-entry context.
fn stack_domain_of(sp: u64) -> i32 {
    narf_memory::kstack::stack_domain(sp).map_or(-1, |d| d.raw() as i32)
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

/// Per-(CPU,domain) domain-keyed trap stacks, leaked: a trap may be
/// in flight on one at scope exit, so they are never freed.
static DOMAIN_TRAP_TOPS: [[core::sync::atomic::AtomicU64; 6]; 15] =
    [const { [const { core::sync::atomic::AtomicU64::new(0) }; 6] }; 15];
// NOTE: indexed by domain only; tops are per-domain and shared across
// CPUs is unsafe for IST, so allocation is per-CPU via slot check below.
static DOMAIN_TRAP_CPU: [core::sync::atomic::AtomicU64; 15] =
    [const { core::sync::atomic::AtomicU64::new(u64::MAX) }; 15];

fn domain_trap_tops(domain: u8) -> Option<[u64; 6]> {
    if domain == 0 || domain >= 15 || !frame_confinement_on() {
        return None;
    }
    let cpu = narf_arch::x86_64::cpu::current_cpu() as u64;
    // One cached set per domain, owned by first CPU to claim it;
    // other CPUs allocate fresh leaked stacks each entry rather
    // than share IST tops (correct, if wasteful, until per-CPU cache).
    let claimed = DOMAIN_TRAP_CPU[domain as usize]
        .compare_exchange(
            u64::MAX,
            cpu,
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
        )
        .is_ok()
        || DOMAIN_TRAP_CPU[domain as usize].load(core::sync::atomic::Ordering::Acquire) == cpu;
    if claimed {
        let mut tops = [0u64; 6];
        for (i, top) in tops.iter_mut().enumerate() {
            let slot = &DOMAIN_TRAP_TOPS[domain as usize][i];
            let mut v = slot.load(core::sync::atomic::Ordering::Acquire);
            if v == 0 {
                let stack = narf_memory::kstack::KernelStack::alloc_in_domain(
                    16 * 1024,
                    narf_lib::id::DomainId::new(domain),
                )
                .ok()?;
                v = stack.top() & !0xF;
                core::mem::forget(stack);
                if slot
                    .compare_exchange(
                        0,
                        v,
                        core::sync::atomic::Ordering::AcqRel,
                        core::sync::atomic::Ordering::Acquire,
                    )
                    .is_err()
                {
                    v = slot.load(core::sync::atomic::Ordering::Acquire);
                }
            }
            if narf_memory::kstack::stack_domain(v - 1) != Some(narf_lib::id::DomainId::new(domain))
            {
                return None;
            }
            *top = v;
        }
        Some(tops)
    } else {
        let mut tops = [0u64; 6];
        for top in tops.iter_mut() {
            let stack = narf_memory::kstack::KernelStack::alloc_in_domain(
                16 * 1024,
                narf_lib::id::DomainId::new(domain),
            )
            .ok()?;
            *top = stack.top() & !0xF;
            core::mem::forget(stack);
        }
        Some(tops)
    }
}

fn swap_domain_trap_stacks(domain: u8) -> Option<([u64; 6], [u64; 6])> {
    let tops = domain_trap_tops(domain)?;
    // SAFETY: caller pinned, TCB writable before narrowing.
    let saved = unsafe { super::gdt::swap_trap_stacks(tops) };
    // gs:[8] mirrors TSS.rsp0 for the entries that read it directly
    // (SYSCALL, the #DB-from-CPL3 and bad-iret frame copies). Swap
    // it with rsp0 or those entries would land on the displaced
    // stack, whose key the closed scope denies.
    // SAFETY: caller pinned with kernel GS, as for the TSS swap.
    unsafe { super::percpu::set_kernel_stack_top(tops[0]) };
    Some((saved, tops))
}
fn restore_domain_trap_stacks(saved: [u64; 6], swapped: [u64; 6]) {
    // SAFETY: caller widened rights first, same CPU pinned.
    unsafe { super::gdt::restore_trap_stacks(saved, swapped) }
    // Restore the gs:[8] mirror only if it still names the swapped
    // top (a per-task retarget inside the scope owns it now), the
    // same rule restore_trap_stacks applies to rsp0 itself.
    if super::percpu::kernel_stack_top() == swapped[0] {
        // SAFETY: same CPU pinned with kernel GS.
        unsafe { super::percpu::set_kernel_stack_top(saved[0]) };
    }
}
