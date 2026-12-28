// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-card TTM-style counters. Register before client allocation so a frozen
//! relocation commit only updates existing storage: no allocation or callbacks.
use core::sync::atomic::{AtomicU64, Ordering};
use narf_lib::sync::IrqSafeSpinLock;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Counters {
    pub bytes_moved: u64,
    pub evictions: u64,
}
#[derive(Debug, Default)]
pub(crate) struct CardStats {
    bytes_moved: AtomicU64,
    evictions: AtomicU64,
    failures: super::accounting::Failures,
}
impl CardStats {
    pub(super) fn moved(&self, bytes: u64) {
        self.bytes_moved.fetch_add(bytes, Ordering::Relaxed);
    }
    /// Count an eviction; true for the card's first.
    pub(super) fn evicted(&self) -> bool {
        self.evictions.fetch_add(1, Ordering::Relaxed) == 0
    }
    /// Allocation failures and when they were last reported.
    pub(super) fn failures(&self) -> &super::accounting::Failures {
        &self.failures
    }
}
static CARDS: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(u32, narf_lib::tcb_arena::TcbArc<CardStats>)>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

pub(super) fn register(card: u32) -> narf_lib::tcb_arena::TcbArc<CardStats> {
    let mut cards = CARDS.lock();
    if let Some((_, stats)) = cards.iter().find(|(c, _)| *c == card) {
        return stats.clone();
    }
    let stats = narf_lib::tcb_arena::TcbArc::new(CardStats::default());
    cards.push((card, stats.clone()));
    stats
}
pub(super) fn for_card(card: Option<u32>) -> Option<narf_lib::tcb_arena::TcbArc<CardStats>> {
    card.map(register)
}
/// Card indices are never reused. Keep cumulative counts across heap recovery.
pub(crate) fn counters(card: u32) -> Counters {
    let stats = CARDS
        .lock()
        .iter()
        .find(|(c, _)| *c == card)
        .map(|(_, stats)| stats.clone());
    stats.map_or(Counters::default(), |s| Counters {
        bytes_moved: s.bytes_moved.load(Ordering::Relaxed),
        evictions: s.evictions.load(Ordering::Relaxed),
    })
}
