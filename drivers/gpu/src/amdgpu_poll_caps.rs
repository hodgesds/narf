// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-family poll caps (issue #963).
//!
//! Census record for the sighted families: production
//! deadline and CI-hang history per family. The caps
//! themselves are wired through
//! `fixture_poll_budget::FixturePollCap` beside each
//! remaining deadline-only loop (and `wait_poll_limit`
//! hooks where a fixture model supplies its own), sized
//! from the same production deadlines this table pins.

/// A wait family with deadline-only polls.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WaitFamily {
    PspRing,
    SmuCommand,
    FenceNavi22,
    SdmaNavi22,
    DcnClockSettle,
    DmubMailbox,
    GfxMes,
    Navi48Platform,
    Gddr6Response,
    CsAsyncWait,
    VmRelocateFence,
}

/// Production deadline for the family, milliseconds, from the
/// #963 census of the wait sites.
pub fn deadline_ms(family: WaitFamily) -> u64 {
    use WaitFamily::*;
    match family {
        PspRing => 1000,
        SmuCommand => 1000,
        FenceNavi22 => 1000,
        SdmaNavi22 => 1000,
        DcnClockSettle => 2000,
        DmubMailbox => 1000,
        GfxMes => 2100,
        Navi48Platform => 10_000,
        Gddr6Response => 6000,
        CsAsyncWait => 5000,
        VmRelocateFence => 5000,
    }
}

/// Whether this family has already hung CI (the sighted set).
/// Those wire first; the rest are preventive.
pub fn already_hung(family: WaitFamily) -> bool {
    use WaitFamily::*;
    matches!(family, PspRing | SmuCommand | FenceNavi22 | SdmaNavi22)
}

/// Poll cap for the family at the fixture's usual 10 us poll
/// interval, with the same floor/ceiling discipline as the
/// generic budget: never so low it flakes a healthy wait,
/// never so high it recreates the hang.
pub fn poll_cap(family: WaitFamily) -> u32 {
    let polls = deadline_ms(family).saturating_mul(100);
    polls.clamp(1_000, 200_000) as u32
}

/// All families in wiring order: sighted first, then by
/// descending deadline (longest potential hang first).
pub const WIRING_ORDER: &[WaitFamily] = &[
    WaitFamily::PspRing,
    WaitFamily::SmuCommand,
    WaitFamily::FenceNavi22,
    WaitFamily::SdmaNavi22,
    WaitFamily::Navi48Platform,
    WaitFamily::Gddr6Response,
    WaitFamily::CsAsyncWait,
    WaitFamily::VmRelocateFence,
    WaitFamily::GfxMes,
    WaitFamily::DcnClockSettle,
    WaitFamily::DmubMailbox,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_are_bounded_and_monotonic_in_deadline() {
        for family in WIRING_ORDER {
            let cap = poll_cap(*family);
            assert!((1_000..=200_000).contains(&cap));
        }
        assert!(poll_cap(WaitFamily::Navi48Platform) > poll_cap(WaitFamily::PspRing));
        assert_eq!(poll_cap(WaitFamily::PspRing), 100_000);
    }

    #[test]
    fn sighted_families_wire_first() {
        for family in &WIRING_ORDER[..4] {
            assert!(already_hung(*family));
        }
        assert!(!already_hung(WaitFamily::DmubMailbox));
        assert_eq!(WIRING_ORDER.len(), 11);
    }
}
