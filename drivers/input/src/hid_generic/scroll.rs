// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 2018 Red Hat, Inc.
// Linux kernel credits: see LICENSES.md.

//! Resolution Multipliers: a wheel that can report parts of a detent does so
//! once its multiplier is set (Linux `drivers/hid/hid-core.c`,
//! `hid_setup_resolution_multiplier`, and `drivers/hid/hid-input.c`,
//! `hidinput_change_resolution_multipliers`; adapted December 2026).

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};

use narf_hid::descriptor::{Field, FieldFlags, FieldKind, ReportDescriptor};
use narf_hid::quirks;
use narf_input::hid_device::{HidDevice, ReportType};

use super::usages;

/// Resolution Multiplier of the generic desktop page.
const RESOLUTION_MULTIPLIER: u32 = 0x0001_0048;

/// A field of a feature report with Resolution Multipliers.
#[derive(Debug)]
pub(super) struct Multiplier {
    field: Field,
    /// Which of its elements they are.
    elements: Vec<u32>,
    /// The Logical collection whose wheels it is for; without one, all.
    collection: Option<u32>,
    /// What the wheels report for one detent.
    effective: AtomicI32,
}

impl Multiplier {
    /// Those of a device, with the value a device starts with.
    pub(super) fn all(parsed: &ReportDescriptor) -> Vec<Self> {
        let mut found = Vec::new();
        for field in &parsed.fields {
            if field.kind != FieldKind::Feature || field.report_size == 0 {
                continue;
            }
            let elements: Vec<u32> = usages(field)
                .into_iter()
                .zip(0..field.report_count)
                .filter(|&(hid, _)| hid == RESOLUTION_MULTIPLIER)
                .map(|(_, at)| at)
                .collect();
            if elements.is_empty() {
                continue;
            }
            let multiplier = Self {
                field: field.clone(),
                elements,
                collection: field.as_linux.logical_collections.last().copied(),
                effective: AtomicI32::new(1),
            };
            multiplier.set(0);
            found.push(multiplier);
        }
        found
    }

    /// Which of `all` says what a wheel in `wheel` reports for a detent.
    pub(super) fn index_for(all: &[Self], wheel: &Field) -> Option<usize> {
        let around = &wheel.as_linux.logical_collections;
        all.iter()
            .rposition(|m| m.collection.is_none_or(|own| around.contains(&own)))
    }

    /// `hid_calculate_multiplier`, once the elements have `value`.
    fn set(&self, value: i32) {
        let (low, high) = self.field.as_linux.logical_range;
        let (from, to) = self.field.as_linux.physical_range;
        let [value, low, high, from, to] = [value, low, high, from, to].map(i64::from);
        let effective = if high == low {
            1
        } else {
            ((value - low) / (high - low))
                .saturating_mul(to - from)
                .saturating_add(from)
        };
        // "There are no devices with an effective multiplier > 255"
        let effective = match i32::try_from(effective) {
            Ok(m) if m != 0 && (-255..=255).contains(&m) => m,
            _ => 1,
        };
        self.effective.store(effective, Ordering::Relaxed);
    }

    pub(super) fn get(&self) -> i32 {
        self.effective.load(Ordering::Relaxed)
    }

    fn largest(&self) -> i32 {
        self.field.as_linux.logical_range.1
    }

    /// Put [`Self::largest`] into the report after its id. Whether there was
    /// room.
    fn fill(&self, body: &mut [u8]) -> bool {
        let mut element = self.field.clone();
        element.report_count = 1;
        self.elements.iter().all(|at| {
            element.bit_offset = self.field.bit_offset + at * self.field.report_size;
            narf_hid::pack(&element, body, &[self.largest()]).is_ok()
        })
    }
}

/// Set every multiplier to its largest value
/// (`hidinput_change_resolution_multipliers`), for a device with the quirks
/// `flags`.
pub(super) async fn raise(
    hid: Arc<HidDevice>,
    parsed: ReportDescriptor,
    all: Arc<Vec<Multiplier>>,
    flags: u32,
) {
    let mut reports: Vec<u8> = Vec::new();
    for multiplier in all.iter() {
        if !reports.contains(&multiplier.field.report_id) {
            reports.push(multiplier.field.report_id);
        }
    }
    for id in reports {
        let mine = || all.iter().filter(move |m| m.field.report_id == id);
        let len = parsed.report_body_bits(id, FieldKind::Feature).div_ceil(8) as usize;
        let mut report = vec![0u8; 1 + len];
        // "If we have more than one feature within this report we need to fill
        // in the bits from the others before we can overwrite the ones for the
        // Resolution Multiplier."
        let shared = parsed
            .fields
            .iter()
            .filter(|f| f.kind == FieldKind::Feature && f.report_id == id)
            .filter(|f| !f.flags.contains(FieldFlags::CONSTANT))
            .flat_map(usages)
            .any(|hid| hid != RESOLUTION_MULTIPLIER);
        if shared && flags & quirks::NO_INIT_REPORTS != 0 {
            // "But if we're not allowed to read from the device, we just
            // bail."
            continue;
        }
        if shared && flags & quirks::NOGET == 0 {
            // Without an answer the others are zero, as they are for a device
            // that is not asked.
            let _ = hid
                .transport()
                .raw_request(id, &mut report, ReportType::Feature, false)
                .await;
        }
        report[0] = id;
        if !mine().all(|m| m.fill(&mut report[1..])) {
            continue;
        }
        let set = hid
            .transport()
            .raw_request(id, &mut report, ReportType::Feature, true)
            .await;
        if set.is_err() {
            // "the device doesn't support" it: wheels stay as they are.
            return;
        }
        mine().for_each(|m| m.set(m.largest()));
    }
}

/// `hidinput_handle_scroll`: what a turn by `value` says in 120ths of a
/// detent, and how many whole detents that makes with what was left over.
pub(super) fn turn(left_over: &mut i32, value: i32, multiplier: i32) -> (i32, i32) {
    let turned = i64::from(value) * 120 / i64::from(if multiplier == 0 { 1 } else { multiplier });
    let turned = turned.clamp(i64::from(i32::MIN / 2), i64::from(i32::MAX / 2)) as i32;
    *left_over += turned;
    let detents = *left_over / 120;
    *left_over -= detents * 120;
    (detents, turned)
}
