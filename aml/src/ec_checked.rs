// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Nonblocking EC gate admission for strict firmware receipts. The actual
//! transaction body remains the same bounded EC command/address/data path.

use super::{FieldAccessError, OpRegionInfo, RegionSpace};

/// Run one strict Field access as a single EC span when `region` is
/// EmbeddedControl: the shared transaction gate is admitted ONCE
/// (nonblocking; contention fails with `Unsupported`) and held across
/// every byte of the Field, and a multi-byte Field is bracketed by
/// burst-enable / burst-disable, as Linux's `acpi_ec_space_handler` does
/// for one access. Any other region space runs `body` unchanged. The
/// EmbeddedControl byte accessors below must only run inside `body`.
pub(super) fn span<T>(
    region: &OpRegionInfo,
    bytes: usize,
    body: impl FnOnce() -> Result<T, FieldAccessError>,
) -> Result<T, FieldAccessError> {
    if region.space != RegionSpace::EmbeddedCtl {
        return body();
    }
    super::call_handler(|| {
        let _gate = super::try_acquire_ec_txn_gate().ok_or(FieldAccessError::Unsupported)?;
        super::ec_burst_span(
            bytes,
            super::ec_burst_enable_under_gate,
            super::ec_burst_disable_under_gate,
            body,
        )
    })
}

/// One RD_EC transaction inside a [`span`] (the gate is already held).
pub(super) fn read_byte(offset: u8) -> Result<u8, FieldAccessError> {
    super::ec_read_byte_under_gate(offset)
}

/// One WR_EC transaction inside a [`span`] (the gate is already held).
pub(super) fn write_byte(offset: u8, value: u8) -> Result<(), FieldAccessError> {
    super::ec_write_byte_under_gate(offset, value)
}
