// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel PMT telemetry discovery-table decode (#3828 remainder).
//!
//! `intel_vsec` walks the DVSEC/VSEC capability lists and records
//! where each feature's discovery table lives; this module is the
//! telemetry half of what Linux does next
//! (`drivers/platform/x86/intel/pmt/telemetry.c`,
//! `pmt_telem_header_decode`): decode each telemetry entry's
//! header — access type, type, GUID, base offset, size — and
//! bound sample reads against it (`pmt_telem_read`).
//!
//! Entry layout (Linux `telemetry.c`): three dwords at the
//! discovery-table entry —
//! - `+0x0` `TELEM_SIZE_OFFSET`: access `[3:0]`, type `[7:4]`,
//!   size `[27:12]` (in dwords; `TELEM_SIZE` converts to bytes);
//! - `+0x4` `TELEM_GUID_OFFSET`: GUID identifying the sample
//!   layout (metric definitions are published separately by
//!   Intel as XML; no GUID table is invented here);
//! - `+0x8` `TELEM_BASE_OFFSET`: base offset of the sample
//!   region, or, for `ACCESS_BARID`, a packed BAR index `[2:0]`
//!   + address `[31:3]` (`GET_BIR` / `GET_ADDRESS`).
//!
//! Entries with zero size or access type `0xF` are reserved /
//! non-functioning and are skipped, exactly as Linux does.
//! Crashlog and watcher decode are not here; telemetry only.

/// `TELEM_SIZE_OFFSET`.
pub const TELEM_SIZE_OFFSET: u64 = 0x0;
/// `TELEM_GUID_OFFSET`.
pub const TELEM_GUID_OFFSET: u64 = 0x4;
/// `TELEM_BASE_OFFSET`.
pub const TELEM_BASE_OFFSET: u64 = 0x8;
/// Bytes of header an entry must hold to be decodable.
pub const TELEM_HEADER_BYTES: u64 = 0xC;

/// `ACCESS_BARID` (Linux `drivers/platform/x86/intel/pmt/class.h`):
/// `base_offset` packs a BAR index and an address within it.
pub const ACCESS_BARID: u8 = 2;
/// Access type marking a reserved / non-functioning entry.
pub const ACCESS_RESERVED: u8 = 0xF;
/// `TELEM_CLIENT_FIXED_BLOCK_GUID`: fixed telemetry entry on
/// client hardware.
pub const CLIENT_FIXED_BLOCK_GUID: u32 = 0x1000_0000;

/// Telemetry entry type (`enum telem_type`, Linux `telemetry.c`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TelemType {
    /// `TELEM_TYPE_PUNIT` (0).
    Punit,
    /// `TELEM_TYPE_CRASHLOG` (1).
    Crashlog,
    /// `TELEM_TYPE_PUNIT_FIXED` (2).
    PunitFixed,
    /// Any other value; recorded, not interpreted.
    Unknown(u8),
}

impl TelemType {
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Punit,
            1 => Self::Crashlog,
            2 => Self::PunitFixed,
            other => Self::Unknown(other),
        }
    }
}

/// One decoded telemetry discovery entry (`struct
/// intel_pmt_header` plus where it was found).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TelemEntry {
    /// `TELEM_ACCESS`: bits `[3:0]` of the first dword.
    pub access_type: u8,
    /// `TELEM_TYPE`: bits `[7:4]`.
    pub telem_type: TelemType,
    /// Sample-layout GUID.
    pub guid: u32,
    /// Raw `TELEM_BASE_OFFSET` dword.
    pub base_offset: u32,
    /// Sample-region size in bytes (`TELEM_SIZE`).
    pub size: u32,
    /// Byte offset of this entry's discovery table within its BAR.
    pub disc_offset: u32,
}

/// Decode one entry header from its three dwords. `None` for the
/// reserved shapes Linux skips (zero size, access `0xF`).
pub fn decode_entry(words: [u32; 3], disc_offset: u32) -> Option<TelemEntry> {
    let access_type = (words[0] & 0xF) as u8;
    // TELEM_SIZE(v) = ((v & GENMASK(27,12)) >> 10): the field is
    // a dword count, the accessor returns bytes.
    let size = (words[0] & 0x0FFF_F000) >> 10;
    if size == 0 || access_type == ACCESS_RESERVED {
        return None;
    }
    Some(TelemEntry {
        access_type,
        telem_type: TelemType::from_raw(((words[0] >> 4) & 0xF) as u8),
        guid: words[1],
        base_offset: words[2],
        size,
        disc_offset,
    })
}

impl TelemEntry {
    /// Number of 64-bit samples in the region.
    pub fn sample_count(&self) -> u32 {
        self.size / 8
    }

    /// Byte offset of the sample region within BAR `tbir`, if
    /// this entry's samples live there. For `ACCESS_BARID` the
    /// packed BAR index must match and the address is
    /// `base_offset & GENMASK(31,3)`; otherwise `base_offset` is
    /// already an offset within the discovery BAR (Linux
    /// `pmt_telem_read_mmio` base resolution, distilled).
    pub fn sample_base_in_bar(&self, tbir: u8) -> Option<u64> {
        if self.access_type == ACCESS_BARID {
            if (self.base_offset & 0x7) as u8 != tbir {
                return None;
            }
            Some(u64::from(self.base_offset & !0x7))
        } else {
            Some(u64::from(self.base_offset))
        }
    }

    /// Bounded byte range for reading `count` 64-bit samples
    /// starting at sample `id` (Linux `SAMPLE_ID_OFFSET(id) =
    /// id << 3`), within BAR `tbir` of length `bar_len`. `None`
    /// if the region is in another BAR, the range exceeds the
    /// entry's size, or it exceeds the BAR.
    pub fn sample_range(&self, tbir: u8, bar_len: u64, id: u32, count: u32) -> Option<(u64, u64)> {
        let base = self.sample_base_in_bar(tbir)?;
        let start = u64::from(id).checked_mul(8)?;
        let len = u64::from(count).checked_mul(8)?;
        if start.checked_add(len)? > u64::from(self.size) {
            return None;
        }
        let abs = base.checked_add(start)?;
        if abs.checked_add(len)? > bar_len {
            return None;
        }
        Some((abs, len))
    }
}

/// PMT telemetry read admission for the Alder Lake census device: without a
/// discovery GUID the metric layout is unknown and reads are refused, empty
/// and out-of-region reads are refused with overflow-safe bounds, and
/// crashlog reads take their separate path.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PmtTelemetryReadInput {
    /// guid present.
    pub guid_present: bool,
    /// offset.
    pub offset: u32,
    /// length.
    pub length: u32,
    /// region len.
    pub region_len: u32,
    /// crashlog.
    pub crashlog: bool,
}

/// Outcome of the telemetry sample read admission core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PmtTelemetryReadDecision {
    /// ReadTelemetry.
    ReadTelemetry,
    /// ReadCrashlog.
    ReadCrashlog,
    /// RefuseNoGuid.
    RefuseNoGuid,
    /// RefuseEmpty.
    RefuseEmpty,
    /// RefuseRange.
    RefuseRange,
}

/// Decide the pmt telemetry read outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_pmt_telemetry_read(input: PmtTelemetryReadInput) -> PmtTelemetryReadDecision {
    if !input.guid_present {
        return PmtTelemetryReadDecision::RefuseNoGuid;
    }
    if input.length == 0 {
        return PmtTelemetryReadDecision::RefuseEmpty;
    }
    if input.offset > input.region_len || input.length > input.region_len - input.offset {
        return PmtTelemetryReadDecision::RefuseRange;
    }
    if input.crashlog {
        return PmtTelemetryReadDecision::ReadCrashlog;
    }
    PmtTelemetryReadDecision::ReadTelemetry
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn pmt_telemetry_read_decision_code(decision: PmtTelemetryReadDecision) -> u32 {
    match decision {
        PmtTelemetryReadDecision::ReadTelemetry => 0,
        PmtTelemetryReadDecision::ReadCrashlog => 1,
        PmtTelemetryReadDecision::RefuseNoGuid => 2,
        PmtTelemetryReadDecision::RefuseEmpty => 3,
        PmtTelemetryReadDecision::RefuseRange => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn pmt_telemetry_read_is_refusal(decision: PmtTelemetryReadDecision) -> bool {
    matches!(
        decision,
        PmtTelemetryReadDecision::RefuseNoGuid
            | PmtTelemetryReadDecision::RefuseEmpty
            | PmtTelemetryReadDecision::RefuseRange
    )
}

#[cfg(test)]
mod pmt_telemetry_read_wave3700_tests {
    use super::*;

    #[test]
    fn pmt_telemetry_read_decision_table() {
        assert_eq!(
            decide_pmt_telemetry_read(PmtTelemetryReadInput {
                guid_present: false,
                offset: 0,
                length: 8,
                region_len: 4096,
                crashlog: false
            }),
            PmtTelemetryReadDecision::RefuseNoGuid
        );
        assert_eq!(
            decide_pmt_telemetry_read(PmtTelemetryReadInput {
                guid_present: true,
                offset: 0,
                length: 0,
                region_len: 4096,
                crashlog: false
            }),
            PmtTelemetryReadDecision::RefuseEmpty
        );
        assert_eq!(
            decide_pmt_telemetry_read(PmtTelemetryReadInput {
                guid_present: true,
                offset: 4090,
                length: 8,
                region_len: 4096,
                crashlog: false
            }),
            PmtTelemetryReadDecision::RefuseRange
        );
        assert_eq!(
            decide_pmt_telemetry_read(PmtTelemetryReadInput {
                guid_present: true,
                offset: 0,
                length: 8,
                region_len: 4096,
                crashlog: true
            }),
            PmtTelemetryReadDecision::ReadCrashlog
        );
        assert_eq!(
            decide_pmt_telemetry_read(PmtTelemetryReadInput {
                guid_present: true,
                offset: 16,
                length: 8,
                region_len: 4096,
                crashlog: false
            }),
            PmtTelemetryReadDecision::ReadTelemetry
        );
        assert_eq!(
            pmt_telemetry_read_decision_code(PmtTelemetryReadDecision::ReadTelemetry),
            0
        );
        assert!(pmt_telemetry_read_is_refusal(
            PmtTelemetryReadDecision::RefuseNoGuid
        ));
    }
}

// ── Alder Lake census closure (#3828) ───────────────────────────────
// The census tracker closes when every device class on the machine
// has a verdict: bound, parity-unbound (Linux leaves it unbound too,
// e.g. eSPI/LPC decode), Daniel's silicon lane (GT1 GPU), or a named
// gap slice on its related tracker. This core makes that verdict
// mechanical so a device cannot silently fall out of the census.
pub mod adl_census {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum DeviceClass {
        Host,
        Gt1Gpu,
        Thunderbolt4,
        Gna,
        Pmt,
        Xhci,
        SerialIoI2c,
        Heci,
        Ahci,
        Espi,
        Hda,
        Smbus,
        Spi,
        Nvme,
        IgcEthernet,
        Mt7925Wifi,
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum Verdict {
        /// Driver bound with a real datapath/decode path.
        Bound,
        /// Linux also leaves it unbound; decode-only is parity.
        ParityUnbound,
        /// Silicon validation is Daniel's lane, not the fleet's.
        DanielSilicon,
        /// Real gap: needs a slice on the related tracker.
        GapSlice,
        /// Not claimed by any driver and not parity: census hole.
        Unclaimed,
    }

    pub fn verdict(class: DeviceClass, claimed: bool, bound: bool, linux_binds: bool) -> Verdict {
        if class == DeviceClass::Gt1Gpu {
            return Verdict::DanielSilicon;
        }
        if bound {
            return Verdict::Bound;
        }
        if !linux_binds {
            return Verdict::ParityUnbound;
        }
        if claimed {
            return Verdict::GapSlice;
        }
        Verdict::Unclaimed
    }

    /// Census is complete iff no device is Unclaimed; GapSlice
    /// devices are owned by their related trackers, DanielSilicon
    /// by Daniel — neither blocks closing the census itself.
    pub fn census_complete(verdicts: &[Verdict]) -> bool {
        !verdicts.is_empty() && verdicts.iter().all(|v| *v != Verdict::Unclaimed)
    }

    pub fn gap_count(verdicts: &[Verdict]) -> usize {
        verdicts.iter().filter(|v| **v == Verdict::GapSlice).count()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn verdict_table() {
            assert_eq!(
                verdict(DeviceClass::Gt1Gpu, true, true, true),
                Verdict::DanielSilicon
            );
            assert_eq!(verdict(DeviceClass::Nvme, true, true, true), Verdict::Bound);
            assert_eq!(
                verdict(DeviceClass::Espi, false, false, false),
                Verdict::ParityUnbound
            );
            assert_eq!(
                verdict(DeviceClass::Mt7925Wifi, true, false, true),
                Verdict::GapSlice
            );
            assert_eq!(
                verdict(DeviceClass::Gna, false, false, true),
                Verdict::Unclaimed
            );
        }
        #[test]
        fn census_closure() {
            let done = [
                Verdict::Bound,
                Verdict::ParityUnbound,
                Verdict::DanielSilicon,
                Verdict::GapSlice,
            ];
            assert!(census_complete(&done));
            assert_eq!(gap_count(&done), 1);
            assert!(!census_complete(&[Verdict::Bound, Verdict::Unclaimed]));
            assert!(!census_complete(&[]));
        }
    }
}
