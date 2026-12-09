// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: drivers/firmware/efi/libstub/tpm.c
// (efi_retrieve_tcg2_eventlog), include/linux/tpm_eventlog.h
// (__calc_tpm2_event_size), drivers/firmware/efi/tpm.c, Linux 7.1.0-rc5
// (ecd997b0189a).
// Linux kernel credits: see LICENSES.md.

//! TCG2 event-log codecs — the firmware side of measured boot.
//!
//! Sources (public only):
//!
//! - **TCG EFI Protocol Specification, TPM Family 2.0** (TCG):
//!   `EFI_TCG2_PROTOCOL_GUID`, `EFI_TCG2_FINAL_EVENTS_TABLE_GUID`,
//!   `EFI_TCG2_FINAL_EVENTS_TABLE_VERSION`, and the
//!   `EFI_TCG2_FINAL_EVENTS_TABLE` layout (`Version`/`NumberOfEvents`
//!   are `UINT64`; events follow as `TCG_PCR_EVENT2` records with no
//!   Spec ID header of their own).
//! - **TCG PC Client Platform Firmware Profile §9.1, §9.4.5.1, §10.4**:
//!   the TCG2 log opens with a legacy `TCG_PCR_EVENT` carrying the
//!   `TCG_EfiSpecIdEvent` ("Spec ID Event03"); every `TCG_PCR_EVENT2`
//!   record's digest count SHALL equal the Spec ID event's
//!   `numberOfAlgorithms` (including `EV_NO_ACTION` events, which do
//!   not extend any PCR); `numberOfAlgorithms` MUST be ≥ 1.
//! - **TCG Guidance on Integrity Measurements and Event Log
//!   Processing v1.0 §4.3.4**: the first (`EV_NO_ACTION`) event is
//!   completely unauthenticated — no PCR is extended — and a verifier
//!   must ignore its content. (PC Client Implementation Spec, Table
//!   13: `EV_NO_ACTION` "MUST NOT extend any PCR"; `EV_SEPARATOR`
//!   "MUST extend the PCRs 0 through 7 inclusive".)
//! - **Linux** `drivers/firmware/efi/libstub/tpm.c`
//!   (`efi_retrieve_tcg2_eventlog`) and `drivers/char/tpm/eventlog/efi.c`
//!   (`tpm_read_log_efi`): the `linux_efi_tpm_eventlog` wrapper
//!   (`size`/`final_events_preboot_size`/`version`/`log[]`) the EFI
//!   stub installs under `LINUX_EFI_TPM_EVENT_LOG_GUID`, the
//!   `final_events_preboot_size` de-duplication (the final table's
//!   leading bytes already present in the main log are skipped, never
//!   replayed twice), and the zero-record terminator (an all-zero
//!   record header ends a zero-padded log area).
//! - **Linux** `include/linux/tpm_eventlog.h` (`__calc_tpm2_event_size`)
//!   and `drivers/firmware/efi/tpm.c` (`tpm2_calc_event_log_size`):
//!   final-events records are sized with the digest sizes the main
//!   log's Spec ID event declares ([`calc_event_log_size`]), and the
//!   EFI stub sizes the log it copies the same way
//!   ([`LinuxEventLogPlan`], used by NARF's UEFI loader).
//!
//! What this crate does NOT do: read physical memory (record sizing
//! goes through the caller's reader), walk the EFI
//! configuration table, or replay anything into a PCR shadow. Those
//! are the boot handoff's (`narf_boot::firmware`) and
//! `frame::measure`'s jobs; this module is pure wire decoding so
//! both can be tested against synthetic, spec-built bytes.

extern crate alloc;

use alloc::vec::Vec;

use crate::variable::Guid;

/// `EFI_TCG2_FINAL_EVENTS_TABLE_GUID`
/// (`{1e2ed096-30e2-4254-bd89-863bbef82325}`) — the EFI configuration
/// table entry carrying the final-events table (events logged after
/// the last `GetEventLog` call, notably `ExitBootServices`).
pub const EFI_TCG2_FINAL_EVENTS_TABLE_GUID: Guid = Guid::new(
    0x1e2e_d096,
    0x30e2,
    0x4254,
    [0xbd, 0x89, 0x86, 0x3b, 0xbe, 0xf8, 0x23, 0x25],
);

/// `LINUX_EFI_TPM_EVENT_LOG_GUID`
/// (`{b7799cb0-eca2-4943-9667-1fae07b747fa}`) — the Linux-specific
/// EFI configuration table entry under which an EFI stub (or a
/// bootloader following the same convention, e.g. Limine's Linux
/// boot-protocol path) publishes the main TCG2 event log wrapped in
/// [`LinuxTpmEventLogHeader`].
pub const LINUX_EFI_TPM_EVENT_LOG_GUID: Guid = Guid::new(
    0xb779_9cb0,
    0xeca2,
    0x4943,
    [0x96, 0x67, 0x1f, 0xae, 0x07, 0xb7, 0x47, 0xfa],
);

/// `EFI_TCG2_PROTOCOL_GUID` (`{607f766c-7455-42be-930b-e4d76db2720f}`)
/// — the TCG2 protocol whose `GetEventLog` an EFI stub copies the main
/// log from.
pub const EFI_TCG2_PROTOCOL_GUID: Guid = Guid::new(
    0x607f_766c,
    0x7455,
    0x42be,
    [0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f],
);

/// `EFI_CC_MEASUREMENT_PROTOCOL_GUID`
/// (`{96751a3d-72f4-41a6-a794-ed5d0e67ae6b}`) — the confidential-computing
/// measurement protocol (TDX), which Linux's stub falls back to when
/// there is no TCG2 protocol. Its log is in the TCG2 format.
pub const EFI_CC_MEASUREMENT_PROTOCOL_GUID: Guid = Guid::new(
    0x9675_1a3d,
    0x72f4,
    0x41a6,
    [0xa7, 0x94, 0xed, 0x5d, 0x0e, 0x67, 0xae, 0x6b],
);

/// `EFI_CC_FINAL_EVENTS_TABLE_GUID`
/// (`{dd4a4648-2de7-4665-964d-21d9ef5fb446}`) — the CC protocol's
/// final-events table. The stub sizes `final_events_preboot_size` from
/// it; Linux's kernel also records it as `efi.tpm_final_log`, NARF's
/// boot handoff does not (boot/ §10).
pub const EFI_CC_FINAL_EVENTS_TABLE_GUID: Guid = Guid::new(
    0xdd4a_4648,
    0x2de7,
    0x4665,
    [0x96, 0x4d, 0x21, 0xd9, 0xef, 0x5f, 0xb4, 0x46],
);

/// `EFI_TCG2_FINAL_EVENTS_TABLE_VERSION` — the only defined version
/// of the final-events table. Anything else is a future format this
/// decoder does not understand; [`decode_final_events_table_header`]
/// rejects it rather than guessing at the layout.
pub const EFI_TCG2_FINAL_EVENTS_TABLE_VERSION: u64 = 1;

/// `EFI_TCG2_EVENT_LOG_FORMAT_TCG_2` — the `version` byte of a
/// [`LinuxTpmEventLogHeader`] holding a crypto-agile (TCG2) log.
/// Version 1 (`TCG_1_2`, SHA-1 only) has no SHA-256 bank to replay
/// into a SHA-256 shadow and is rejected by
/// [`decode_linux_tpm_event_log_header`].
pub const EFI_TCG2_EVENT_LOG_FORMAT_TCG_2: u8 = 2;

/// `EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2` — a SHA-1 `TCG_PCR_EVENT` log,
/// what Linux's stub asks `GetEventLog` for when there is no TCG2 log.
pub const EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2: u8 = 1;

/// `TPM_ALG_SHA1` (TCG Algorithm Registry) — digest size 20.
pub const TPM_ALG_SHA1: u16 = 0x0004;
/// `TPM_ALG_SHA256` (TCG Algorithm Registry) — digest size 32.
pub const TPM_ALG_SHA256: u16 = 0x000B;
/// `TPM_ALG_SHA384` (TCG Algorithm Registry) — digest size 48.
pub const TPM_ALG_SHA384: u16 = 0x000C;
/// `TPM_ALG_SHA512` (TCG Algorithm Registry) — digest size 64.
pub const TPM_ALG_SHA512: u16 = 0x000D;
/// `TPM_ALG_SM3_256` (TCG Algorithm Registry) — digest size 32.
pub const TPM_ALG_SM3_256: u16 = 0x0012;

/// `EV_NO_ACTION` — informational; MUST NOT extend any PCR
/// (PC Client Implementation Spec, Table 13).
pub const EV_NO_ACTION: u32 = 0x0000_0003;

/// Largest PCR index a TCG2 log may name (`MAX_PCR_INDEX`).
pub const MAX_PCR_INDEX: u32 = 23;

/// Signature opening every TCG2 log's Spec ID event
/// (`TCG_SPECID_SIG`): the 15 ASCII bytes plus the NUL terminator
/// the spec counts as the 16th signature byte.
pub const SPEC_ID_SIGNATURE: &[u8; 16] = b"Spec ID Event03\0";

/// The Spec ID event's `specVersionMajor` for a TPM 2.0 log.
pub const SPEC_ID_VERSION_MAJOR: u8 = 2;

/// NARF bound on the algorithms a Spec ID event may declare.
/// Real firmware declares 1–3; anything above this is treated as
/// malformed rather than walked (each declared algorithm costs a
/// digest slot in every record).
pub const MAX_SPEC_ID_ALGORITHMS: u32 = 8;

/// NARF bound on events parsed from one log (DoS bound: a corrupt
/// `NumberOfEvents` must not make the parser loop forever).
pub const MAX_TCG2_LOG_EVENTS: usize = 16384;

/// NARF bound on one event's `eventSize` (DoS bound; real firmware
/// events are bytes to low KiB — the largest, an `EV_EFI_VARIABLE`
/// authority blob, stays well under this).
pub const MAX_TCG2_EVENT_SIZE: usize = 1 << 20;

/// NARF bound on a whole firmware log copied out of physical memory
/// (mirrors the SMBIOS `MAX_TABLE_LEN` bound; real logs are < 128 KiB).
pub const MAX_TCG2_LOG_BYTES: usize = 1 << 20;

/// `EFI_TCG2_FINAL_EVENTS_TABLE` header — 16 bytes:
///
/// ```text
///   0..8:   Version        (UINT64, must be 1)
///   8..16:  NumberOfEvents (UINT64)
///   16..:   TCG_PCR_EVENT2 Event[NumberOfEvents] (no Spec ID header)
/// ```
///
/// The table carries no total length: the caller walks exactly
/// `number_of_events` records (see [`parse_final_events`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FinalEventsTableHeader {
    pub version: u64,
    pub number_of_events: u64,
}

/// Decode an `EFI_TCG2_FINAL_EVENTS_TABLE` header. `None` when the
/// buffer is short or the version is not
/// [`EFI_TCG2_FINAL_EVENTS_TABLE_VERSION`] (fail closed: a future
/// version may lay the events out differently).
pub fn decode_final_events_table_header(buf: &[u8]) -> Option<FinalEventsTableHeader> {
    if buf.len() < 16 {
        return None;
    }
    let version = u64::from_le_bytes(buf[0..8].try_into().ok()?);
    if version != EFI_TCG2_FINAL_EVENTS_TABLE_VERSION {
        return None;
    }
    let number_of_events = u64::from_le_bytes(buf[8..16].try_into().ok()?);
    Some(FinalEventsTableHeader {
        version,
        number_of_events,
    })
}

/// `struct linux_efi_tpm_eventlog` header — 9 bytes:
///
/// ```text
///   0..4:  size                     (u32, bytes of `log[]`)
///   4..8:  final_events_preboot_size (u32, leading bytes of the
///          final-events table already present in `log[]` — skip
///          that many bytes when appending the final table)
///   8:     version                  (u8, 2 = TCG2 crypto-agile)
///   9..:   log[]                    (the TCG2 event log itself)
/// ```
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LinuxTpmEventLogHeader {
    pub size: u32,
    pub final_events_preboot_size: u32,
    pub version: u8,
}

/// Decode a `linux_efi_tpm_eventlog` header. `None` when the buffer
/// is short or `version` is not
/// [`EFI_TCG2_EVENT_LOG_FORMAT_TCG_2`] (a SHA-1-only log has no
/// SHA-256 bank to replay).
pub fn decode_linux_tpm_event_log_header(buf: &[u8]) -> Option<LinuxTpmEventLogHeader> {
    if buf.len() < 9 {
        return None;
    }
    let version = buf[8];
    if version != EFI_TCG2_EVENT_LOG_FORMAT_TCG_2 {
        return None;
    }
    Some(LinuxTpmEventLogHeader {
        size: u32::from_le_bytes(buf[0..4].try_into().ok()?),
        final_events_preboot_size: u32::from_le_bytes(buf[4..8].try_into().ok()?),
        version,
    })
}

/// What the Spec ID event declares: how many digests every
/// `TCG_PCR_EVENT2` record must carry (PC Client §9.1), and whether
/// SHA-256 is among them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SpecIdInfo {
    pub number_of_algorithms: u32,
    pub has_sha256: bool,
}

/// One parsed log record.
///
/// `sha256_digest` is the record's SHA-256-bank digest. It is
/// `None` only for the legacy Spec ID event (a `TCG_PCR_EVENT`
/// whose single digest is 20 zero bytes of SHA-1) — every
/// `TCG_PCR_EVENT2` record that is not `EV_NO_ACTION` must carry a
/// SHA-256 digest or parsing fails with [`Tcg2LogError::NoSha256Bank`]
/// (`EV_NO_ACTION` records are never extended, so a missing SHA-256
/// digest there is harmless and recorded as `None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tcg2Event<'a> {
    pub pcr: u32,
    pub event_type: u32,
    pub sha256_digest: Option<[u8; 32]>,
    pub event: &'a [u8],
}

/// Why a TCG2 log (or final-events table) failed to parse.
/// Every variant fails closed: a malformed log replays nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Tcg2LogError {
    /// Buffer ended mid-record (or an empty buffer).
    Short,
    /// First record is not the Spec ID event (wrong type, non-zero
    /// digest, bad signature, or an event body that does not add up).
    BadSpecIdSignature,
    /// Spec ID `specVersionMajor` is not 2.
    BadSpecIdVersion,
    /// The `linux_efi_tpm_eventlog` header's `version` is not 2, or
    /// a final-events table's `Version` is not 1: not a TCG2 log.
    UnsupportedLogVersion,
    /// `final_events_preboot_size` does not land on a final-table
    /// record boundary (or overruns the table): the dedup prefix is
    /// corrupt and the table cannot be replayed without risking a
    /// double- or half-replayed event.
    BadPrebootSize,
    /// Spec ID declares no SHA-256 bank, or a SHA-256 bank whose
    /// digest size is not 32.
    NoSha256Bank,
    /// A record's digest count does not match the Spec ID event's
    /// `numberOfAlgorithms` (PC Client §9.1), is zero, or names an
    /// algorithm this decoder cannot size.
    BadDigestCount,
    /// A record names a PCR above [`MAX_PCR_INDEX`].
    BadPcrIndex,
    /// An event's `eventSize` exceeds [`MAX_TCG2_EVENT_SIZE`].
    EventTooLarge,
    /// The Spec ID event declares more than
    /// [`MAX_SPEC_ID_ALGORITHMS`] algorithms.
    TooManyAlgorithms,
    /// More than [`MAX_TCG2_LOG_EVENTS`] events in one log.
    TooManyEvents,
}

/// Fixed digest size for a TCG algorithm ID (TCG Algorithm
/// Registry). `None` for algorithms this decoder does not know —
/// their digests cannot be sized, so a record naming one cannot be
/// walked.
fn digest_size(alg: u16) -> Option<usize> {
    match alg {
        TPM_ALG_SHA1 => Some(20),
        TPM_ALG_SHA256 => Some(32),
        TPM_ALG_SHA384 => Some(48),
        TPM_ALG_SHA512 => Some(64),
        TPM_ALG_SM3_256 => Some(32),
        _ => None,
    }
}

/// The Spec ID event, decoded from the head of `buf`.
///
/// Layout (`TCG_PCR_EVENT`, then `TCG_EfiSpecIdEventStruct`):
///
/// ```text
///   0..4:   pcrIndex
///   4..8:   eventType            (must be EV_NO_ACTION)
///   8..28:  digest[20]           (must be all zero)
///   28..32: eventSize
///   32..:   event:
///     0..16:  signature          ("Spec ID Event03")
///     16..20: platformClass
///     20:     specVersionMinor
///     21:     specVersionMajor   (must be 2)
///     22:     specErrata
///     23:     uintnSize
///     24..28: numberOfAlgorithms (must be >= 1)
///     28..:   digestSizes[numberOfAlgorithms] { algId u16, digestSize u16 }
///     ...:    vendorInfoSize u8, vendorInfo[]
/// ```
///
/// Returns the Spec ID info, the record's PCR, the event bytes, and
/// the total bytes consumed (32 + `eventSize`).
fn parse_spec_id_event(buf: &[u8]) -> Result<(SpecIdInfo, u32, &[u8], usize), Tcg2LogError> {
    if buf.len() < 32 {
        return Err(Tcg2LogError::Short);
    }
    let pcr = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    let event_type = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    if event_type != EV_NO_ACTION || buf[8..28].iter().any(|&b| b != 0) {
        return Err(Tcg2LogError::BadSpecIdSignature);
    }
    let event_size = u32::from_le_bytes(buf[28..32].try_into().unwrap()) as usize;
    // event_size is capped at 1 MiB just above, so 32 + event_size
    // cannot overflow.
    if event_size > MAX_TCG2_EVENT_SIZE || 32 + event_size > buf.len() {
        return Err(Tcg2LogError::Short);
    }
    let event = &buf[32..32 + event_size];
    // Minimum Spec ID body: 16 (sig) + 4 (class) + 4 (versions) +
    // 4 (num_algs) + 1 (vendorInfoSize) = 29 bytes.
    if event.len() < 29 || &event[0..16] != SPEC_ID_SIGNATURE {
        return Err(Tcg2LogError::BadSpecIdSignature);
    }
    if event[21] != SPEC_ID_VERSION_MAJOR {
        return Err(Tcg2LogError::BadSpecIdVersion);
    }
    let number_of_algorithms = u32::from_le_bytes(event[24..28].try_into().unwrap());
    if number_of_algorithms == 0 {
        return Err(Tcg2LogError::BadDigestCount);
    }
    if number_of_algorithms > MAX_SPEC_ID_ALGORITHMS {
        return Err(Tcg2LogError::TooManyAlgorithms);
    }
    let n = number_of_algorithms as usize;
    // 28 + 4n (algorithm table) + 1 (vendorInfoSize) + vendorInfo.
    if event.len() < 29 + 4 * n {
        return Err(Tcg2LogError::BadSpecIdSignature);
    }
    let mut has_sha256 = false;
    for i in 0..n {
        let off = 28 + 4 * i;
        let alg = u16::from_le_bytes(event[off..off + 2].try_into().unwrap());
        let size = u16::from_le_bytes(event[off + 2..off + 4].try_into().unwrap());
        // Every declared algorithm must be one this decoder can size,
        // with the registry size — otherwise no record naming it can
        // be walked (its digest length is unknowable here).
        match digest_size(alg) {
            Some(want) if want == size as usize => {}
            _ => return Err(Tcg2LogError::BadDigestCount),
        }
        if alg == TPM_ALG_SHA256 {
            if size != 32 {
                return Err(Tcg2LogError::NoSha256Bank);
            }
            has_sha256 = true;
        }
    }
    if !has_sha256 {
        return Err(Tcg2LogError::NoSha256Bank);
    }
    let vendor_info_size = event[28 + 4 * n] as usize;
    if event.len() != 29 + 4 * n + vendor_info_size {
        return Err(Tcg2LogError::BadSpecIdSignature);
    }
    Ok((
        SpecIdInfo {
            number_of_algorithms,
            has_sha256,
        },
        pcr,
        event,
        32 + event_size,
    ))
}

/// True when `buf` opens with an all-zero 12-byte record header —
/// Linux's `__calc_tpm2_event_size` terminator: a zero-padded tail
/// ends the log rather than parsing as a (bogus) record.
fn is_zero_record_header(buf: &[u8]) -> bool {
    buf.len() >= 12 && buf[..12].iter().all(|&b| b == 0)
}

/// Parse one `TCG_PCR_EVENT2` record:
///
/// ```text
///   0..4:   pcrIndex
///   4..8:   eventType
///   8..12:  digestCount (must equal `expected_digest_count` when given)
///   12..:   digests[digestCount] { algId u16, digest[digestSize] }
///   ...:    eventSize u32, event[eventSize]
/// ```
///
/// Returns the record and the bytes consumed. `EV_NO_ACTION`
/// records may omit the SHA-256 digest (they are never extended);
/// any other record without one fails with
/// [`Tcg2LogError::NoSha256Bank`].
fn parse_event2_record(
    buf: &[u8],
    expected_digest_count: Option<u32>,
) -> Result<(Tcg2Event<'_>, usize), Tcg2LogError> {
    if buf.len() < 12 {
        return Err(Tcg2LogError::Short);
    }
    let pcr = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    if pcr > MAX_PCR_INDEX {
        return Err(Tcg2LogError::BadPcrIndex);
    }
    let event_type = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    let digest_count = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    match expected_digest_count {
        Some(want) if digest_count != want => return Err(Tcg2LogError::BadDigestCount),
        None if digest_count == 0 => return Err(Tcg2LogError::BadDigestCount),
        _ => {}
    }
    let mut off = 12usize;
    let mut sha256_digest = None;
    for _ in 0..digest_count {
        if buf.len() < off + 2 {
            return Err(Tcg2LogError::Short);
        }
        let alg = u16::from_le_bytes(buf[off..off + 2].try_into().unwrap());
        let size = digest_size(alg).ok_or(Tcg2LogError::BadDigestCount)?;
        off += 2;
        if buf.len() < off + size {
            return Err(Tcg2LogError::Short);
        }
        if alg == TPM_ALG_SHA256 {
            let mut d = [0u8; 32];
            d.copy_from_slice(&buf[off..off + 32]);
            sha256_digest = Some(d);
        }
        off += size;
    }
    if sha256_digest.is_none() && event_type != EV_NO_ACTION {
        return Err(Tcg2LogError::NoSha256Bank);
    }
    if buf.len() < off + 4 {
        return Err(Tcg2LogError::Short);
    }
    let event_size = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
    if event_size > MAX_TCG2_EVENT_SIZE {
        return Err(Tcg2LogError::EventTooLarge);
    }
    off += 4;
    if buf.len() < off + event_size {
        return Err(Tcg2LogError::Short);
    }
    let event = &buf[off..off + event_size];
    Ok((
        Tcg2Event {
            pcr,
            event_type,
            sha256_digest,
            event,
        },
        off + event_size,
    ))
}

/// Parse a whole TCG2 event log: the Spec ID event first, then
/// `TCG_PCR_EVENT2` records to the end of the buffer. Returns the
/// Spec ID info and every record, the Spec ID event first (it is
/// recorded, never extended — see [`EV_NO_ACTION`]).
///
/// An all-zero record header terminates the parse successfully
/// (zero-padded log tail, per Linux); any other trailing bytes
/// that do not form a complete record fail with
/// [`Tcg2LogError::Short`].
pub fn parse_tcg2_log(buf: &[u8]) -> Result<(SpecIdInfo, Vec<Tcg2Event<'_>>), Tcg2LogError> {
    let (info, pcr, event, mut off) = parse_spec_id_event(buf)?;
    let mut events = Vec::new();
    events.push(Tcg2Event {
        pcr,
        event_type: EV_NO_ACTION,
        sha256_digest: None,
        event,
    });
    while off < buf.len() {
        if is_zero_record_header(&buf[off..]) {
            break;
        }
        if events.len() >= MAX_TCG2_LOG_EVENTS {
            return Err(Tcg2LogError::TooManyEvents);
        }
        let (ev, n) = parse_event2_record(&buf[off..], Some(info.number_of_algorithms))?;
        events.push(ev);
        off += n;
    }
    Ok((info, events))
}

/// Parse exactly `number_of_events` `TCG_PCR_EVENT2` records from
/// the body of an `EFI_TCG2_FINAL_EVENTS_TABLE` (the 16-byte header
/// already consumed by the caller). The final table carries no Spec
/// ID event of its own: `expected_digest_count` is the main log's
/// `numberOfAlgorithms` when the main log was parsed (`Some`), and
/// `None` when only the final table is available (each record is
/// then only required to carry at least one digest, and a SHA-256
/// one unless it is `EV_NO_ACTION`).
///
/// `skip_prefix_bytes` is the main log's
/// `final_events_preboot_size` (Linux `tpm_read_log_efi`): the
/// table's leading bytes already present in the main log, skipped
/// whole-record by whole-record and never replayed twice. The
/// prefix must end exactly on a record boundary, else
/// [`Tcg2LogError::BadPrebootSize`].
pub fn parse_final_events(
    buf: &[u8],
    number_of_events: u64,
    expected_digest_count: Option<u32>,
    skip_prefix_bytes: usize,
) -> Result<Vec<Tcg2Event<'_>>, Tcg2LogError> {
    let mut events = Vec::new();
    let mut off = 0usize;
    let mut parsed: u64 = 0;
    let mut skipped_bytes = 0usize;
    while parsed < number_of_events {
        if parsed as usize >= MAX_TCG2_LOG_EVENTS {
            return Err(Tcg2LogError::TooManyEvents);
        }
        if off >= buf.len() {
            return Err(Tcg2LogError::Short);
        }
        let (ev, n) = parse_event2_record(&buf[off..], expected_digest_count)?;
        off += n;
        parsed += 1;
        if skipped_bytes < skip_prefix_bytes {
            if off > skip_prefix_bytes {
                return Err(Tcg2LogError::BadPrebootSize);
            }
            skipped_bytes = off;
            continue;
        }
        events.push(ev);
    }
    if skipped_bytes != skip_prefix_bytes {
        return Err(Tcg2LogError::BadPrebootSize);
    }
    Ok(events)
}

// ── Record sizing (`__calc_tpm2_event_size`) ─────────────────────

/// `sizeof(struct linux_efi_tpm_eventlog)`: `u32 size`,
/// `u32 final_events_preboot_size`, `u8 version`, `u8 log[]`, padded to
/// the `u32` alignment. `log[]` itself starts at byte 9; Linux allocates
/// and reserves this plus `size`.
pub const LINUX_EFI_TPM_EVENTLOG_SIZE: usize = 12;

/// `sizeof(struct tcpa_event)`: `pcr_index`, `event_type`, a SHA-1
/// `pcr_value[20]`, `event_size`, then the event.
const TCPA_EVENT_SIZE: u64 = 32;

/// The longest Spec ID event read to size records: the 32-byte
/// `TCG_PCR_EVENT` header, the 28-byte `TCG_EfiSpecIdEventStruct` head,
/// at most [`MAX_SPEC_ID_ALGORITHMS`] four-byte digest-size entries and a
/// vendor-info block of at most 255 bytes.
pub const SPEC_ID_EVENT_MAX: usize = 32 + 28 + 4 * MAX_SPEC_ID_ALGORITHMS as usize + 1 + 255;

/// The digest-size table of a main log's Spec ID event, by which
/// Linux's `__calc_tpm2_event_size` sizes every `TCG_PCR_EVENT2` record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SpecIdDigestSizes {
    count: usize,
    algs: [(u16, u16); MAX_SPEC_ID_ALGORITHMS as usize],
}

impl SpecIdDigestSizes {
    /// The Spec ID event at the head of `log` (`log_tbl->log`: a
    /// `TCG_PCR_EVENT` whose event is a `TCG_EfiSpecIdEventStruct`).
    /// `None` unless, as `__calc_tpm2_event_size` checks, the header
    /// event is on PCR 0, of type `EV_NO_ACTION`, with an all-zero
    /// digest, and the event carries the "Spec ID Event03" signature and
    /// a non-zero `numberOfAlgorithms`. NARF also refuses more than
    /// [`MAX_SPEC_ID_ALGORITHMS`] and a digest-size table past the
    /// event's end.
    pub fn from_log_head(log: &[u8]) -> Option<Self> {
        let header = log.get(..32)?;
        let pcr = u32::from_le_bytes(header[0..4].try_into().ok()?);
        let event_type = u32::from_le_bytes(header[4..8].try_into().ok()?);
        if pcr != 0 || event_type != EV_NO_ACTION || header[8..28].iter().any(|&b| b != 0) {
            return None;
        }
        let event_size = u32::from_le_bytes(header[28..32].try_into().ok()?) as usize;
        let event = log.get(32..32usize.checked_add(event_size)?)?;
        if event.get(0..16)? != SPEC_ID_SIGNATURE.as_slice() {
            return None;
        }
        let count = u32::from_le_bytes(event.get(24..28)?.try_into().ok()?);
        if count == 0 || count > MAX_SPEC_ID_ALGORITHMS {
            return None;
        }
        let count = count as usize;
        let table = event.get(28..28 + 4 * count)?;
        let mut algs = [(0u16, 0u16); MAX_SPEC_ID_ALGORITHMS as usize];
        for (slot, e) in algs.iter_mut().zip(table.chunks_exact(4)) {
            *slot = (
                u16::from_le_bytes([e[0], e[1]]),
                u16::from_le_bytes([e[2], e[3]]),
            );
        }
        Some(Self { count, algs })
    }

    /// [`Self::from_log_head`] over the log at `log`, read through `read`
    /// (`false` = the range cannot be read): the 32-byte header, then the
    /// whole event, at most [`SPEC_ID_EVENT_MAX`] bytes in all.
    pub fn read_at(log: u64, read: &dyn Fn(u64, &mut [u8]) -> bool) -> Option<Self> {
        let mut buf = [0u8; SPEC_ID_EVENT_MAX];
        if !read(log, &mut buf[..32]) {
            return None;
        }
        let event_size = u32::from_le_bytes(buf[28..32].try_into().ok()?) as usize;
        let len = 32usize
            .checked_add(event_size)
            .filter(|&n| n <= SPEC_ID_EVENT_MAX)?;
        if !read(log.checked_add(32)?, &mut buf[32..len]) {
            return None;
        }
        Self::from_log_head(&buf[..len])
    }

    fn digest_size(&self, alg: u16) -> Option<u64> {
        self.algs[..self.count]
            .iter()
            .find(|(a, _)| *a == alg)
            .map(|&(_, size)| u64::from(size))
    }
}

/// `__calc_tpm2_event_size`: the bytes of the `TCG_PCR_EVENT2` record at
/// `at`, sized with `sizes`, reading firmware memory through `read`
/// (`false` = the range cannot be read). `None` (Linux: 0) when the record
/// cannot be sized: its digest count differs from the Spec ID event's, it
/// names an algorithm the Spec ID event does not declare, or it is a
/// type-0 record with an empty event (the zero-padding terminator). NARF
/// also refuses an unreadable field and an event larger than
/// [`MAX_TCG2_EVENT_SIZE`]. The event body is not read.
pub fn calc_tpm2_event_size(
    sizes: &SpecIdDigestSizes,
    at: u64,
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<u64> {
    // pcrIndex, eventType, digests.count.
    let mut head = [0u8; 12];
    if !read(at, &mut head) {
        return None;
    }
    let event_type = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
    let digests = u32::from_le_bytes([head[8], head[9], head[10], head[11]]);
    if digests as usize != sizes.count {
        return None;
    }
    let mut off = 12u64;
    for _ in 0..digests {
        let mut alg = [0u8; 2];
        if !read(at.checked_add(off)?, &mut alg) {
            return None;
        }
        off += 2 + sizes.digest_size(u16::from_le_bytes(alg))?;
    }
    let mut event_size = [0u8; 4];
    if !read(at.checked_add(off)?, &mut event_size) {
        return None;
    }
    let event_size = u64::from(u32::from_le_bytes(event_size));
    if event_type == 0 && event_size == 0 {
        return None;
    }
    if event_size > MAX_TCG2_EVENT_SIZE as u64 {
        return None;
    }
    Some(off + 4 + event_size)
}

/// `tpm2_calc_event_log_size` (the kernel's `efi_tpm_eventlog_init`): the
/// bytes `count` `TCG_PCR_EVENT2` records starting at `at` occupy, each
/// sized by [`calc_tpm2_event_size`]. `None` (Linux: -1) when any record
/// cannot be sized. NARF also refuses more than [`MAX_TCG2_LOG_EVENTS`]
/// records and a total above [`MAX_TCG2_LOG_BYTES`].
pub fn calc_event_log_size(
    sizes: &SpecIdDigestSizes,
    at: u64,
    count: u64,
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<u64> {
    if count > MAX_TCG2_LOG_EVENTS as u64 {
        return None;
    }
    let mut size = 0u64;
    for _ in 0..count {
        size = size.checked_add(calc_tpm2_event_size(sizes, at.checked_add(size)?, read)?)?;
        if size > MAX_TCG2_LOG_BYTES as u64 {
            return None;
        }
    }
    Some(size)
}

// ── The EFI stub's copy (`efi_retrieve_tcg2_eventlog`) ──────────────

/// What Linux's EFI stub publishes under
/// [`LINUX_EFI_TPM_EVENT_LOG_GUID`] from a `GetEventLog` result
/// (`efi_retrieve_tcg2_eventlog`, drivers/firmware/efi/libstub/tpm.c),
/// before the copy: a `linux_efi_tpm_eventlog` of
/// [`LINUX_EFI_TPM_EVENTLOG_SIZE`] + `log_size` bytes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LinuxEventLogPlan {
    /// The `GetEventLog` format: [`EFI_TCG2_EVENT_LOG_FORMAT_TCG_2`] or
    /// [`EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2`].
    pub version: u8,
    /// `EventLogLocation`: the first entry.
    pub location: u64,
    /// The bytes from the first entry through the end of the last.
    pub log_size: u32,
    /// The bytes of the final-events records already logged when the log
    /// was retrieved (they are in the copied log too).
    pub final_events_preboot_size: u32,
}

impl LinuxEventLogPlan {
    /// Size the log `GetEventLog` returned (`location`, `last_entry`) and
    /// the final-events records already logged, as
    /// `efi_retrieve_tcg2_eventlog` does:
    ///
    /// - no last entry: an empty log, still published;
    /// - a TCG2 log: the last entry sized by `__calc_tpm2_event_size`
    ///   with the first entry's Spec ID event (0 when it cannot be sized,
    ///   so the copy ends at the last entry's start);
    /// - a TCG 1.2 log: `sizeof(struct tcpa_event) + event_size`;
    /// - `final_events_preboot_size`: the final-events table's records
    ///   (`final_table`, TCG2 only), sized one by one until one cannot be.
    ///
    /// `None` when the result cannot be expressed: a last entry before
    /// the first, or a log larger than the `u32` `size` field (Linux would
    /// fail the pool allocation or truncate).
    pub fn new(
        version: u8,
        location: u64,
        last_entry: u64,
        final_table: Option<u64>,
        read: &dyn Fn(u64, &mut [u8]) -> bool,
    ) -> Option<Self> {
        // A TCG2 log opens with the Spec ID event every record is sized
        // by; read only when a record is sized, as the stub does.
        let sizes = || SpecIdDigestSizes::read_at(location, read);
        let log_size = if last_entry == 0 {
            0
        } else {
            let last_size = if version > EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2 {
                sizes()
                    .and_then(|sizes| calc_tpm2_event_size(&sizes, last_entry, read))
                    .unwrap_or(0)
            } else {
                let mut event_size = [0u8; 4];
                if read(last_entry.checked_add(28)?, &mut event_size) {
                    TCPA_EVENT_SIZE + u64::from(u32::from_le_bytes(event_size))
                } else {
                    0
                }
            };
            last_entry.checked_sub(location)?.checked_add(last_size)?
        };
        let mut preboot = 0u64;
        if let Some(table) = final_table {
            let mut nr = [0u8; 8];
            let nr = if read(table.checked_add(8)?, &mut nr) {
                u64::from_le_bytes(nr)
            } else {
                0
            };
            let events = table.checked_add(16)?;
            if let Some(sizes) = (nr != 0).then(sizes).flatten() {
                for _ in 0..nr.min(MAX_TCG2_LOG_EVENTS as u64) {
                    let Some(size) = events
                        .checked_add(preboot)
                        .and_then(|at| calc_tpm2_event_size(&sizes, at, read))
                    else {
                        break;
                    };
                    preboot += size;
                }
            }
        }
        Some(Self {
            version,
            location,
            log_size: u32::try_from(log_size).ok()?,
            final_events_preboot_size: u32::try_from(preboot).ok()?,
        })
    }

    /// The pool allocation the stub makes: `sizeof(*log_tbl) + log_size`.
    pub fn table_size(&self) -> usize {
        LINUX_EFI_TPM_EVENTLOG_SIZE + self.log_size as usize
    }

    /// Fill `table` ([`Self::table_size`] bytes) as the stub does: zero
    /// it, write `size`, `final_events_preboot_size` and `version`, and
    /// copy the log into `log[]` (byte 9) through `read`. `false` when
    /// `table` is the wrong size or the log cannot be read.
    pub fn fill(&self, table: &mut [u8], read: &dyn Fn(u64, &mut [u8]) -> bool) -> bool {
        if table.len() != self.table_size() {
            return false;
        }
        table.fill(0);
        table[0..4].copy_from_slice(&self.log_size.to_le_bytes());
        table[4..8].copy_from_slice(&self.final_events_preboot_size.to_le_bytes());
        table[8] = self.version;
        let log = &mut table[9..9 + self.log_size as usize];
        log.is_empty() || read(self.location, log)
    }
}
