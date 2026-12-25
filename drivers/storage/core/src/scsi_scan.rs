// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/scsi/scsi_scan.c (scsi_probe_lun, scsi_report_lun_scan,
//   scsi_sequential_lun_scan) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/scsi_scan.c
// Modified 2026-12-24: rewritten in Rust for NARF; finds the logical units of
// one target and leaves attaching them to the caller.
// Linux kernel credits: see LICENSES.md.

//! Which logical units a target has.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_block::scsi as t10;
use narf_io::DmaBuffer;
use narf_lib::id::DomainId;

use crate::scsi_cmd::{DataDir, HostStatus, ScsiCmd};
use crate::scsi_disk::ScsiHost;

/// Room for the units [`units`] can name: a header, and eight bytes each.
const LIST: usize = 8 + 8 * 256;
/// Units that an older target is asked for one by one.
const OLD_LUNS: u8 = 8;
/// Linux `SCSI_REPORT_LUNS_TIMEOUT`.
const REPORT_MS: u64 = 30_000;

/// Why the units of a target are not known.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ScanError {
    /// No target answers.
    NoTarget,
    /// One may be there, but it could not be asked.
    Unknown,
}

/// The logical units of a target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Units {
    pub luns: Vec<u8>,
    /// There are no others. If not, some of them could not be asked.
    pub complete: bool,
}

/// Why a command got no data.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum No {
    Target,
    /// The unit knows no such command, or the target no such unit.
    Refused,
    Unknown,
}

impl From<No> for ScanError {
    fn from(why: No) -> Self {
        match why {
            No::Target => Self::NoTarget,
            No::Refused | No::Unknown => Self::Unknown,
        }
    }
}

/// Send `cdb`, which reads up to `len` bytes, until it goes well or the target
/// has said three times that it does not.
fn ask(
    host: &dyn ScsiHost,
    (target, lun): (u32, u8),
    cdb: &[u8],
    buf: &Arc<DmaBuffer>,
    len: usize,
    ms: u64,
) -> Result<Vec<u8>, No> {
    let mut why = No::Unknown;
    for _ in 0..3 {
        // SAFETY: no command is under way with the buffer, `len` bytes long
        // at least.
        unsafe { core::ptr::write_bytes(buf.cpu_mut_ptr::<u8>(), 0, len) };
        let c = ScsiCmd::new(target, lun, cdb, ms).with_buffer(DataDir::In, buf, len);
        let r = host.execute(&c);
        match r.host {
            HostStatus::Ok if r.status == t10::STATUS_GOOD => {
                let got = len.saturating_sub(r.resid as usize);
                let mut b = alloc::vec![0; got];
                // SAFETY: the command ended; `got` bytes lie in the buffer.
                unsafe {
                    core::ptr::copy_nonoverlapping(buf.cpu_ptr::<u8>(), b.as_mut_ptr(), got);
                }
                return Ok(b);
            }
            HostStatus::NoConnect => return Err(No::Target),
            HostStatus::Offline => return Err(No::Unknown),
            // A unit attention, most likely; the next try gets past it.
            _ => {
                let refused = |s: &crate::scsi_cmd::Sense| s.key == t10::SENSE_KEY_ILLEGAL_REQUEST;
                why = if r.sense.as_ref().is_some_and(refused) {
                    No::Refused
                } else {
                    No::Unknown
                };
            }
        }
    }
    Err(why)
}

/// The unit numbers in REPORT LUNS data that fit a byte. The others name
/// units that an adapter with 256 of them per target cannot reach.
pub fn parse_luns(b: &[u8]) -> Vec<u8> {
    let Some((head, list)) = b.split_first_chunk::<8>() else {
        return Vec::new();
    };
    let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
    let mut luns: Vec<u8> = list[..len.min(list.len())]
        .chunks_exact(8)
        // Peripheral device addressing, on the target's own bus.
        .filter(|l| l[0] == 0 && l[2..].iter().all(|b| *b == 0))
        .map(|l| l[1])
        .collect();
    luns.sort_unstable();
    luns.dedup();
    luns
}

/// The logical units that exist at `target`: all that it reports, or, of a
/// target too old for that, those from zero on that answer to INQUIRY.
/// Process context.
pub fn units(host: &dyn ScsiHost, target: u32) -> Result<Units, ScanError> {
    let buf = narf_io::dma_alloc_coherent(host.dma(), LIST, DomainId::DRIVER_0)
        .map_err(|_| ScanError::Unknown)?;
    let buf = Arc::new(buf);
    let inquire = |lun| {
        let cdb = t10::inquiry(false, 0, 36);
        let b = ask(host, (target, lun), &cdb, &buf, 36, 5_000)?;
        t10::InquiryData::parse(&b).map_err(|_| No::Unknown)
    };
    let first = inquire(0)?;
    let there = |i: &t10::InquiryData| i.peripheral_qualifier == 0;
    let mut complete = true;
    // ANSI SCSI-3 and later know REPORT LUNS.
    let modern = first.spc_version & 7 >= 3;
    if modern {
        let mut cdb = [0u8; 12];
        cdb[0] = t10::OP_REPORT_LUNS;
        cdb[6..10].copy_from_slice(&(LIST as u32).to_be_bytes());
        match ask(host, (target, 0), &cdb, &buf, LIST, REPORT_MS) {
            Ok(b) => {
                let mut luns = parse_luns(&b);
                // It is there whatever the list says.
                if there(&first) && luns.first() != Some(&0) {
                    luns.insert(0, 0);
                }
                return Ok(Units { luns, complete });
            }
            // It would have known better than the search below does.
            Err(why) => complete = why == No::Refused,
        }
    }
    if !there(&first) {
        return Ok(Units {
            luns: Vec::new(),
            complete,
        });
    }
    let mut luns = alloc::vec![0];
    let last = if modern { u8::MAX } else { OLD_LUNS - 1 };
    for lun in 1..=last {
        match inquire(lun) {
            Ok(i) if there(&i) => luns.push(lun),
            Ok(_) | Err(No::Target | No::Refused) => break,
            Err(No::Unknown) => {
                complete = false;
                break;
            }
        }
    }
    Ok(Units { luns, complete })
}
