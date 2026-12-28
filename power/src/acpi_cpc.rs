// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the ACPI processor objects say of the CPUs' performance (Linux
//! `drivers/acpi/cppc_acpi.c`): the `_CPC` package and the capabilities in it.
//!
//! How a register is read differs between the architectures, so the caller
//! does it.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_aml::{NodeKind, Value};
use narf_filesystem::FsError;

/// `enum cppc_regs`: the positions of the registers.
pub const HIGHEST_PERF: usize = 0;
pub const NOMINAL_PERF: usize = 1;
pub const LOW_NON_LINEAR_PERF: usize = 2;
pub const LOWEST_PERF: usize = 3;
pub const GUARANTEED_PERF: usize = 4;
pub const DESIRED_PERF: usize = 5;
pub const MIN_PERF: usize = 6;
pub const MAX_PERF: usize = 7;
pub const CTR_WRAP_TIME: usize = 10;
pub const REFERENCE_CTR: usize = 11;
pub const DELIVERED_CTR: usize = 12;
pub const PERF_LIMITED: usize = 13;
pub const ENABLE: usize = 14;
pub const AUTO_SEL_ENABLE: usize = 15;
pub const AUTO_ACT_WINDOW: usize = 16;
pub const ENERGY_PERF: usize = 17;
pub const REFERENCE_PERF: usize = 18;
pub const LOWEST_FREQ: usize = 19;
pub const NOMINAL_FREQ: usize = 20;
pub const OSPM_NOMINAL_PERF: usize = 21;
pub const RESOURCE_PRIORITY: usize = 22;
/// `MAX_CPC_REG_ENT`: the registers of revision 4.
pub const CPC_REGS: usize = RESOURCE_PRIORITY + 1;

/// `REG_OPTIONAL`: the registers that a CPU need not have.
pub(crate) const OPTIONAL: u32 = 0x007f_c7d0;

/// The ACPI address space ids of memory, functional fixed hardware and a PCC
/// subspace.
pub const SPACE_SYSTEM_MEMORY: u8 = 0;
pub const SPACE_FFH: u8 = 0x7f;
pub const SPACE_PLATFORM_COMM: u8 = 0x0a;

/// `struct cpc_reg`: a Generic Register descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpcReg {
    pub space_id: u8,
    pub bit_width: u8,
    pub bit_offset: u8,
    pub access_width: u8,
    pub address: u64,
}

/// `struct cpc_register_resource`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpcEntry {
    Integer(u64),
    Register(CpcReg),
}

impl CpcEntry {
    /// `CPC_SUPPORTED`.
    pub(crate) fn supported(self) -> bool {
        match self {
            CpcEntry::Integer(v) => v != 0,
            CpcEntry::Register(reg) => !is_null(reg),
        }
    }
}

/// `IS_NULL_REG`.
pub(crate) fn is_null(reg: CpcReg) -> bool {
    reg.space_id == SPACE_SYSTEM_MEMORY
        && reg.address == 0
        && reg.bit_width == 0
        && reg.bit_offset == 0
        && reg.access_width == 0
}

/// A decoded `_CPC` (`struct cpc_desc`). `None` for a register that its revision
/// does not have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cpc {
    pub revision: u8,
    pub(crate) regs: [Option<CpcEntry>; CPC_REGS],
}

/// `cpc_integer_entry_valid`: whether the register at `at` can be the integer
/// `value`. A 0 stands for an optional register that is not there.
fn integer_entry_valid(at: usize, value: u64) -> bool {
    match at {
        HIGHEST_PERF | NOMINAL_PERF | LOW_NON_LINEAR_PERF | LOWEST_PERF | REFERENCE_PERF
        | LOWEST_FREQ | NOMINAL_FREQ => value <= u64::from(u32::MAX),
        CTR_WRAP_TIME => true,
        AUTO_SEL_ENABLE => value <= 1,
        DESIRED_PERF => value == 0,
        _ => value == 0 && OPTIONAL & (1 << at) != 0,
    }
}

/// `acpi_cppc_processor_probe`'s package checks: NumEntries and Revision
/// integers, a revision of at least 2 with its exact entry count (a later
/// revision must be a superset of v4), and each entry an integer that can stand
/// there or a 12-byte Generic Register descriptor. The resource priorities of
/// revision 4 are a package, which counts as not there.
pub fn decode_cpc(value: &Value) -> Option<Cpc> {
    let Value::Package(package) = value else {
        return None;
    };
    if package.len() < 2 {
        return None;
    }
    let Value::Integer(num_ent) = package[0] else {
        return None;
    };
    let Value::Integer(revision) = package[1] else {
        return None;
    };
    if num_ent < 2 || num_ent > package.len() as u64 || !(2..=0xff).contains(&revision) {
        return None;
    }
    let mut num_ent = num_ent as usize;
    match revision {
        2 if num_ent != 21 => return None,
        3 if num_ent != 23 => return None,
        4 if num_ent != 25 => return None,
        r if r > 4 && num_ent <= 25 => return None,
        r if r > 4 => num_ent = 25,
        _ => {}
    }
    let mut regs = [None; CPC_REGS];
    for (i, entry) in package[2..num_ent].iter().enumerate() {
        let decoded = match entry {
            Value::Integer(v) if integer_entry_valid(i, *v) => CpcEntry::Integer(*v),
            Value::Buffer(b) => {
                // cpc_reg: descriptor 0x82, length 12, then the GAS.
                if b.len() < 15 || b[0] != 0x82 || u16::from_le_bytes([b[1], b[2]]) != 12 {
                    return None;
                }
                let reg = CpcReg {
                    space_id: b[3],
                    bit_width: b[4],
                    bit_offset: b[5],
                    access_width: b[6],
                    address: u64::from_le_bytes(b[7..15].try_into().ok()?),
                };
                // A preference is a number up to 255.
                if i == ENERGY_PERF && reg.bit_width < 8 && !is_null(reg) {
                    return None;
                }
                CpcEntry::Register(reg)
            }
            Value::Package(_) if i == RESOURCE_PRIORITY => CpcEntry::Integer(0),
            _ => return None,
        };
        if let Some(slot) = regs.get_mut(i) {
            *slot = Some(decoded);
        }
    }
    Some(Cpc {
        revision: revision as u8,
        regs,
    })
}

/// Why a `_CPC` value cannot be shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CppcError {
    /// `cppc_get_perf_caps`' sanity checks failed (`-EFAULT`).
    Invalid,
    /// The register lives where the caller cannot reach.
    ///
    /// LINUX-GAP: for a sysfs read on x86 that is PCC, memory, or an MSR other than
    /// the cached CAP1.
    Unreadable,
    /// The CPU does not have the register (`-EOPNOTSUPP`).
    Unsupported,
    /// The platform did not do it (`-EIO`).
    Io,
}

impl CppcError {
    /// The errno of a file that shows a value.
    pub(crate) fn errno(self) -> FsError {
        match self {
            Self::Invalid | Self::Unreadable => FsError::BadAddress,
            Self::Unsupported => FsError::OperationNotSupported,
            Self::Io => FsError::Io(narf_block::BlockError::IOError),
        }
    }
}

/// `struct cppc_perf_caps`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerfCaps {
    pub highest_perf: u64,
    pub nominal_perf: u64,
    pub lowest_perf: u64,
    pub lowest_nonlinear_perf: u64,
    pub guaranteed_perf: u64,
    pub reference_perf: u64,
    pub lowest_freq: u64,
    pub nominal_freq: u64,
}

/// One `struct cppc_perf_caps` member.
pub(crate) type PerfCapsField = fn(&PerfCaps) -> u64;

/// The files of `cpuN/acpi_cppc/` that show a capability (`cppc_attrs`).
pub(crate) const CAPABILITY_FILES: [(&str, PerfCapsField); 8] = [
    ("reference_perf", |c| c.reference_perf),
    ("highest_perf", |c| c.highest_perf),
    ("lowest_perf", |c| c.lowest_perf),
    ("lowest_nonlinear_perf", |c| c.lowest_nonlinear_perf),
    ("guaranteed_perf", |c| c.guaranteed_perf),
    ("nominal_perf", |c| c.nominal_perf),
    ("nominal_freq", |c| c.nominal_freq),
    ("lowest_freq", |c| c.lowest_freq),
];

/// `drivers/acpi/cppc_acpi.c::cppc_get_perf_caps`. `read` gives the value of a
/// register (`cpc_read`).
pub(crate) fn perf_caps_with(
    cpc: &Cpc,
    read: &dyn Fn(CpcReg) -> Result<u64, CppcError>,
) -> Result<PerfCaps, CppcError> {
    let reg = |i: usize| cpc.regs[i];
    let cpc_read = |entry: Option<CpcEntry>| match entry {
        Some(CpcEntry::Integer(value)) => Ok(value),
        Some(CpcEntry::Register(reg)) => read(reg),
        None => Err(CppcError::Unreadable),
    };
    let high = cpc_read(reg(HIGHEST_PERF))?;
    let low = cpc_read(reg(LOWEST_PERF))?;
    let nom = cpc_read(reg(NOMINAL_PERF))?;
    // An unsupported reference perf is the nominal one.
    let reference = match reg(REFERENCE_PERF).filter(|e| e.supported()) {
        Some(entry) => cpc_read(Some(entry))?,
        None => nom,
    };
    let guaranteed_entry = reg(GUARANTEED_PERF).filter(|e| match e {
        CpcEntry::Register(r) => !is_null(*r),
        CpcEntry::Integer(_) => false,
    });
    let guaranteed = match guaranteed_entry {
        Some(entry) => cpc_read(Some(entry))?,
        None => 0,
    };
    let min_nonlinear = cpc_read(reg(LOW_NON_LINEAR_PERF))?;
    let max = u64::from(u32::MAX);
    if high == 0
        || low == 0
        || nom == 0
        || reference == 0
        || min_nonlinear == 0
        || high > max
        || low > max
        || guaranteed > max
        || nom > max
        || reference > max
        || min_nonlinear > max
        || high < min_nonlinear
        || min_nonlinear < low
        || (guaranteed_entry.is_some() && (guaranteed < low || guaranteed > high))
    {
        return Err(CppcError::Invalid);
    }
    let optional = |i: usize| match reg(i).filter(|e| e.supported()) {
        Some(entry) => cpc_read(Some(entry)),
        None => Ok(0),
    };
    let low_f = optional(LOWEST_FREQ)?;
    let nom_f = optional(NOMINAL_FREQ)?;
    if low_f > max
        || nom_f > max
        || (low_f != 0
            && nom_f != 0
            && (nom_f < low_f || nom < low || (nom_f != low_f && nom == low)))
    {
        return Err(CppcError::Invalid);
    }
    Ok(PerfCaps {
        highest_perf: high,
        nominal_perf: nom,
        lowest_perf: low,
        lowest_nonlinear_perf: min_nonlinear,
        guaranteed_perf: guaranteed,
        reference_perf: reference,
        lowest_freq: low_f,
        nominal_freq: nom_f,
    })
}

/// Each processor object's ACPI path and its number in the MADT (Processor
/// ProcID or ACPI0007 `_UID`).
pub(crate) fn processor_objects() -> Vec<(String, u32)> {
    let mut nodes = Vec::new();
    narf_aml::for_each_node_of_kind(NodeKind::Processor, |node| nodes.push(node.clone()));
    narf_aml::for_each_device(|node| {
        if narf_aml::device_hid(&node.path).as_deref() == Some("ACPI0007") {
            nodes.push(node.clone());
        }
    });
    nodes
        .into_iter()
        .filter_map(|node| {
            let uid = match node.processor_id {
                Some(id) => u32::from(id),
                None => match narf_aml::eval::strict::evaluate_object(
                    &format!("{}._UID", node.path),
                    &[],
                )
                .ok()?
                {
                    Value::Integer(uid) => u32::try_from(uid).ok()?,
                    _ => return None,
                },
            };
            Some((node.path.to_string(), uid))
        })
        .collect()
}
