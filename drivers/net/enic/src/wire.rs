// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Grounded vNIC wire formats for the Cisco VIC (`enic`) datapath
//! programme (#3948, slice 1).
//!
//! Every constant and layout here is transcribed from Linux
//! `drivers/net/ethernet/cisco/enic/` (`vnic_resource.h`,
//! `vnic_devcmd.h`, `vnic_dev.h`, `wq_enet_desc.h`,
//! `rq_enet_desc.h`, `cq_desc.h`, `cq_enet_desc.h`, `enic_res.h`,
//! and the discovery/devcmd logic in `vnic_dev.c`); the spec in
//! `drivers/net/specification/enic.md` attributes each group.
//! Nothing is invented: where Linux leaves a value to firmware
//! (queue counts, BAR offsets) this module only parses and bounds
//! it.
//!
//! This module is pure `core` code compiled into **both** builds
//! (built-in and loadable `.ko`), following the mlx4 shared-engine
//! shape, so the module build carries the same encodings the
//! built-in build fixture-tests. It performs no I/O, allocates
//! nothing, and is not yet wired to probe: probe still refuses
//! honestly (see `enic.rs`) until the BAR/MMIO/DMA bring-up slice
//! lands and can be validated. No hardware claim is made.

/// Cisco PCI vendor id (Linux `PCI_VENDOR_ID_CISCO`).
pub const PCI_VENDOR_CISCO: u16 = 0x1137;
/// Ethernet vNIC device id (Linux `PCI_DEVICE_ID_CISCO_VIC_ENET`,
/// the sole entry in Linux `enic_id_table`).
pub const PCI_DEVICE_VIC_ENET: u16 = 0x0043;

// ── Resource table (Linux `vnic_resource.h`, `vnic_dev.c`) ─────────

/// `VNIC_RES_MAGIC` — `'vnic'` little-endian in BAR0.
pub const VNIC_RES_MAGIC: u32 = 0x766e_6963;
/// `VNIC_RES_VERSION`.
pub const VNIC_RES_VERSION: u32 = 0;
/// `MGMTVNIC_MAGIC` — `'MGMT'`, the management-vNIC header variant.
pub const MGMTVNIC_MAGIC: u32 = 0x544d_474d;
/// `MGMTVNIC_VERSION`.
pub const MGMTVNIC_VERSION: u32 = 0;
/// `VNIC_RES_STRIDE`: bytes per indexed resource (WQ/RQ/CQ/INTR).
pub const VNIC_RES_STRIDE: u32 = 128;
/// `sizeof(struct vnic_resource_header)` (`magic` + `version`).
pub const RES_HEADER_LEN: usize = 8;
/// `sizeof(struct mgmt_barmap_hdr)`.
pub const MGMT_HEADER_LEN: usize = 28;
/// `sizeof(struct vnic_resource)` (`type`, `bar`, `pad[2]`,
/// `bar_offset`, `count`).
pub const RES_ENTRY_LEN: usize = 12;

/// vNIC resource types (Linux `enum vnic_res_type`). Values are the
/// wire encoding; unlisted values are reserved/other-function
/// resources Linux skips during discovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ResType {
    /// `RES_TYPE_EOL` — end of the resource list.
    Eol = 0,
    /// `RES_TYPE_WQ` — work (TX) queues, stride-indexed.
    Wq = 1,
    /// `RES_TYPE_RQ` — receive queues, stride-indexed.
    Rq = 2,
    /// `RES_TYPE_CQ` — completion queues, stride-indexed.
    Cq = 3,
    /// `RES_TYPE_NIC_CFG` — Ethernet NIC config registers.
    NicCfg = 5,
    /// `RES_TYPE_INTR_CTRL` — interrupt control table.
    IntrCtrl = 10,
    /// `RES_TYPE_INTR_TABLE` — MSI/MSI-X interrupt table.
    IntrTable = 11,
    /// `RES_TYPE_INTR_PBA` — MSI/MSI-X pending-bit array.
    IntrPba = 12,
    /// `RES_TYPE_INTR_PBA_LEGACY` — legacy interrupt status.
    IntrPbaLegacy = 13,
    /// `RES_TYPE_DEVCMD` — devcmd1 command region.
    Devcmd = 16,
    /// `RES_TYPE_PASS_THRU_PAGE`.
    PassThruPage = 17,
    /// `RES_TYPE_SUBVNIC`.
    Subvnic = 18,
    /// `RES_TYPE_MQ_WQ` — multi-queue work queues.
    MqWq = 19,
    /// `RES_TYPE_MQ_RQ` — multi-queue receive queues.
    MqRq = 20,
    /// `RES_TYPE_MQ_CQ` — multi-queue completion queues.
    MqCq = 21,
    /// `RES_TYPE_DEVCMD2` — devcmd2 device-control region.
    Devcmd2 = 24,
    /// `RES_TYPE_SRIOV_INTR` — SR-IOV VF interrupt.
    SriovIntr = 45,
    /// `RES_TYPE_ADMIN_WQ` — admin-channel work queue.
    AdminWq = 49,
    /// `RES_TYPE_ADMIN_RQ` — admin-channel receive queue.
    AdminRq = 50,
    /// `RES_TYPE_ADMIN_CQ` — admin-channel completion queue.
    AdminCq = 51,
}

impl ResType {
    /// Decode a wire type byte; `None` for reserved values Linux
    /// discovery skips (`default: continue` in `vnic_dev.c`).
    pub fn from_wire(value: u8) -> Option<Self> {
        Some(match value {
            0 => Self::Eol,
            1 => Self::Wq,
            2 => Self::Rq,
            3 => Self::Cq,
            5 => Self::NicCfg,
            10 => Self::IntrCtrl,
            11 => Self::IntrTable,
            12 => Self::IntrPba,
            13 => Self::IntrPbaLegacy,
            16 => Self::Devcmd,
            17 => Self::PassThruPage,
            18 => Self::Subvnic,
            19 => Self::MqWq,
            20 => Self::MqRq,
            21 => Self::MqCq,
            24 => Self::Devcmd2,
            45 => Self::SriovIntr,
            49 => Self::AdminWq,
            50 => Self::AdminRq,
            51 => Self::AdminCq,
            _ => return None,
        })
    }

    /// Whether each of the `count` instances occupies
    /// [`VNIC_RES_STRIDE`] bytes (Linux discovery's first switch arm
    /// plus the admin queues `vnic_dev_get_res` stride-indexes).
    pub fn is_stride_indexed(self) -> bool {
        matches!(
            self,
            Self::Wq
                | Self::Rq
                | Self::Cq
                | Self::IntrCtrl
                | Self::AdminWq
                | Self::AdminRq
                | Self::AdminCq
        )
    }

    /// Whether Linux discovery bounds-checks and records this type
    /// at all. Types outside both switch arms in
    /// `vnic_dev_discover_res` are skipped, never recorded.
    pub fn is_recorded(self) -> bool {
        self.is_stride_indexed()
            || matches!(
                self,
                Self::IntrPbaLegacy | Self::Devcmd | Self::Devcmd2 | Self::SriovIntr
            )
    }
}

/// One parsed `struct vnic_resource` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resource {
    /// Resource type.
    pub kind: ResType,
    /// BAR index the resource lives in.
    pub bar: u8,
    /// Byte offset within that BAR.
    pub bar_offset: u32,
    /// Instance count (stride-indexed types) or byte length
    /// (devcmd-class types), exactly as Linux interprets it.
    pub count: u32,
}

impl Resource {
    /// Byte length the resource occupies in its BAR, following
    /// Linux discovery: `count * VNIC_RES_STRIDE` for
    /// stride-indexed types, `count` bytes otherwise. `None` on
    /// overflow (Linux would wrap `u32`; we refuse instead).
    pub fn byte_len(self) -> Option<u32> {
        if self.kind.is_stride_indexed() {
            self.count.checked_mul(VNIC_RES_STRIDE)
        } else {
            Some(self.count)
        }
    }

    /// Whether the resource fits inside a BAR of `bar_len` bytes
    /// (Linux: `len + bar_offset > bar[bar_num].len` is `-EINVAL`).
    pub fn fits_in_bar(self, bar_len: u64) -> bool {
        match self.byte_len() {
            Some(len) => u64::from(self.bar_offset) + u64::from(len) <= bar_len,
            None => false,
        }
    }
}

/// Why a BAR0 resource table was refused during admission parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResError {
    /// Buffer shorter than the header Linux requires
    /// (`VNIC_MAX_RES_HDR_SIZE` is checked against BAR0 length).
    TooShort,
    /// Neither the vNIC nor the management magic/version matched.
    BadMagic,
    /// No `RES_TYPE_EOL` terminator inside the supplied window;
    /// Linux walks MMIO until EOL, we bound the walk instead.
    Unterminated,
}

/// Parsed BAR0 header: which variant, and where entries start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResHeader {
    /// True for the `MGMTVNIC_MAGIC` management-vNIC header.
    pub management: bool,
    /// Byte offset of the first `vnic_resource` entry.
    pub entries_offset: usize,
}

/// Parse the BAR0 resource header from its first bytes, mirroring
/// `vnic_dev_discover_res`: vNIC magic/version, else management
/// magic/version, else refuse.
pub fn parse_res_header(bar0: &[u8]) -> Result<ResHeader, ResError> {
    if bar0.len() < RES_HEADER_LEN {
        return Err(ResError::TooShort);
    }
    let magic = u32::from_le_bytes([bar0[0], bar0[1], bar0[2], bar0[3]]);
    let version = u32::from_le_bytes([bar0[4], bar0[5], bar0[6], bar0[7]]);
    if magic == VNIC_RES_MAGIC && version == VNIC_RES_VERSION {
        Ok(ResHeader {
            management: false,
            entries_offset: RES_HEADER_LEN,
        })
    } else if magic == MGMTVNIC_MAGIC && version == MGMTVNIC_VERSION {
        if bar0.len() < MGMT_HEADER_LEN {
            return Err(ResError::TooShort);
        }
        Ok(ResHeader {
            management: true,
            entries_offset: MGMT_HEADER_LEN,
        })
    } else {
        Err(ResError::BadMagic)
    }
}

/// Parse one resource entry at `offset`; `Ok(None)` at the EOL
/// terminator. Reserved type bytes decode to `Ok(None)`-skippable
/// entries only via [`ResType::from_wire`]; here they are returned
/// as [`ResError::Unterminated`]-free skips by the caller using
/// [`parse_res_entry_raw`].
pub fn parse_res_entry(bar0: &[u8], offset: usize) -> Result<Option<Resource>, ResError> {
    let (kind, bar, bar_offset, count) = parse_res_entry_raw(bar0, offset)?;
    match ResType::from_wire(kind) {
        Some(ResType::Eol) => Ok(None),
        Some(kind) => Ok(Some(Resource {
            kind,
            bar,
            bar_offset,
            count,
        })),
        // Reserved type: Linux skips it; surface it as a recorded
        // nothing by returning an EOL-shaped refusal the walker
        // distinguishes via the raw byte. Callers that walk use
        // `walk_resources`, which handles skips internally.
        None => Err(ResError::Unterminated),
    }
}

/// Raw entry fields `(type, bar, bar_offset, count)`.
pub fn parse_res_entry_raw(bar0: &[u8], offset: usize) -> Result<(u8, u8, u32, u32), ResError> {
    let end = offset
        .checked_add(RES_ENTRY_LEN)
        .ok_or(ResError::TooShort)?;
    let entry = bar0.get(offset..end).ok_or(ResError::TooShort)?;
    Ok((
        entry[0],
        entry[1],
        u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]),
        u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]),
    ))
}

/// Admission summary of a resource table: the resources a polled
/// single-queue-pair datapath needs, as Linux discovery records
/// them. Absent resources stay `None`; nothing is defaulted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResTable {
    /// Management-vNIC header variant was present.
    pub management: bool,
    /// `RES_TYPE_WQ` (TX queues).
    pub wq: Option<Resource>,
    /// `RES_TYPE_RQ` (RX queues).
    pub rq: Option<Resource>,
    /// `RES_TYPE_CQ` (completion queues).
    pub cq: Option<Resource>,
    /// `RES_TYPE_INTR_CTRL`.
    pub intr_ctrl: Option<Resource>,
    /// `RES_TYPE_DEVCMD` (devcmd1 region).
    pub devcmd: Option<Resource>,
    /// `RES_TYPE_DEVCMD2` (devcmd2 region; Linux prefers it and
    /// falls back to devcmd1 — see spec).
    pub devcmd2: Option<Resource>,
}

impl ResTable {
    /// Whether the minimum datapath resources are present: at
    /// least one WQ, RQ and CQ plus a devcmd region (either
    /// generation). This is admission only — presence does not
    /// prove firmware will accept OPEN/INIT/ENABLE.
    pub const fn admits_datapath(self) -> bool {
        let queues = matches!(self.wq, Some(r) if r.count > 0)
            && matches!(self.rq, Some(r) if r.count > 0)
            && matches!(self.cq, Some(r) if r.count > 0);
        queues && (self.devcmd.is_some() || self.devcmd2.is_some())
    }
}

/// Walk a BAR0 resource table exactly as Linux discovery does:
/// entries until EOL, reserved/unrecorded types skipped, later
/// entries overwriting earlier ones of the same type. The walk is
/// bounded by the supplied window (Linux trusts MMIO; a bounded
/// refusal is safer than an unbounded walk).
pub fn walk_resources(bar0: &[u8]) -> Result<ResTable, ResError> {
    let header = parse_res_header(bar0)?;
    let mut table = ResTable {
        management: header.management,
        ..ResTable::default()
    };
    let mut offset = header.entries_offset;
    loop {
        let (kind, bar, bar_offset, count) = match parse_res_entry_raw(bar0, offset) {
            Ok(fields) => fields,
            Err(ResError::TooShort) => return Err(ResError::Unterminated),
            Err(e) => return Err(e),
        };
        offset += RES_ENTRY_LEN;
        let Some(kind) = ResType::from_wire(kind) else {
            continue; // reserved: Linux `default: continue`
        };
        if kind == ResType::Eol {
            return Ok(table);
        }
        if !kind.is_recorded() {
            continue;
        }
        let resource = Resource {
            kind,
            bar,
            bar_offset,
            count,
        };
        match kind {
            ResType::Wq => table.wq = Some(resource),
            ResType::Rq => table.rq = Some(resource),
            ResType::Cq => table.cq = Some(resource),
            ResType::IntrCtrl => table.intr_ctrl = Some(resource),
            ResType::Devcmd => table.devcmd = Some(resource),
            ResType::Devcmd2 => table.devcmd2 = Some(resource),
            _ => {}
        }
    }
}

// ── devcmd1 (Linux `vnic_devcmd.h`, `_vnic_dev_cmd` in `vnic_dev.c`) ─

/// `VNIC_DEVCMD_NARGS`: argument registers per devcmd.
pub const DEVCMD_NARGS: usize = 15;
/// `sizeof(struct vnic_devcmd)`: `status`, `cmd`, `args[15]`
/// (power-of-two sized for the I/O BAR, per the Linux comment).
pub const DEVCMD_REGION_LEN: usize = 128;
/// Byte offset of `status` in the devcmd region (read-only).
pub const DEVCMD_STATUS_OFFSET: u32 = 0;
/// Byte offset of `cmd` in the devcmd region.
pub const DEVCMD_CMD_OFFSET: u32 = 4;
/// Byte offset of `args[0]`; each arg is a little-endian `u64`
/// (Linux `writeq`/`readq` split into two 32-bit accesses).
pub const DEVCMD_ARGS_OFFSET: u32 = 8;

/// `STAT_BUSY`: command in progress; all other registers read-only.
pub const STAT_BUSY: u32 = 1 << 0;
/// `STAT_ERROR`: last command failed, error code in `args[0]`.
pub const STAT_ERROR: u32 = 1 << 1;

/// Direction bits (host perspective), `_CMD_DIR_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum CmdDir {
    /// `_CMD_DIR_NONE`.
    None = 0,
    /// `_CMD_DIR_WRITE` — args written before the cmd register.
    Write = 1,
    /// `_CMD_DIR_READ` — args read back after completion.
    Read = 2,
    /// `_CMD_DIR_RW`.
    Rw = 3,
}

/// A devcmd1 command word, encoded exactly as Linux `_CMDCF`:
/// `nr` bits 0..14, vtype bits 14..24, flags bits 24..30,
/// direction bits 30..32.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevCmd(pub u32);

impl DevCmd {
    /// `_CMD_VTYPE_ENET`.
    pub const VTYPE_ENET: u32 = 1;
    /// `_CMD_VTYPE_ALL` (ENET | FC | SCSI).
    pub const VTYPE_ALL: u32 = 1 | 2 | 4;
    /// `_CMD_FLAGS_NOWAIT`: return as soon as the cmd is posted.
    pub const FLAG_NOWAIT: u32 = 1;

    /// Encode `_CMDCF(dir, flags, vtype, nr)`.
    pub const fn encode(dir: CmdDir, flags: u32, vtype: u32, nr: u32) -> Self {
        Self(
            ((dir as u32) << 30) | ((flags & 0x3f) << 24) | ((vtype & 0x3ff) << 14) | (nr & 0x3fff),
        )
    }

    /// `_CMD_N(cmd)`.
    pub const fn nr(self) -> u32 {
        self.0 & 0x3fff
    }

    /// `_CMD_DIR(cmd)`.
    pub const fn dir(self) -> u32 {
        (self.0 >> 30) & 0x3
    }

    /// `_CMD_FLAGS(cmd)`.
    pub const fn flags(self) -> u32 {
        (self.0 >> 24) & 0x3f
    }

    /// `_CMD_VTYPE(cmd)`.
    pub const fn vtype(self) -> u32 {
        (self.0 >> 14) & 0x3ff
    }

    /// Whether Linux `_vnic_dev_cmd` returns immediately after
    /// posting (`_CMD_FLAGS_NOWAIT`).
    pub const fn nowait(self) -> bool {
        self.flags() & Self::FLAG_NOWAIT != 0
    }

    /// `CMD_CAPABILITY` (nr 36): probe whether firmware supports a
    /// command; `a0` in = command, out = errno.
    pub const CAPABILITY: Self = Self::encode(CmdDir::Rw, 0, Self::VTYPE_ALL, 36);
    /// `CMD_MCPU_FW_INFO` (nr 1): `a0` = DMA addr of the 132-byte
    /// `vnic_devcmd_fw_info`, `a1` = its size.
    pub const MCPU_FW_INFO: Self = Self::encode(CmdDir::Rw, 0, Self::VTYPE_ALL, 1);
    /// `CMD_GET_MAC_ADDR` (nr 9): MAC returned in `a0` low 6 bytes
    /// (Linux copies `((u8 *)&a0)[0..6]`).
    pub const GET_MAC_ADDR: Self = Self::encode(CmdDir::Read, 0, Self::VTYPE_ENET | 2, 9);
    /// `CMD_OPEN` (nr 23, NOWAIT): `a0` = `CMD_OPENF_*` flags;
    /// completion via `CMD_OPEN_STATUS`.
    pub const OPEN: Self = Self::encode(CmdDir::Write, Self::FLAG_NOWAIT, Self::VTYPE_ALL, 23);
    /// `CMD_OPEN_STATUS` (nr 24): `a0` 0 = complete, 1 = in progress.
    pub const OPEN_STATUS: Self = Self::encode(CmdDir::Read, 0, Self::VTYPE_ALL, 24);
    /// `CMD_CLOSE` (nr 25).
    pub const CLOSE: Self = Self::encode(CmdDir::None, 0, Self::VTYPE_ALL, 25);
    /// `CMD_INIT` (nr 35, NOWAIT): `a0` = `CMD_INITF_*` flags;
    /// completion via `CMD_INIT_STATUS`.
    pub const INIT: Self = Self::encode(CmdDir::Write, Self::FLAG_NOWAIT, Self::VTYPE_ALL, 35);
    /// `CMD_INIT_STATUS` (nr 31): `a0` 0 = complete (then `a1` =
    /// errno), 1 = in progress.
    pub const INIT_STATUS: Self = Self::encode(CmdDir::Read, 0, Self::VTYPE_ALL, 31);
    /// `CMD_ENABLE` (nr 28, NOWAIT).
    pub const ENABLE: Self = Self::encode(CmdDir::Write, Self::FLAG_NOWAIT, Self::VTYPE_ALL, 28);
    /// `CMD_DISABLE` (nr 29).
    pub const DISABLE: Self = Self::encode(CmdDir::None, 0, Self::VTYPE_ALL, 29);
    /// `CMD_DEINIT` (nr 34, NOWAIT).
    pub const DEINIT: Self = Self::encode(CmdDir::None, Self::FLAG_NOWAIT, Self::VTYPE_ALL, 34);
    /// `CMD_PACKET_FILTER` (nr 7, NOWAIT): `a0` = `CMD_PFILTER_*`.
    pub const PACKET_FILTER: Self =
        Self::encode(CmdDir::Write, Self::FLAG_NOWAIT, Self::VTYPE_ENET, 7);
    /// `CMD_NOTIFY` (nr 21): `a0` = DMA addr of
    /// `vnic_devcmd_notify` (0 unsets), `a1` packs size + intr.
    pub const NOTIFY: Self = Self::encode(CmdDir::Rw, 0, Self::VTYPE_ALL, 21);
    /// `CMD_SOFT_RESET` (nr 19, NOWAIT).
    pub const SOFT_RESET: Self = Self::encode(CmdDir::None, Self::FLAG_NOWAIT, Self::VTYPE_ALL, 19);
    /// `CMD_SOFT_RESET_STATUS` (nr 20).
    pub const SOFT_RESET_STATUS: Self = Self::encode(CmdDir::Read, 0, Self::VTYPE_ALL, 20);
}

/// `CMD_INITF_DEFAULT_MAC`: init with the default MAC address.
pub const INITF_DEFAULT_MAC: u64 = 0x1;
/// `CMD_PFILTER_DIRECTED`.
pub const PFILTER_DIRECTED: u64 = 0x01;
/// `CMD_PFILTER_MULTICAST`.
pub const PFILTER_MULTICAST: u64 = 0x02;
/// `CMD_PFILTER_BROADCAST`.
pub const PFILTER_BROADCAST: u64 = 0x04;
/// `CMD_PFILTER_PROMISCUOUS`.
pub const PFILTER_PROMISCUOUS: u64 = 0x08;
/// `CMD_PFILTER_ALL_MULTICAST`.
pub const PFILTER_ALL_MULTICAST: u64 = 0x10;

/// Firmware devcmd error codes (Linux `enum vnic_devcmd_error`),
/// returned in `args[0]` when `STAT_ERROR` is set; Linux maps them
/// to `-err` directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum DevCmdError {
    /// `ERR_SUCCESS`.
    Success = 0,
    /// `ERR_EINVAL`.
    Inval = 1,
    /// `ERR_EFAULT`.
    Fault = 2,
    /// `ERR_EPERM`.
    Perm = 3,
    /// `ERR_EBUSY`.
    Busy = 4,
    /// `ERR_ECMDUNKNOWN` — firmware does not know the command.
    CmdUnknown = 5,
    /// `ERR_EBADSTATE`.
    BadState = 6,
    /// `ERR_ENOMEM`.
    NoMem = 7,
    /// `ERR_ETIMEDOUT`.
    TimedOut = 8,
    /// `ERR_ELINKDOWN`.
    LinkDown = 9,
    /// `ERR_EMAXRES`.
    MaxRes = 10,
    /// `ERR_ENOTSUPPORTED`.
    NotSupported = 11,
    /// `ERR_EINPROGRESS`.
    InProgress = 12,
}

impl DevCmdError {
    /// Decode an `args[0]` error value; `None` beyond `ERR_MAX`.
    pub fn from_wire(value: u64) -> Option<Self> {
        Some(match value {
            0 => Self::Success,
            1 => Self::Inval,
            2 => Self::Fault,
            3 => Self::Perm,
            4 => Self::Busy,
            5 => Self::CmdUnknown,
            6 => Self::BadState,
            7 => Self::NoMem,
            8 => Self::TimedOut,
            9 => Self::LinkDown,
            10 => Self::MaxRes,
            11 => Self::NotSupported,
            12 => Self::InProgress,
            _ => return None,
        })
    }
}

/// Outcome of polling the devcmd `status` register, following
/// `_vnic_dev_cmd`: `0xffff_ffff` means the PCIe target is gone
/// (`-ENODEV`), `STAT_BUSY` means keep waiting, `STAT_ERROR`
/// means read the error from `args[0]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevCmdPoll {
    /// Target gone (all-ones status read).
    DeviceGone,
    /// `STAT_BUSY` still set.
    Busy,
    /// Completed with `STAT_ERROR`; decode `args[0]`.
    Error,
    /// Completed successfully; read args back if direction allows.
    Done,
}

/// Classify one `status` register read.
pub const fn poll_devcmd_status(status: u32) -> DevCmdPoll {
    if status == 0xffff_ffff {
        DevCmdPoll::DeviceGone
    } else if status & STAT_BUSY != 0 {
        DevCmdPoll::Busy
    } else if status & STAT_ERROR != 0 {
        DevCmdPoll::Error
    } else {
        DevCmdPoll::Done
    }
}

/// Pack a MAC address into a devcmd arg the way Linux does
/// (`((u8 *)&a0)[i] = mac[i]`, little-endian host layout).
pub const fn pack_mac(mac: [u8; 6]) -> u64 {
    u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0, 0])
}

/// Unpack a MAC address from a devcmd arg (inverse of
/// [`pack_mac`], Linux `vnic_dev_get_mac_addr`).
pub const fn unpack_mac(arg: u64) -> [u8; 6] {
    let bytes = arg.to_le_bytes();
    [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]]
}

/// `sizeof(struct vnic_devcmd_notify)` (10 `u32` fields).
pub const NOTIFY_LEN: usize = 40;
/// `VNIC_STF_FATAL_ERR` in the notify `status` field.
pub const STF_FATAL_ERR: u32 = 0x0001;
/// `VNIC_STF_STD_PAUSE`.
pub const STF_STD_PAUSE: u32 = 0x0002;
/// `VNIC_STF_PFC_PAUSE`.
pub const STF_PFC_PAUSE: u32 = 0x0004;

/// Parsed `struct vnic_devcmd_notify` (link state firmware writes
/// into host memory; `csum` is a checksum over the following
/// words — Linux verifies it in `vnic_dev_link_status` paths, the
/// checksum algorithm is a bring-up-slice concern, not decoded
/// here).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Notify {
    /// Checksum over the following words (not verified here).
    pub csum: u32,
    /// Link up == 1.
    pub link_state: u32,
    /// Effective port speed (rate limit).
    pub port_speed: u32,
    /// MTU.
    pub mtu: u32,
    /// Requested driver message level.
    pub msglvl: u32,
    /// Uplink interface.
    pub uif: u32,
    /// `VNIC_STF_*` status bits.
    pub status: u32,
    /// First `ERR_*` error code.
    pub error: u32,
    /// Running count of link-down transitions.
    pub link_down_cnt: u32,
    /// Running count of perbi rebuilds.
    pub perbi_rebuild_cnt: u32,
}

impl Notify {
    /// Parse from the DMA buffer image; `None` if too short.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < NOTIFY_LEN {
            return None;
        }
        let word = |i: usize| {
            u32::from_le_bytes([
                bytes[i * 4],
                bytes[i * 4 + 1],
                bytes[i * 4 + 2],
                bytes[i * 4 + 3],
            ])
        };
        Some(Self {
            csum: word(0),
            link_state: word(1),
            port_speed: word(2),
            mtu: word(3),
            msglvl: word(4),
            uif: word(5),
            status: word(6),
            error: word(7),
            link_down_cnt: word(8),
            perbi_rebuild_cnt: word(9),
        })
    }

    /// Link is up (`link_state == 1`).
    pub fn link_up(self) -> bool {
        self.link_state == 1
    }
}

// ── Descriptor rings (Linux `vnic_dev.h`, `enic_res.h`) ────────────

/// `VNIC_DESC_SIZE_ALIGN`.
pub const DESC_SIZE_ALIGN: u32 = 16;
/// `VNIC_DESC_COUNT_ALIGN`: descriptor counts align to groups of 32.
pub const DESC_COUNT_ALIGN: u32 = 32;
/// `VNIC_DESC_BASE_ALIGN`: ring base DMA alignment.
pub const DESC_BASE_ALIGN: u32 = 512;
/// `VNIC_DESC_MAX_COUNT` (a requested count of 0 means this).
pub const DESC_MAX_COUNT: u32 = 4096;
/// `ENIC_MIN_WQ_DESCS` / `ENIC_MIN_RQ_DESCS`.
pub const MIN_QUEUE_DESCS: u32 = 64;
/// `ENIC_MAX_WQ_DESCS` / `ENIC_MAX_RQ_DESCS`.
pub const MAX_QUEUE_DESCS: u32 = 16384;
/// Ethernet descriptor size: WQ, RQ and CQ descriptors are 16 B.
pub const DESC_LEN: usize = 16;

/// Ring geometry after Linux `vnic_dev_desc_ring_size` alignment:
/// count 0 → [`DESC_MAX_COUNT`], count aligned up to
/// [`DESC_COUNT_ALIGN`], descriptor size aligned up to
/// [`DESC_SIZE_ALIGN`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingGeometry {
    /// Aligned descriptor count.
    pub desc_count: u32,
    /// Aligned descriptor size.
    pub desc_size: u32,
    /// Ring byte size (`desc_count * desc_size`).
    pub size: u32,
    /// Allocation size including base-alignment slack
    /// (`size + VNIC_DESC_BASE_ALIGN`, Linux `size_unaligned`).
    pub alloc_size: u32,
}

/// Compute ring geometry; `None` on arithmetic overflow instead of
/// Linux's wrapping `unsigned int` math.
pub fn ring_geometry(desc_count: u32, desc_size: u32) -> Option<RingGeometry> {
    let count = if desc_count == 0 {
        DESC_MAX_COUNT
    } else {
        desc_count
    };
    let desc_count = count.checked_add(DESC_COUNT_ALIGN - 1)? & !(DESC_COUNT_ALIGN - 1);
    let desc_size = desc_size.checked_add(DESC_SIZE_ALIGN - 1)? & !(DESC_SIZE_ALIGN - 1);
    let size = desc_count.checked_mul(desc_size)?;
    Some(RingGeometry {
        desc_count,
        desc_size,
        size,
        alloc_size: size.checked_add(DESC_BASE_ALIGN)?,
    })
}

/// WQ offload modes (`WQ_ENET_OFFLOAD_MODE_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WqOffloadMode {
    /// `WQ_ENET_OFFLOAD_MODE_CSUM`.
    Csum = 0,
    /// `WQ_ENET_OFFLOAD_MODE_RESERVED`.
    Reserved = 1,
    /// `WQ_ENET_OFFLOAD_MODE_CSUM_L4`.
    CsumL4 = 2,
    /// `WQ_ENET_OFFLOAD_MODE_TSO`.
    Tso = 3,
}

/// `WQ_ENET_LEN_MASK`: 14-bit descriptor length.
pub const WQ_LEN_MASK: u16 = (1 << 14) - 1;

/// Encode one 16-byte Ethernet WQ descriptor exactly as Linux
/// `wq_enet_desc_enc`. Lengths/MSS/header-length are masked to
/// their field widths as Linux does; callers must still split
/// frames longer than [`WQ_LEN_MASK`] (Linux
/// `WQ_ENET_MAX_DESC_LEN`).
#[allow(clippy::too_many_arguments)]
pub fn encode_wq_desc(
    address: u64,
    length: u16,
    mss: u16,
    header_length: u16,
    offload_mode: WqOffloadMode,
    eop: bool,
    cq_entry: bool,
    vlan_tag_insert: bool,
    vlan_tag: u16,
    loopback: bool,
) -> [u8; DESC_LEN] {
    let mut desc = [0u8; DESC_LEN];
    desc[0..8].copy_from_slice(&address.to_le_bytes());
    desc[8..10].copy_from_slice(&(length & WQ_LEN_MASK).to_le_bytes());
    // mss_loopback: mss 14 bits at shift 2, loopback at shift 1.
    let mss_loopback = ((mss & WQ_LEN_MASK) << 2) | ((loopback as u16) << 1);
    desc[10..12].copy_from_slice(&mss_loopback.to_le_bytes());
    // header_length_flags: hdrlen 10 bits, offload mode 2 bits at
    // shift 10, EOP 12, CQ-entry 13, FCoE-encap 14 (never set for
    // Ethernet), VLAN-tag-insert 15.
    let header_flags = (header_length & 0x3ff)
        | ((offload_mode as u16) << 10)
        | ((eop as u16) << 12)
        | ((cq_entry as u16) << 13)
        | ((vlan_tag_insert as u16) << 15);
    desc[12..14].copy_from_slice(&header_flags.to_le_bytes());
    desc[14..16].copy_from_slice(&vlan_tag.to_le_bytes());
    desc
}

/// RQ descriptor types (`enum rq_enet_type_types`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RqDescType {
    /// `RQ_ENET_TYPE_ONLY_SOP` — first/only buffer of a frame.
    OnlySop = 0,
    /// `RQ_ENET_TYPE_NOT_SOP` — continuation buffer.
    NotSop = 1,
}

/// Encode one 16-byte Ethernet RQ descriptor exactly as Linux
/// `rq_enet_desc_enc` (reserved tail stays zero).
pub fn encode_rq_desc(address: u64, kind: RqDescType, length: u16) -> [u8; DESC_LEN] {
    let mut desc = [0u8; DESC_LEN];
    desc[0..8].copy_from_slice(&address.to_le_bytes());
    let length_type = (length & WQ_LEN_MASK) | ((kind as u16) << 14);
    desc[8..10].copy_from_slice(&length_type.to_le_bytes());
    desc
}

/// CQ descriptor types (`enum cq_desc_types`, low 4 bits of
/// `type_color`; color is bit 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CqDescType {
    /// `CQ_DESC_TYPE_WQ_ENET`.
    WqEnet = 0,
    /// `CQ_DESC_TYPE_DESC_COPY`.
    DescCopy = 1,
    /// `CQ_DESC_TYPE_WQ_EXCH`.
    WqExch = 2,
    /// `CQ_DESC_TYPE_RQ_ENET`.
    RqEnet = 3,
    /// `CQ_DESC_TYPE_RQ_FCP`.
    RqFcp = 4,
}

impl CqDescType {
    fn from_wire(value: u8) -> Option<Self> {
        Some(match value & 0x0f {
            0 => Self::WqEnet,
            1 => Self::DescCopy,
            2 => Self::WqExch,
            3 => Self::RqEnet,
            4 => Self::RqFcp,
            _ => return None,
        })
    }
}

/// Decoded 16-byte CQ descriptor header (`struct cq_desc` /
/// `cq_enet_wq_desc` share this layout).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CqDesc {
    /// Completed descriptor index (12-bit field,
    /// `CQ_DESC_COMP_NDX_MASK`).
    pub completed_index: u16,
    /// Queue number (10-bit field, `CQ_DESC_Q_NUM_MASK`).
    pub q_number: u16,
    /// Descriptor type.
    pub kind: CqDescType,
    /// Color bit (`CQ_DESC_COLOR_SHIFT`): flips each ring wrap;
    /// an entry is fresh iff its color matches the expected color.
    pub color: bool,
}

/// Decode a CQ descriptor; `None` for an unknown type value.
/// Freshness (color vs expected) is the caller's ring state.
pub fn decode_cq_desc(desc: &[u8; DESC_LEN]) -> Option<CqDesc> {
    let completed = u16::from_le_bytes([desc[0], desc[1]]);
    let q_number = u16::from_le_bytes([desc[2], desc[3]]);
    let type_color = desc[15];
    Some(CqDesc {
        completed_index: completed & 0x0fff,
        q_number: q_number & 0x03ff,
        kind: CqDescType::from_wire(type_color)?,
        color: type_color & 0x80 != 0,
    })
}

/// RQ completion flags in `completed_index_flags`
/// (`CQ_ENET_RQ_DESC_FLAGS_*` at bits 12..16).
pub const RQ_CQ_FLAG_INGRESS_PORT: u16 = 1 << 12;
/// `CQ_ENET_RQ_DESC_FLAGS_FCOE`.
pub const RQ_CQ_FLAG_FCOE: u16 = 1 << 13;
/// `CQ_ENET_RQ_DESC_FLAGS_EOP`.
pub const RQ_CQ_FLAG_EOP: u16 = 1 << 14;
/// `CQ_ENET_RQ_DESC_FLAGS_SOP`.
pub const RQ_CQ_FLAG_SOP: u16 = 1 << 15;
/// `CQ_ENET_RQ_DESC_FLAGS_TRUNCATED` (in `bytes_written_flags`).
pub const RQ_CQ_FLAG_TRUNCATED: u16 = 1 << 14;
/// `CQ_ENET_RQ_DESC_FLAGS_VLAN_STRIPPED` (in `bytes_written_flags`).
pub const RQ_CQ_FLAG_VLAN_STRIPPED: u16 = 1 << 15;
/// `CQ_ENET_RQ_DESC_BYTES_WRITTEN_MASK` (14 bits).
pub const RQ_CQ_BYTES_WRITTEN_MASK: u16 = (1 << 14) - 1;

/// Decoded 16-byte RQ completion (`struct cq_enet_rq_desc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RqCqDesc {
    /// Completed RQ descriptor index (low 12 bits).
    pub completed_index: u16,
    /// `RQ_CQ_FLAG_*` bits from `completed_index_flags`.
    pub index_flags: u16,
    /// Queue number (low 10 bits of `q_number_rss_type_flags`).
    pub q_number: u16,
    /// RSS hash.
    pub rss_hash: u32,
    /// Bytes written into the RQ buffer (14-bit field).
    pub bytes_written: u16,
    /// Truncated / VLAN-stripped flags from `bytes_written_flags`.
    pub bytes_flags: u16,
    /// VLAN TCI as reported.
    pub vlan: u16,
    /// Checksum/FCoE field as reported.
    pub checksum: u16,
    /// `CQ_ENET_RQ_DESC_FLAGS_*` byte (csum-ok, TCP/UDP, FCS-ok…).
    pub flags: u8,
    /// Descriptor type (must be [`CqDescType::RqEnet`] to accept).
    pub kind: CqDescType,
    /// Color bit; freshness is the caller's ring state.
    pub color: bool,
}

/// Decode an RQ completion; `None` for an unknown type value.
pub fn decode_rq_cq_desc(desc: &[u8; DESC_LEN]) -> Option<RqCqDesc> {
    let completed = u16::from_le_bytes([desc[0], desc[1]]);
    let q_rss = u16::from_le_bytes([desc[2], desc[3]]);
    let bytes_written = u16::from_le_bytes([desc[8], desc[9]]);
    let type_color = desc[15];
    Some(RqCqDesc {
        completed_index: completed & 0x0fff,
        index_flags: completed & 0xf000,
        q_number: q_rss & 0x03ff,
        rss_hash: u32::from_le_bytes([desc[4], desc[5], desc[6], desc[7]]),
        bytes_written: bytes_written & RQ_CQ_BYTES_WRITTEN_MASK,
        bytes_flags: bytes_written & 0xc000,
        vlan: u16::from_le_bytes([desc[10], desc[11]]),
        checksum: u16::from_le_bytes([desc[12], desc[13]]),
        flags: desc[14],
        kind: CqDescType::from_wire(type_color)?,
        color: type_color & 0x80 != 0,
    })
}

/// One step of the firmware bring-up sequence the spec records
/// (`drivers/net/specification/enic.md`): OPEN -> INIT -> NOTIFY ->
/// GET_MAC_ADDR -> queue alloc/enable -> ENABLE -> PACKET_FILTER.
/// Queue alloc/enable is host-side (ring DMA + queue control
/// registers, not transcribed yet), so it carries no devcmd; every
/// other step names its command and, for NOWAIT commands, the
/// `*_STATUS` command completion is polled through. This is the
/// ordering contract the transport slice executes; it issues
/// nothing itself and probe still refuses until that slice can run
/// the whole sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BringupStep {
    Open,
    Init,
    Notify,
    GetMacAddr,
    QueueAllocEnable,
    Enable,
    PacketFilter,
}

impl BringupStep {
    /// The devcmd this step posts, `None` for the host-side queue
    /// step.
    pub const fn cmd(self) -> Option<DevCmd> {
        Some(match self {
            Self::Open => DevCmd::OPEN,
            Self::Init => DevCmd::INIT,
            Self::Notify => DevCmd::NOTIFY,
            Self::GetMacAddr => DevCmd::GET_MAC_ADDR,
            Self::QueueAllocEnable => return None,
            Self::Enable => DevCmd::ENABLE,
            Self::PacketFilter => DevCmd::PACKET_FILTER,
        })
    }

    /// The `*_STATUS` command a NOWAIT step's completion is polled
    /// through; `None` when the step completes synchronously (or
    /// has no devcmd). ENABLE/PACKET_FILTER are NOWAIT with no
    /// status command in the transcribed subset: firmware applies
    /// them asynchronously and the notify/link path reports the
    /// result, so the planner must not invent a poll for them.
    pub const fn status_cmd(self) -> Option<DevCmd> {
        match self {
            Self::Open => Some(DevCmd::OPEN_STATUS),
            Self::Init => Some(DevCmd::INIT_STATUS),
            _ => None,
        }
    }
}

/// The full bring-up order, gated on resource admission: a table
/// that does not admit a datapath yields no plan at all, so the
/// transport slice cannot start OPEN on a function that cannot
/// finish bring-up (a half-open vNIC is worse than a refusal).
pub const fn bringup_plan(table: ResTable) -> Option<&'static [BringupStep]> {
    if !table.admits_datapath() {
        return None;
    }
    Some(&[
        BringupStep::Open,
        BringupStep::Init,
        BringupStep::Notify,
        BringupStep::GetMacAddr,
        BringupStep::QueueAllocEnable,
        BringupStep::Enable,
        BringupStep::PacketFilter,
    ])
}

/// One unwind step, in the spec's DISABLE -> DEINIT -> CLOSE
/// order, with the notify registration cleared before DEINIT so
/// firmware stops writing link state into host memory the driver
/// is about to release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnwindStep {
    Disable,
    ClearNotify,
    Deinit,
    Close,
}

impl UnwindStep {
    pub const fn cmd(self) -> DevCmd {
        match self {
            Self::Disable => DevCmd::DISABLE,
            // CMD_NOTIFY with a0 = 0 unsets the registration.
            Self::ClearNotify => DevCmd::NOTIFY,
            Self::Deinit => DevCmd::DEINIT,
            Self::Close => DevCmd::CLOSE,
        }
    }
}

/// The unwind for a bring-up that completed `completed` steps:
/// only state actually created is torn down. ENABLE reached (or
/// passed) needs DISABLE first; INIT reached needs the notify
/// cleared (when NOTIFY ran) and DEINIT; OPEN alone needs only
/// CLOSE. `completed` past the plan length clamps to the full
/// unwind. Returns the steps in execution order in a fixed
/// buffer plus their count.
pub const fn unwind_plan(completed: usize) -> ([UnwindStep; 4], usize) {
    // Plan indices: Open 0, Init 1, Notify 2, GetMacAddr 3,
    // QueueAllocEnable 4, Enable 5, PacketFilter 6. A step counts
    // as created once `completed` passes its index.
    let mut steps = [UnwindStep::Close; 4];
    let mut n = 0;
    if completed > 5 {
        steps[n] = UnwindStep::Disable;
        n += 1;
    }
    if completed > 2 {
        steps[n] = UnwindStep::ClearNotify;
        n += 1;
    }
    if completed > 1 {
        steps[n] = UnwindStep::Deinit;
        n += 1;
    }
    if completed > 0 {
        steps[n] = UnwindStep::Close;
        n += 1;
    }
    (steps, n)
}

#[cfg(feature = "builtin")]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn check(cond: bool, msg: &'static str) -> TestResult {
        if cond {
            TestResult::Pass
        } else {
            TestResult::Fail(msg)
        }
    }

    fn entry(kind: u8, bar: u8, offset: u32, count: u32) -> [u8; RES_ENTRY_LEN] {
        let mut e = [0u8; RES_ENTRY_LEN];
        e[0] = kind;
        e[1] = bar;
        e[4..8].copy_from_slice(&offset.to_le_bytes());
        e[8..12].copy_from_slice(&count.to_le_bytes());
        e
    }

    fn smoke_enic_res_table_walk() -> TestResult {
        // Synthetic BAR0: vNIC header, WQ/RQ/CQ x4, INTR_CTRL,
        // a reserved type (skipped), DEVCMD, EOL.
        let mut bar0 = [0u8; 8 + 7 * RES_ENTRY_LEN];
        bar0[0..4].copy_from_slice(&VNIC_RES_MAGIC.to_le_bytes());
        let entries = [
            entry(1, 0, 0x1000, 4),
            entry(2, 0, 0x2000, 4),
            entry(3, 0, 0x3000, 8),
            entry(10, 0, 0x4000, 4),
            entry(7, 0, 0x5000, 1), // reserved: skipped
            entry(16, 0, 0x6000, 128),
            entry(0, 0, 0, 0),
        ];
        for (i, e) in entries.iter().enumerate() {
            bar0[8 + i * RES_ENTRY_LEN..8 + (i + 1) * RES_ENTRY_LEN].copy_from_slice(e);
        }
        let table = match walk_resources(&bar0) {
            Ok(t) => t,
            Err(_) => return TestResult::Fail("enic res walk refused a valid table"),
        };
        if !table.admits_datapath() || table.management {
            return TestResult::Fail("enic res table admission wrong");
        }
        let wq = table.wq.unwrap();
        if wq.bar_offset != 0x1000 || wq.byte_len() != Some(4 * VNIC_RES_STRIDE) {
            return TestResult::Fail("enic WQ resource geometry wrong");
        }
        if !wq.fits_in_bar(0x1000 + 512) || wq.fits_in_bar(0x1000 + 511) {
            return TestResult::Fail("enic resource BAR bounds wrong");
        }
        // Bad magic and unterminated tables refuse.
        let mut bad = bar0;
        bad[0] ^= 0xff;
        if walk_resources(&bad) != Err(ResError::BadMagic) {
            return TestResult::Fail("enic res walk accepted bad magic");
        }
        if walk_resources(&bar0[..8 + 2 * RES_ENTRY_LEN]) != Err(ResError::Unterminated) {
            return TestResult::Fail("enic res walk accepted unterminated table");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/enic", smoke_enic_res_table_walk);

    fn smoke_enic_devcmd_encoding() -> TestResult {
        // Hand-computed _CMDCF values: dir<<30 | flags<<24 |
        // vtype<<14 | nr.
        // CMD_OPEN: WRITE(1), NOWAIT, ALL(7), 23.
        if DevCmd::OPEN.0 != (1 << 30) | (1 << 24) | (7 << 14) | 23 {
            return TestResult::Fail("enic CMD_OPEN encoding wrong");
        }
        // CMD_GET_MAC_ADDR: READ(2), no flags, ENET|FC(3), 9.
        if DevCmd::GET_MAC_ADDR.0 != (2 << 30) | (3 << 14) | 9 {
            return TestResult::Fail("enic CMD_GET_MAC_ADDR encoding wrong");
        }
        if DevCmd::OPEN.nr() != 23 || !DevCmd::OPEN.nowait() || DevCmd::CLOSE.nowait() {
            return TestResult::Fail("enic devcmd field decode wrong");
        }
        if poll_devcmd_status(0xffff_ffff) != DevCmdPoll::DeviceGone
            || poll_devcmd_status(STAT_BUSY) != DevCmdPoll::Busy
            || poll_devcmd_status(STAT_ERROR) != DevCmdPoll::Error
            || poll_devcmd_status(0) != DevCmdPoll::Done
        {
            return TestResult::Fail("enic devcmd status poll wrong");
        }
        if DevCmdError::from_wire(5) != Some(DevCmdError::CmdUnknown)
            || DevCmdError::from_wire(13).is_some()
        {
            return TestResult::Fail("enic devcmd error decode wrong");
        }
        let mac = [0x00, 0x25, 0xb5, 0x01, 0x02, 0x03];
        check(unpack_mac(pack_mac(mac)) == mac, "enic MAC arg pack wrong")
    }
    kernel_test_in!("drivers/net/enic", smoke_enic_devcmd_encoding);

    fn smoke_enic_descriptor_codecs() -> TestResult {
        let wq = encode_wq_desc(
            0x1122_3344_5566_7788,
            1514,
            0,
            0,
            WqOffloadMode::Csum,
            true,
            true,
            false,
            0,
            false,
        );
        if u64::from_le_bytes(wq[0..8].try_into().unwrap()) != 0x1122_3344_5566_7788
            || u16::from_le_bytes([wq[8], wq[9]]) != 1514
            || u16::from_le_bytes([wq[12], wq[13]]) != (1 << 12) | (1 << 13)
        {
            return TestResult::Fail("enic WQ descriptor encoding wrong");
        }
        let rq = encode_rq_desc(0x1000, RqDescType::OnlySop, 2048);
        if u16::from_le_bytes([rq[8], rq[9]]) != 2048 || rq[10..] != [0u8; 6] {
            return TestResult::Fail("enic RQ descriptor encoding wrong");
        }
        // RQ completion: index 5, SOP|EOP, q 2, 1514 bytes, color 1.
        let mut cq = [0u8; DESC_LEN];
        cq[0..2].copy_from_slice(&(5u16 | RQ_CQ_FLAG_SOP | RQ_CQ_FLAG_EOP).to_le_bytes());
        cq[2..4].copy_from_slice(&2u16.to_le_bytes());
        cq[8..10].copy_from_slice(&1514u16.to_le_bytes());
        cq[15] = 0x80 | 3; // color | CQ_DESC_TYPE_RQ_ENET
        let decoded = match decode_rq_cq_desc(&cq) {
            Some(d) => d,
            None => return TestResult::Fail("enic RQ CQ decode refused"),
        };
        if decoded.completed_index != 5
            || decoded.bytes_written != 1514
            || decoded.kind != CqDescType::RqEnet
            || !decoded.color
        {
            return TestResult::Fail("enic RQ CQ decode wrong");
        }
        let geo = match ring_geometry(100, 16) {
            Some(g) => g,
            None => return TestResult::Fail("enic ring geometry refused"),
        };
        // 100 descs align to 128; alloc adds the 512 base slack.
        check(
            geo.desc_count == 128 && geo.size == 2048 && geo.alloc_size == 2560,
            "enic ring geometry wrong",
        )
    }
    kernel_test_in!("drivers/net/enic", smoke_enic_descriptor_codecs);

    fn smoke_enic_bringup_unwind_plan() -> TestResult {
        // No admission, no plan: OPEN must not start on a function
        // that cannot finish bring-up.
        if bringup_plan(ResTable::default()).is_some() {
            return TestResult::Fail("enic bringup plan without admission");
        }
        let res = |count| {
            Some(Resource {
                kind: ResType::Wq,
                bar: 0,
                bar_offset: 0,
                count,
            })
        };
        let table = ResTable {
            wq: res(1),
            rq: res(1),
            cq: res(1),
            devcmd: res(128),
            ..ResTable::default()
        };
        let plan = match bringup_plan(table) {
            Some(p) => p,
            None => return TestResult::Fail("enic bringup plan refused admitted table"),
        };
        if plan.len() != 7
            || plan[0].cmd() != Some(DevCmd::OPEN)
            || plan[0].status_cmd() != Some(DevCmd::OPEN_STATUS)
            || plan[1].status_cmd() != Some(DevCmd::INIT_STATUS)
            || plan[4].cmd().is_some()
            || plan[6].cmd() != Some(DevCmd::PACKET_FILTER)
            || plan[6].status_cmd().is_some()
        {
            return TestResult::Fail("enic bringup plan order/polling wrong");
        }
        // Unwind tears down only what was created, in order.
        let (_steps, n) = unwind_plan(0);
        if n != 0 {
            return TestResult::Fail("enic unwind of nothing not empty");
        }
        let (steps, n) = unwind_plan(1);
        if steps[..n] != [UnwindStep::Close] {
            return TestResult::Fail("enic unwind after OPEN wrong");
        }
        let (steps, n) = unwind_plan(3);
        if steps[..n]
            != [
                UnwindStep::ClearNotify,
                UnwindStep::Deinit,
                UnwindStep::Close,
            ]
        {
            return TestResult::Fail("enic unwind after NOTIFY wrong");
        }
        let (steps, n) = unwind_plan(99);
        if steps[..n]
            != [
                UnwindStep::Disable,
                UnwindStep::ClearNotify,
                UnwindStep::Deinit,
                UnwindStep::Close,
            ]
            || steps[0].cmd() != DevCmd::DISABLE
        {
            return TestResult::Fail("enic full unwind wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/enic", smoke_enic_bringup_unwind_plan);
}

/// enic queue-enable admission over the slice-1 devcmd codecs: work,
/// receive, completion, and interrupt resources must all exist, and
/// completion queues must cover every work plus receive queue before ENABLE
/// is issued. Probe still refuses; no datapath is claimed.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnicQueueEnableInput {
    /// wq count.
    pub wq_count: u32,
    /// rq count.
    pub rq_count: u32,
    /// cq count.
    pub cq_count: u32,
    /// intr count.
    pub intr_count: u32,
}

/// Outcome of the queue enable admission decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnicQueueEnableDecision {
    /// EnableQueues.
    EnableQueues,
    /// RefuseQueues.
    RefuseQueues,
    /// RefuseCqCoverage.
    RefuseCqCoverage,
}

/// Decide the enic queue enable outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_enic_queue_enable(input: EnicQueueEnableInput) -> EnicQueueEnableDecision {
    if input.wq_count == 0 || input.rq_count == 0 || input.cq_count == 0 || input.intr_count == 0 {
        return EnicQueueEnableDecision::RefuseQueues;
    }
    if input.cq_count < input.wq_count.saturating_add(input.rq_count) {
        return EnicQueueEnableDecision::RefuseCqCoverage;
    }
    EnicQueueEnableDecision::EnableQueues
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn enic_queue_enable_decision_code(decision: EnicQueueEnableDecision) -> u32 {
    match decision {
        EnicQueueEnableDecision::EnableQueues => 0,
        EnicQueueEnableDecision::RefuseQueues => 1,
        EnicQueueEnableDecision::RefuseCqCoverage => 2,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn enic_queue_enable_is_refusal(decision: EnicQueueEnableDecision) -> bool {
    matches!(
        decision,
        EnicQueueEnableDecision::RefuseQueues | EnicQueueEnableDecision::RefuseCqCoverage
    )
}

#[cfg(feature = "kernel-test")]
mod enic_queue_enable_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_enic_queue_enable_wave3700() -> TestResult {
        if decide_enic_queue_enable(EnicQueueEnableInput {
            wq_count: 0,
            rq_count: 1,
            cq_count: 2,
            intr_count: 1,
        }) != EnicQueueEnableDecision::RefuseQueues
        {
            return TestResult::Fail("enic-queue-enable decision wrong");
        }
        if decide_enic_queue_enable(EnicQueueEnableInput {
            wq_count: 2,
            rq_count: 2,
            cq_count: 3,
            intr_count: 1,
        }) != EnicQueueEnableDecision::RefuseCqCoverage
        {
            return TestResult::Fail("enic-queue-enable decision wrong");
        }
        if decide_enic_queue_enable(EnicQueueEnableInput {
            wq_count: 2,
            rq_count: 2,
            cq_count: 4,
            intr_count: 1,
        }) != EnicQueueEnableDecision::EnableQueues
        {
            return TestResult::Fail("enic-queue-enable decision wrong");
        }
        if enic_queue_enable_decision_code(EnicQueueEnableDecision::EnableQueues) != 0 {
            return TestResult::Fail("enic-queue-enable decision code wrong");
        }
        if !enic_queue_enable_is_refusal(EnicQueueEnableDecision::RefuseQueues) {
            return TestResult::Fail("enic-queue-enable refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/enic/src", smoke_enic_queue_enable_wave3700);
}

// ── vNIC datapath queue plan (#3948) ────────────────────────────────
// Software remainder of the enic programme: WQ/RQ/CQ sizing against
// the resource-table counts the caller parsed, notify coalescing,
// descriptor wrap, and packet-filter admission. No queue-control
// register constants are invented; counts and depths are inputs.
// Linux enic sizes each CQ to hold every WQ+RQ completion it serves
// and enables queues only after the filter is programmed.
pub mod datapath_plan {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct Resources {
        pub wq_count: u32,
        pub rq_count: u32,
        pub cq_count: u32,
        pub intr_count: u32,
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum PlanError {
        MissingQueue,
        MissingInterrupt,
        BadDepth,
        CqTooSmall,
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct Plan {
        pub wq_depth: u32,
        pub rq_depth: u32,
        pub cq_depth: u32,
    }

    pub fn plan(res: Resources, wq_depth: u32, rq_depth: u32) -> Result<Plan, PlanError> {
        if res.wq_count == 0 || res.rq_count == 0 || res.cq_count == 0 {
            return Err(PlanError::MissingQueue);
        }
        if res.intr_count == 0 {
            return Err(PlanError::MissingInterrupt);
        }
        if !wq_depth.is_power_of_two() || !rq_depth.is_power_of_two() {
            return Err(PlanError::BadDepth);
        }
        // Every WQ and RQ descriptor can complete into the CQ set;
        // per-CQ depth must cover its share without dropping.
        let total = wq_depth
            .saturating_mul(res.wq_count)
            .saturating_add(rq_depth.saturating_mul(res.rq_count));
        let per_cq = total.div_ceil(res.cq_count);
        if per_cq == 0 {
            return Err(PlanError::CqTooSmall);
        }
        Ok(Plan {
            wq_depth,
            rq_depth,
            cq_depth: per_cq.next_power_of_two(),
        })
    }

    /// Next descriptor index with power-of-two wrap; depth 0 is a
    /// programming error and yields 0 rather than wrapping wildly.
    pub fn next_index(index: u32, depth: u32) -> u32 {
        if depth == 0 || !depth.is_power_of_two() {
            return 0;
        }
        (index + 1) & (depth - 1)
    }

    /// Notify coalescing: ring the doorbell when the pending batch
    /// reaches the threshold or the oldest entry has waited long
    /// enough; never for an empty batch.
    pub fn should_notify(pending: u32, threshold: u32, waited_us: u32, max_wait_us: u32) -> bool {
        pending > 0 && (pending >= threshold.max(1) || waited_us >= max_wait_us)
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum Filter {
        Unicast,
        Broadcast,
        Multicast,
        Promiscuous,
    }

    /// Promiscuous mode needs privilege; the directed filters are
    /// always admissible once queues exist.
    pub fn filter_admissible(filter: Filter, privileged: bool, queues_enabled: bool) -> bool {
        queues_enabled && (filter != Filter::Promiscuous || privileged)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn res() -> Resources {
            Resources {
                wq_count: 1,
                rq_count: 1,
                cq_count: 1,
                intr_count: 1,
            }
        }
        #[test]
        fn plan_and_wrap() {
            let p = plan(res(), 512, 512).unwrap();
            assert_eq!(p.cq_depth, 1024);
            let mut r = res();
            r.rq_count = 0;
            assert_eq!(plan(r, 512, 512), Err(PlanError::MissingQueue));
            r = res();
            r.intr_count = 0;
            assert_eq!(plan(r, 512, 512), Err(PlanError::MissingInterrupt));
            assert_eq!(plan(res(), 500, 512), Err(PlanError::BadDepth));
            assert_eq!(next_index(511, 512), 0);
            assert_eq!(next_index(3, 512), 4);
            assert_eq!(next_index(3, 0), 0);
        }
        #[test]
        fn notify_and_filter() {
            assert!(!should_notify(0, 8, 9999, 50));
            assert!(should_notify(8, 8, 0, 50));
            assert!(should_notify(1, 8, 50, 50));
            assert!(!should_notify(1, 8, 10, 50));
            assert!(filter_admissible(Filter::Unicast, false, true));
            assert!(!filter_admissible(Filter::Promiscuous, false, true));
            assert!(filter_admissible(Filter::Promiscuous, true, true));
            assert!(!filter_admissible(Filter::Unicast, true, false));
        }
    }
}
