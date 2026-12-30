// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! `/dev/snd/*` bridge — one character-device node per ALSA-surface object.
//!
//! Exposes three node shapes for each registered sound card (card index N,
//! PCM device M):
//!
//! ```text
//! /dev/snd/controlC<N>        — mixer control (read=control-list, write=set)
//! /dev/snd/pcmC<N>D<M>p       — PCM playback  (write=feed samples, read rejected)
//! /dev/snd/pcmC<N>D<M>c       — PCM capture   (read=drain samples, write rejected)
//! ```
//!
//! Linux references:
//! - `sound/core/sound.c::snd_register_device` (device-node registration)
//! - `sound/core/pcm_native.c::snd_pcm_open`   (PCM fd open path)
//! - `sound/core/control.c::snd_ctl_open`       (control fd open path)
//!
//! # hw_params setsockopt-style helper
//!
//! Linux ALSA ioctl/mmap/poll is implemented by `alsa`. Legacy PCM callers
//! configure hw_params by writing a 20-byte packed little-endian record into the PCM file
//! at offset `HW_PARAMS_MAGIC_OFFSET` (0xFFFF_0000).  Layout matches
//! `HwParams` field order: `[format:u32][rate:u32][channels:u32]
//! [period_size:u32][periods:u32]`. Any write at a normal offset
//! (< 0xFFFF_0000) is treated as sample data.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat};
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use crate::format::{ChannelCount, HwParams, SampleFormat, SampleRate};
use crate::mixer::ControlValue;
use crate::{list_cards, open_playback, SoundError};

// ── Persistent devtmpfs inode metadata ────────────────────────────────

// A /dev/snd lookup deliberately creates a new FileOps wrapper, just as
// devtmpfs resolves a name to its device inode before ALSA opens a fresh file
// description.  The node's ownership and mode, however, belong to that
// devtmpfs inode—not to the transient wrapper.  Keep one ref-counted metadata
// record per ALSA dev_t so udev's chown/chmod is visible to later lookups and
// remains visible on an already-open description after hot-unplug removes the
// name.  This mirrors the persistent block-device overlay without choosing a
// distribution-specific audio group: udev supplies that policy from the live
// card uevent.
const DEFAULT_NODE_UID: u32 = 0;
const DEFAULT_NODE_GID: u32 = 0;
const DEFAULT_NODE_PERMS: u16 = 0o660;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SoundNodeAttrs {
    uid: u32,
    gid: u32,
    perms: u16,
}

#[derive(Debug)]
struct SoundNodeMetadata {
    attrs: IrqSafeSpinLock<SoundNodeAttrs>,
}

static SOUND_NODE_METADATA: SharedRegistryLock<BTreeMap<u64, Arc<SoundNodeMetadata>>> =
    SharedRegistryLock::new(BTreeMap::new());

fn node_metadata(rdev: u64) -> Arc<SoundNodeMetadata> {
    let mut nodes = SOUND_NODE_METADATA.lock();
    nodes
        .entry(rdev)
        .or_insert_with(|| {
            Arc::new(SoundNodeMetadata {
                attrs: IrqSafeSpinLock::new(SoundNodeAttrs {
                    uid: DEFAULT_NODE_UID,
                    gid: DEFAULT_NODE_GID,
                    perms: DEFAULT_NODE_PERMS,
                }),
            })
        })
        .clone()
}

fn node_attrs(metadata: &SoundNodeMetadata) -> SoundNodeAttrs {
    *metadata.attrs.lock()
}

fn pcm_rdev(card_index: u32, device: u32, capture: bool) -> u64 {
    let minor = if capture {
        crate::sysfs_bridge::pcm_capture_minor(card_index, device)
    } else {
        crate::sysfs_bridge::pcm_playback_minor(card_index, device)
    };
    narf_filesystem::devfs::linux_makedev(crate::sysfs_bridge::SNDRV_MAJOR, minor)
}

fn control_rdev(card_index: u32) -> u64 {
    narf_filesystem::devfs::linux_makedev(
        crate::sysfs_bridge::SNDRV_MAJOR,
        crate::sysfs_bridge::control_minor(card_index),
    )
}

/// Remove the namespace's reference to every node of an unplugged card.
/// Open device files retain their `Arc<SoundNodeMetadata>` and therefore keep
/// their inode ownership/mode until the final description is closed.
pub(crate) fn remove_card_node_metadata(info: &crate::CardInfo) {
    let mut nodes = SOUND_NODE_METADATA.lock();
    nodes.remove(&control_rdev(info.index));
    for device in crate::pcm_devices(info, false) {
        nodes.remove(&pcm_rdev(info.index, device, false));
    }
    for device in crate::pcm_devices(info, true) {
        nodes.remove(&pcm_rdev(info.index, device, true));
    }
}

// ── Offset sentinel for hw_params writes ─────────────────────────────

/// A write at this offset into a PCM or control file encodes hw_params
/// rather than sample data.  Value chosen to be far outside any real
/// file-size range and easy to spot in a hex dump.
///
/// Linux surfaces hw_params via `SNDRV_PCM_IOCTL_HW_PARAMS`; we reuse
/// the file's `write` path keyed on this magic offset.
/// Linux ref: `sound/core/pcm_native.c::snd_pcm_hw_params` (ioctl handler).
pub const HW_PARAMS_MAGIC_OFFSET: u64 = 0xFFFF_0000;

/// Packed size of hw_params: 5 × u32 = 20 bytes.
const HW_PARAMS_BYTES: usize = 20;

fn fs_error(error: SoundError) -> FsError {
    match error {
        SoundError::NoSuchCard | SoundError::NoSuchDevice => FsError::NoDevice,
        SoundError::DeviceBusy => FsError::Busy,
        SoundError::NoMemory => FsError::OutOfMemory,
        SoundError::NoSuchControl => FsError::NotFound,
        SoundError::InvalidParams | SoundError::OutOfRange => FsError::InvalidData,
        SoundError::BadState => FsError::Unsupported,
    }
}

/// Decode 20 raw bytes → `HwParams`. Little-endian, fields in struct order:
/// `format(u32) | rate(u32) | channels(u32) | period_size(u32) | periods(u32)`.
pub(crate) fn decode_hw_params(buf: &[u8]) -> Option<HwParams> {
    if buf.len() < HW_PARAMS_BYTES {
        return None;
    }
    let fmt_u32 = u32::from_le_bytes(buf[0..4].try_into().ok()?);
    let rate_u32 = u32::from_le_bytes(buf[4..8].try_into().ok()?);
    let ch_u32 = u32::from_le_bytes(buf[8..12].try_into().ok()?);
    let period_size = u32::from_le_bytes(buf[12..16].try_into().ok()?);
    let periods = u32::from_le_bytes(buf[16..20].try_into().ok()?);

    let format = match fmt_u32 {
        0 => SampleFormat::S16LE,
        1 => SampleFormat::S24LE,
        2 => SampleFormat::S32LE,
        _ => return None,
    };
    let rate = match rate_u32 {
        44100 => SampleRate::R44100,
        48000 => SampleRate::R48000,
        96000 => SampleRate::R96000,
        192000 => SampleRate::R192000,
        _ => return None,
    };
    let channels = match ch_u32 {
        1 => ChannelCount::Mono,
        2 => ChannelCount::Stereo,
        4 => ChannelCount::Quad,
        6 => ChannelCount::Surround51,
        8 => ChannelCount::Surround71,
        _ => return None,
    };
    Some(HwParams {
        format,
        rate,
        channels,
        period_size,
        periods,
    })
}

// ── SoundControlFile — /dev/snd/controlC<N> ──────────────────────────

/// Mixer control file for card `card_index`.
///
/// - `read`  at any offset → a newline-terminated text listing of all
///   controls, one per line: `"<index> <kind_name> <value>"`.
///   Mirrors the shape of `SNDRV_CTL_IOCTL_ELEM_LIST` output in
///   Linux's `sound/core/control.c::snd_ctl_ioctl`.
/// - `write` at offset `HW_PARAMS_MAGIC_OFFSET` → parse 20-byte
///   `HwParams` record and validate it against a temporary playback lease.
///   Configure a persistent PCM lease through that PCM file itself.
/// - `write` at other offsets → parse `"<index> <value>"` ASCII pair
///   and call `mixer::set`.
#[derive(Debug)]
pub struct SoundControlFile {
    card_index: u32,
    alsa: Arc<crate::alsa::Control>,
    metadata: Arc<SoundNodeMetadata>,
}

impl SoundControlFile {
    pub fn new(card_index: u32) -> Self {
        Self {
            card_index,
            alsa: crate::alsa::Control::new(card_index),
            metadata: node_metadata(control_rdev(card_index)),
        }
    }

    fn render_controls(&self) -> String {
        let mut out = String::new();
        let mx = match crate::mixer(self.card_index) {
            Ok(m) => m,
            Err(_) => return "error: no such card\n".into(),
        };
        for id in mx.list_controls() {
            match mx.get_control_value(id) {
                Ok(ControlValue::Integer { left, right }) => {
                    out.push_str(&format!(
                        "{} {} {}/{}\n",
                        id.index,
                        id.kind.name(),
                        left,
                        right
                    ));
                }
                Ok(ControlValue::Boolean(b)) => {
                    out.push_str(&format!(
                        "{} {} {}\n",
                        id.index,
                        id.kind.name(),
                        if b { "on" } else { "off" }
                    ));
                }
                Ok(ControlValue::Bytes { len, data }) => {
                    out.push_str(&format!("{} {} ", id.index, id.kind.name()));
                    for byte in &data[..usize::from(len)] {
                        out.push_str(&format!("{byte:02x}"));
                    }
                    out.push('\n');
                }
                Ok(ControlValue::Iec958(status)) => {
                    out.push_str(&format!("{} {} ", id.index, id.kind.name()));
                    for byte in &status[..4] {
                        out.push_str(&format!("{byte:02x}"));
                    }
                    out.push('\n');
                }
                Ok(ControlValue::Integers { len, values }) => {
                    out.push_str(&format!("{} {}", id.index, id.kind.name()));
                    for (i, v) in values[..usize::from(len)].iter().enumerate() {
                        out.push_str(&format!("{}{v}", if i == 0 { ' ' } else { ',' }));
                    }
                    out.push('\n');
                }
                Err(_) => {}
            }
        }
        out
    }
}

impl FileOps for SoundControlFile {
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        crate::mixer(self.card_index).map_err(fs_error)?;
        Ok(Some(TcbArc::new(Self::new(self.card_index))))
    }
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        ctx: &'a dyn narf_filesystem::IoctlContext,
    ) -> FsFuture<'a, u64> {
        self.alsa.ioctl(cmd, arg, ctx)
    }
    fn poll_readiness(&self) -> u32 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        self.alsa.readiness().mask()
    }
    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        f(self.alsa.readiness());
        true
    }
    fn is_stream(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        true
    }
    fn nonblock_read_eagain(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        true
    }

    /// `st_rdev` = ALSA major 116 with the `include/sound/minors.h` minor;
    /// the inode is devfs's node for that device.
    fn rdev(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        control_rdev(self.card_index)
    }

    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        narf_filesystem::devfs::char_device_inode(self.rdev())
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            if self.alsa.active() {
                return narf_filesystem::ioctl_domain::scope_future(
                    narf_lib::id::DomainId::DRIVER_3,
                    self.alsa.read(buf),
                );
            }
            let content = self.render_controls();
            Box::pin(async move {
                let bytes = content.as_bytes();
                let start = offset as usize;
                if start >= bytes.len() {
                    return Ok(0);
                }
                let n = (bytes.len() - start).min(buf.len());
                buf[..n].copy_from_slice(&bytes[start..start + n]);
                Ok(n)
            })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            if self.alsa.active() {
                // Linux control_fops has no write method (FMODE_CAN_WRITE).
                return narf_filesystem::ioctl_domain::scope_future(
                    narf_lib::id::DomainId::DRIVER_3,
                    Box::pin(async { Err(FsError::InvalidData) }),
                );
            }
            let card_index = self.card_index;
            Box::pin(async move {
                if offset == HW_PARAMS_MAGIC_OFFSET {
                    // hw_params setsockopt path — applies to the first playback
                    // device (0 unless the backend numbers its PCMs).
                    let params = decode_hw_params(buf).ok_or(FsError::InvalidPath)?;
                    let device = crate::list_cards()
                        .iter()
                        .find(|c| c.index == card_index)
                        .and_then(|c| crate::pcm_devices(c, false).first().copied())
                        .unwrap_or(0);
                    let mut stream =
                        open_playback(card_index, device).map_err(|_| FsError::Busy)?;
                    stream.hw_params(params).map_err(|_| FsError::InvalidPath)?;
                    return Ok(buf.len());
                }
                // Textual set: "<index_decimal> <value>\n"
                let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidPath)?;
                let mut parts = s.trim().splitn(2, ' ');
                let idx: u32 = parts
                    .next()
                    .and_then(|p| p.parse().ok())
                    .ok_or(FsError::InvalidPath)?;
                let val_str = parts.next().ok_or(FsError::InvalidPath)?;
                let mx = crate::mixer(card_index).map_err(|_| FsError::NotFound)?;
                // Find the control with the given index.
                let id = mx
                    .list_controls()
                    .into_iter()
                    .find(|c| c.index == idx)
                    .ok_or(FsError::NotFound)?;
                let value = if id.kind.is_boolean() {
                    ControlValue::Boolean(match val_str {
                        "1" | "on" | "true" => true,
                        "0" | "off" | "false" => false,
                        _ => return Err(FsError::InvalidPath),
                    })
                } else {
                    // Accept "left/right" or single integer for both channels.
                    let (l, r) = if let Some(pos) = val_str.find('/') {
                        let l: i32 = val_str[..pos].parse().map_err(|_| FsError::InvalidPath)?;
                        let r: i32 = val_str[pos + 1..]
                            .parse()
                            .map_err(|_| FsError::InvalidPath)?;
                        (l, r)
                    } else {
                        let v: i32 = val_str.parse().map_err(|_| FsError::InvalidPath)?;
                        (v, v)
                    };
                    ControlValue::Integer { left: l, right: r }
                };
                mx.set_control_value(id, value)
                    .map_err(|_| FsError::InvalidPath)?;
                Ok(buf.len())
            })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let attrs = node_attrs(&self.metadata);
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: attrs.perms,
            },
            mtime_cycles: 0,
        }
    }
    fn owners(&self) -> (u32, u32) {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let attrs = node_attrs(&self.metadata);
        (attrs.uid, attrs.gid)
    }
    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            {
                let mut attrs = self.metadata.attrs.lock();
                attrs.uid = uid;
                attrs.gid = gid;
            }
            Box::pin(async { Ok(()) })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }
    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            self.metadata.attrs.lock().perms = perms & 0o7777;
            Box::pin(async { Ok(()) })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }
}

// PCM file descriptions share the ALSA state machine with the legacy packed
// parameter interface; one open always owns exactly one hardware lease.
macro_rules! pcm_file {
    ($name:ident, $capture:expr) => {
        #[derive(Debug)]
        pub struct $name {
            card_index: u32,
            device: u32,
            pcm: Arc<crate::alsa::Pcm>,
            metadata: Arc<SoundNodeMetadata>,
        }
        impl $name {
            pub fn new(card_index: u32, device: u32) -> Self {
                Self {
                    card_index,
                    device,
                    pcm: crate::alsa::Pcm::new(card_index, device, $capture),
                    metadata: node_metadata(pcm_rdev(card_index, device, $capture)),
                }
            }
        }
        impl Drop for $name {
            fn drop(&mut self) {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                self.pcm.close();
            }
        }
        impl FileOps for $name {
            fn open_instance_checked(
                &self,
                _write: bool,
            ) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
                Ok(Some(TcbArc::new(Self {
                    card_index: self.card_index,
                    device: self.device,
                    pcm: crate::alsa::Pcm::opened(self.card_index, self.device, $capture)?,
                    metadata: self.metadata.clone(),
                })))
            }
            fn rdev(&self) -> u64 {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                pcm_rdev(self.card_index, self.device, $capture)
            }
            fn ino(&self) -> u64 {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                narf_filesystem::devfs::char_device_inode(self.rdev())
            }
            fn stat(&self) -> Stat {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                let attrs = node_attrs(&self.metadata);
                Stat {
                    size: 0,
                    blocks: 0,
                    mode: Mode {
                        file_type: FileType::Special,
                        perms: attrs.perms,
                    },
                    mtime_cycles: 0,
                }
            }
            fn owners(&self) -> (u32, u32) {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                let attrs = node_attrs(&self.metadata);
                (attrs.uid, attrs.gid)
            }
            fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                let __inner = {
                    {
                        let mut attrs = self.metadata.attrs.lock();
                        attrs.uid = uid;
                        attrs.gid = gid;
                    }
                    Box::pin(async { Ok(()) })
                };
                narf_filesystem::ioctl_domain::scope_future(
                    narf_lib::id::DomainId::DRIVER_3,
                    __inner,
                )
            }
            fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                let __inner = {
                    self.metadata.attrs.lock().perms = perms & 0o7777;
                    Box::pin(async { Ok(()) })
                };
                narf_filesystem::ioctl_domain::scope_future(
                    narf_lib::id::DomainId::DRIVER_3,
                    __inner,
                )
            }
            fn is_stream(&self) -> bool {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                true
            }
            fn nonblock_read_eagain(&self) -> bool {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                true
            }
            fn read<'a>(&'a self, _offset: u64, out: &'a mut [u8]) -> FsFuture<'a, usize> {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                let __inner = { self.pcm.read(out) };
                narf_filesystem::ioctl_domain::scope_future(
                    narf_lib::id::DomainId::DRIVER_3,
                    __inner,
                )
            }
            fn write<'a>(&'a self, offset: u64, data: &'a [u8]) -> FsFuture<'a, usize> {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                let __inner = { self.pcm.write(offset, data) };
                narf_filesystem::ioctl_domain::scope_future(
                    narf_lib::id::DomainId::DRIVER_3,
                    __inner,
                )
            }
            fn has_flush(&self) -> bool {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                !$capture
            }
            fn flush<'a>(&'a self, _lock_owner: u64) -> FsFuture<'a, ()> {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                let __inner = { self.pcm.flush() };
                narf_filesystem::ioctl_domain::scope_future(
                    narf_lib::id::DomainId::DRIVER_3,
                    __inner,
                )
            }
            fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                let __inner = { self.pcm.flush() };
                narf_filesystem::ioctl_domain::scope_future(
                    narf_lib::id::DomainId::DRIVER_3,
                    __inner,
                )
            }
            fn ioctl_domain(&self) -> narf_lib::id::DomainId {
                narf_lib::id::DomainId::DRIVER_3
            }

            fn ioctl_user<'a>(
                &'a self,
                cmd: u32,
                arg: u64,
                ctx: &'a dyn narf_filesystem::IoctlContext,
            ) -> FsFuture<'a, u64> {
                self.pcm.ioctl(cmd, arg, ctx)
            }
            fn as_any(&self) -> Option<&dyn core::any::Any> {
                Some(self)
            }
            fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                narf_filesystem::ioctl_domain::shared_vec(
                    narf_lib::id::DomainId::DRIVER_3,
                    self.pcm.mmap(offset, len)?,
                )
            }
            fn mmap_max_prot(&self, offset: u64) -> u32 {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                if matches!(offset, 0x8000_0000 | 0x8200_0000) {
                    1
                } else {
                    3
                }
            }
            fn mmap_backing(
                &self,
                offset: u64,
                len: usize,
            ) -> Result<narf_filesystem::MmapBacking, FsError> {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                narf_filesystem::ioctl_domain::shared_mmap_backing(
                    narf_lib::id::DomainId::DRIVER_3,
                    self.pcm.mmap_backing(offset, len)?,
                )
            }
            fn mmap_lifetime(
                &self,
                offset: u64,
                len: usize,
            ) -> Option<Arc<dyn narf_filesystem::MmapLifetime>> {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                let owner = self.pcm.mmap_owner(offset, len)?;
                Some(narf_filesystem::ioctl_domain::shared_lifetime(
                    narf_lib::id::DomainId::DRIVER_3,
                    owner,
                ))
            }
            fn validate_mmap(
                &self,
                offset: u64,
                len: usize,
                prot: u32,
                flags: u32,
            ) -> Result<u32, FsError> {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                self.pcm.validate_mmap(offset, len, prot, flags)
            }
            fn poll_readiness(&self) -> u32 {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                self.pcm.poll()
            }
            fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                f(self.pcm.readiness());
                true
            }
            fn poll_deadline(&self) -> Option<u64> {
                let _instance_scope =
                    narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
                Some(narf_time::wall::monotonic_ns().saturating_add(1_000_000))
            }
        }
    };
}
pcm_file!(SoundPcmPlaybackFile, false);
pcm_file!(SoundPcmCaptureFile, true);

pub(crate) fn pcm_from_file(file: &dyn FileOps) -> Option<Arc<crate::alsa::Pcm>> {
    let any = file.as_any()?;
    any.downcast_ref::<SoundPcmPlaybackFile>()
        .map(|f| f.pcm.clone())
        .or_else(|| {
            any.downcast_ref::<SoundPcmCaptureFile>()
                .map(|f| f.pcm.clone())
        })
}

// ── DevSndDir — /dev/snd/ subdirectory ───────────────────────────────

/// The `/dev/snd/` directory node.
///
/// `lookup` is called by `resolve_async`; node names are derived from
/// the live card registry at lookup time so new cards appear immediately
/// after `register_card` without any explicit notification.
///
/// Linux ref: `sound/core/sound.c::snd_lookup_minor_data` — looks up
/// by (type, card, device) tuple; we flatten that to a path name.
#[derive(Debug)]
pub struct DevSndDir;

impl DirOps for DevSndDir {
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        // controlC<N>
        if let Some(rest) = name.strip_prefix("controlC") {
            let n: u32 = rest.parse().ok()?;
            // Validate card exists.
            let cards = list_cards();
            cards.iter().find(|c| c.index == n)?;
            return Some(TcbArc::new(SoundControlFile::new(n)) as TcbArc<dyn FileOps>);
        }

        // pcmC<N>D<M>p  or  pcmC<N>D<M>c
        if let Some(rest) = name.strip_prefix("pcmC") {
            // rest = "<N>D<M>p" or "<N>D<M>c"
            let d_pos = rest.find('D')?;
            let n: u32 = rest[..d_pos].parse().ok()?;
            let after_d = &rest[d_pos + 1..];
            // Strip an ASCII suffix before slicing, including for invalid
            // UTF-8-width suffixes supplied through a userspace pathname.
            let (number, capture) = after_d
                .strip_suffix('p')
                .map(|s| (s, false))
                .or_else(|| after_d.strip_suffix('c').map(|s| (s, true)))?;
            let m: u32 = number.parse().ok()?;
            let cards = list_cards();
            let card = cards.iter().find(|c| c.index == n)?;
            match capture {
                false => {
                    if !crate::pcm_devices(card, false).contains(&m) {
                        return None;
                    }
                    return Some(
                        TcbArc::new(SoundPcmPlaybackFile::new(n, m)) as TcbArc<dyn FileOps>
                    );
                }
                true => {
                    if !crate::pcm_devices(card, true).contains(&m) {
                        return None;
                    }
                    return Some(TcbArc::new(SoundPcmCaptureFile::new(n, m)) as TcbArc<dyn FileOps>);
                }
            }
        }

        None
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { self.lookup(name).ok_or(FsError::NotFound) })
    }

    fn lookup_dir_async<'a>(&'a self, _name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move { Err(FsError::NotFound) })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        // Every node, cards included. This used to list `timer` and `seq`
        // alone because "dynamic card names don't satisfy `&'static str`",
        // which is exactly the limitation `DirEntry::name` being a `Cow`
        // removes — so `ls /dev/snd` showed neither the controls nor the
        // PCM devices, and callers had to reach for the parallel
        // `enumerate` to see a real listing.
        let entries: Vec<DirEntry> = self
            .enumerate(0, usize::MAX)
            .into_iter()
            .map(|(name, file_type)| DirEntry {
                name: name.into(),
                file_type,
            })
            .collect();
        Box::new(entries.into_iter())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        let mut entries: Vec<(String, FileType)> = Vec::new();
        for card in list_cards() {
            let n = card.index;
            entries.push((format!("controlC{}", n), FileType::Special));
            for m in crate::pcm_devices(&card, false) {
                entries.push((format!("pcmC{}D{}p", n, m), FileType::Special));
            }
            for m in crate::pcm_devices(&card, true) {
                entries.push((format!("pcmC{}D{}c", n, m), FileType::Special));
            }
        }
        entries.into_iter().skip(cursor).take(max).collect()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move { Ok(self.enumerate(cursor, max)) })
    }
}

// ── Registration helper ───────────────────────────────────────────────

/// Register `/dev/snd/` into the live devfs.
///
/// Called once from `sound_fs_initcall()` after the first card is
/// probed.  Idempotent — calling it again replaces the existing
/// delegate with a fresh `DevSndDir` instance (safe because
/// `DevSndDir` is stateless and reads live from `CARD_REGISTRY`).
///
/// Linux ref: `sound/core/sound.c::snd_register_device` — registers
/// each ALSA device node in the devtmpfs/udev namespace.
pub fn register_devfs_snd() {
    let dir = TcbArc::new(DevSndDir) as TcbArc<dyn narf_filesystem::DirOps>;
    narf_filesystem::register_snd_dir(dir);
}

// ── Tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod devfs_bridge_tests {
    use super::*;
    use crate::mixer;

    // Helper: reset registries and create a synthetic card 0.
    fn setup_card0() -> u32 {
        crate::__reset_for_test();
        mixer::__reset_for_test();
        let idx = crate::register_card(
            "hda-intel",
            "HDA Intel PCH",
            "HDA Intel PCH",
            /*controller_index=*/ 0,
            /*playback_count=*/ 1,
            /*capture_count=*/ 1,
        );
        mixer::register_standard_realtek(0, true, true, true);
        idx
    }

    // Smoke #1: controlC0 appears after card registration.
    #[test]
    fn control_node_appears_after_registration() {
        let _idx = setup_card0();
        let dir = DevSndDir;
        let node = dir.lookup("controlC0");
        assert!(
            node.is_some(),
            "controlC0 should be visible after card 0 is registered"
        );
    }

    // Smoke #2: pcmC0D0p appears for default playback.
    #[test]
    fn pcm_playback_node_appears() {
        setup_card0();
        let dir = DevSndDir;
        let node = dir.lookup("pcmC0D0p");
        assert!(node.is_some(), "pcmC0D0p should be visible");
    }

    // Smoke #3: pcmC0D0c appears for capture.
    #[test]
    fn pcm_capture_node_appears() {
        setup_card0();
        let dir = DevSndDir;
        let node = dir.lookup("pcmC0D0c");
        assert!(node.is_some(), "pcmC0D0c should be visible");
    }

    // Smoke #4: PCM playback write 4096 bytes round-trips into the ring.
    #[test]
    fn pcm_playback_write_4096_bytes_succeeds() {
        setup_card0();
        let dir = DevSndDir;
        let node = dir.lookup("pcmC0D0p").expect("pcmC0D0p not found");
        let samples = alloc::vec![0u8; 4096];
        // Block-on the future using a trivial poll helper.
        let fut = node.write(0, &samples);
        let result = crate::tests_support::poll_once(fut);
        assert!(result.is_ok(), "playback write failed: {:?}", result);
        let n = result.unwrap();
        assert_eq!(n, 4096, "expected 4096 bytes written, got {}", n);
    }

    // Unsupported timer devices are not advertised.
    #[test]
    fn timer_node_is_not_advertised() {
        let dir = DevSndDir;
        let node = dir.lookup("timer");
        assert!(node.is_none(), "unsupported timer node advertised");
    }

    // Unsupported MIDI sequencers are not advertised.
    #[test]
    fn seq_node_is_not_advertised() {
        let dir = DevSndDir;
        let node = dir.lookup("seq");
        assert!(node.is_none(), "unsupported sequencer node advertised");
    }

    // Smoke #7: Multi-card — 2 cards → card0 + card1 entries.
    #[test]
    fn multi_card_enumerate() {
        crate::__reset_for_test();
        mixer::__reset_for_test();
        crate::register_card("hda-intel", "HDA Intel PCH", "HDA Intel PCH", 0, 1, 1);
        crate::register_card("hda-amd", "HDA AMD", "HDA AMD", 1, 1, 1);
        let dir = DevSndDir;
        let entries = dir.enumerate(0, 64);
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert!(
            names.contains(&"controlC0"),
            "controlC0 missing: {:?}",
            names
        );
        assert!(
            names.contains(&"controlC1"),
            "controlC1 missing: {:?}",
            names
        );
        assert!(names.contains(&"pcmC0D0p"), "pcmC0D0p missing: {:?}", names);
        assert!(names.contains(&"pcmC1D0p"), "pcmC1D0p missing: {:?}", names);
    }

    // Smoke #8: hw_params decode round-trip.
    #[test]
    fn hw_params_decode_roundtrip() {
        let mut buf = [0u8; 20];
        buf[0..4].copy_from_slice(&0u32.to_le_bytes()); // S16LE
        buf[4..8].copy_from_slice(&48000u32.to_le_bytes()); // 48 kHz
        buf[8..12].copy_from_slice(&2u32.to_le_bytes()); // stereo
        buf[12..16].copy_from_slice(&1024u32.to_le_bytes());
        buf[16..20].copy_from_slice(&4u32.to_le_bytes());
        let params = decode_hw_params(&buf).expect("decode failed");
        assert!(matches!(params.format, SampleFormat::S16LE));
        assert!(matches!(params.rate, SampleRate::R48000));
        assert!(matches!(params.channels, ChannelCount::Stereo));
        assert_eq!(params.period_size, 1024);
        assert_eq!(params.periods, 4);
    }
}
