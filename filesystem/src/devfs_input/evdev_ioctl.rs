// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `EVIOC*` ioctls of `/dev/input/eventN`.
//!
//! Follows `evdev_ioctl_handler` / `evdev_do_ioctl` in Linux
//! `drivers/input/evdev.c`, including its order: requests matched on the
//! whole command word, then those whose size field is a buffer length, then
//! the `EVIOCGBIT` / `EVIOCGABS` / `EVIOCSABS` ranges. What matches nothing
//! is `-EINVAL`, not `-ENOTTY`.
//!
//! LINUX-GAP: `EVIOCSREP` does not echo an `EV_REP` event to the clients.

use alloc::vec::Vec;

use narf_input::evdev::{
    key::KEY_MAX, mask_code_count, CapBitmap, DeviceCaps, EventClock, EventType, GrabError,
    KeymapSelector, Reader, EV_MAX,
};
use narf_input::ff::{FfDevice, FfEffect, FfError};
use narf_input::{abs, AxisInfo};

use super::{identity_bytes, ioc, EVIOC_TYPE};
use crate::{FsError, IoctlContext};

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn evioc(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | (EVIOC_TYPE << 8) | nr
}

// Requests matched whole (`include/uapi/linux/input.h`).
pub(super) const EVIOCGVERSION: u32 = evioc(IOC_READ, 0x01, 4);
pub(super) const EVIOCGID: u32 = evioc(IOC_READ, 0x02, 8);
pub(super) const EVIOCGREP: u32 = evioc(IOC_READ, 0x03, 8);
pub(super) const EVIOCSREP: u32 = evioc(IOC_WRITE, 0x03, 8);
pub(super) const EVIOCGKEYCODE: u32 = evioc(IOC_READ, 0x04, 8);
pub(super) const EVIOCSKEYCODE: u32 = evioc(IOC_WRITE, 0x04, 8);
pub(super) const EVIOCGKEYCODE_V2: u32 = evioc(IOC_READ, 0x04, KEYMAP_ENTRY_SIZE as u32);
pub(super) const EVIOCSKEYCODE_V2: u32 = evioc(IOC_WRITE, 0x04, KEYMAP_ENTRY_SIZE as u32);
pub(super) const EVIOCRMFF: u32 = evioc(IOC_WRITE, 0x81, 4);
pub(super) const EVIOCGEFFECTS: u32 = evioc(IOC_READ, 0x84, 4);
pub(super) const EVIOCGRAB: u32 = evioc(IOC_WRITE, 0x90, 4);
pub(super) const EVIOCREVOKE: u32 = evioc(IOC_WRITE, 0x91, 4);
pub(super) const EVIOCGMASK: u32 = evioc(IOC_READ, 0x92, INPUT_MASK_SIZE as u32);
pub(super) const EVIOCSMASK: u32 = evioc(IOC_WRITE, 0x93, INPUT_MASK_SIZE as u32);
pub(super) const EVIOCSCLOCKID: u32 = evioc(IOC_WRITE, 0xa0, 4);

/// `EVIOCSFF`; sized like the ones below, but any size other than the
/// struct's fails.
pub(super) const fn eviocsff(len: u32) -> u32 {
    evioc(IOC_WRITE, 0x80, len)
}
/// `EVIOCGNAME(len)`.
pub(super) const fn eviocgname(len: u32) -> u32 {
    evioc(IOC_READ, 0x06, len)
}
/// `EVIOCGPHYS(len)`.
pub(super) const fn eviocgphys(len: u32) -> u32 {
    evioc(IOC_READ, 0x07, len)
}
/// `EVIOCGUNIQ(len)`.
pub(super) const fn eviocguniq(len: u32) -> u32 {
    evioc(IOC_READ, 0x08, len)
}
/// `EVIOCGPROP(len)`.
pub(super) const fn eviocgprop(len: u32) -> u32 {
    evioc(IOC_READ, 0x09, len)
}
/// `EVIOCGMTSLOTS(len)`.
pub(super) const fn eviocgmtslots(len: u32) -> u32 {
    evioc(IOC_READ, 0x0a, len)
}
/// `EVIOCGKEY(len)`.
pub(super) const fn eviocgkey(len: u32) -> u32 {
    evioc(IOC_READ, 0x18, len)
}
/// `EVIOCGLED(len)`.
pub(super) const fn eviocgled(len: u32) -> u32 {
    evioc(IOC_READ, 0x19, len)
}
/// `EVIOCGSND(len)`.
pub(super) const fn eviocgsnd(len: u32) -> u32 {
    evioc(IOC_READ, 0x1a, len)
}
/// `EVIOCGSW(len)`.
pub(super) const fn eviocgsw(len: u32) -> u32 {
    evioc(IOC_READ, 0x1b, len)
}
/// `EVIOCGBIT(ev, len)`.
pub(super) const fn eviocgbit(ev: u32, len: u32) -> u32 {
    evioc(IOC_READ, NR_GBIT + ev, len)
}

/// First `nr` of the `EVIOCGBIT`, `EVIOCGABS` and `EVIOCSABS` ranges.
const NR_GBIT: u32 = 0x20;
const NR_GABS: u32 = 0x40;
const NR_SABS: u32 = 0xc0;

/// `ABS_MAX`.
const ABS_MAX: u32 = 0x3f;
/// `INPUT_PROP_CNT`.
const INPUT_PROP_COUNT: usize = 0x20;

/// `EV_VERSION`.
const EV_VERSION: i32 = 0x01_0001;

/// `sizeof(struct input_absinfo)`: `{ value, minimum, maximum, fuzz, flat,
/// resolution }`, all `__s32`.
const ABSINFO_SIZE: usize = 24;

/// `sizeof(struct input_mask)`: `{ __u32 type, codes_size; __u64 codes_ptr }`.
const INPUT_MASK_SIZE: usize = 16;

/// `struct input_keymap_entry`: `{ __u8 flags, len; __u16 index;
/// __u32 keycode; __u8 scancode[32] }`.
const KEYMAP_ENTRY_SIZE: usize = 40;
const KE_INDEX: core::ops::Range<usize> = 2..4;
const KE_KEYCODE: core::ops::Range<usize> = 4..8;
const KE_SCANCODE: core::ops::Range<usize> = 8..40;
/// `INPUT_KEYMAP_BY_INDEX`.
const INPUT_KEYMAP_BY_INDEX: u8 = 1 << 0;

/// Bytes of a user bitmap of `count` bits: whole `unsigned long`s
/// (`BITS_TO_LONGS(count) * sizeof(long)`).
const fn bitmap_len(count: usize) -> usize {
    count.div_ceil(64) * 8
}

pub(super) fn read<const N: usize>(
    ctx: &dyn IoctlContext,
    address: u64,
) -> Result<[u8; N], FsError> {
    let mut bytes = [0u8; N];
    ctx.read(address, &mut bytes)
        .map_err(|_| FsError::BadAddress)?;
    Ok(bytes)
}

pub(super) fn write(ctx: &dyn IoctlContext, address: u64, bytes: &[u8]) -> Result<(), FsError> {
    if bytes.is_empty() {
        return Ok(());
    }
    ctx.write(address, bytes).map_err(|_| FsError::BadAddress)
}

/// `bits_to_user`: copy a bitmap of `count` bits, cut to `max` bytes, and
/// return the length copied.
fn write_bits(
    ctx: &dyn IoctlContext,
    address: u64,
    bits: &CapBitmap,
    count: usize,
    max: usize,
) -> Result<u64, FsError> {
    let len = bitmap_len(count).min(max);
    write(ctx, address, &bits.as_bytes()[..len])?;
    Ok(len as u64)
}

/// `evdev_ioctl_handler`: `-ENODEV` once the device is gone or this client
/// revoked, before anything else.
pub(super) async fn evdev_ioctl(
    reader: &Reader,
    cmd: u32,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    if !reader.is_valid() || reader.is_revoked() {
        return Err(FsError::NoDevice);
    }
    let ff = reader.node().ff();
    match cmd {
        EVIOCGEFFECTS => {
            let effects = ff.map_or(0, FfDevice::max_effects) as i32;
            write(ctx, arg, &effects.to_ne_bytes()).map(|()| 0)
        }
        EVIOCRMFF => {
            // The argument is the id itself.
            ff.ok_or(FsError::NotImplemented)?
                .erase(arg as i32, reader.client_id())
                .await
                .map(|()| 0)
                .map_err(ff_error)
        }
        EVIOCREVOKE => {
            if arg != 0 {
                return Err(FsError::InvalidData);
            }
            reader.revoke();
            if let Some(ff) = ff {
                ff.flush(reader.client_id()).await;
            }
            Ok(0)
        }
        _ if cmd & !(0x3fff << 16) == eviocsff(0) => upload_effect(reader, cmd, arg, ctx).await,
        _ => plain_ioctl(reader, cmd, arg, ctx),
    }
}

/// `EVIOCSFF`: upload a `struct ff_effect` and write back the slot it got.
async fn upload_effect(
    reader: &Reader,
    cmd: u32,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    // `input_ff_effect_from_user`'s `-EINVAL` for a wrong size reaches the
    // caller as `-EFAULT`.
    if ioc::size(cmd) as usize != FfEffect::SIZE {
        return Err(FsError::BadAddress);
    }
    let effect = FfEffect::from_bytes(read(ctx, arg)?);
    let ff = reader.node().ff().ok_or(FsError::NotImplemented)?;
    let id = ff
        .upload(effect, reader.client_id())
        .await
        .map_err(ff_error)?;
    if reader.is_revoked() {
        // EVIOCREVOKE came while this waited, and has flushed already.
        ff.flush(reader.client_id()).await;
        return Err(FsError::NoDevice);
    }
    let at = arg + FfEffect::ID_RANGE.start as u64;
    write(ctx, at, &id.to_ne_bytes()).map(|()| 0)
}

fn ff_error(error: FfError) -> FsError {
    match error {
        FfError::NOT_SUPPORTED => FsError::NotImplemented,
        FfError(errno) => crate::fuse_conn::errno_to_fs_error(-errno),
    }
}

/// The requests that answer at once.
fn plain_ioctl(
    reader: &Reader,
    cmd: u32,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    match cmd {
        EVIOCGVERSION => write(ctx, arg, &EV_VERSION.to_ne_bytes()).map(|()| 0),
        EVIOCGID => {
            let id = reader.node().caps.id;
            let mut bytes = [0u8; 8];
            bytes[0..2].copy_from_slice(&id.bustype.to_ne_bytes());
            bytes[2..4].copy_from_slice(&id.vendor.to_ne_bytes());
            bytes[4..6].copy_from_slice(&id.product.to_ne_bytes());
            bytes[6..8].copy_from_slice(&id.version.to_ne_bytes());
            write(ctx, arg, &bytes).map(|()| 0)
        }
        EVIOCGREP | EVIOCSREP => autorepeat(reader, cmd, arg, ctx),
        EVIOCGKEYCODE | EVIOCSKEYCODE => keycode(reader, cmd, arg, ctx),
        EVIOCGKEYCODE_V2 | EVIOCSKEYCODE_V2 => keycode_v2(reader, cmd, arg, ctx),
        EVIOCGRAB => {
            let done = if arg != 0 {
                reader.grab()
            } else {
                reader.ungrab()
            };
            done.map(|()| 0).map_err(|refused| match refused {
                GrabError::Busy => FsError::Busy,
                GrabError::NotHeld => FsError::InvalidData,
            })
        }
        EVIOCGMASK | EVIOCSMASK => event_mask(reader, cmd, arg, ctx),
        EVIOCSCLOCKID => {
            let clockid = u32::from_ne_bytes(read(ctx, arg)?);
            let clock = EventClock::from_clockid(clockid).ok_or(FsError::InvalidData)?;
            reader.set_clock(clock);
            Ok(0)
        }
        _ => sized_ioctl(reader, cmd, arg, ctx),
    }
}

/// Requests whose size field is the caller's buffer length, then the
/// `EVIOCGBIT` / `EVIOCGABS` / `EVIOCSABS` ranges.
fn sized_ioctl(
    reader: &Reader,
    cmd: u32,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    // "Now check variable-length commands": `EVIOC_MASK_SIZE(cmd)`.
    let size = ioc::size(cmd) as usize;
    let base = cmd & !(0x3fff << 16);
    let caps = &reader.node().caps;
    let text = |value: &str, fallback: &str| {
        // `str_to_user`: the string and its NUL, cut to the buffer.
        let bytes = identity_bytes(value, fallback);
        let len = bytes.len().min(size);
        write(ctx, arg, &bytes[..len]).map(|()| len as u64)
    };
    match base {
        b if b == eviocgprop(0) => {
            return write_bits(ctx, arg, &caps.propbit, INPUT_PROP_COUNT, size);
        }
        b if b == eviocgmtslots(0) => return mt_slots(reader, size, arg, ctx),
        b if b == eviocgkey(0) => return state_bits(reader, EventType::Key, size, arg, ctx),
        b if b == eviocgled(0) => return state_bits(reader, EventType::Led, size, arg, ctx),
        b if b == eviocgsnd(0) => return state_bits(reader, EventType::Snd, size, arg, ctx),
        b if b == eviocgsw(0) => return state_bits(reader, EventType::Sw, size, arg, ctx),
        b if b == eviocgname(0) => return text(&caps.name, "narf-input"),
        // `str_to_user`: `-ENOENT` for a string the device does not have.
        b if b == eviocgphys(0) && caps.phys.is_empty() => return Err(FsError::NotFound),
        b if b == eviocguniq(0) && caps.uniq.is_empty() => return Err(FsError::NotFound),
        b if b == eviocgphys(0) => return text(&caps.phys, ""),
        b if b == eviocguniq(0) => return text(&caps.uniq, ""),
        _ => {}
    }

    if ioc::typ(cmd) != EVIOC_TYPE {
        return Err(FsError::InvalidData);
    }
    let nr = ioc::nr(cmd);
    let axis = (nr & ABS_MAX) as u16;
    match ioc::dir(cmd) {
        IOC_READ if nr & !u32::from(EV_MAX) == NR_GBIT => capability_bits(
            &reader.node().current_caps(),
            nr & u32::from(EV_MAX),
            size,
            arg,
            ctx,
        ),
        IOC_READ if nr & !ABS_MAX == NR_GABS => {
            require_axes(caps)?;
            let bytes = absinfo(reader, axis);
            write(ctx, arg, &bytes[..size.min(ABSINFO_SIZE)]).map(|()| 0)
        }
        IOC_WRITE if nr & !ABS_MAX == NR_SABS => {
            require_axes(caps)?;
            set_absinfo(reader, axis, size, arg, ctx)
        }
        _ => Err(FsError::InvalidData),
    }
}

/// `if (!dev->absinfo) return -EINVAL;` — the array exists as soon as the
/// device has one axis.
fn require_axes(caps: &DeviceCaps) -> Result<(), FsError> {
    if caps.evbit & (1 << (EventType::Abs as u16)) == 0 {
        return Err(FsError::InvalidData);
    }
    Ok(())
}

/// `EVIOCGREP` / `EVIOCSREP`: `unsigned int[2]`, delay then period in ms;
/// `-ENOSYS` on a device whose keys do not repeat.
fn autorepeat(reader: &Reader, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, FsError> {
    let node = reader.node();
    if node.caps.evbit & (1 << (EventType::Rep as u16)) == 0 {
        return Err(FsError::NotImplemented);
    }
    if cmd == EVIOCGREP {
        let [delay, period] = node.rep();
        write(ctx, arg, &delay.to_ne_bytes())?;
        write(ctx, arg + 4, &period.to_ne_bytes())?;
    } else {
        let delay = u32::from_ne_bytes(read(ctx, arg)?);
        let period = u32::from_ne_bytes(read(ctx, arg + 4)?);
        node.set_rep(delay, period);
    }
    Ok(0)
}

/// `evdev_handle_get_keycode` / `evdev_handle_set_keycode`: the legacy
/// `unsigned int[2]`, scancode then keycode.
fn keycode(reader: &Reader, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, FsError> {
    let selector = KeymapSelector::Scancode(u32::from_ne_bytes(read(ctx, arg)?));
    if cmd == EVIOCGKEYCODE {
        let (_, entry) = reader
            .node()
            .keymap_entry(selector)
            .ok_or(FsError::InvalidData)?;
        write(ctx, arg + 4, &u32::from(entry.keycode).to_ne_bytes())?;
    } else {
        set_keycode(reader, selector, u32::from_ne_bytes(read(ctx, arg + 4)?))?;
    }
    Ok(0)
}

/// `evdev_handle_get_keycode_v2` / `evdev_handle_set_keycode_v2`: `struct
/// input_keymap_entry`, by index or by a scancode of 1, 2 or 4 bytes
/// (`input_scancode_to_scalar`).
fn keycode_v2(reader: &Reader, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, FsError> {
    let mut entry: [u8; KEYMAP_ENTRY_SIZE] = read(ctx, arg)?;
    let (flags, len) = (entry[0], entry[1]);
    let scancode = &entry[KE_SCANCODE];
    let selector = if flags & INPUT_KEYMAP_BY_INDEX != 0 {
        // The set path checks `len` before it looks at the flags.
        if cmd == EVIOCSKEYCODE_V2 && usize::from(len) > scancode.len() {
            return Err(FsError::InvalidData);
        }
        KeymapSelector::Index(u16::from_ne_bytes([entry[2], entry[3]]))
    } else {
        KeymapSelector::Scancode(match len {
            1 => u32::from(scancode[0]),
            2 => u32::from(u16::from_ne_bytes([scancode[0], scancode[1]])),
            4 => u32::from_ne_bytes([scancode[0], scancode[1], scancode[2], scancode[3]]),
            _ => return Err(FsError::InvalidData),
        })
    };
    if cmd == EVIOCSKEYCODE_V2 {
        let keycode = u32::from_ne_bytes([entry[4], entry[5], entry[6], entry[7]]);
        set_keycode(reader, selector, keycode)?;
        return Ok(0);
    }
    let (index, row) = reader
        .node()
        .keymap_entry(selector)
        .ok_or(FsError::InvalidData)?;
    entry[1] = 4;
    entry[KE_INDEX].copy_from_slice(&index.to_ne_bytes());
    entry[KE_KEYCODE].copy_from_slice(&u32::from(row.keycode).to_ne_bytes());
    entry[KE_SCANCODE][..4].copy_from_slice(&row.scancode.to_ne_bytes());
    write(ctx, arg, &entry).map(|()| 0)
}

fn set_keycode(reader: &Reader, selector: KeymapSelector, keycode: u32) -> Result<(), FsError> {
    let done = u16::try_from(keycode).is_ok_and(|code| reader.node().set_keycode(selector, code));
    done.then_some(()).ok_or(FsError::InvalidData)
}

/// `evdev_get_mask` / `evdev_set_mask`.
fn event_mask(reader: &Reader, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, FsError> {
    let mask: [u8; INPUT_MASK_SIZE] = read(ctx, arg)?;
    let type_ = u32::from_ne_bytes([mask[0], mask[1], mask[2], mask[3]]);
    let codes_size = u32::from_ne_bytes([mask[4], mask[5], mask[6], mask[7]]) as usize;
    let codes = u64::from_ne_bytes([
        mask[8], mask[9], mask[10], mask[11], mask[12], mask[13], mask[14], mask[15],
    ]);
    let count = mask_code_count(type_);
    let len = bitmap_len(count).min(codes_size);

    if cmd == EVIOCSMASK {
        // "we allow unknown types ... for forward-compat"
        if count == 0 {
            return Ok(0);
        }
        // `bits_from_user`.
        if codes_size % 8 != 0 {
            return Err(FsError::InvalidData);
        }
        let mut bytes = [0u8; bitmap_len(KEY_MAX as usize + 1)];
        if len != 0 {
            ctx.read(codes, &mut bytes[..len])
                .map_err(|_| FsError::BadAddress)?;
        }
        let mut bits = CapBitmap::new();
        for (word, chunk) in bits.words.iter_mut().zip(bytes.chunks_exact(8)) {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(chunk);
            *word = u64::from_ne_bytes(raw);
        }
        reader.set_mask(type_ as u16, bits);
        return Ok(0);
    }

    if count > 0 {
        // "fake mask with all bits set"
        let bits = reader.mask(type_ as u16).unwrap_or_else(CapBitmap::full);
        write(ctx, codes, &bits.as_bytes()[..len])?;
    }
    // `clear_user` of what the kernel has no bits for.
    const ZEROES: [u8; 64] = [0; 64];
    let mut at = len;
    while at < codes_size {
        let n = (codes_size - at).min(ZEROES.len());
        let to = codes.checked_add(at as u64).ok_or(FsError::BadAddress)?;
        write(ctx, to, &ZEROES[..n])?;
        at += n;
    }
    Ok(0)
}

/// `evdev_handle_get_val`: the state bitmap of `type_`. The client's queued
/// events of that type go with it, as the bitmap already includes them.
fn state_bits(
    reader: &Reader,
    type_: EventType,
    size: usize,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    let count = mask_code_count(u32::from(type_ as u16));
    let bits = reader.sync_state(type_).ok_or(FsError::InvalidData)?;
    write_bits(ctx, arg, &bits, count, size).inspect_err(|_| reader.queue_syn_dropped())
}

/// `handle_eviocgbit`: the event types for `type_` 0, else the codes of one
/// type; `-EINVAL` for a type without a bitmap, `EV_REP` among them.
fn capability_bits(
    caps: &DeviceCaps,
    type_: u32,
    size: usize,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    let mut types = CapBitmap::new();
    let bits = if type_ == 0 {
        types.words[0] = u64::from(caps.evbit);
        &types
    } else {
        match EventType::from_raw(type_ as u16) {
            Some(EventType::Key) => &caps.keybit,
            Some(EventType::Rel) => &caps.relbit,
            Some(EventType::Abs) => &caps.absbit,
            Some(EventType::Msc) => &caps.mscbit,
            Some(EventType::Led) => &caps.ledbit,
            Some(EventType::Snd) => &caps.sndbit,
            Some(EventType::Sw) => &caps.swbit,
            Some(EventType::Ff) => &caps.ffbit,
            _ => return Err(FsError::InvalidData),
        }
    };
    write_bits(ctx, arg, bits, mask_code_count(type_), size)
}

/// `evdev_handle_mt_request`: `{ __u32 code; __s32 values[] }`, the state of
/// one multitouch axis in every slot.
fn mt_slots(
    reader: &Reader,
    size: usize,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    let code = u32::from_ne_bytes(read(ctx, arg)?);
    let code = u16::try_from(code).map_err(|_| FsError::InvalidData)?;
    let slots = reader
        .node()
        .caps
        .abs_info(abs::ABS_MT_SLOT)
        .map(|info| info.max.saturating_add(1).max(0) as usize)
        .ok_or(FsError::InvalidData)?;
    // `input_is_mt_value`: the slot number itself is not one.
    let values = reader
        .node()
        .mt_slot_values(code, slots)
        .filter(|_| code != abs::ABS_MT_SLOT)
        .ok_or(FsError::InvalidData)?;
    let room = size.saturating_sub(4) / 4;
    let bytes: Vec<u8> = values
        .iter()
        .take(room)
        .flat_map(|value| value.to_ne_bytes())
        .collect();
    write(ctx, arg + 4, &bytes).map(|()| 0)
}

/// `dev->absinfo[axis]` as `struct input_absinfo`; zeroes for an axis the
/// device does not have.
fn absinfo(reader: &Reader, axis: u16) -> [u8; ABSINFO_SIZE] {
    let node = reader.node();
    let info = node.axis_info(axis).unwrap_or_default();
    let value = node.abs_value(axis);
    let mut bytes = [0u8; ABSINFO_SIZE];
    for (field, value) in bytes
        .chunks_exact_mut(4)
        .zip([value, info.min, info.max, info.fuzz, info.flat, info.res])
    {
        field.copy_from_slice(&value.to_ne_bytes());
    }
    bytes
}

/// `EVIOCSABS`.
fn set_absinfo(
    reader: &Reader,
    axis: u16,
    size: usize,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    // A short request is the struct from before `resolution` was added,
    // which leaves that field 0.
    let mut bytes = [0u8; ABSINFO_SIZE];
    let len = size.min(ABSINFO_SIZE);
    if len != 0 {
        ctx.read(arg, &mut bytes[..len])
            .map_err(|_| FsError::BadAddress)?;
    }
    if size < ABSINFO_SIZE {
        bytes[20..].fill(0);
    }
    // "We can't change number of reserved MT slots"
    if axis == abs::ABS_MT_SLOT {
        return Err(FsError::InvalidData);
    }
    let field = |i: usize| {
        i32::from_ne_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ])
    };
    reader.node().set_abs(
        axis,
        field(0),
        AxisInfo {
            min: field(1),
            max: field(2),
            fuzz: field(3),
            flat: field(4),
            res: field(5),
        },
    );
    Ok(0)
}
