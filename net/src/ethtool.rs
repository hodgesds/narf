// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux ethtool ioctl wire codec. All user access and CAP_NET_ADMIN checks
//! remain in userspace/; this bounded codec calls native device controls.
use crate::nic::{self, Pause};
use narf_lib::tcb_arena::TcbVec;
pub(crate) mod features;
mod genl;
pub use genl::{
    ethtool_notify, ETHTOOL_MSG_CHANNELS_NTF, ETHTOOL_MSG_COALESCE_NTF, ETHTOOL_MSG_DEBUG_NTF,
    ETHTOOL_MSG_EEE_NTF, ETHTOOL_MSG_FEATURES_NTF, ETHTOOL_MSG_LINKINFO_NTF,
    ETHTOOL_MSG_LINKMODES_NTF, ETHTOOL_MSG_MM_NTF, ETHTOOL_MSG_PAUSE_NTF,
    ETHTOOL_MSG_PRIVFLAGS_NTF, ETHTOOL_MSG_RINGS_NTF, ETHTOOL_MSG_WOL_NTF,
};

fn get(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(b[at..at + 4].try_into().unwrap())
}
fn put(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_ne_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_ne_bytes());
}

pub fn header_size(cmd: u32) -> Option<usize> {
    Some(match cmd {
        0x01 | 0x02 => 44,
        0x05 | 0x06 => 20,
        0x04 => 12,
        0x07 | 0x08 | 0x25..=0x28 | 0x3a | 0x3b => 8,
        0x20 => 8,
        0x0b | 0x0c | 0x43 => 16,
        0x09 => 4,
        0x1c => 8,
        0x42 => 44,
        0x4e | 0x4f => 16,
        0x0e | 0x0f => 92,
        0x10 | 0x11 | 0x3c | 0x3d => 36,
        0x12 | 0x13 => 16,
        0x14..=0x19 | 0x1e | 0x1f | 0x21..=0x24 | 0x2b..=0x2d => 8,
        0x1b => 12,
        0x1d => 8,
        0x1a => 16,
        0x29 | 0x2a | 0x2e..=0x32 => 192,
        0x37 => 16,
        0x38 | 0x39 => 8,
        0x41 => 44,
        0x44 | 0x45 => 40,
        0x46 | 0x47 => 24,
        0x4c | 0x4d => 48,
        _ => return None,
    })
}

/// The counts of an `ethtool_ringparam`. `ethtool_set_ringparam`:
/// `get_ringparam`'s maxima (via `ethtool_ringparam_get_cfg`) bound the
/// request (-EINVAL).
fn checked_rings(driver: &dyn nic::NicControl, b: &[u8]) -> nic::Result<nic::RingParam> {
    let max = driver.ringparam()?;
    let ring = nic::RingParam {
        rx_pending: get(b, 20),
        rx_mini_pending: get(b, 24),
        rx_jumbo_pending: get(b, 28),
        tx_pending: get(b, 32),
    };
    if ring.rx_pending > max.rx_max_pending
        || ring.rx_mini_pending > max.rx_mini_max_pending
        || ring.rx_jumbo_pending > max.rx_jumbo_max_pending
        || ring.tx_pending > max.tx_max_pending
    {
        return Err(22);
    }
    Ok(ring)
}

/// `ethtool_coalesce.use_adaptive_rx_coalesce`: field 9 after the command.
const ADAPTIVE_RX_AT: usize = 4 + 9 * 4;

pub fn request_size(header: &[u8]) -> nic::Result<usize> {
    if header.len() < 4 {
        return Err(22);
    }
    let cmd = get(header, 0);
    let base = header_size(cmd).ok_or(95)?;
    if header.len() < base {
        return Err(22);
    }
    let extra = match cmd {
        0x04 => get(header, 8) as usize,
        // GPERMADDR: the user buffer follows the 8-byte header; Linux
        // `ethtool_get_perm_addr` fails a buffer smaller than the
        // address with -ETOOSMALL (133).
        0x20 => {
            let size = get(header, 4) as usize;
            if size < 6 {
                return Err(133);
            }
            size
        }
        0x0b | 0x0c | 0x43 | 0x4e | 0x4f => get(header, 12) as usize,
        0x1b => (get(header, 8) as usize).checked_mul(32).ok_or(22)?,
        0x1d => (get(header, 4) as usize).checked_mul(8).ok_or(22)?,
        0x1a => (get(header, 12) as usize).checked_mul(8).ok_or(22)?,
        0x37 => u64::from_ne_bytes(header[8..16].try_into().unwrap()).count_ones() as usize * 4,
        0x3a => (get(header, 4) as usize).checked_mul(16).ok_or(22)?,
        0x3b => (get(header, 4) as usize).checked_mul(8).ok_or(22)?,
        // RSS sizes are per driver (`SettingsBounds`); the request is
        // only bounded here, the exact sizes are checked against the
        // driver when the command runs.
        0x38 | 0x39 => {
            let size = get(header, 4) as usize;
            if size > RSS_INDIR_MAX {
                return Err(22);
            }
            size.checked_mul(4).ok_or(22)?
        }
        0x46 | 0x47 => {
            let indir = get(header, 8);
            let key = get(header, 12);
            if (indir != u32::MAX && indir as usize > RSS_INDIR_MAX) || key as usize > RSS_KEY_MAX {
                // `ethtool_get_rxfh` reads only the header and fails a size
                // no device has (-EINVAL) after writing the device's sizes
                // back: the get moves just the header.
                if cmd == 0x46 {
                    return Ok(base);
                }
                return Err(22);
            }
            (if indir == u32::MAX {
                0
            } else {
                indir as usize * 4
            }) + key as usize
        }
        0x30 => (get(header, 184) as usize).checked_mul(4).ok_or(22)?,
        // `ethtool_{get,set}_link_ksettings`: the three masks follow the
        // base only when `link_mode_masks_nwords` is the kernel's
        // `__ETHTOOL_LINK_MODE_MASK_NU32`; otherwise just the base moves
        // (the handshake reply / the -EINVAL).
        0x4c | 0x4d => {
            if header[15] as i8 == nic::ETHTOOL_LINK_MODE_MASK_NU32 as i8 {
                LINK_MASKS_LEN
            } else {
                0
            }
        }
        _ => 0,
    };
    let total = base.checked_add(extra).ok_or(22)?;
    if total > 65536 {
        return Err(22);
    }
    Ok(total)
}
/// `struct ethtool_link_usettings.link_modes`: supported, advertising and
/// lp_advertising, `__ETHTOOL_LINK_MODE_MASK_NU32` u32 words each, after
/// the 48-byte `struct ethtool_link_settings`.
const LINK_MASKS_LEN: usize = 3 * 4 * nic::ETHTOOL_LINK_MODE_MASK_NU32 as usize;
/// Byte offsets of the three link-mode masks.
const LINK_SUPPORTED_AT: usize = 48;
const LINK_ADVERTISING_AT: usize = LINK_SUPPORTED_AT + LINK_MASKS_LEN / 3;
const LINK_LP_ADVERTISING_AT: usize = LINK_ADVERTISING_AT + LINK_MASKS_LEN / 3;
/// Linux `bitmap_from_arr32` of one `__ETHTOOL_LINK_MODE_MASK_NU32`-word
/// mask at `at`, limited to `__ETHTOOL_LINK_MODE_MASK_NBITS`.
pub(crate) fn link_mask_get(b: &[u8], at: usize) -> u128 {
    (0..nic::ETHTOOL_LINK_MODE_MASK_NU32 as usize).fold(0u128, |m, i| {
        m | (u128::from(get(b, at + i * 4)) << (32 * i))
    }) & nic::ETHTOOL_LINK_MODE_MASK_ALL
}
/// Linux `bitmap_to_arr32` of one mask at `at`.
pub(crate) fn link_mask_put(b: &mut [u8], at: usize, v: u128) {
    let v = v & nic::ETHTOOL_LINK_MODE_MASK_ALL;
    for i in 0..nic::ETHTOOL_LINK_MODE_MASK_NU32 as usize {
        put(b, at + i * 4, (v >> (32 * i)) as u32);
    }
}
/// Largest RSS indirection table any driver may report.
const RSS_INDIR_MAX: usize = 4096;
/// Largest RSS hash key any driver may report.
const RSS_KEY_MAX: usize = 256;
/// Legacy (`ethtool_cmd` / `ethtool_eee`, low 32 link-mode bits) mask.
fn legacy_modes(bits: u32) -> u32 {
    nic::link_modes_to_ethtool(bits) as u32
}
/// Legacy EEE masks carry only the EEE-capable BASE-T modes.
fn legacy_eee(bits: u32) -> u32 {
    legacy_modes(bits & nic::LINK_EEE_MODES)
}
const fn mode_bit(bit: u32) -> u128 {
    1u128 << bit
}

pub fn execute(name: &str, b: &mut [u8]) -> nic::Result<()> {
    execute_with_result(name, b).map(|_| ())
}

/// `SIOCETHTOOL` (Linux `dev_ethtool`): [`execute_with_result`], then the
/// netlink change notification(s) the ioctl's `ethtool_set_*` sends
/// (`ethtool_notify`): link settings, WoL, message level, coalescing,
/// rings, pause, private flags, channels, EEE. `ethtool_set_wol` and
/// `ethtool_set_channels` return early, without one, for a request that
/// changes nothing; features changes notify through NETDEV_FEAT_CHANGE.
pub fn dev_ethtool(name: &str, b: &mut [u8]) -> nic::Result<u32> {
    dev_ethtool_ioctl(name, b).map_err(|(e, _)| e)
}

/// [`dev_ethtool`] for the `SIOCETHTOOL` path: a failure also carries the
/// prefix of `b` the Linux handler had already copied out
/// ([`execute_ioctl`]), which the ioctl writes back before the error.
pub fn dev_ethtool_ioctl(name: &str, b: &mut [u8]) -> Result<u32, (i32, usize)> {
    let cmd = if b.len() >= 4 { get(b, 0) } else { 0 };
    let unchanged = match cmd {
        // `wol.wolopts == cur_wol.wolopts && !memcmp(sopass)`.
        0x06 if b.len() >= 18 => {
            let mut cur = alloc::vec![0u8; b.len()];
            put(&mut cur, 0, 0x05);
            execute_with_result(name, &mut cur).is_ok()
                && get(b, 8) == get(&cur, 8)
                && b[12..18] == cur[12..18]
        }
        // The four counts equal the current ones.
        0x3d if b.len() >= 36 => {
            let mut cur = alloc::vec![0u8; b.len()];
            put(&mut cur, 0, 0x3c);
            execute_with_result(name, &mut cur).is_ok() && b[20..36] == cur[20..36]
        }
        _ => false,
    };
    let result = execute_ioctl(name, b)?;
    if !unchanged {
        for ntf in genl::ioctl_notifications(cmd) {
            genl::ethtool_notify(name, *ntf);
        }
    }
    Ok(result)
}

/// Linux SFEATURES returns a nonnegative status bitmap, not just zero.
pub fn execute_with_result(name: &str, b: &mut [u8]) -> nic::Result<u32> {
    execute_inner(name, b, &core::cell::Cell::new(0))
}

/// `dev_ethtool` for the `SIOCETHTOOL` path: [`execute_with_result`], and
/// with a failure the length of the prefix of `b` the Linux handler had
/// already copied back to the caller when it failed (0: nothing), which
/// the ioctl path writes out before returning the error.
/// `ethtool_get_rxfh` copies `struct ethtool_rxfh` with the device's
/// `indir_size` / `key_size` before its size check (-EINVAL), and
/// `ethtool_get_rxfh_indir` the `size` word before its short-table
/// -EINVAL, so `ethtool -x` learns the sizes from the failed call.
pub fn execute_ioctl(name: &str, b: &mut [u8]) -> Result<u32, (i32, usize)> {
    let copied = core::cell::Cell::new(0);
    execute_inner(name, b, &copied).map_err(|e| (e, copied.get().min(b.len())))
}

fn execute_inner(name: &str, b: &mut [u8], copied: &core::cell::Cell<usize>) -> nic::Result<u32> {
    if request_size(b)? != b.len() {
        return Err(22);
    }
    if let Some(result) = features::legacy(name, b)? {
        return Ok(result);
    }
    match get(b, 0) {
        0x37 => {
            let mask = u64::from_ne_bytes(b[8..16].try_into().unwrap());
            let mut supported = 0u64;
            let mut at = 16;
            for id in 0..64 {
                if mask & (1u64 << id) == 0 {
                    continue;
                }
                match strings(Some(name), id) {
                    Ok(names) => {
                        supported |= 1u64 << id;
                        put(b, at, names.len() as u32);
                        at += 4;
                    }
                    Err(95) => {}
                    Err(e) => return Err(e),
                }
            }
            put64(b, 8, supported);
            return Ok(0);
        }
        0x1b => {
            let names = strings(Some(name), get(b, 4))?;
            let requested = get(b, 8) as usize;
            if requested != 0 && requested < names.len() {
                return Err(22);
            }
            put(b, 8, names.len() as u32);
            b[12..].fill(0);
            for (i, name) in names.iter().take(requested).enumerate() {
                let text = name.as_bytes();
                let n = text.len().min(31);
                b[12 + i * 32..12 + i * 32 + n].copy_from_slice(&text[..n]);
            }
            return Ok(0);
        }
        _ => {}
    }
    execute_device(name, b, copied).map(|_| 0)
}

fn strings(name: Option<&str>, id: u32) -> nic::Result<alloc::vec::Vec<alloc::string::String>> {
    use alloc::string::String;
    if id == 4 {
        return Ok(features::NAMES.iter().map(|s| String::from(*s)).collect());
    }
    if let Some(names) = genl::global_strings(id) {
        return Ok(names.iter().map(|s| String::from(*s)).collect());
    }
    nic::with_control(name.ok_or(95)?, |d| match id {
        0 => Ok(d
            .diagnostics(false)?
            .into_iter()
            .map(|t| String::from(t.name))
            .collect()),
        1 => Ok(d.statistics()?.into_iter().map(|s| s.name).collect()),
        2 => Ok(d
            .priv_flag_names()
            .iter()
            .map(|s| String::from(*s))
            .collect()),
        _ => Err(95),
    })
}

fn execute_device(name: &str, b: &mut [u8], copied: &core::cell::Cell<usize>) -> nic::Result<()> {
    let size = request_size(b)?;
    if b.len() != size {
        return Err(22);
    }
    let cmd = get(b, 0);
    if cmd == 0x1c {
        return phys_id_start(name, get(b, 4));
    }
    nic::with_control(name, |driver| {
        match cmd {
            0x38 | 0x39 | 0x46 | 0x47 if !driver.rss_supported() => return Err(95),
            0x3c | 0x3d if !driver.channels_supported() => return Err(95),
            0x11 if driver.fixed_rings().is_some() => return Err(95),
            0x04 => {
                let regs = driver.registers()?;
                let len = (driver.registers_len()? as usize).min(regs.len() * 4);
                let bytes = (get(b, 8) as usize).min(len);
                put(b, 4, driver.registers_version());
                put(b, 8, bytes as u32);
                for i in 0..bytes {
                    b[12 + i] = regs[i / 4].to_ne_bytes()[i % 4];
                }
                return Ok(());
            }
            0x0b => {
                let (magic, _) = driver.nvm_info()?;
                put(b, 4, magic);
                let offset = get(b, 8);
                let len = get(b, 12);
                let bytes = driver.nvm(offset, len)?;
                if bytes.len() != len as usize {
                    return Err(5);
                }
                b[16..].copy_from_slice(&bytes);
                return Ok(());
            }
            0x0c => {
                let magic = get(b, 4);
                let offset = get(b, 8);
                let len = get(b, 12) as usize;
                driver.set_nvm(magic, offset, &b[16..16 + len])?;
                return Ok(());
            }
            0x42 => {
                // Linux `ethtool_get_module_info`.
                let info = driver.module_info()?;
                put(b, 4, info.kind);
                put(b, 8, info.eeprom_len);
                return Ok(());
            }
            0x43 => {
                // Linux `ethtool_get_module_eeprom`: module info first,
                // then `ethtool_get_any_eeprom` bounded by its length,
                // continuing after partial reads, -EIO on an empty one.
                let total = driver.module_info()?.eeprom_len;
                let offset = get(b, 8);
                let len = get(b, 12);
                let end = offset
                    .checked_add(len)
                    .filter(|end| *end > offset)
                    .ok_or(22)?;
                if end > total {
                    return Err(22);
                }
                let mut done = 0u32;
                while done < len {
                    let chunk = (len - done).min(4096);
                    let data = driver.module_eeprom(offset + done, chunk)?;
                    if data.is_empty() {
                        return Err(5);
                    }
                    let n = data.len().min(chunk as usize);
                    let at = 16 + done as usize;
                    b[at..at + n].copy_from_slice(&data[..n]);
                    done += n as u32;
                }
                put(b, 8, offset);
                put(b, 12, done);
                return Ok(());
            }
            0x4e | 0x4f => {
                // Linux `ethtool_phy_tunable_valid` then get/set_phy_tunable.
                let id = get(b, 4);
                let (width, kind) = match id {
                    nic::ETHTOOL_PHY_DOWNSHIFT
                    | nic::ETHTOOL_PHY_FAST_LINK_DOWN
                    | nic::ETHTOOL_PHY_SHORT_CABLE_PRESET => (1, 1),
                    nic::ETHTOOL_PHY_EDPD => (2, 2),
                    nic::ETHTOOL_PHY_LPF_BW | nic::ETHTOOL_PHY_DSP_EQ_INIT_VALUE => (4, 3),
                    _ => return Err(22),
                };
                if get(b, 12) != width || get(b, 8) != kind {
                    return Err(22);
                }
                if cmd == 0x4e {
                    let v = driver.phy_tunable(id)?;
                    match width {
                        1 => b[16] = v as u8,
                        2 => b[16..18].copy_from_slice(&(v as u16).to_ne_bytes()),
                        _ => put(b, 16, v),
                    }
                    return Ok(());
                }
                let v = match width {
                    1 => u32::from(b[16]),
                    2 => u32::from(u16::from_ne_bytes([b[16], b[17]])),
                    _ => get(b, 16),
                };
                return driver.set_phy_tunable(id, v);
            }
            0x20 => {
                // Linux `ethtool_get_perm_addr`: the size word is the
                // user buffer size on entry and the address size (6)
                // on return; `request_size` already rejected a buffer
                // smaller than the address with -ETOOSMALL.
                let mac = driver.permanent_mac()?;
                put(b, 4, 6);
                b[8..14].copy_from_slice(&mac);
                return Ok(());
            }
            0x2e..=0x32 => {
                let caps = driver.rxnfc_caps();
                let table = u64::from(caps.max_rules);
                let location = get(b, 176);
                // A location outside u16 cannot name a rule: igc answers
                // -ENOENT, an extended (Atlantic) driver -EINVAL.
                let absent = if caps.extended { 22 } else { 2 };
                match cmd {
                    0x2e => {
                        put(b, 184, driver.flow_rules()?.len() as u32);
                        if caps.table_size_in_data {
                            put64(b, 8, table);
                        }
                    }
                    0x30 => {
                        let rules = driver.flow_rules()?;
                        let capacity = get(b, 184) as usize;
                        if capacity < rules.len() {
                            return Err(90);
                        }
                        put64(
                            b,
                            8,
                            if caps.table_size_in_data {
                                table
                            } else {
                                rules.len() as u64
                            },
                        );
                        put(b, 184, rules.len() as u32);
                        for (i, r) in rules.iter().enumerate() {
                            put(b, 188 + i * 4, u32::from(r.location));
                        }
                    }
                    0x2f => {
                        let r = driver.flow_rule(u16::try_from(location).map_err(|_| absent)?)?;
                        // Linux `igc_ethtool_get_nfc_rule` reports the
                        // table size here too.
                        if caps.table_size_in_data {
                            put64(b, 8, table);
                        }
                        if r.spec.is_some() {
                            encode_spec(b, &r);
                        } else {
                            encode_rule(b, &r);
                        }
                    }
                    0x32 => {
                        if location == u32::MAX && caps.table_size_in_data {
                            let rules = driver.flow_rules()?;
                            let location = (0..u32::from(caps.max_rules))
                                .find(|i| !rules.iter().any(|r| u32::from(r.location) == *i))
                                .ok_or(28)?;
                            put(b, 176, location);
                        }
                        let r = if caps.extended {
                            decode_spec(b)?
                        } else {
                            decode_rule(b)?
                        };
                        driver.insert_flow_rule(r)?;
                    }
                    0x31 => {
                        driver.delete_flow_rule(u16::try_from(location).map_err(|_| absent)?)?;
                    }
                    _ => unreachable!(),
                }
                return Ok(());
            }
            0x07 => {
                put(b, 4, driver.msglevel()?);
                return Ok(());
            }
            0x08 => {
                return driver.set_msglevel(get(b, 4));
            }
            0x27 => {
                put(b, 4, driver.priv_flags()?);
                return Ok(());
            }
            0x28 => {
                return driver.set_priv_flags(get(b, 4));
            }
            0x29 | 0x2a => {
                // struct ethtool_rxnfc: cmd(0), flow_type(4), data(8).
                let flow_type = u8::try_from(get(b, 4)).map_err(|_| 22)?;
                if cmd == 0x29 {
                    put64(b, 8, u64::from(driver.rxfh_fields(flow_type)?));
                } else {
                    let data = u64::from_ne_bytes(b[8..16].try_into().unwrap());
                    let data = u32::try_from(data).map_err(|_| 22)?;
                    driver.set_rxfh_fields(flow_type, data)?;
                }
                return Ok(());
            }
            0x09 => return driver.restart_link(),
            0x1d => {
                let stats = driver.statistics()?;
                let requested = get(b, 4) as usize;
                if requested != 0 && requested < stats.len() {
                    return Err(22);
                }
                put(b, 4, stats.len() as u32);
                for (i, s) in stats.iter().take(requested).enumerate() {
                    put64(b, 8 + i * 8, s.value);
                }
                return Ok(());
            }
            0x1a => {
                let requested = get(b, 12) as usize;
                let tests = driver.diagnostics(get(b, 4) & 1 != 0)?;
                put(b, 12, tests.len() as u32);
                if tests.iter().any(|t| !t.passed) {
                    put(b, 4, get(b, 4) | 2);
                }
                for (i, test) in tests.iter().take(requested).enumerate() {
                    put64(b, 16 + i * 8, u64::from(!test.passed));
                }
                return Ok(());
            }
            0x41 => {
                b[4..].fill(0);
                let (timestamping, tx_types, rx_filters) = driver.timestamp_info();
                put(b, 4, timestamping);
                put(b, 8, driver.clock_index() as u32);
                put(b, 12, tx_types);
                put(b, 28, rx_filters);
                return Ok(());
            }
            0x2d => {
                put(b, 4, u32::from(driver.settings()?.channels));
                return Ok(());
            }
            0x0e => {
                let c = driver.coalesce()?;
                b[4..].fill(0);
                put(b, 4, c.rx_usecs);
                put(b, 8, c.rx_max_frames);
                put(b, 20, c.tx_usecs);
                put(b, 24, c.tx_max_frames);
                put(b, ADAPTIVE_RX_AT, u32::from(driver.adaptive_rx()));
                return Ok(());
            }
            0x0f => {
                // Linux `ethtool_set_coalesce`: get_coalesce first, then
                // `ethtool_set_coalesce_supported` over every nonzero
                // field, then the driver.
                driver.coalesce()?;
                if let Some(mask) = driver.coalesce_supported() {
                    let nonzero = (0..22)
                        .filter(|i| get(b, 4 + i * 4) != 0)
                        .fold(0u32, |m, i| m | (1 << i));
                    if nonzero & !mask != 0 {
                        return Err(95);
                    }
                }
                driver.set_coalesce(nic::Coalesce {
                    rx_usecs: get(b, 4),
                    rx_max_frames: get(b, 8),
                    tx_usecs: get(b, 20),
                    tx_max_frames: get(b, 24),
                })?;
                let mask = driver.coalesce_supported().unwrap_or(0);
                if mask & nic::ETHTOOL_COALESCE_USE_ADAPTIVE_RX != 0 {
                    driver.set_adaptive_rx(get(b, ADAPTIVE_RX_AT) != 0)?;
                }
                return Ok(());
            }
            0x02 | 0x4d | 0x06 | 0x11 | 0x13 | 0x45 | 0x39 | 0x47 | 0x3d => {
                return set_op(name, driver, cmd, b);
            }
            0x05 => {
                // Linux `ethtool_get_wol`: a zeroed reply, then `get_wol`.
                let wol = driver.wol()?;
                b[4..].fill(0);
                put(b, 4, wol.supported);
                put(b, 8, wol.wolopts);
                b[12..18].copy_from_slice(&wol.sopass);
                return Ok(());
            }
            0x10 => {
                // Linux `ethtool_get_ringparam`.
                let r = driver.ringparam()?;
                b[4..].fill(0);
                for (i, v) in [
                    r.rx_max_pending,
                    r.rx_mini_max_pending,
                    r.rx_jumbo_max_pending,
                    r.tx_max_pending,
                    r.rx_pending,
                    r.rx_mini_pending,
                    r.rx_jumbo_pending,
                    r.tx_pending,
                ]
                .into_iter()
                .enumerate()
                {
                    put(b, 4 + i * 4, v);
                }
                return Ok(());
            }
            0x12 => {
                // Linux `ethtool_get_pauseparam`.
                let p = driver.pauseparam()?;
                put(b, 4, u32::from(p.autoneg));
                put(b, 8, u32::from(p.rx));
                put(b, 12, u32::from(p.tx));
                return Ok(());
            }
            0x3c => {
                // Linux `ethtool_get_channels`: a driver without
                // `get_channels` (Atlantic) is -EOPNOTSUPP.
                let c = driver.channels()?;
                b[4..].fill(0);
                for (i, v) in [
                    c.max_rx,
                    c.max_tx,
                    c.max_other,
                    c.max_combined,
                    c.rx_count,
                    c.tx_count,
                    c.other_count,
                    c.combined_count,
                ]
                .into_iter()
                .enumerate()
                {
                    put(b, 4 + i * 4, v);
                }
                return Ok(());
            }
            _ => {}
        }
        // Linux's get ops call only their own driver op (`get_link_ksettings`
        // for GSET/GLINKSETTINGS): `settings()` is read only by the arms (or
        // legacy fallbacks) that need it.
        let settings = driver.settings();
        match cmd {
            0x01 => {
                if let Ok(ks) = driver.link_ksettings() {
                    // Linux `ethtool_get_settings`: the ksettings reply
                    // through `convert_link_ksettings_to_legacy_settings`
                    // (low 32 link-mode bits).
                    put(b, 4, ks.supported as u32);
                    put(b, 8, ks.advertising as u32);
                    let speed = ks.speed_mbps.unwrap_or(u32::MAX);
                    b[12..14].copy_from_slice(&(speed as u16).to_ne_bytes());
                    b[14] = ks.full_duplex.map_or(0xff, u8::from);
                    b[15] = ks.port;
                    b[18] = u8::from(ks.autoneg);
                    b[28..30].copy_from_slice(&((speed >> 16) as u16).to_ne_bytes());
                    put(b, 32, ks.lp_advertising as u32);
                    return Ok(());
                }
                let s = settings?;
                let link = crate::iface::lookup(name).ok_or(19)?;
                put(b, 4, legacy_modes(driver.supported_link_modes()) | (1 << 6));
                put(b, 8, legacy_modes(s.link.advertised));
                let speed = link.speed_mbps.unwrap_or(u32::MAX);
                b[12..14].copy_from_slice(&(speed as u16).to_ne_bytes());
                b[14] = u8::from(link.duplex == Some(crate::iface::LinkDuplex::Full));
                b[18] = u8::from(s.link.autoneg);
                b[28..30].copy_from_slice(&((speed >> 16) as u16).to_ne_bytes());
            }
            0x44 => {
                let s = settings?;
                b[4..].fill(0);
                let status = driver.eee_status()?;
                put(b, 4, legacy_eee(driver.eee_supported()));
                put(b, 8, legacy_eee(status.advertised));
                put(b, 12, legacy_eee(status.partner));
                put(b, 16, u32::from(status.active));
                put(b, 20, u32::from(s.eee));
                put(b, 24, u32::from(status.tx_lpi));
                put(b, 28, driver.eee_tx_lpi_timer()?);
            }
            0x38 => {
                // Linux `ethtool_get_rxfh_indir` (struct ethtool_rxfh_indir:
                // cmd, size, then u32 ring indices): no table is
                // -EOPNOTSUPP; the size word reports the table size; a
                // user size of 0 is just that query, a smaller nonzero one
                // -EINVAL, a larger one gets the table's entries.
                let s = settings?;
                let user_size = get(b, 4) as usize;
                let table = s.rss.indirection.len();
                if table == 0 {
                    return Err(95);
                }
                put(b, 4, table as u32);
                // `copy_to_user` of the size word, before the size check.
                copied.set(8);
                if user_size < table {
                    return if user_size == 0 { Ok(()) } else { Err(22) };
                }
                for i in 0..table {
                    put(b, 8 + i * 4, u32::from(s.rss.indirection[i]));
                }
            }
            0x46 => {
                let s = settings?;
                // Linux `ethtool_get_rxfh` (struct ethtool_rxfh:
                // rss_context 4, indir_size 8, key_size 12, hfunc 16,
                // input_xfrm 17, rsvd8 18..20, rsvd32 20, rss_config 24):
                // reserved fields -EINVAL; an RSS context -EOPNOTSUPP (no
                // `create_rxfh_context`); the device sizes are reported,
                // then a user size neither 0 nor the device's (including
                // ETH_RXFH_INDIR_NO_CHANGE) is -EINVAL; then hfunc
                // (Toeplitz), `input_xfrm` (none) and `user_indir_size`
                // entries + `user_key_size` key bytes. The hfunc /
                // input_xfrm the caller passed in are not looked at.
                if b[18] != 0 || b[19] != 0 || get(b, 20) != 0 {
                    return Err(22);
                }
                if get(b, 4) != 0 {
                    return Err(95);
                }
                let (n, k) = (get(b, 8), get(b, 12));
                let table = s.rss.indirection.len();
                let key = s.rss.key.len();
                put(b, 8, table as u32);
                put(b, 12, key as u32);
                // `copy_to_user(useraddr, &rxfh, sizeof(rxfh))` with the
                // device sizes, before the size check: a failed call
                // still reports them.
                copied.set(24);
                if (n != 0 && n as usize != table) || (k != 0 && k as usize != key) {
                    return Err(22);
                }
                let entries = n as usize;
                b[16] = driver.rss_hash_function();
                b[17] = 0;
                for i in 0..entries {
                    put(b, 24 + i * 4, u32::from(s.rss.indirection[i]));
                }
                if k != 0 {
                    b[24 + entries * 4..24 + entries * 4 + key].copy_from_slice(&s.rss.key);
                }
            }
            0x4c => {
                // Linux `ethtool_get_link_ksettings`.
                let nu32 = nic::ETHTOOL_LINK_MODE_MASK_NU32 as i8;
                if b[15] as i8 != nu32 {
                    // Wrong link mode nbits requested: a cleared base with
                    // the required word count as a negative s8, success.
                    b.fill(0);
                    put(b, 0, cmd);
                    b[15] = (-nu32) as u8;
                    return Ok(());
                }
                // Handshake successful: everything the driver does not
                // fill reads 0 (`memset(&link_ksettings, 0, ...)`), with
                // nwords, MASTER_SLAVE_*_UNSUPPORTED and RATE_MATCH_NONE
                // (all 0) set by the core.
                b[4..].fill(0);
                b[15] = nu32 as u8;
                let put_mask = link_mask_put;
                let autoneg = mode_bit(nic::ETHTOOL_LINK_MODE_AUTONEG);
                let tp = mode_bit(nic::ETHTOOL_LINK_MODE_TP);
                let pause = mode_bit(nic::ETHTOOL_LINK_MODE_PAUSE);
                let asym = mode_bit(nic::ETHTOOL_LINK_MODE_ASYM_PAUSE);
                if let Ok(ks) = driver.link_ksettings() {
                    put(b, 4, ks.speed_mbps.unwrap_or(u32::MAX));
                    b[8] = ks.full_duplex.map_or(0xff, u8::from);
                    b[9] = ks.port;
                    b[11] = u8::from(ks.autoneg);
                    put_mask(b, LINK_SUPPORTED_AT, ks.supported);
                    put_mask(b, LINK_ADVERTISING_AT, ks.advertising);
                    put_mask(b, LINK_LP_ADVERTISING_AT, ks.lp_advertising);
                    return Ok(());
                }
                let s = settings?;
                let link = crate::iface::lookup(name).ok_or(19)?;
                put(b, 4, link.speed_mbps.unwrap_or(u32::MAX));
                b[8] = u8::from(link.duplex == Some(crate::iface::LinkDuplex::Full));
                b[11] = u8::from(s.link.autoneg);
                // Supported: the driver's speeds plus Autoneg, TP and
                // Pause (igc_ethtool_get_link_ksettings).
                let supported = driver.supported_link_modes();
                put_mask(
                    b,
                    LINK_SUPPORTED_AT,
                    nic::link_modes_to_ethtool(supported) | autoneg | tp | pause,
                );
                // Advertising: TP always; speeds, Autoneg and
                // Pause/Asym_Pause only while autoneg is on (Linux
                // igc_ethtool_get_link_ksettings). Pause follows the
                // flow-control mode: full -> Pause, rx-only -> Pause +
                // Asym_Pause, tx-only -> Asym_Pause.
                let mut adv = tp;
                if s.link.autoneg {
                    adv |= autoneg | nic::link_modes_to_ethtool(s.link.advertised);
                    match (s.pause.rx, s.pause.tx) {
                        (true, true) => adv |= pause,
                        (true, false) => adv |= pause | asym,
                        (false, true) => adv |= asym,
                        (false, false) => {}
                    }
                }
                put_mask(b, LINK_ADVERTISING_AT, adv);
                put_mask(b, LINK_LP_ADVERTISING_AT, 0);
            }
            _ => return Err(95),
        }
        Ok(())
    })
}

/// The ethtool set commands with their own `NicControl` op, each after
/// the Linux core's checks for it (`net/ethtool/ioctl.c`). The driver op
/// runs on every request, as Linux's does, except where the core itself
/// skips it (`ethtool_set_wol` with unchanged options).
fn set_op(name: &str, driver: &dyn nic::NicControl, cmd: u32, b: &[u8]) -> nic::Result<()> {
    let u16_at = |at: usize| u32::from(u16::from_ne_bytes([b[at], b[at + 1]]));
    match cmd {
        0x02 => {
            // `ethtool_set_settings`: `convert_legacy_settings_to_link_ksettings`
            // refuses the deprecated maxtxpkt / maxrxpkt (-EINVAL).
            if get(b, 20) != 0 || get(b, 24) != 0 {
                return Err(22);
            }
            driver.set_link_ksettings(&nic::LinkKsettingsSet {
                speed: u16_at(12) | (u16_at(28) << 16),
                duplex: b[14],
                port: b[15],
                phy_address: b[16],
                autoneg: b[18],
                mdio_support: b[19],
                eth_tp_mdix: b[30],
                eth_tp_mdix_ctrl: b[31],
                supported: u128::from(get(b, 4)),
                advertising: u128::from(get(b, 8)),
                lp_advertising: u128::from(get(b, 32)),
                legacy: true,
                lanes: 0,
            })
        }
        // `ethtool_set_link_ksettings`: the ioctl struct has no lanes.
        0x4d => set_link_ksettings(driver, b, 0),
        0x06 => {
            // `ethtool_set_wol`: `get_wol` first (and only it); a mode
            // outside `supported` is -EINVAL; options and password equal
            // to the current ones return 0 without calling the driver.
            let current = driver.wol()?;
            let wol = nic::WolInfo {
                supported: current.supported,
                wolopts: get(b, 8),
                sopass: b[12..18].try_into().unwrap(),
            };
            if wol.wolopts & !wol.supported != 0 {
                return Err(22);
            }
            if wol.wolopts == current.wolopts && wol.sopass == current.sopass {
                return Ok(());
            }
            driver.set_wol(wol)
        }
        0x11 => {
            let ring = checked_rings(driver, b)?;
            driver.set_ringparam(ring)
        }
        0x3d => {
            // `ethtool_set_channels` (and `ethnl_set_channels`, which
            // reaches here): `get_channels` (-EOPNOTSUPP without);
            // unchanged counts return 0; counts above the maxima or no
            // RX / TX channel are -EINVAL; then `ethtool_check_max_channel`;
            // then a queue being disabled that AF_XDP holds is -EINVAL;
            // then `set_channels`.
            let curr = driver.channels()?;
            let ch = nic::Channels {
                rx_count: get(b, 20),
                tx_count: get(b, 24),
                other_count: get(b, 28),
                combined_count: get(b, 32),
                ..curr
            };
            if ch.rx_count == curr.rx_count
                && ch.tx_count == curr.tx_count
                && ch.combined_count == curr.combined_count
                && ch.other_count == curr.other_count
            {
                return Ok(());
            }
            if ch.rx_count > curr.max_rx
                || ch.tx_count > curr.max_tx
                || ch.combined_count > curr.max_combined
                || ch.other_count > curr.max_other
            {
                return Err(22);
            }
            if ch.combined_count == 0 && (ch.rx_count == 0 || ch.tx_count == 0) {
                return Err(22);
            }
            ethtool_check_max_channel(name, driver, &ch)?;
            // Disabling channels: no queue the new counts drop may be
            // busy (`netdev_queue_busy`, RX then TX).
            let busy = |from: u32, to: u32, kind: QueueType| {
                (u64::from(from)..u64::from(to)).any(|i| netdev_queue_busy(name, i as u32, kind))
            };
            if busy(
                ch.combined_count.saturating_add(ch.rx_count),
                curr.combined_count.saturating_add(curr.rx_count),
                QueueType::Rx,
            ) || busy(
                ch.combined_count.saturating_add(ch.tx_count),
                curr.combined_count.saturating_add(curr.tx_count),
                QueueType::Tx,
            ) {
                return Err(22);
            }
            // The driver's `netif_set_real_num_rx_queues` after the change.
            let old_rx = crate::rps::real_num_rx_queues(name);
            driver.set_channels(ch)?;
            crate::rps::netif_set_real_num_rx_queues(
                name,
                old_rx,
                crate::rps::real_num_rx_queues(name),
            );
            // And `netif_set_real_num_tx_queues`: XPS maps and rate
            // limits of dropped TX queues go with them.
            if let Some(dev) = crate::iface::lookup(name) {
                let tx = dev
                    .tx_backpressure()
                    .map_or(0, |driver| driver.tx_queue_count());
                crate::xps::netif_set_real_num_tx_queues(dev.uid, tx);
            }
            Ok(())
        }
        0x13 => driver.set_pauseparam(Pause {
            // `ethtool_set_pauseparam`: no core check.
            autoneg: get(b, 4) != 0,
            rx: get(b, 8) != 0,
            tx: get(b, 12) != 0,
        }),
        0x45 => driver.set_eee(nic::KeeeSet {
            // `ethtool_set_eee` → `eee_to_keee`.
            advertised: u128::from(get(b, 8)),
            eee_enabled: get(b, 20) != 0,
            tx_lpi_enabled: get(b, 24) != 0,
            tx_lpi_timer: get(b, 28),
        }),
        0x39 => {
            // `ethtool_set_rxfh_indir`: no table is -EOPNOTSUPP; a size
            // other than 0 or the table's is -EINVAL; size 0 installs
            // `ethtool_rxfh_indir_default`; every entry must name an RX
            // ring (`ethtool_copy_validate_indir`).
            let s = driver.settings()?;
            let table = s.rss.indirection.len();
            if table == 0 {
                return Err(95);
            }
            let size = get(b, 4) as usize;
            if size != 0 && size != table {
                return Err(22);
            }
            let indir = rxfh_indir(b, 8, size, table, u32::from(s.channels))?;
            driver.set_rxfh(&nic::RxfhSet {
                indir: Some(&indir),
                key: None,
                hfunc: nic::ETH_RSS_HASH_NO_CHANGE,
                input_xfrm: nic::RXH_XFRM_NO_CHANGE,
            })?;
            // Indicate whether rxfh was set to default.
            set_rss_indir_user_size(name, if size == 0 { 0 } else { table as u32 });
            Ok(())
        }
        0x47 => {
            // `ethtool_set_rxfh` (struct ethtool_rxfh: rss_context 4,
            // indir_size 8, key_size 12, hfunc 16, input_xfrm 17,
            // rsvd8 18..20, rsvd32 20, rss_config 24).
            let s = driver.settings()?;
            let table = s.rss.indirection.len();
            let key_len = s.rss.key.len();
            if b[18] != 0 || b[19] != 0 || get(b, 20) != 0 {
                return Err(22);
            }
            // No `create_rxfh_context`.
            if get(b, 4) != 0 {
                return Err(95);
            }
            let (n, k, hfunc, xfrm) = (get(b, 8), get(b, 12), b[16], b[17]);
            if xfrm != 0
                && xfrm != nic::RXH_XFRM_SYM_XOR
                && xfrm != nic::RXH_XFRM_SYM_OR_XOR
                && xfrm != nic::RXH_XFRM_NO_CHANGE
            {
                return Err(22);
            }
            // No `supported_input_xfrm`.
            if xfrm != nic::RXH_XFRM_NO_CHANGE && xfrm != 0 {
                return Err(95);
            }
            const ETH_RXFH_INDIR_NO_CHANGE: u32 = u32::MAX;
            if (n != 0 && n != ETH_RXFH_INDIR_NO_CHANGE && n as usize != table)
                || (k != 0 && k as usize != key_len)
            {
                return Err(22);
            }
            // At least one change: indirection, key, hash or transform.
            if n == ETH_RXFH_INDIR_NO_CHANGE
                && k == 0
                && hfunc == nic::ETH_RSS_HASH_NO_CHANGE
                && xfrm == nic::RXH_XFRM_NO_CHANGE
            {
                return Err(22);
            }
            let user_indir = if n == ETH_RXFH_INDIR_NO_CHANGE {
                0
            } else {
                n as usize
            };
            let indir = if n == ETH_RXFH_INDIR_NO_CHANGE {
                None
            } else {
                // indir_size 0 resets to the default table.
                Some(rxfh_indir(b, 24, user_indir, table, u32::from(s.channels))?)
            };
            let at = 24 + user_indir * 4;
            let key = (k != 0).then(|| &b[at..at + key_len]);
            driver.set_rxfh(&nic::RxfhSet {
                indir: indir.as_deref(),
                key,
                hfunc,
                input_xfrm: xfrm,
            })?;
            // Indicate whether rxfh was set to default.
            if n == 0 {
                set_rss_indir_user_size(name, 0);
            } else if n != ETH_RXFH_INDIR_NO_CHANGE {
                set_rss_indir_user_size(name, table as u32);
            }
            Ok(())
        }
        _ => Err(95),
    }
}

/// `ethtool_set_link_ksettings`'s checks and call for the GLINKSETTINGS
/// layout in `b` (base + three `__ETHTOOL_LINK_MODE_MASK_NU32` masks): the
/// mask word count must be `__ETHTOOL_LINK_MODE_MASK_NU32`, and
/// master-slave cfg / state must be 0. `lanes` is `ksettings->lanes`: 0
/// from the ioctl, the netlink request's from LINKMODES_SET.
fn set_link_ksettings(driver: &dyn nic::NicControl, b: &[u8], lanes: u32) -> nic::Result<()> {
    if b[15] as i8 != nic::ETHTOOL_LINK_MODE_MASK_NU32 as i8 || b[17] != 0 || b[18] != 0 {
        return Err(22);
    }
    driver.set_link_ksettings(&nic::LinkKsettingsSet {
        speed: get(b, 4),
        duplex: b[8],
        port: b[9],
        phy_address: b[10],
        autoneg: b[11],
        mdio_support: b[12],
        eth_tp_mdix: b[13],
        eth_tp_mdix_ctrl: b[14],
        supported: link_mask_get(b, LINK_SUPPORTED_AT),
        advertising: link_mask_get(b, LINK_ADVERTISING_AT),
        lp_advertising: link_mask_get(b, LINK_LP_ADVERTISING_AT),
        legacy: false,
        lanes,
    })
}

/// Netlink LINKMODES' view of `ksettings->lanes`: the driver's reported
/// lanes (0 without its own `link_ksettings`) and
/// `cap_link_lanes_supported`.
pub(crate) fn link_lanes(name: &str) -> nic::Result<(u32, bool)> {
    nic::with_control(name, |d| {
        Ok((
            d.link_ksettings().map_or(0, |k| k.lanes),
            d.cap_link_lanes_supported(),
        ))
    })
}

/// `ethnl_set_linkmodes` → `set_link_ksettings(dev, &ksettings)` for the
/// updated GLINKSETTINGS layout `b`, carrying `ksettings->lanes`.
pub(crate) fn set_link_ksettings_netlink(name: &str, b: &[u8], lanes: u32) -> nic::Result<()> {
    nic::with_control(name, |d| set_link_ksettings(d, b, lanes))
}

/// Linux `enum netdev_queue_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueueType {
    Rx,
    Tx,
}

/// Linux `netdev_queue_busy(dev, idx, type)` (`net/core/netdev_queues.c`):
/// an AF_XDP socket's pool is registered at queue `idx`
/// (`xsk_get_pool_from_qid`), for either type; an RX queue is also busy
/// while leased (`netif_rxq_is_leased`) or bound to a memory provider
/// (`netif_rxq_has_mp`), neither of which NARF has.
fn netdev_queue_busy(name: &str, idx: u32, kind: QueueType) -> bool {
    // The RX-only lease / memory-provider checks have nothing to find.
    let _ = kind;
    crate::bypass::classifier::xsk_queue_bound(name, idx)
}

/// Linux `ethtool_check_max_channel`: the new RX count
/// (`combined_count + rx_count`) must exceed every ring the user RSS
/// table (`ethtool_get_max_rxfh_channel`, only while
/// `netif_is_rxfh_configured`) and every ntuple rule
/// (`ethtool_get_max_rxnfc_channel`: rules other than drop) points at,
/// else -EINVAL. NARF has no RSS contexts or memory providers, so those
/// maxima are 0.
fn ethtool_check_max_channel(
    name: &str,
    driver: &dyn nic::NicControl,
    ch: &nic::Channels,
) -> nic::Result<()> {
    let rx = u64::from(ch.combined_count) + u64::from(ch.rx_count);
    let max_rxfh: u64 = if netif_is_rxfh_configured(name) {
        match driver.settings() {
            Ok(s) => s.rss.indirection.iter().copied().max().map_or(0, u64::from),
            // `get_rxfh` failed: U32_MAX.
            Err(_) => u64::from(u32::MAX),
        }
    } else {
        0
    };
    if rx <= max_rxfh {
        return Err(22);
    }
    // `ethtool_get_max_rxnfc_channel` errors (no rxnfc, no rules) are a
    // maximum of 0.
    let max_rxnfc = driver
        .flow_rules()
        .ok()
        .filter(|rules| !rules.is_empty())
        .map_or(0, |rules| {
            rules
                .iter()
                .filter(|r| !r.drop)
                .map(|r| u64::from(r.queue))
                .max()
                .unwrap_or(0)
        });
    if rx <= max_rxnfc {
        return Err(22);
    }
    Ok(())
}

/// Linux `dev->ethtool->rss_indir_user_size` after a successful set of
/// the default RSS context's indirection table.
fn set_rss_indir_user_size(name: &str, size: u32) {
    let _ = crate::iface::with_features(name, |e| e.rss_indir_user_size = size);
}

/// Linux `netif_is_rxfh_configured`: the default RSS indirection table
/// was set by the user (`rss_indir_user_size` != 0: SRXFHINDIR / SRSSH
/// with a table, not the size-0 reset), so a driver must not regenerate
/// it (for instance when the channel count changes) and SCHANNELS may
/// not shrink below the rings it uses (`ethtool_check_max_channel`).
pub fn netif_is_rxfh_configured(name: &str) -> bool {
    crate::iface::with_features(name, |e| e.rss_indir_user_size != 0).unwrap_or(false)
}

/// Linux `dev->ethtool->rss_indir_user_size` (0 while the table is the
/// driver's default).
pub fn rss_indir_user_size(name: &str) -> u32 {
    crate::iface::with_features(name, |e| e.rss_indir_user_size).unwrap_or(0)
}

/// Linux `ethtool_rxfh_indir_lost`: the device could not keep the
/// user's indirection table (a fault recovery that reduced the queue
/// count), so it is the default again ("device error, RSS indirection
/// table lost").
pub fn ethtool_rxfh_indir_lost(name: &str) {
    crate::netdev_err!(name, "device error, RSS indirection table lost");
    set_rss_indir_user_size(name, 0);
}

/// The indirection table an RXFH set installs: `size` user entries at
/// `at` checked against the RX ring count (`ethtool_copy_validate_indir`),
/// or with `size` 0 Linux's `ethtool_rxfh_indir_default` (`i % rings`).
fn rxfh_indir(
    b: &[u8],
    at: usize,
    size: usize,
    table: usize,
    rings: u32,
) -> nic::Result<alloc::vec::Vec<u32>> {
    if rings == 0 {
        return Err(22);
    }
    if size == 0 {
        return Ok((0..table as u32).map(|i| i % rings).collect());
    }
    let indir: alloc::vec::Vec<u32> = (0..size).map(|i| get(b, at + i * 4)).collect();
    if indir.iter().any(|q| *q >= rings) {
        return Err(22);
    }
    Ok(indir)
}

// ── ETHTOOL_PHYS_ID (Linux `ethtool_phys_id`) ─────────────────────────────

/// Interfaces with an identify window running (`dev->ethtool->phys_id_busy`)
/// and the window's cancel flag.
static PHYS_ID_BUSY: narf_lib::sync::IrqSafeSpinLock<
    TcbVec<(
        alloc::string::String,
        alloc::sync::Arc<core::sync::atomic::AtomicBool>,
    )>,
> = narf_lib::sync::IrqSafeSpinLock::new(TcbVec::new());

fn phys_id_claim(name: &str) -> nic::Result<alloc::sync::Arc<core::sync::atomic::AtomicBool>> {
    let mut busy = narf_lib::sync::lock_with_spare(|| PHYS_ID_BUSY.lock(), 1);
    if busy.iter().any(|(n, _)| n == name) {
        return Err(16);
    }
    let cancel = alloc::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
    busy.push((alloc::string::String::from(name), cancel.clone()));
    Ok(cancel)
}
fn phys_id_release(name: &str) {
    PHYS_ID_BUSY.lock().retain(|(n, _)| n != name);
}
fn phys_id_step(name: &str, state: nic::PhysIdState) -> nic::Result<u32> {
    nic::with_control(name, |d| d.set_phys_id(state))
}
fn phys_id_active(
    name: &str,
) -> nic::Result<(u32, alloc::sync::Arc<core::sync::atomic::AtomicBool>)> {
    let cancel = phys_id_claim(name)?;
    match phys_id_step(name, nic::PhysIdState::Active) {
        Ok(rc) => Ok((rc, cancel)),
        Err(e) => {
            phys_id_release(name);
            Err(e)
        }
    }
}

/// Linux `ethtool_phys_id`, synchronously: -EBUSY while another window
/// runs; `set_phys_id(Active)` (its error returns at once); then either
/// one `sleep(seconds * 1000)` (driver-driven blink, `rc == 0`; 0 seconds
/// sleeps `u64::MAX`, i.e. until interrupted) or `On` / `Off` every
/// `1000 / (2 * rc)` ms for `2 * rc * seconds` steps (forever for 0),
/// stopping on a driver error or when `sleep` returns `false` (a signal);
/// finally `set_phys_id(Inactive)`. Returns the loop's driver error.
pub fn phys_id(name: &str, seconds: u32, sleep: &mut dyn FnMut(u64) -> bool) -> nic::Result<()> {
    let (rc, cancel) = phys_id_active(name)?;
    let cancelled = || cancel.load(core::sync::atomic::Ordering::Acquire);
    let mut result = Ok(());
    if rc == 0 {
        sleep(if seconds == 0 {
            u64::MAX
        } else {
            u64::from(seconds) * 1000
        });
    } else {
        let n = u64::from(rc) * 2;
        let interval = (1000 / n).max(1);
        let count = n * u64::from(seconds);
        let mut i = 0u64;
        loop {
            let state = if i & 1 != 0 {
                nic::PhysIdState::Off
            } else {
                nic::PhysIdState::On
            };
            i += 1;
            if let Err(e) = phys_id_step(name, state) {
                result = Err(e);
                break;
            }
            if !sleep(interval) || cancelled() || (seconds != 0 && i >= count) {
                break;
            }
        }
    }
    phys_id_release(name);
    let _ = phys_id_step(name, nic::PhysIdState::Inactive);
    result
}

/// End a running identify window early (the `ethtool -p` caller's signal
/// in Linux). Returns `false` when none runs on `name`.
pub fn phys_id_cancel(name: &str) -> bool {
    PHYS_ID_BUSY
        .lock()
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, c)| c.store(true, core::sync::atomic::Ordering::Release))
        .is_some()
}

/// The ioctl form: `Active` (and its errors) run in the caller; the
/// window itself runs on an executor task, because NARF's ioctl path cannot
/// park a task for seconds. The ioctl therefore returns when the window
/// starts, not when it ends; a 0-second window lasts until
/// [`phys_id_cancel`] or until the device control goes away.
fn phys_id_start(name: &str, seconds: u32) -> nic::Result<()> {
    use core::sync::atomic::Ordering;
    let (rc, cancel) = phys_id_active(name)?;
    let name = alloc::string::String::from(name);
    // DRIVER_0 (net): the identify window only sleeps and steps its
    // own NIC's LED through the device control (a module shim nests
    // its module scope); the name/cancel were allocated by the caller,
    // and what the device control allocates is as shared as it would be
    // in a syscall.
    narf_scheduler::spawn_in_domain(
        narf_lib::shared_alloc::SharedAllocFuture::new(async move {
            let sleep = narf_scheduler::narf_time::sleep_ms;
            let stopped = |name: &str| {
                cancel.load(Ordering::Acquire) || crate::iface::device_control(name).is_none()
            };
            if rc == 0 {
                let mut left = u64::from(seconds) * 1000;
                while (seconds == 0 || left > 0) && !stopped(&name) {
                    let step = if seconds == 0 { 250 } else { left.min(250) };
                    sleep(step).await;
                    left = left.saturating_sub(step);
                }
            } else {
                let n = u64::from(rc) * 2;
                let count = n * u64::from(seconds);
                let mut i = 0u64;
                while !stopped(&name) {
                    let state = if i & 1 != 0 {
                        nic::PhysIdState::Off
                    } else {
                        nic::PhysIdState::On
                    };
                    i += 1;
                    if phys_id_step(&name, state).is_err() {
                        break;
                    }
                    sleep((1000 / n).max(1)).await;
                    if seconds != 0 && i >= count {
                        break;
                    }
                }
            }
            phys_id_release(&name);
            let _ = phys_id_step(&name, nic::PhysIdState::Inactive);
        }),
        narf_lib::id::DomainId::DRIVER_0,
    );
    Ok(())
}

/// Linux `igc_ethtool_init_nfc_rule` + `igc_ethtool_add_nfc_rule`
/// (igc_ethtool.c:1225-1420), against the uapi layout
/// (`struct ethtool_rx_flow_spec`: h_u @20, h_ext @72, m_u @92,
/// m_ext @144, ring_cookie @168, location @176).
///
/// Accepted masks are full-only, as in Linux: a partial MAC/ethertype
/// mask is -EOPNOTSUPP, a VLAN TCI mask other than the priority mask
/// (0xe000) or the full mask (0xffff) is -EOPNOTSUPP, and a VLAN
/// EtherType mask other than full is -EOPNOTSUPP. `FLOW_MAC_EXT` is
/// not accepted: Linux igc requires `flow_type & ~FLOW_EXT` to be
/// exactly `ETHER_FLOW`. A rule with no match field at all and a plain
/// `ETHER_FLOW` type is the wildcard/default-queue rule; the same
/// empty rule with `FLOW_EXT` set is -EINVAL (Linux
/// `igc_ethtool_check_nfc_rule`: a rule with no match).
fn decode_rule(b: &[u8]) -> nic::Result<nic::FlowRule> {
    let flow = get(b, 16);
    if flow & !0x80000000 != 0x12 {
        return Err(95);
    }
    let cookie = u64::from_ne_bytes(b[168..176].try_into().unwrap());
    let queue = u16::try_from(cookie).map_err(|_| 22)?;
    let mut r = nic::FlowRule {
        location: u16::try_from(get(b, 176)).map_err(|_| 22)?,
        queue,
        ethertype: None,
        destination_mac: None,
        source_mac: None,
        vlan_priority: None,
        vlan_etype: None,
        vlan_tci: None,
        user_data: None,
        user_mask: None,
        default_queue: false,
        spec: None,
        drop: false,
    };
    // Masks with no Linux-igc meaning: the ether_spec union tail, the
    // flow-ext padding, and the flow-ext destination MAC (FLOW_MAC_EXT
    // is not a Linux-igc match).
    if b[106..144].iter().any(|v| *v != 0)
        || b[144..146].iter().any(|v| *v != 0)
        || b[146..152].iter().any(|v| *v != 0)
    {
        return Err(95);
    }
    if b[92..98].iter().any(|v| *v != 0) {
        if b[92..98] != [255; 6] {
            return Err(95);
        }
        r.destination_mac = Some(b[20..26].try_into().unwrap());
    }
    if b[98..104].iter().any(|v| *v != 0) {
        if b[98..104] != [255; 6] {
            return Err(95);
        }
        r.source_mac = Some(b[26..32].try_into().unwrap());
    }
    if b[104..106] != [0; 2] {
        if b[104..106] != [255; 2] {
            return Err(95);
        }
        r.ethertype = Some(u16::from_be_bytes(b[32..34].try_into().unwrap()));
    }
    if flow & 0x80000000 != 0 {
        // VLAN EtherType: Linux keys the match on a nonzero value and
        // requires a full mask when one is given.
        if b[152..154] != [0; 2] && b[152..154] != [255; 2] {
            return Err(95);
        }
        if b[80..82] != [0; 2] {
            r.vlan_etype = Some(u16::from_be_bytes(b[80..82].try_into().unwrap()));
        }
        // VLAN TCI: Linux accepts only the priority mask (0xe000) and
        // the full mask (0xffff). A nonzero value with a zero mask
        // behaves as a priority match, as in Linux (the stored TCI
        // feeds the VLAN-priority filter).
        let tci = u16::from_be_bytes(b[82..84].try_into().unwrap());
        match b[154..156] {
            [0, 0] => {
                if tci != 0 {
                    r.vlan_priority = Some((tci >> 13) as u8);
                }
            }
            [0xe0, 0] => r.vlan_priority = Some((tci >> 13) as u8),
            [0xff, 0xff] => r.vlan_tci = Some(tci),
            _ => return Err(95),
        }
        // User data: Linux sets the flag only when either data word is
        // nonzero; the mask rides along verbatim.
        let data: [u8; 8] = b[84..92].try_into().unwrap();
        if data.iter().any(|v| *v != 0) {
            r.user_data = Some(data);
            r.user_mask = Some(b[156..164].try_into().unwrap());
        }
    }
    if r.ethertype.is_none()
        && r.destination_mac.is_none()
        && r.source_mac.is_none()
        && r.vlan_priority.is_none()
        && r.vlan_etype.is_none()
        && r.vlan_tci.is_none()
        && r.user_data.is_none()
    {
        if flow == 0x12 {
            r.default_queue = true;
        } else {
            return Err(22);
        }
    }
    Ok(r)
}
/// Linux `igc_ethtool_get_nfc_rule` (igc_ethtool.c:963-1021): FLOW_EXT
/// is set for VLAN EtherType, VLAN TCI (including the priority-only
/// form) and user data; masks are written full. A default-queue rule
/// encodes as a plain `ETHER_FLOW` with zero masks.
fn encode_rule(b: &mut [u8], r: &nic::FlowRule) {
    b[16..184].fill(0);
    put(
        b,
        16,
        0x12 | if r.vlan_priority.is_some()
            || r.vlan_tci.is_some()
            || r.vlan_etype.is_some()
            || r.user_data.is_some()
        {
            0x80000000
        } else {
            0
        },
    );
    put64(b, 168, u64::from(r.queue));
    put(b, 176, u32::from(r.location));
    if let Some(mac) = r.destination_mac {
        b[20..26].copy_from_slice(&mac);
        b[92..98].fill(255);
    }
    if let Some(mac) = r.source_mac {
        b[26..32].copy_from_slice(&mac);
        b[98..104].fill(255);
    }
    if let Some(t) = r.ethertype {
        b[32..34].copy_from_slice(&t.to_be_bytes());
        b[104..106].fill(255);
    }
    if let Some(t) = r.vlan_etype {
        b[80..82].copy_from_slice(&t.to_be_bytes());
        b[152..154].fill(255);
    }
    if let Some(p) = r.vlan_priority {
        b[82..84].copy_from_slice(&(u16::from(p) << 13).to_be_bytes());
        b[154..156].copy_from_slice(&[0xe0, 0]);
    }
    if let Some(t) = r.vlan_tci {
        b[82..84].copy_from_slice(&t.to_be_bytes());
        b[154..156].fill(255);
    }
    if let Some(data) = r.user_data {
        b[84..92].copy_from_slice(&data);
        // No mask stored means "match all eight bytes".
        b[156..164].copy_from_slice(&r.user_mask.unwrap_or([0xff; 8]));
    }
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}
fn bytes<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    b[at..at + N].try_into().unwrap()
}
/// `union ethtool_flow_union` at `at` (h_u @20, m_u @92), by base type.
fn decode_header(b: &[u8], at: usize, base: u32) -> nic::Result<nic::FlowHeader> {
    use nic::{FlowHeader, Ip4Header, Ip6Header};
    Ok(match base {
        nic::ETHER_FLOW => FlowHeader::Ether {
            dst: bytes(b, at),
            src: bytes(b, at + 6),
            proto: be16(b, at + 12),
        },
        nic::TCP_V4_FLOW | nic::UDP_V4_FLOW | nic::SCTP_V4_FLOW => FlowHeader::Ip4(Ip4Header {
            src: bytes(b, at),
            dst: bytes(b, at + 4),
            src_port: be16(b, at + 8),
            dst_port: be16(b, at + 10),
            tos: b[at + 12],
            ..Ip4Header::default()
        }),
        nic::IPV4_USER_FLOW | nic::IPV4_FLOW => FlowHeader::Ip4(Ip4Header {
            src: bytes(b, at),
            dst: bytes(b, at + 4),
            l4_4_bytes: bytes(b, at + 8),
            tos: b[at + 12],
            ip_ver: b[at + 13],
            proto: b[at + 14],
            ..Ip4Header::default()
        }),
        nic::TCP_V6_FLOW | nic::UDP_V6_FLOW | nic::SCTP_V6_FLOW => FlowHeader::Ip6(Ip6Header {
            src: bytes(b, at),
            dst: bytes(b, at + 16),
            src_port: be16(b, at + 32),
            dst_port: be16(b, at + 34),
            tclass: b[at + 36],
            ..Ip6Header::default()
        }),
        nic::IPV6_USER_FLOW | nic::IPV6_FLOW => FlowHeader::Ip6(Ip6Header {
            src: bytes(b, at),
            dst: bytes(b, at + 16),
            l4_4_bytes: bytes(b, at + 32),
            tclass: b[at + 36],
            l4_proto: b[at + 37],
            ..Ip6Header::default()
        }),
        _ => return Err(22),
    })
}
fn encode_header(b: &mut [u8], at: usize, base: u32, h: &nic::FlowHeader) {
    use nic::FlowHeader;
    match h {
        FlowHeader::Ether { dst, src, proto } => {
            b[at..at + 6].copy_from_slice(dst);
            b[at + 6..at + 12].copy_from_slice(src);
            b[at + 12..at + 14].copy_from_slice(&proto.to_be_bytes());
        }
        FlowHeader::Ip4(h) => {
            b[at..at + 4].copy_from_slice(&h.src);
            b[at + 4..at + 8].copy_from_slice(&h.dst);
            if matches!(
                base,
                nic::TCP_V4_FLOW | nic::UDP_V4_FLOW | nic::SCTP_V4_FLOW
            ) {
                b[at + 8..at + 10].copy_from_slice(&h.src_port.to_be_bytes());
                b[at + 10..at + 12].copy_from_slice(&h.dst_port.to_be_bytes());
                b[at + 12] = h.tos;
            } else {
                b[at + 8..at + 12].copy_from_slice(&h.l4_4_bytes);
                b[at + 12] = h.tos;
                b[at + 13] = h.ip_ver;
                b[at + 14] = h.proto;
            }
        }
        FlowHeader::Ip6(h) => {
            b[at..at + 16].copy_from_slice(&h.src);
            b[at + 16..at + 32].copy_from_slice(&h.dst);
            if matches!(
                base,
                nic::TCP_V6_FLOW | nic::UDP_V6_FLOW | nic::SCTP_V6_FLOW
            ) {
                b[at + 32..at + 34].copy_from_slice(&h.src_port.to_be_bytes());
                b[at + 34..at + 36].copy_from_slice(&h.dst_port.to_be_bytes());
                b[at + 36] = h.tclass;
            } else {
                b[at + 32..at + 36].copy_from_slice(&h.l4_4_bytes);
                b[at + 36] = h.tclass;
                b[at + 37] = h.l4_proto;
            }
        }
    }
}
/// `struct ethtool_flow_ext` at `at` (h_ext @72, m_ext @144).
fn decode_ext(b: &[u8], at: usize) -> nic::FlowExtFields {
    nic::FlowExtFields {
        h_dest: bytes(b, at + 2),
        vlan_etype: be16(b, at + 8),
        vlan_tci: be16(b, at + 10),
        data: bytes(b, at + 12),
    }
}
fn encode_ext(b: &mut [u8], at: usize, e: &nic::FlowExtFields) {
    b[at + 2..at + 8].copy_from_slice(&e.h_dest);
    b[at + 8..at + 10].copy_from_slice(&e.vlan_etype.to_be_bytes());
    b[at + 10..at + 12].copy_from_slice(&e.vlan_tci.to_be_bytes());
    b[at + 12..at + 20].copy_from_slice(&e.data);
}
/// Extended-mode (`RxnfcCaps::extended`) SRXCLSRLINS decode: the whole
/// `ethtool_rx_flow_spec` into `FlowRule::spec`, the drop action into
/// `FlowRule::drop`. Only what cannot be represented is refused here
/// (-EINVAL: a base flow type outside ETHER / TCP,UDP,SCTP v4/v6 /
/// IPV4,IPV6 (USER) FLOW, a ring cookie beyond u16, a location beyond
/// u16); every policy decision is the driver's `insert_flow_rule`.
fn decode_spec(b: &[u8]) -> nic::Result<nic::FlowRule> {
    let flow_type = get(b, 16);
    let base = flow_type & !(nic::FLOW_EXT | nic::FLOW_MAC_EXT | nic::FLOW_RSS);
    let cookie = u64::from_ne_bytes(b[168..176].try_into().unwrap());
    let (queue, drop) = if cookie == nic::RX_CLS_FLOW_DISC {
        (0, true)
    } else {
        (u16::try_from(cookie).map_err(|_| 22)?, false)
    };
    Ok(nic::FlowRule {
        location: u16::try_from(get(b, 176)).map_err(|_| 22)?,
        queue,
        drop,
        spec: Some(nic::FlowSpec {
            flow_type,
            value: decode_header(b, 20, base)?,
            mask: decode_header(b, 92, base)?,
            ext: decode_ext(b, 72),
            ext_mask: decode_ext(b, 144),
        }),
        ..nic::FlowRule::default()
    })
}
/// GRXCLSRULE for an extended rule: the stored spec, byte for byte.
fn encode_spec(b: &mut [u8], r: &nic::FlowRule) {
    let Some(spec) = r.spec else { return };
    b[16..184].fill(0);
    put(b, 16, spec.flow_type);
    let base = spec.base_type();
    encode_header(b, 20, base, &spec.value);
    encode_ext(b, 72, &spec.ext);
    encode_header(b, 92, base, &spec.mask);
    encode_ext(b, 144, &spec.ext_mask);
    put64(
        b,
        168,
        if r.drop {
            nic::RX_CLS_FLOW_DISC
        } else {
            u64::from(r.queue)
        },
    );
    put(b, 176, u32::from(r.location));
}

// ── Generic Netlink "ethtool" MAC Merge (802.3br / 802.1Qbu) ───────────

pub const GENL_ID_ETHTOOL: u16 = 0x14;
pub const ETHTOOL_GENL_NAME: &str = "ethtool";
pub const ETHTOOL_GENL_VERSION: u8 = 1;

pub const ETHTOOL_MSG_MM_GET: u8 = 42;
pub const ETHTOOL_MSG_MM_SET: u8 = 43;
pub const ETHTOOL_MSG_MM_GET_REPLY: u8 = 42;

pub const ETHTOOL_A_HEADER_DEV_INDEX: u16 = 1;
pub const ETHTOOL_A_HEADER_DEV_NAME: u16 = 2;
pub const ETHTOOL_A_HEADER_FLAGS: u16 = 3;

pub const ETHTOOL_FLAG_STATS: u32 = 1 << 2;

pub const ETHTOOL_A_MM_HEADER: u16 = 1;
pub const ETHTOOL_A_MM_PMAC_ENABLED: u16 = 2;
pub const ETHTOOL_A_MM_TX_ENABLED: u16 = 3;
pub const ETHTOOL_A_MM_TX_ACTIVE: u16 = 4;
pub const ETHTOOL_A_MM_TX_MIN_FRAG_SIZE: u16 = 5;
pub const ETHTOOL_A_MM_RX_MIN_FRAG_SIZE: u16 = 6;
pub const ETHTOOL_A_MM_VERIFY_ENABLED: u16 = 7;
pub const ETHTOOL_A_MM_VERIFY_STATUS: u16 = 8;
pub const ETHTOOL_A_MM_VERIFY_TIME: u16 = 9;
pub const ETHTOOL_A_MM_MAX_VERIFY_TIME: u16 = 10;
pub const ETHTOOL_A_MM_STATS: u16 = 11;

pub const ETHTOOL_A_MM_STAT_REASSEMBLY_ERRORS: u16 = 2;
pub const ETHTOOL_A_MM_STAT_SMD_ERRORS: u16 = 3;
pub const ETHTOOL_A_MM_STAT_REASSEMBLY_OK: u16 = 4;
pub const ETHTOOL_A_MM_STAT_RX_FRAG_COUNT: u16 = 5;
pub const ETHTOOL_A_MM_STAT_TX_FRAG_COUNT: u16 = 6;

pub const ETHTOOL_MM_VERIFY_STATUS_INITIAL: u8 = 0;
pub const ETHTOOL_MM_VERIFY_STATUS_VERIFYING: u8 = 1;
pub const ETHTOOL_MM_VERIFY_STATUS_SUCCEEDED: u8 = 2;
pub const ETHTOOL_MM_VERIFY_STATUS_FAILED: u8 = 3;
pub const ETHTOOL_MM_VERIFY_STATUS_DISABLED: u8 = 4;

const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = !(3 << 14);

static ETHTOOL_GENL_OPS: &[crate::netlink_generic::GenlOperation] = genl::OPS;

fn unsupported_genl(
    _: u8,
    _: &[u8],
    _: bool,
) -> Result<alloc::vec::Vec<crate::netlink_generic::GenlReply>, i32> {
    Err(95)
}

pub fn ensure_genl_registered() {
    let new = crate::netlink_generic::register_family(crate::netlink_generic::GenlFamily {
        id: GENL_ID_ETHTOOL,
        name: ETHTOOL_GENL_NAME,
        version: ETHTOOL_GENL_VERSION,
        max_attr: 11,
        operations: ETHTOOL_GENL_OPS,
        groups: &[crate::netlink_generic::GenlMulticastGroup {
            name: "monitor",
            id: genl::ETHNL_MCGRP_MONITOR,
        }],
        handler: unsupported_genl,
    });
    if new {
        /// `GENL_CMD_CAP_DUMP`.
        const DUMP: u32 = 0x04;
        for op in ETHTOOL_GENL_OPS.iter().filter(|op| op.flags & DUMP != 0) {
            let _ = crate::netlink_generic::register_dump(
                GENL_ID_ETHTOOL,
                op.command,
                Some(genl::dump_start),
                genl::dumpit,
            );
        }
    }
    let _ = crate::netlink_generic::register_context_handler(GENL_ID_ETHTOOL, handle_genl);
    // `ethnl_init`: `register_netdevice_notifier(&ethnl_netdev_notifier)`.
    let _ = crate::netdev_notifier::register_netdevice_notifier(&genl::ETHNL_NETDEV_NOTIFIER);
}

fn push_nla(body: &mut alloc::vec::Vec<u8>, kind: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    body.extend_from_slice(&len.to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(payload);
    let aligned = (body.len() + 3) & !3;
    body.resize(aligned, 0);
}

fn walk_nla<'a>(
    raw: &'a [u8],
    mut f: impl FnMut(u16, &'a [u8]) -> Result<(), i32>,
) -> Result<(), i32> {
    let mut off = 0usize;
    while off < raw.len() {
        if off + 4 > raw.len() {
            return Err(22);
        }
        let len = u16::from_ne_bytes(raw[off..off + 2].try_into().map_err(|_| 22)?) as usize;
        let kind =
            u16::from_ne_bytes(raw[off + 2..off + 4].try_into().map_err(|_| 22)?) & NLA_TYPE_MASK;
        if len < 4 || off + len > raw.len() {
            return Err(22);
        }
        f(kind, &raw[off + 4..off + len])?;
        off = off.saturating_add((len + 3) & !3);
    }
    Ok(())
}

fn parse_header_dev(raw: &[u8], net_ns_id: u64) -> Result<(u32, alloc::string::String, u32), i32> {
    let mut dev_index: Option<u32> = None;
    let mut dev_name: Option<alloc::string::String> = None;
    let mut flags: u32 = 0;
    walk_nla(raw, |kind, payload| {
        match kind {
            ETHTOOL_A_HEADER_DEV_INDEX => {
                if payload.len() != 4 {
                    return Err(22);
                }
                dev_index = Some(u32::from_ne_bytes(payload.try_into().map_err(|_| 22)?));
            }
            ETHTOOL_A_HEADER_DEV_NAME => {
                let trimmed = payload.strip_suffix(&[0]).unwrap_or(payload);
                let s = core::str::from_utf8(trimmed).map_err(|_| 22)?;
                if s.is_empty() {
                    return Err(22);
                }
                dev_name = Some(alloc::string::String::from(s));
            }
            ETHTOOL_A_HEADER_FLAGS => {
                if payload.len() != 4 {
                    return Err(22);
                }
                flags = u32::from_ne_bytes(payload.try_into().map_err(|_| 22)?);
            }
            _ => return Err(22),
        }
        Ok(())
    })?;
    if let Some(ifindex) = dev_index {
        let name = crate::netlink_route::iface_name_for_index_in(net_ns_id, ifindex).ok_or(19)?;
        // "ifindex and name do not match".
        let ifname = crate::iface::ifname_in(net_ns_id, &name);
        if dev_name.is_some_and(|given| *given != *ifname) {
            return Err(19);
        }
        return Ok((ifindex, name, flags));
    }
    if let Some(ifname) = dev_name {
        let name = crate::iface::key_by_name(net_ns_id, &ifname).ok_or(19)?;
        let ifindex = crate::netlink_route::ifindex_for_name_in(net_ns_id, &name).ok_or(19)?;
        return Ok((ifindex, name, flags));
    }
    Err(22)
}

/// Request-header flags for a dump, where the device spec is ignored.
/// Returns 0 when the header is absent.
fn header_flags(raw: Option<&[u8]>) -> Result<u32, i32> {
    let Some(raw) = raw else {
        return Ok(0);
    };
    let mut flags: u32 = 0;
    walk_nla(raw, |kind, payload| {
        if kind == ETHTOOL_A_HEADER_FLAGS {
            if payload.len() != 4 {
                return Err(22);
            }
            flags = u32::from_ne_bytes(payload.try_into().map_err(|_| 22)?);
        }
        Ok(())
    })?;
    Ok(flags)
}

fn encode_mm_reply(
    ifindex: u32,
    name: &str,
    cfg: nic::Preemption,
    status: nic::PreemptionStatus,
    stats: Option<nic::MmStats>,
) -> crate::netlink_generic::GenlReply {
    let mut hdr = alloc::vec::Vec::new();
    push_nla(&mut hdr, ETHTOOL_A_HEADER_DEV_INDEX, &ifindex.to_ne_bytes());
    let mut name_bytes = crate::iface::ifname_of(name).as_bytes().to_vec();
    name_bytes.push(0);
    push_nla(&mut hdr, ETHTOOL_A_HEADER_DEV_NAME, &name_bytes);

    let verify_status = if !cfg.verify {
        ETHTOOL_MM_VERIFY_STATUS_DISABLED
    } else if status.verified {
        ETHTOOL_MM_VERIFY_STATUS_SUCCEEDED
    } else if status.failed {
        ETHTOOL_MM_VERIFY_STATUS_FAILED
    } else if status.attempts > 0 {
        ETHTOOL_MM_VERIFY_STATUS_VERIFYING
    } else {
        ETHTOOL_MM_VERIFY_STATUS_INITIAL
    };

    let mut attrs = alloc::vec::Vec::new();
    push_nla(&mut attrs, ETHTOOL_A_MM_HEADER | NLA_F_NESTED, &hdr);
    push_nla(
        &mut attrs,
        ETHTOOL_A_MM_PMAC_ENABLED,
        &[u8::from(cfg.enabled)],
    );
    push_nla(
        &mut attrs,
        ETHTOOL_A_MM_TX_ENABLED,
        &[u8::from(cfg.tx_enabled)],
    );
    push_nla(
        &mut attrs,
        ETHTOOL_A_MM_TX_ACTIVE,
        &[u8::from(status.active)],
    );
    push_nla(
        &mut attrs,
        ETHTOOL_A_MM_TX_MIN_FRAG_SIZE,
        &u32::from(cfg.minimum_fragment).to_ne_bytes(),
    );
    push_nla(
        &mut attrs,
        ETHTOOL_A_MM_RX_MIN_FRAG_SIZE,
        // Linux IGC_RX_MIN_FRAG_SIZE (igc_tsn.h).
        &60u32.to_ne_bytes(),
    );
    push_nla(
        &mut attrs,
        ETHTOOL_A_MM_VERIFY_ENABLED,
        &[u8::from(cfg.verify)],
    );
    push_nla(&mut attrs, ETHTOOL_A_MM_VERIFY_STATUS, &[verify_status]);
    push_nla(
        &mut attrs,
        ETHTOOL_A_MM_VERIFY_TIME,
        &u32::from(cfg.verify_ms).to_ne_bytes(),
    );
    push_nla(
        &mut attrs,
        ETHTOOL_A_MM_MAX_VERIFY_TIME,
        &128u32.to_ne_bytes(),
    );
    // Linux igc reports the five MACMerge counters only when the request
    // asked for stats; HOLD_COUNT is not reported by igc.
    if let Some(stats) = stats {
        let mut nest = alloc::vec::Vec::new();
        push_nla(
            &mut nest,
            ETHTOOL_A_MM_STAT_REASSEMBLY_ERRORS,
            &stats.reassembly_errors.to_ne_bytes(),
        );
        push_nla(
            &mut nest,
            ETHTOOL_A_MM_STAT_SMD_ERRORS,
            &stats.smd_errors.to_ne_bytes(),
        );
        push_nla(
            &mut nest,
            ETHTOOL_A_MM_STAT_REASSEMBLY_OK,
            &stats.reassembly_ok.to_ne_bytes(),
        );
        push_nla(
            &mut nest,
            ETHTOOL_A_MM_STAT_RX_FRAG_COUNT,
            &stats.rx_frag_count.to_ne_bytes(),
        );
        push_nla(
            &mut nest,
            ETHTOOL_A_MM_STAT_TX_FRAG_COUNT,
            &stats.tx_frag_count.to_ne_bytes(),
        );
        push_nla(&mut attrs, ETHTOOL_A_MM_STATS | NLA_F_NESTED, &nest);
    }
    crate::netlink_generic::GenlReply {
        command: ETHTOOL_MSG_MM_GET_REPLY,
        attrs,
    }
}

/// The header of a request for the MAC Merge layer, which has nothing else.
fn mm_get_header(attrs: &[u8]) -> Result<Option<&[u8]>, i32> {
    let mut header = None;
    walk_nla(attrs, |kind, payload| {
        if kind != ETHTOOL_A_MM_HEADER {
            return Err(22);
        }
        header = Some(payload);
        Ok(())
    })?;
    Ok(header)
}

/// The MAC Merge layer of the device `name`, whose number is `ifindex`.
fn mm_get(
    ifindex: u32,
    name: &str,
    flags: u32,
) -> Result<alloc::vec::Vec<crate::netlink_generic::GenlReply>, i32> {
    let (cfg, status) = nic::with_control(name, |d| d.preemption())?;
    let stats = if flags & ETHTOOL_FLAG_STATS != 0 {
        nic::with_control(name, |d| d.mm_stats()).ok()
    } else {
        None
    };
    Ok(alloc::vec![encode_mm_reply(
        ifindex, name, cfg, status, stats,
    )])
}

pub(crate) fn handle_genl(
    command: u8,
    attrs: &[u8],
    _dump: bool,
    context: crate::netlink_generic::RequestContext<'_>,
) -> Result<alloc::vec::Vec<crate::netlink_generic::GenlReply>, i32> {
    if command < ETHTOOL_MSG_MM_GET {
        return genl::handle(command, attrs, context);
    }
    match command {
        ETHTOOL_MSG_MM_GET => {
            let header = mm_get_header(attrs)?.ok_or(22)?;
            let (ifindex, name, flags) = parse_header_dev(header, context.net_ns_id)?;
            mm_get(ifindex, &name, flags)
        }
        ETHTOOL_MSG_MM_SET => {
            let mut header_raw: Option<&[u8]> = None;
            let mut pmac_enabled: Option<bool> = None;
            let mut tx_enabled: Option<bool> = None;
            let mut verify_enabled: Option<bool> = None;
            let mut verify_time: Option<u8> = None;
            let mut min_frag: Option<u16> = None;

            walk_nla(attrs, |kind, payload| {
                match kind {
                    ETHTOOL_A_MM_HEADER => header_raw = Some(payload),
                    ETHTOOL_A_MM_PMAC_ENABLED => {
                        if payload.len() != 1 || payload[0] > 1 {
                            return Err(22);
                        }
                        pmac_enabled = Some(payload[0] != 0);
                    }
                    ETHTOOL_A_MM_TX_ENABLED => {
                        if payload.len() != 1 || payload[0] > 1 {
                            return Err(22);
                        }
                        tx_enabled = Some(payload[0] != 0);
                    }
                    ETHTOOL_A_MM_VERIFY_ENABLED => {
                        if payload.len() != 1 || payload[0] > 1 {
                            return Err(22);
                        }
                        verify_enabled = Some(payload[0] != 0);
                    }
                    ETHTOOL_A_MM_VERIFY_TIME => {
                        if payload.len() != 4 {
                            return Err(22);
                        }
                        let v = u32::from_ne_bytes(payload.try_into().map_err(|_| 22)?);
                        verify_time = Some(u8::try_from(v).map_err(|_| 22)?);
                    }
                    ETHTOOL_A_MM_TX_MIN_FRAG_SIZE => {
                        if payload.len() != 4 {
                            return Err(22);
                        }
                        let v = u32::from_ne_bytes(payload.try_into().map_err(|_| 22)?);
                        // Linux `ethnl_mm_set_policy` (net/ethtool/mm.c):
                        // NLA_POLICY_RANGE(NLA_U32, 60, 252). The driver
                        // then rounds the surviving value up to a
                        // supported size (see `set_preemption`).
                        if !(60..=252).contains(&v) {
                            return Err(22);
                        }
                        min_frag = Some(u16::try_from(v).map_err(|_| 22)?);
                    }
                    _ => return Err(22),
                }
                Ok(())
            })?;
            let (_ifindex, name, _) = parse_header_dev(header_raw.ok_or(22)?, context.net_ns_id)?;
            if !context.capable {
                let admin = context.admin.ok_or(1)?;
                admin
                    .authorize_interface(&name, context.net_ns_id)
                    .map_err(|_| 1)?;
            }
            let (mut cfg, _) = nic::with_control(&name, |d| d.preemption())?;
            let current = cfg;
            if let Some(v) = pmac_enabled {
                cfg.enabled = v;
            }
            if let Some(v) = tx_enabled {
                cfg.tx_enabled = v;
            }
            if let Some(v) = verify_enabled {
                cfg.verify = v;
            }
            if let Some(v) = verify_time {
                cfg.verify_ms = v;
            }
            if let Some(v) = min_frag {
                cfg.minimum_fragment = v;
            }
            // `ethnl_set_mm`: "if (!mod) return 0" — no driver call and no
            // ETHTOOL_MSG_MM_NTF for a request that changes nothing.
            if cfg != current {
                nic::with_control(&name, |d| d.set_preemption(cfg))?;
                genl::ethtool_notify(&name, genl::ETHTOOL_MSG_MM_NTF);
            }
            Ok(alloc::vec::Vec::new())
        }
        _ => Err(95),
    }
}
