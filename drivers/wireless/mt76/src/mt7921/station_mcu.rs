// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Post-ROM CONNAC2 command formats and radio identity.
//! Reference: local Linux ecd997b0189a, mt76_connac_mcu.{c,h}, mt7921/mcu.c.
use super::*;

/// Firmware-reported PHY fields, without inferred capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhyCapabilities {
    pub ht: bool,
    pub vht: bool,
    pub he: bool,
    /// Opaque firmware PHY-TLV byte. It is not a decoded CMD_CBW enum.
    pub max_bandwidth: u8,
    pub spatial_streams: u8,
    pub bands: u8,
    pub tx_ldpc: bool,
    pub rx_ldpc: bool,
    pub tx_stbc: bool,
    pub rx_stbc: bool,
}

/// Validated capability response; no fabricated MAC or PHY fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NicCapabilities {
    pub mac: [u8; 6],
    pub phy: PhyCapabilities,
    pub has_6ghz: bool,
    pub chip_capabilities: u64,
}
impl NicCapabilities {
    /// Parse Linux's count + (u32 type, u32 payload length, payload) table.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        Self::parse_table(bytes, false)
    }
    fn parse_table(bytes: &[u8], unified: bool) -> Result<Self, Error> {
        if bytes.len() < 4 {
            return Err(Error::MalformedEvent);
        }
        let count = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
        if count > 128 {
            return Err(Error::MalformedEvent);
        }
        let mut offset = 4usize;
        let mut mac = None;
        let mut phy = None;
        let mut has_6ghz = None;
        let mut chip = None;
        for _ in 0..count {
            let (kind, len) = if unified {
                let header = bytes.get(offset..offset + 4).ok_or(Error::MalformedEvent)?;
                offset += 4;
                let size = u16::from_le_bytes([header[2], header[3]]);
                (
                    u32::from(u16::from_le_bytes([header[0], header[1]])),
                    usize::from(size.checked_sub(4).ok_or(Error::MalformedEvent)?),
                )
            } else {
                let header = bytes.get(offset..offset + 8).ok_or(Error::MalformedEvent)?;
                offset += 8;
                (
                    u32::from_le_bytes(header[..4].try_into().unwrap()),
                    u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize,
                )
            };
            let end = offset.checked_add(len).ok_or(Error::MalformedEvent)?;
            let value = bytes.get(offset..end).ok_or(Error::MalformedEvent)?;
            match kind {
                7 => {
                    if value.len() < 6 || mac.is_some() {
                        return Err(Error::MalformedEvent);
                    }
                    let address: [u8; 6] = value[..6].try_into().unwrap();
                    if address == [0; 6] || address[0] & 1 != 0 {
                        return Err(Error::InvalidIdentity);
                    }
                    mac = Some(address);
                }
                8 => {
                    if value.len() < 12 || phy.is_some() {
                        return Err(Error::MalformedEvent);
                    }
                    if value[0] > 1
                        || value[1] > 1
                        || value[6] > 1
                        || value[7] > 1
                        || value[9] > 1
                        || !(1..=2).contains(&value[4])
                        || value[10] & 3 == 0
                    {
                        return Err(Error::InvalidIdentity);
                    }
                    phy = Some(PhyCapabilities {
                        ht: value[0] != 0,
                        vht: value[1] != 0,
                        he: value[11] != 0,
                        max_bandwidth: value[3],
                        spatial_streams: value[4],
                        bands: value[10] & 3,
                        tx_ldpc: value[6] != 0,
                        rx_ldpc: value[7] != 0,
                        tx_stbc: value[8] != 0,
                        rx_stbc: value[9] != 0,
                    });
                }
                0x18 => {
                    if value.is_empty() || has_6ghz.is_some() {
                        return Err(Error::MalformedEvent);
                    }
                    has_6ghz = Some(value[0] != 0);
                }
                0x20 => {
                    if value.len() < 8 || chip.is_some() {
                        return Err(Error::MalformedEvent);
                    }
                    chip = Some(u64::from_le_bytes(value[..8].try_into().unwrap()));
                }
                _ => {}
            }
            offset = end;
        }
        // Firmware may append reserved bytes after its counted table.
        Ok(Self {
            mac: mac.ok_or(Error::InvalidIdentity)?,
            phy: phy.ok_or(Error::InvalidIdentity)?,
            has_6ghz: has_6ghz.unwrap_or(false),
            chip_capabilities: chip.unwrap_or(0),
        })
    }
}

/// MCU identity, world limits and MAC initialization completed.
/// Packet queues, radio enable and association are separate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadioInfo {
    pub chip_id: u16,
    pub firmware: Report,
    pub capabilities: NicCapabilities,
    pub hardware_type: u8,
    pub world_limit_commands: u16,
    pub channel_configuration: Option<u8>,
}

pub(super) fn validate_clc_tables(mut bytes: &[u8]) -> Result<(), Error> {
    while !bytes.is_empty() {
        if bytes.len() < 16 {
            return Err(Error::InvalidFirmware);
        }
        let len = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
        if len < 16 || len > bytes.len() {
            return Err(Error::InvalidFirmware);
        }
        if bytes[4] > 3 || bytes[5] != 1 {
            return Err(Error::UnsupportedFirmware);
        }
        bytes = &bytes[len..];
    }
    Ok(())
}

/// Walk the MT7925 CLC container, checking every segment and rule before
/// starting DMA. Indices 2 (BE control) and above have separate payload formats.
pub(super) fn mt7925_clc_tables(
    mut bytes: &[u8],
    mut visit: impl FnMut(&[u8], &[u8], &[&[u8]]) -> Result<(), Error>,
) -> Result<(), Error> {
    let word = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap()) as usize;
    while !bytes.is_empty() {
        let header = bytes.get(..16).ok_or(Error::InvalidFirmware)?;
        let len = word(&header[..4]);
        let table = bytes.get(16..len).ok_or(Error::InvalidFirmware)?;
        bytes = &bytes[len..];
        if header[4] >= 2 {
            continue;
        }
        if !matches!(header[5], 1 | 2) {
            return Err(Error::UnsupportedFirmware);
        }
        let nr = usize::from(header[8]);
        let descriptors = table
            .get(..16 * nr)
            .filter(|d| !d.is_empty())
            .ok_or(Error::InvalidFirmware)?;
        let rule_end = word(&descriptors[4..8]);
        let rules = table
            .get(descriptors.len()..rule_end)
            .ok_or(Error::InvalidFirmware)?;
        if rules.len() % 8 != 0 {
            return Err(Error::InvalidFirmware);
        }
        let mut segments = Vec::with_capacity(nr);
        for desc in descriptors.chunks_exact(16) {
            let start = word(&desc[4..8]);
            let size = word(&desc[8..12]);
            let end = start.checked_add(size).ok_or(Error::InvalidFirmware)?;
            if start < rule_end || size == 0 {
                return Err(Error::InvalidFirmware);
            }
            segments.push(table.get(start..end).ok_or(Error::InvalidFirmware)?);
        }
        if rules
            .chunks_exact(8)
            .any(|entry| entry[4] == 0 || usize::from(entry[4]) > nr)
        {
            return Err(Error::InvalidFirmware);
        }
        visit(header, rules, &segments)?;
    }
    Ok(())
}

impl Firmware {
    pub(super) fn mt7925_world_limits(&self, package: u8) -> Result<(Vec<Vec<u8>>, u8), Error> {
        let mut commands = Vec::new();
        let mut channels = 0xff;
        let mut selected = [false; 2];
        for range in &self.clc_regions {
            mt7925_clc_tables(&self.ram[range.clone()], |header, rules, segments| {
                let idx = usize::from(header[4]);
                if header[7] & 3 != package & 3 || selected[idx] {
                    return Ok(());
                }
                selected[idx] = true;
                let before = commands.len();
                for entry in rules.chunks_exact(8).filter(|entry| &entry[..2] == b"00") {
                    let segment = segments[usize::from(entry[4] - 1)];
                    if commands.len() >= 64 || segment.len() > MAX_FRAME - 48 - 84 {
                        return Err(Error::UnsupportedFirmware);
                    }
                    let mut body = vec![0u8; 84 + segment.len()];
                    body[4..6].copy_from_slice(&3u16.to_le_bytes());
                    body[6..8].copy_from_slice(&80u16.to_le_bytes());
                    body[8] = header[5];
                    body[10..12].copy_from_slice(&(segment.len() as u16).to_le_bytes());
                    body[12] = header[4];
                    body[13] = 1; // ENVIRON_INDOOR
                    body[16..20].copy_from_slice(&entry[..4]);
                    body[84..].copy_from_slice(segment);
                    channels = if header[5] == 1 { 0xff } else { entry[5] };
                    commands.push(body);
                }
                if commands.len() == before {
                    return Err(Error::UnsupportedFirmware);
                }
                Ok(())
            })?;
        }
        if !selected[0] {
            return Err(Error::UnsupportedFirmware);
        }
        Ok((commands, channels))
    }
}
impl Firmware {
    // Choose the first table for each index, matching the power table's
    // package type to EFUSE, as mt7921_load_clc does. Validate every selected
    // command before posting the first one; vendor rule bytes stay opaque.
    pub(super) fn world_limits(
        &self,
        hardware_type: u8,
        response: bool,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let mut selected = [false; 4];
        let mut commands = Vec::new();
        for region in &self.clc_regions {
            let mut tables = &self.ram[region.clone()];
            validate_clc_tables(tables)?;
            while !tables.is_empty() {
                let len = u32::from_le_bytes(tables[..4].try_into().unwrap()) as usize;
                let table = &tables[..len];
                tables = &tables[len..];
                let index = usize::from(table[4]);
                if selected[index] || (index == 0 && table[7] & 1 != hardware_type & 1) {
                    continue;
                }
                selected[index] = true;
                let mut rules = &table[16..];
                let before = commands.len();
                // Some vendor tables append opaque data after the country
                // records. Linux stops at the first non-fitting record.
                while rules.len() > 16 {
                    let size = usize::from(u16::from_le_bytes([rules[4], rules[5]]));
                    let Some(rule) = rules.get(..6 + size) else {
                        break;
                    };
                    rules = &rules[6 + size..];
                    if &rule[..2] != b"00" {
                        continue;
                    }
                    if size + 76 > MAX_FRAME - 64 || commands.len() >= 64 {
                        return Err(Error::UnsupportedFirmware);
                    }
                    let mut body = vec![0u8; 76 + size];
                    let length = body.len() as u16;
                    body[0] = 1;
                    body[2..4].copy_from_slice(&length.to_le_bytes());
                    body[4] = index as u8;
                    body[5] = 1; // ENVIRON_INDOOR, world fallback.
                    body[7] = u8::from(response);
                    body[8..12].copy_from_slice(&rule[..4]);
                    body[76..].copy_from_slice(&rule[6..]);
                    commands.push(body);
                }
                if commands.len() == before {
                    return Err(Error::UnsupportedFirmware);
                }
            }
        }
        Ok(commands)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Command {
    Ce {
        id: u8,
        query: bool,
    },
    Extended {
        id: u8,
        query: bool,
    },
    Unified {
        id: u16,
    },
    /// A sequenced UNI reply carries the requested TLVs.
    UnifiedPayload {
        id: u16,
        query: bool,
    },
}
impl Command {
    pub(super) fn encode(self, seq: u8, body: &[u8]) -> Result<Vec<u8>, Error> {
        let header = if matches!(self, Self::Unified { .. } | Self::UnifiedPayload { .. }) {
            48
        } else {
            64
        };
        if seq == 0 || seq > 15 || body.len() > MAX_FRAME - header {
            return Err(Error::Bounds);
        }
        let mut frame = vec![0; header + body.len()];
        let len = frame.len();
        frame[..4].copy_from_slice(&((len as u32) | 0x41000000).to_le_bytes());
        frame[4..8].copy_from_slice(&0x80010000u32.to_le_bytes());
        frame[32..34].copy_from_slice(&((len - 32) as u16).to_le_bytes());
        frame[37] = 0xa0;
        frame[39] = seq;
        match self {
            Self::Ce { id, query } | Self::Extended { id, query } => {
                frame[34..36].copy_from_slice(&0x8000u16.to_le_bytes());
                frame[38] = u8::from(!query); // MCU_Q_QUERY=0, MCU_Q_SET=1.
                if matches!(self, Self::Extended { .. }) {
                    frame[36] = 0xed;
                    frame[41] = id;
                    frame[43] = 1;
                } else {
                    frame[36] = id;
                }
            }
            Self::Unified { id } | Self::UnifiedPayload { id, .. } => {
                frame[34..36].copy_from_slice(&id.to_le_bytes());
                frame[43] = match self {
                    Self::UnifiedPayload { query: true, .. } => 3, // ACK | unified
                    Self::UnifiedPayload { id: 0x0e, .. } => 6,    // CHIP_CONFIG omits ACK
                    _ => 7,
                };
            }
        }
        frame[header..].copy_from_slice(body);
        Ok(frame)
    }
}

/// Linux `mt7921_mcu_rx_event`: the events dispatched to
/// `mt7921_mcu_(uni_)rx_unsolicited_event` instead of the reply queue.
/// A frame too short to carry the MCU RXD header is not an event at all.
fn unsolicited(frame: &[u8]) -> bool {
    let (Some(&eid), Some(&seq), Some(&option), Some(&ext_eid)) =
        (frame.get(28), frame.get(29), frame.get(30), frame.get(32))
    else {
        return false;
    };
    seq == 0
        || option & 4 != 0
        || ext_eid == 0x87
        || matches!(eid, 0x07 | 0x0d | 0x0f | 0x13 | 0x23 | 0x27 | 0x96 | 0xf0)
}

/// Linux handles an unsolicited event when it is received and frees it
/// (`mt7921_mcu_rx_unsolicited_event`); it never waits in the reply queue.
/// Only the ones a later owner here consumes are kept: SCAN_DONE and
/// SCHED_SCAN_DONE (`mt7921_mcu_scan_event`) and the unified ROC grant
/// (`mt7921_mcu_uni_roc_event`). LP_INFO, TX_DONE, DBG_MSG, RSSI_NOTIFY,
/// the rate report, BSS_BEACON_LOSS (acted on only with the firmware beacon
/// filter, `IEEE80211_VIF_BEACON_FILTER`, which this owner does not enable)
/// and every other unsolicited event carry nothing a later owner reads.
fn retained_unsolicited(frame: &[u8]) -> bool {
    match (frame.get(28), frame.get(30)) {
        (Some(&eid), Some(&option)) if option & 4 != 0 => matches!(eid, 0x0e | 0x27),
        (Some(&eid), Some(_)) => matches!(eid, 0x0d | 0x23),
        _ => false,
    }
}

/// Whether an MCU event that no command is waiting for may be queued:
/// every reply (`mt76_mcu_rx_event` -> `res_q`) and the unsolicited events
/// [`retained_unsolicited`] keeps. The rest are dropped as Linux frees them,
/// so a firmware that reports them while nothing waits (an idle associated
/// link) cannot fill the bounded queues.
pub(super) fn queued_event(frame: &[u8]) -> bool {
    !unsolicited(frame) || retained_unsolicited(frame)
}

/// An event the waiter of reply `seq` hands back to the owner's mailbox:
/// a kept unsolicited event. A reply to another sequence is stale and freed
/// (`mt7921_mcu_parse_response` returns -EAGAIN and the skb is freed).
pub(super) fn mailbox_event(frame: &[u8]) -> bool {
    unsolicited(frame) && retained_unsolicited(frame)
}

/// The firmware reported an assert (`MCU_EVENT_COREDUMP`): Linux collects
/// the dump and resets the device. Logged where the event is dropped.
pub(super) fn coredump_event(frame: &[u8]) -> bool {
    frame.get(28) == Some(&0xf0) && frame.get(30).is_some_and(|option| option & 4 == 0)
}

impl<B: Backend> Session<B> {
    pub(super) async fn exchange(
        &mut self,
        command: Command,
        body: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.seq = self.seq % 15 + 1;
        let seq = self.seq;
        self.send(false, &command.encode(seq, body)?).await?;
        let start = self.backend.now_ns();
        loop {
            let left = (TIMEOUT_MS * 1_000_000)
                .saturating_sub(self.backend.now_ns().saturating_sub(start));
            if left < 1_000_000 {
                return Err(Error::Timeout);
            }
            let mut event = self.wait(left / 1_000_000, Backend::receive).await?;
            if event.len() < 36 {
                return Err(Error::MalformedEvent);
            }
            let len = usize::from(u16::from_le_bytes([event[24], event[25]])) + 24;
            if len < 36 || len > event.len() {
                return Err(Error::MalformedEvent);
            }
            event.truncate(len);
            let async_event = if self.firmware.connac3 {
                event[30] & 4 != 0
            } else {
                unsolicited(&event)
            };
            if event[29] != seq || async_event {
                if mailbox_event(&event) {
                    if self.events.len() == MAX_EVENTS {
                        return Err(Error::EventOverflow);
                    }
                    self.events.push_back(event);
                }
                continue;
            }
            match command {
                Command::Ce {
                    id: 0xc0,
                    query: true,
                } => {
                    if event[28] != 5 || len != 44 {
                        return Err(Error::MalformedEvent);
                    }
                }
                Command::Extended { id, query: true } => {
                    if event[28] != 0xed || event[32] != id {
                        return Err(Error::MalformedEvent);
                    }
                }
                // mt7925_mcu_parse_response requires a result record for
                // DEV/BSS/STA/SUSPEND/OFFLOAD. Other CONNAC3 commands may
                // return a command-specific event with the matching sequence.
                Command::Unified { id }
                    if !self.firmware.connac3 || matches!(id, 1..=3 | 5 | 6) || event[28] == 1 =>
                {
                    if event[28] != 1 || len < 44 || u16::from(event[36]) != id {
                        return Err(Error::MalformedEvent);
                    }
                    let status = u32::from_le_bytes(event[40..44].try_into().unwrap());
                    if status != 0 {
                        if self.firmware.connac3 && crate::mt7921::debug::enabled() {
                            use core::fmt::Write;
                            let tag = body
                                .get(4..6)
                                .map(|tag| u16::from_le_bytes([tag[0], tag[1]]));
                            let _ = writeln!(
                                crate::platform::Console,
                                "mt7925: UNI {id:#x} tag {tag:x?} seq {seq} rejected: {status:#x}"
                            );
                        }
                        return Err(Error::RejectedCommand(status));
                    }
                }
                // CE and extended-set responses follow Linux's sequence match.
                _ => {}
            }
            return Ok(event.split_off(36));
        }
    }

    pub(super) async fn efuse_block(&mut self, address: u32) -> Result<[u8; 16], Error> {
        if address & 15 != 0 || address > 0xff0 {
            return Err(Error::Bounds);
        }
        let mut request = [0; 24];
        request[..4].copy_from_slice(&address.to_le_bytes());
        let response = self
            .exchange(Command::Extended { id: 1, query: true }, &request)
            .await?;
        if response.len() < 24
            || response[..4] != address.to_le_bytes()
            || u32::from_le_bytes(response[4..8].try_into().unwrap()) != 1
        {
            return Err(Error::InvalidIdentity);
        }
        Ok(response[8..24].try_into().unwrap())
    }

    pub(super) async fn initialize_radio(&mut self) -> Result<RadioInfo, Error> {
        let State::Ready(firmware) = self.state else {
            return Err(Error::Busy);
        };
        self.boot_started = Some(self.backend.now_ns());
        let result = async {
            self.stage(Stage::NicCapabilities);
            let modern = self.firmware.connac3;
            let (hardware_type, capabilities, commands, mut channel_configuration) = if modern {
                use crate::mt7925::mcu::*;
                let response = self
                    .exchange(
                        Command::UnifiedPayload {
                            id: 0x0e,
                            query: false,
                        },
                        &[0, 0, 0, 0, 3, 0, 4, 0],
                    )
                    .await?;
                let caps = NicCapabilities::parse_table(&response, true)?;
                self.stage(Stage::Efuse);
                let mut req = [0; EFUSE_READ_REQ_SIZE];
                encode_uni_efuse_read_req(0xa71, &mut req).ok_or(Error::Bounds)?;
                let reply = self
                    .exchange(
                        Command::UnifiedPayload {
                            id: 0x2d,
                            query: true,
                        },
                        &req,
                    )
                    .await?;
                let package =
                    parse_uni_efuse_read_resp(&reply, 0xa71).ok_or(Error::InvalidIdentity)?;
                self.stage(Stage::CountryLimits);
                let (commands, channels) = self.firmware.mt7925_world_limits(package)?;
                (package, caps, commands, Some(channels))
            } else {
                let response = self
                    .exchange(
                        Command::Ce {
                            id: 0x8a,
                            query: false,
                        },
                        &[],
                    )
                    .await?;
                let capabilities = NicCapabilities::parse(&response)?;
                self.stage(Stage::Efuse);
                let block = self.efuse_block(0x550).await?;
                self.stage(Stage::CountryLimits);
                let responses = capabilities.chip_capabilities & 1 != 0;
                let commands = self.firmware.world_limits(block[11], responses)?;
                (block[11], capabilities, commands, None)
            };
            let responses = capabilities.chip_capabilities & 1 != 0;
            for body in &commands {
                if modern {
                    self.exchange(Command::Unified { id: 0x2c }, body).await?;
                    continue;
                }
                let command = Command::Ce {
                    id: 0x5c,
                    query: false,
                };
                if responses {
                    let reply = self.exchange(command, body).await?;
                    // Four-byte prefix then mt7921_clc_info_tlv.
                    if reply.len() < 12 {
                        return Err(Error::MalformedEvent);
                    }
                    let size = usize::from(u16::from_le_bytes([reply[6], reply[7]]));
                    if size < 5 || size + 4 > reply.len() {
                        return Err(Error::MalformedEvent);
                    }
                    channel_configuration = Some(reply[8]);
                } else {
                    self.seq = self.seq % 15 + 1;
                    self.send(false, &command.encode(self.seq, body)?).await?;
                }
            }
            self.stage(Stage::EepromMode);
            if modern {
                use crate::mt7925::mcu::*;
                self.exchange(
                    Command::Unified { id: 0x0b },
                    &[0, 0, 0, 0, 0, 0, 8, 0, 1, 0, 0, 0],
                )
                .await?;
                let mut req = [0; EFUSE_SET_REQ_SIZE];
                encode_uni_efuse_set_req(&mut req).ok_or(Error::Bounds)?;
                self.exchange(Command::Unified { id: 0x2d }, &req).await?;
            } else {
                // EE_MODE_EFUSE=0, EE_FORMAT_WHOLE=1, len=0.
                self.exchange(
                    Command::Extended {
                        id: 0x21,
                        query: false,
                    },
                    &[0, 1, 0, 0],
                )
                .await?;
            }
            self.stage(Stage::MacInitialize);
            self.backend.configure_mac()?;
            for index in 0..20 {
                self.backend.clear_wtbl(index)?;
                self.wait(5, |backend| {
                    backend.wtbl_idle().map(|idle| idle.then_some(()))
                })
                .await?;
            }
            if modern {
                let mut req = [0u8; 16];
                req[4..6].copy_from_slice(&8u16.to_le_bytes());
                req[6..8].copy_from_slice(&12u16.to_le_bytes());
                req[8..12].copy_from_slice(&0x92bu32.to_le_bytes());
                req[12..16].copy_from_slice(&2u32.to_le_bytes());
                self.exchange(Command::Unified { id: 8 }, &req).await?;
            } else {
                let mut rts = [0u8; 12];
                rts[0] = 1;
                rts[4..8].copy_from_slice(&0x92bu32.to_le_bytes());
                rts[8..12].copy_from_slice(&2u32.to_le_bytes());
                self.exchange(
                    Command::Extended {
                        id: 0x3e,
                        query: false,
                    },
                    &rts,
                )
                .await?;
            }
            Ok(RadioInfo {
                chip_id: self.backend.chip_id()?,
                firmware,
                capabilities,
                hardware_type,
                world_limit_commands: commands.len() as u16,
                channel_configuration,
            })
        }
        .await;
        match result {
            Ok(info) => {
                self.state = State::RadioReady(info);
                Ok(info)
            }
            Err(error) => {
                let stage = match self.state {
                    State::Running(stage) => stage,
                    _ => Stage::NicCapabilities,
                };
                self.state = State::Failed { stage, error };
                Err(error)
            }
        }
    }
}
